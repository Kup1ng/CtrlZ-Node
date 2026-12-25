package agent

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"sort"
	"sync"
	"time"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	"github.com/Kup1ng/CtrlZ-Shared/quarantine"
	"github.com/Kup1ng/CtrlZ-Shared/reason"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/alert"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/transfer"
	"github.com/Kup1ng/CtrlZ-Node/internal/store"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/apply"
)

// A cut Endpoint (p4-nodes 7.6a) is the agent's to repair and to tell. dns lists the ones it
// found in its stats, the applied state marks the ones with no usable binding, and this file
// raises the alert, reports them to the hub and gets their profiles back.

const (
	// cutReportsPerHour bounds the Endpoints reported in an hour. The hub keeps 60 quarantine
	// reports an hour per node for every kind together (5.3) and drops the rest without a
	// word, so the cuts must leave room for the ones a node sends once, such as a refused
	// catalogue table. What is over the budget is in the number of the alert, and its turn
	// comes: the longest unreported go first.
	cutReportsPerHour = 20
	// cutReportAfter is how long an Endpoint must have been cut, without a break, before the hub
	// is told. A report is a row the hub never clears, and a new one stops a node rollout, while
	// most cuts end by themselves in seconds (a blob that missed its first fetch, a file written
	// again). It is longer than the minute after which dns looks again at a quiet Endpoint, so
	// a repaired file that nobody asked about is not reported as still bad.
	cutReportAfter = 90 * time.Second
	// cutForget is how long an Endpoint the hub was told of is remembered once it is on no list,
	// so that a later report repeats the seq of the first and the hub keeps one row.
	cutForget = 24 * time.Hour
	// cutSection marks the QuarantineReport of a cut Endpoint among those of scope RECORD.
	cutSection = "policy_cut"
	// repairEvery is how often the files dns cannot use are looked at again while any is left.
	repairEvery = 30 * time.Second
	// maxRestores bounds the files looked at in one repairEvery: each can be 64 MiB, read or
	// written on the worker that applies entries, and the list comes from dns.
	maxRestores = 16
	// cutReportsFile is the reported set, in state/: the hub drops a repeat only when it has
	// the same seq, which a restart would otherwise not know.
	cutReportsFile = "cut_reports.json"
)

// cutSeen is one Endpoint that is cut, or one the hub was told of and that is not any more.
type cutSeen struct {
	Reason reason.Code `json:"reason"`
	// Seq is the applied_seq when the Endpoint was first seen cut, and Sent the time of the
	// last report in Unix seconds, zero for none. Only what the hub was told of is written.
	Seq  uint64 `json:"seq"`
	Sent int64  `json:"sent,omitempty"`
	// since is when the cut that stands began, zero once it has ended; last is when the
	// Endpoint was last on a list, and onlyDNS says the state did not have it then.
	since   time.Time
	last    time.Time
	onlyDNS bool
}

// cutTracker is what the agent knows of the cut Endpoints. The socket reader writes the list
// of dns and the log worker the one of the state, so it has its own lock and never calls into
// the Applier. Under that lock is memory only: the reader and the Control receive loop take it,
// and neither may wait for a disk.
type cutTracker struct {
	mu       sync.Mutex
	dns      []sock.CutEndpoint // the last list of dns, well formed
	unlisted int                // cut in dns beyond the ones listed
	state    []apply.Cut
	// records is the Endpoints of what is served (Applier.ServedCuts: the applied state's, the
	// served image's below the floor), which says what of the list of dns is true: dns parses
	// what anyone sends it, so it is not believed about which Endpoints exist or what they bind.
	records map[[16]byte]*policyv1.EndpointRecord

	after time.Duration // 0 means cutReportAfter
	seen  map[[16]byte]*cutSeen
	save  func([]byte) // writes the reported set, nil in a test that keeps none
	// alerted is the count the last alert line said. It is publish's alone.
	alerted int

	// The retry schedule of the cut Endpoints that wait for a blob.
	waiting map[[16]byte]bool
	tries   int
	next    time.Time

	// tried is when each file was last looked at: those of the last repairEvery fill the
	// bound, and a listed one keeps its time so that the longest waiting goes first.
	tried map[[32]byte]time.Time

	// stopMu guards stop apart from the rest, so that ending a Retry waits for nothing.
	stopMu sync.Mutex
	stop   context.CancelFunc // ends the Retry that runs, nil when none
}

// setDNS takes the list of a Stats of dns and reports whether it differs from the last. An
// entry that is not well formed is dropped; whether it is true is asked when it is used.
func (c *cutTracker) setDNS(s sock.Stats) (changed bool) {
	var list []sock.CutEndpoint
	for _, e := range s.Cut {
		if len(list) == sock.MaxCuts {
			break
		}
		if wellFormedCut(e) {
			list = append(list, e)
		}
	}
	unlisted := max(int(s.CutTotal)-len(s.Cut), 0)
	c.mu.Lock()
	defer c.mu.Unlock()
	changed = unlisted != c.unlisted || !sameCuts(list, c.dns)
	c.dns, c.unlisted = list, unlisted
	return changed
}

func wellFormedCut(e sock.CutEndpoint) bool {
	if len(e.Endpoint) != 16 || (len(e.Blob) != 0 && len(e.Blob) != 32) {
		return false
	}
	switch e.Why {
	case sock.CutMissing, sock.CutDamaged, sock.CutUnreadable, sock.CutRefused, sock.CutRecord:
	default:
		return false
	}
	return e.Code == "" || slices.Contains(reason.All(), reason.Code(e.Code))
}

// sameCuts compares two lists as sets: dns writes its list in no order.
func sameCuts(a, b []sock.CutEndpoint) bool {
	if len(a) != len(b) {
		return false
	}
	key := func(e sock.CutEndpoint) string { return string(e.Endpoint) + e.Why + string(e.Blob) }
	seen := make(map[string]bool, len(a))
	for _, e := range a {
		seen[key(e)] = true
	}
	for _, e := range b {
		if !seen[key(e)] {
			return false
		}
	}
	return true
}

// backedLocked is what of the list of dns the applied state bears out: an Endpoint it holds as
// enabled, and only a profile that Endpoint's record binds. It also drops an Endpoint the state
// has deleted while dns still serves the image before.
func (c *cutTracker) backedLocked() []sock.CutEndpoint {
	var out []sock.CutEndpoint
	for _, e := range c.dns {
		rec := c.records[[16]byte(e.Endpoint)]
		if rec == nil || rec.AdminState != commonv1.AdminState_ADMIN_STATE_ENABLED {
			continue
		}
		if len(e.Blob) == 32 && !apply.Binds(rec, [32]byte(e.Blob)) {
			continue
		}
		out = append(out, e)
	}
	return out
}

// setState takes the Endpoints that are cut and the records of what is served, as
// Applier.ServedCuts gives them. One that newly waits for a blob is retried at once, and the
// back-off starts again.
func (c *cutTracker) setState(cuts []apply.Cut, records map[[16]byte]*policyv1.EndpointRecord) {
	waiting := map[[16]byte]bool{}
	for _, e := range cuts {
		if e.Waiting {
			waiting[e.Endpoint] = true
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for id := range waiting {
		if !c.waiting[id] {
			c.tries, c.next = 0, time.Time{}
			break
		}
	}
	c.state, c.waiting, c.records = cuts, waiting, records
}

// load takes the reported set a run before this one wrote. A file that cannot be read costs a
// second row at the hub for what is still cut, and nothing else.
func (c *cutTracker) load(data []byte, now time.Time) {
	var in map[string]*cutSeen
	if json.Unmarshal(data, &in) != nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.seen = map[[16]byte]*cutSeen{}
	for k, s := range in {
		id, err := hex.DecodeString(k)
		if err != nil || len(id) != 16 || s == nil || s.Sent == 0 || !slices.Contains(reason.All(), s.Reason) {
			continue
		}
		s.last = now
		c.seen[[16]byte(id)] = s
	}
}

// encodeLocked is the reported set as it is written. An Endpoint the hub was not told of is
// left out: it has no row whose seq a restart would have to repeat.
func (c *cutTracker) encodeLocked() []byte {
	out := make(map[string]*cutSeen, len(c.seen))
	for id, s := range c.seen {
		if s.Sent != 0 {
			out[hex.EncodeToString(id[:])] = s
		}
	}
	data, err := json.Marshal(out)
	if err != nil {
		return nil
	}
	return data
}

// cutNow is what the lists say of one cut Endpoint at the moment.
type cutNow struct {
	reason  reason.Code
	onlyDNS bool
}

// listedLocked is the cut Endpoints of the state and of the list of dns, each once.
func (c *cutTracker) listedLocked() map[[16]byte]cutNow {
	listed := map[[16]byte]cutNow{}
	for _, e := range c.state {
		listed[e.Endpoint] = cutNow{reason: e.Reason}
	}
	for _, e := range c.backedLocked() {
		id := [16]byte(e.Endpoint)
		if _, ok := listed[id]; ok {
			continue
		}
		r := reason.HashMismatch
		switch {
		case e.Why == sock.CutRefused && e.Code != "":
			r = reason.Code(e.Code)
		case e.Why == sock.CutRecord:
			r = reason.BadSection
		}
		listed[id] = cutNow{reason: r, onlyDNS: true}
	}
	return listed
}

// updateLocked brings seen up to the lists. A cut lasts while its Endpoint is on them without a
// break, and the grace is counted from where it began: otherwise a cut of a second that comes
// back hours later would be told at once. One that ends unreported is forgotten; one the hub
// knows is kept for its seq. dirty says the reported set lost an entry.
func (c *cutTracker) updateLocked(now time.Time, applied uint64, listed map[[16]byte]cutNow) (dirty bool) {
	if c.seen == nil {
		c.seen = map[[16]byte]*cutSeen{}
	}
	for id, cut := range listed {
		s := c.seen[id]
		if s == nil {
			s = &cutSeen{Seq: nonzero(applied)}
			c.seen[id] = s
		}
		if s.since.IsZero() {
			s.since = now
		}
		s.Reason, s.onlyDNS, s.last = cut.reason, cut.onlyDNS, now
	}
	for id, s := range c.seen {
		if _, ok := listed[id]; ok {
			continue
		}
		ended := !c.mayBeUnlistedLocked(id, s)
		if ended {
			s.since = time.Time{}
		}
		if (ended && s.Sent == 0) || now.Sub(s.last) >= cutForget {
			dirty = dirty || s.Sent != 0
			delete(c.seen, id)
		}
	}
	return dirty
}

// mayBeUnlistedLocked says that an Endpoint on neither list may be cut all the same: only dns
// had it, and dns has more than it lists in one Stats (sock.MaxCuts), in no order.
func (c *cutTracker) mayBeUnlistedLocked(id [16]byte, s *cutSeen) bool {
	rec := c.records[id]
	return s.onlyDNS && c.unlisted > 0 && rec != nil && rec.AdminState == commonv1.AdminState_ADMIN_STATE_ENABLED
}

// cutNews is what one pass of publish has to say, taken under the lock and told outside it.
type cutNews struct {
	count   int // the Endpoints cut now
	reports []*hubv1.NodeMessage
	data    []byte        // the reported set, nil when it need not be written
	wait    time.Duration // until another report is due, 0 when none is waiting
}

// publish raises or clears the alert, queues the reports that are due and writes the reported
// set when a report went out or an entry was forgotten. applied is the seq a newly seen cut is
// reported at, now the time of the grace and of the hourly budget. It says how long until
// another report is due, 0 when none is waiting.
//
// It has one caller at a time (cutTellLoop), and it reports, writes and alerts with the lock
// released: a failing disk is often why profiles cannot be read, and a write that hangs must
// hold up neither the socket of dns nor the Control stream.
func (c *cutTracker) publish(now time.Time, applied uint64, al alert.Alerter, report func(*hubv1.NodeMessage)) (wait time.Duration) {
	news := c.news(now, applied)
	for _, m := range news.reports {
		report(m)
	}
	if news.data != nil {
		c.save(news.data)
	}
	// The alert names no Endpoint: the journal never does. The reports above do, to the hub.
	// It is raised at once, with no grace.
	switch n := news.count; {
	case n == 0:
		if c.alerted != 0 && alert.TryClear(al, alert.EndpointCut) {
			c.alerted = 0
		}
	case n != c.alerted:
		if alert.Raise(al, alert.Alert{Code: alert.EndpointCut,
			Detail: fmt.Sprintf("DNS is cut for %d endpoints whose policy cannot be read", n)}) {
			c.alerted = n
		}
	}
	return news.wait
}

func (c *cutTracker) news(now time.Time, applied uint64) (news cutNews) {
	c.mu.Lock()
	defer c.mu.Unlock()
	listed := c.listedLocked()
	dirty := c.updateLocked(now, applied, listed)

	sooner := func(d time.Duration) {
		d = max(d, time.Second)
		if news.wait == 0 || d < news.wait {
			news.wait = d
		}
	}
	after := c.after
	if after == 0 {
		after = cutReportAfter
	}
	var (
		used  int
		freed time.Duration // until the oldest report of the last hour leaves it
		due   [][16]byte
	)
	for id, s := range c.seen {
		// A report cannot be in the future: the clock of the run that wrote it was ahead of this
		// one. Taken as written it would hold a place in the hour's budget, and keep its Endpoint
		// unreported, for as long as the two clocks differ.
		if s.Sent > now.Unix() {
			s.Sent, dirty = now.Unix(), true
		}
		left := time.Duration(0)
		if s.Sent != 0 {
			left = time.Unix(s.Sent, 0).Add(time.Hour).Sub(now)
		}
		if left > 0 {
			used++
			if freed == 0 || left < freed {
				freed = left
			}
		}
		if _, cut := listed[id]; !cut {
			continue
		}
		if left > 0 {
			sooner(left)
			continue
		}
		if d := s.since.Add(after).Sub(now); d > 0 {
			sooner(d)
			continue
		}
		due = append(due, id)
	}
	// The longest unreported first, so that with more cuts than the budget each gets its turn.
	sort.Slice(due, func(i, j int) bool {
		a, b := c.seen[due[i]], c.seen[due[j]]
		if a.Sent != b.Sent {
			return a.Sent < b.Sent
		}
		return bytes.Compare(due[i][:], due[j][:]) < 0
	})
	for _, id := range due {
		if used >= cutReportsPerHour {
			if freed == 0 {
				freed = time.Hour
			}
			sooner(freed)
			break
		}
		s := c.seen[id]
		news.reports = append(news.reports, quarantineMsg(s.Seq, quarantine.Failure{Scope: quarantine.ScopeRecord,
			Item: append([]byte(nil), id[:]...), Reason: s.Reason, Section: cutSection}))
		s.Sent, dirty = now.Unix(), true
		used++
	}
	if dirty && c.save != nil {
		news.data = c.encodeLocked()
	}
	// The unlisted count of dns cannot be checked entry by entry, so it is held to the number
	// of Endpoints there are.
	news.count = len(listed) + min(c.unlisted, len(c.records))
	return news
}

// fileFix is a profile file dns cannot use.
type fileFix struct {
	hash       [32]byte
	unreadable bool
}

// filesLocked is the files the backed list of dns names that the agent can write again.
func (c *cutTracker) filesLocked() []fileFix {
	var files []fileFix
	at := map[[32]byte]int{}
	for _, e := range c.backedLocked() {
		if e.Why != sock.CutMissing && e.Why != sock.CutDamaged && e.Why != sock.CutUnreadable {
			continue // refused: the same bytes would be refused again; record: no file
		}
		if len(e.Blob) != 32 {
			continue
		}
		h := [32]byte(e.Blob)
		i, ok := at[h]
		if !ok {
			i = len(files)
			at[h] = i
			files = append(files, fileFix{hash: h})
		}
		files[i].unreadable = files[i].unreadable || e.Why == sock.CutUnreadable
	}
	return files
}

// recentLocked forgets the files that are no longer listed and counts the ones looked at in
// the last repairEvery.
func (c *cutTracker) recentLocked(now time.Time, files []fileFix) (recent int) {
	for h, at := range c.tried {
		switch {
		case now.Sub(at) < repairEvery:
			recent++
		case !slices.ContainsFunc(files, func(f fileFix) bool { return f.hash == h }):
			delete(c.tried, h)
		}
	}
	return recent
}

// newFileLocked says dns names a file that has never been looked at and there is room to.
func (c *cutTracker) newFileLocked(now time.Time) bool {
	files := c.filesLocked()
	if c.recentLocked(now, files) >= maxRestores {
		return false
	}
	return slices.ContainsFunc(files, func(f fileFix) bool {
		_, done := c.tried[f.hash]
		return !done
	})
}

func (c *cutTracker) newFile(now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.newFileLocked(now)
}

// due says what to repair now: the files dns named, at most maxRestores in one repairEvery,
// and, when retryToo, whether to Retry. wait is how long until more is due, 0 when nothing is
// left to do.
func (c *cutTracker) due(now time.Time, retryToo bool) (files []fileFix, retry bool, wait time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	all := c.filesLocked()
	recent := c.recentLocked(now, all)
	// The longest waiting first (never looked at is the zero time).
	sort.SliceStable(all, func(i, j int) bool { return c.tried[all[i].hash].Before(c.tried[all[j].hash]) })
	for _, f := range all {
		if at, ok := c.tried[f.hash]; (ok && now.Sub(at) < repairEvery) || recent >= maxRestores {
			continue
		}
		if c.tried == nil {
			c.tried = map[[32]byte]time.Time{}
		}
		c.tried[f.hash] = now
		recent++
		files = append(files, f)
	}
	if len(all) > 0 {
		wait = repairEvery
		for _, at := range c.tried {
			if d := at.Add(repairEvery).Sub(now); d > 0 {
				wait = min(wait, max(d, time.Second))
			}
		}
	}
	if retryToo && len(c.waiting) > 0 {
		if !now.Before(c.next) {
			retry = true
			c.tries++
			c.next = now.Add(transfer.Backoff(c.tries))
		}
		if d := c.next.Sub(now); wait == 0 || d < wait {
			wait = d
		}
	}
	return files, retry, wait
}

// retried counts the back-off from the end of a Retry, so that a slow one is not followed by
// another at once.
func (c *cutTracker) retried(now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.next = now.Add(transfer.Backoff(c.tries))
}

// begin is the context of a Retry: interrupt ends it, and it is ended at once when dns already
// names a file that waits to be written again. end must be called when the Retry returns.
func (c *cutTracker) begin(parent context.Context, now time.Time) (ctx context.Context, end func()) {
	ctx, cancel := context.WithCancel(parent)
	c.stopMu.Lock()
	c.stop = cancel
	c.stopMu.Unlock()
	// Asked after the registration, so that a file named meanwhile is seen here or ends it.
	if c.newFile(now) {
		cancel()
	}
	return ctx, func() {
		c.stopMu.Lock()
		c.stop = nil
		c.stopMu.Unlock()
		cancel()
	}
}

// interrupt ends the Retry that runs, if one does. The Retry holds the Applier and the log
// worker for as long as its fetches take, up to 60 s each and for many blobs, and one tenant's
// blob that the hub cannot serve must not hold another tenant's entries or files that long.
// What it has fetched is kept, and the next Retry goes on after it.
func (c *cutTracker) interrupt() {
	c.stopMu.Lock()
	defer c.stopMu.Unlock()
	if c.stop != nil {
		c.stop()
	}
}

// onDNSCuts takes the list of cut Endpoints of a Stats of dns. It runs on the reader of the
// dns socket, so it stores the list and wakes the two workers, and neither writes nor reports.
// A new file to write again ends the Retry that runs, and a changed list is repaired now.
func (a *Agent) onDNSCuts(s sock.Stats) {
	if a.cuts.setDNS(s) {
		if a.cuts.newFile(a.now()) {
			a.cuts.interrupt()
		}
		a.wakeCuts()
	}
	a.tellCuts()
}

// tellCuts makes cutTellLoop look at the cut Endpoints now.
func (a *Agent) tellCuts() {
	select {
	case a.cutTell <- struct{}{}:
	default:
	}
}

// cutTellLoop is the one caller of publishCuts: at the start, for the cuts the state already
// holds, then when a list changes and when a report is due. It is a worker of its own so that
// the alert and the reports do not wait behind an Apply or a fetch of the log worker.
func (a *Agent) cutTellLoop(ctx context.Context) {
	for ctx.Err() == nil {
		var due <-chan time.Time
		var t *time.Timer
		if wait := a.publishCuts(); wait > 0 {
			t = time.NewTimer(wait)
			due = t.C
		}
		select {
		case <-ctx.Done():
		case <-a.cutTell:
		case <-due:
		}
		if t != nil {
			t.Stop()
		}
	}
}

// loadCutReports reads the reported set at start and keeps it written.
func (a *Agent) loadCutReports() {
	path := a.root.Path(store.DirState, cutReportsFile)
	if data, err := os.ReadFile(path); err == nil {
		a.cuts.load(data, a.now())
	}
	a.cuts.after = a.cfg.CutReportAfter
	// A write that fails is made again with the next change.
	a.cuts.save = func(data []byte) { _ = a.fsw.WriteFile(path, data, store.ModePrivate) }
}

// publishCuts tells what the tracker holds and says how long until a report is due.
func (a *Agent) publishCuts() time.Duration {
	return a.cuts.publish(a.now(), a.app.AppliedSeq(), a.al, a.ctl.Report)
}

// repairCuts gets back what the cut Endpoints miss, as far as is due, and says how long until
// more is (0: nothing). retryToo is false during a catch-up, when each Apply walks the wanted
// list itself and a Retry would only hold the entries behind it. Only the log worker calls it,
// as it is the caller of the Applier.
func (a *Agent) repairCuts(ctx context.Context, retryToo bool) time.Duration {
	files, retry, wait := a.cuts.due(a.now(), retryToo)
	for _, f := range files {
		if _, err := a.app.RestoreProfile(f.hash, f.unreadable); err != nil {
			a.al.Alert(alert.Alert{Code: alert.StateDamaged, Detail: "a damaged profile file could not be written again"})
		}
	}
	if retry && ctx.Err() == nil {
		a.retryWanted(ctx)
		// A wait that ends before the new time only makes due say how long is left.
		a.cuts.retried(a.now())
	}
	return wait
}

// wakeCuts makes the log worker look at the cut Endpoints now.
func (a *Agent) wakeCuts() {
	select {
	case a.cutWake <- struct{}{}:
	default:
	}
}

// pause waits d, or until wake, repairing cut Endpoints meanwhile: a hub that cannot be
// reached must not keep the log worker from them. It reports false when ctx ends.
func (a *Agent) pause(ctx context.Context, d time.Duration, wake <-chan struct{}) bool {
	end := time.NewTimer(d)
	defer end.Stop()
	for {
		var due <-chan time.Time
		var t *time.Timer
		if wait := a.repairCuts(ctx, true); wait > 0 {
			t = time.NewTimer(wait)
			due = t.C
		}
		done, alive := false, true
		select {
		case <-ctx.Done():
			done, alive = true, false
		case <-end.C:
			done = true
		case <-wake:
			done = true
		case <-a.cutWake:
		case <-due:
		}
		if t != nil {
			t.Stop()
		}
		if done {
			return alive
		}
	}
}
