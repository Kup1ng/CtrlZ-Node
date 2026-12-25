package xray

import (
	"slices"
	"time"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
)

// A change whose exit does not answer is not put in: the generation that works keeps
// serving and the admin is told why. The hub does not resend an unchanged NodeConfig, so
// the node itself has to ask again, with a back-off (7.5). Once held, a change gets in only
// with an answer of its own, whatever the generation it would replace looks like by then.

const (
	notAnsweringText = "the exit did not answer with the new settings; the previous settings stay in use and the node tries again later"
	blockedText      = "not applied yet: another exit did not answer in the new slot; the node tries again later"
	oneKeyText       = "the exit did not answer with the new settings; the previous settings stay in use and, as both have one key, the node tries again only when they stop answering"
	newSilentText    = "not applied yet: the exit did not answer; the node tries again later" // nothing runs, so there are no previous settings to name
)

// topTries is the number of tries at which the back-off reaches its longest wait.
const topTries = 5

// holdRec is one such change.
type holdRec struct {
	hash, acc string
	// text is what the config shows while it is held.
	text  string
	tries int
	until time.Time
	// onDeath: no timed try. The next one is made when the running generation is seen down.
	onDeath bool
	// silent: the change itself did not answer, and was not only in the way of the switch.
	silent bool
	// over: a generation ran under the change when it was held. Its text and its wait assume
	// that one, so losing it calls for a try (freeOrphanHolds).
	over bool
}

// heldRec is a hold as state.json keeps it: which change waits and what the admin was told,
// and no part of the fragment. That it was held must survive the agent: after a restart during
// a cut of the node's path the running exit is seen down before the hub's NodeConfig can
// arrive, and a change that was forgotten would then go in with no answer.
type heldRec struct {
	Hash string `json:"hash"`
	Acc  string `json:"acc,omitempty"`
	Text string `json:"text"`
}

func (m *Manager) heldRecords() map[string]heldRec {
	if len(m.holds) == 0 {
		return nil
	}
	out := make(map[string]heldRec, len(m.holds))
	for id, h := range m.holds {
		out[id] = heldRec{Hash: h.hash, Acc: h.acc, Text: h.text}
	}
	return out
}

// loadHolds takes the holds of the earlier agent: each is tried at once, and still needs an
// answer of its own. The status comes back with it, so that every path that leaves a held
// change's status alone does so after a restart too.
func (m *Manager) loadHolds() {
	for id, h := range m.st.Held {
		if m.st.Crashed[id] == h.Hash {
			continue // the mark says more than the hold did
		}
		m.holds[id] = &holdRec{hash: h.Hash, acc: h.Acc, text: h.Text, tries: 1, until: m.opt.Now()}
		kind, text := m.holdShows(id, h.Text)
		m.status[id] = &cfgStatus{kind: kind, err: text, hash: h.Hash, acc: h.Acc}
	}
}

// held is the hold on exactly this wanted fragment under this accepted list: an edit of
// either ends it, and the edit is tried at once.
func (m *Manager) held(c *cfgRec) *holdRec {
	h := m.holds[c.hex]
	if h == nil || h.hash != c.hash || h.acc != c.acc {
		return nil
	}
	return h
}

// hold stamps the status that says why and sets the time of the next try.
func (m *Manager) hold(c *cfgRec, kind hubv1.XrayConfigStateKind, text string) {
	tries := 1
	if h := m.held(c); h != nil {
		tries = h.tries
		// A try made while the generation in use is down does not lengthen the next wait
		// (holdWait), and the back-off goes on from here once that one answers again.
		if !m.knownDown(c.hex) {
			tries++
		}
	}
	// A try of a change that keeps a wireguard key brings a second device with it up beside the
	// running one, and the server follows the newest handshake: while the running one answers,
	// every such try takes its session for a while.
	oneKey := !m.knownDown(c.hex) && m.sharesWireguardKey(c)
	onDeath, silent := false, text == notAnsweringText
	switch {
	case text == notAnsweringText && oneKey:
		// The change itself does not answer: no try until the running one is seen down.
		text, onDeath = oneKeyText, true
	case text == notAnsweringText && m.running(c.hex) == nil:
		text = newSilentText
	case text == blockedText && oneKey:
		// Another exit stood in the way, so the change may well work: it is still tried, but
		// only at the longest wait, to take the running session as seldom as the timer can.
		tries = max(tries, topTries)
	}
	m.setStatus(c.hex, kind, text, c.hash) // ends any earlier hold, so it goes first
	h := &holdRec{hash: c.hash, acc: c.acc, text: text, tries: tries, until: m.opt.Now().Add(m.holdWait(c.hex, tries)),
		onDeath: onDeath, silent: silent, over: m.running(c.hex) != nil}
	m.holds[c.hex] = h
	if !onDeath {
		m.retryBy(h.until)
	}
	// At once: the next thing to stop the agent must find it on record.
	_ = m.saveState()
}

// waitForDeath takes a held change off its timer once the running generation answers again:
// it keeps that one's wireguard key, so every further try would take its server session.
func (m *Manager) waitForDeath(id string, h *holdRec) {
	h.onDeath, h.text = true, oneKeyText
	if s := m.status[id]; s != nil && s.hash == h.hash {
		s.err = oneKeyText
	}
	_ = m.saveState()
}

// holdShows is what a held config shows now. With nothing running under it the state is
// refused and the text names no previous settings.
func (m *Manager) holdShows(id, text string) (hubv1.XrayConfigStateKind, string) {
	kind := m.holdKind(id)
	if kind == kRefused && (text == notAnsweringText || text == oneKeyText) {
		text = newSilentText
	}
	return kind, text
}

// showHeld makes a held config show its hold.
func (m *Manager) showHeld(c *cfgRec) {
	h := m.held(c)
	if h == nil {
		return
	}
	kind, text := m.holdShows(c.hex, h.text)
	if s := m.status[c.hex]; s == nil || s.hash != c.hash || s.acc != c.acc || s.kind != kind || s.err != text {
		m.showStatus(c.hex, kind, text, c.hash)
	}
}

// freeOrphanHolds makes a hold due at once when the generation it was made over, or whose
// death it waits for, is gone with nothing to put back: there is no session a try could take,
// no probe that would ever ask, and a back-off of up to an hour would be spent with the
// location dark. Once: the next hold is made with nothing running and waits its turn. A config
// that the search holds, or whose good fragment is owed, gets the generation back first.
func (m *Manager) freeOrphanHolds() {
	for id, h := range m.holds {
		if _, owed := m.st.Restore[id]; owed || m.inSearch(id) || m.running(id) != nil {
			continue
		}
		if h.onDeath || h.over {
			h.onDeath, h.over, h.until = false, false, m.opt.Now()
		}
	}
}

// sharesWireguardKey reports whether the running generation and the wanted fragment of a config
// bring up a wireguard device with one static key (7.5 step 5). The keys are compared here and go
// nowhere else.
func (m *Manager) sharesWireguardKey(c *cfgRec) bool {
	old := m.running(c.hex)
	if old == nil {
		return false
	}
	had := wireguardKeys(old.Frag)
	return slices.ContainsFunc(wireguardKeys(c.Fragment), func(k string) bool { return slices.Contains(had, k) })
}

func wireguardKeys(frag []byte) []string {
	var out []string
	for _, o := range outboundsOf(frag) {
		if str(o, "protocol") != "wireguard" {
			continue
		}
		s, _ := o["settings"].(map[string]any)
		if k := str(s, "secretKey"); k != "" {
			out = append(out, k)
		}
	}
	return out
}

// backoff doubles from RetryEvery to twelve times it (5 min to 1 h): a wrong credential
// must not cost a rebuild every few minutes for ever.
func (m *Manager) backoff(tries int) time.Duration {
	d := m.t.RetryEvery
	if d <= 0 {
		d = 300 * m.t.Tick
	}
	top := 12 * d
	for i := 1; i < tries && d < top; i++ {
		d *= 2
	}
	return min(d, top)
}

// holdWait is the wait before the next try of a held change. While the generation in use is
// down the location is dark, so a credential that the provider switches on later has to be
// picked up soon: RetryEvery, with no doubling.
func (m *Manager) holdWait(id string, tries int) time.Duration {
	if m.knownDown(id) {
		tries = 1
	}
	return m.backoff(tries)
}

// mustAnswer says that a change of a running config may take its place only with an answer of
// its own: the generation in use is not known to be down, or the change is held, which is to
// say that it has already failed to answer. The probes of the old exit alone never let a held
// change in: they fail just as well while the node's own path, or the probe URL, is cut, and a
// change that went in then would stay when the path is back.
func (m *Manager) mustAnswer(c *cfgRec) bool { return m.held(c) != nil || !m.knownDown(c.hex) }

// knownDown says that the generation in use of a config has been seen to be down: three
// failed probes and no success since. Only then does an edit that was never held go in
// without an answer. A health that is merely unknown (just after a restart of the agent or of
// the slot) is not enough, or such a restart would put a change in over an exit that works.
func (m *Manager) knownDown(id string) bool {
	h := m.hl[id]
	return h != nil && !h.healthy && h.misses >= healthFlip
}

// holdKind is the state a held config shows: its last good generation, when one runs, and
// else refused. Not pending: the Panel shows the reason of a state only for these two, and an
// admin who reads "pending" with no reason learns nothing.
func (m *Manager) holdKind(id string) hubv1.XrayConfigStateKind {
	if m.running(id) != nil {
		return kLastGood
	}
	return kRefused
}

// removeBy is the longest a removed exit may stay in the active process (7.5).
func (m *Manager) removeBy() time.Duration {
	if m.t.RemoveBy > 0 {
		return m.t.RemoveBy
	}
	return 300 * m.t.Tick
}

// retryBy makes the loop look again no later than t.
func (m *Manager) retryBy(t time.Time) {
	if m.retryAt.IsZero() || t.Before(m.retryAt) {
		m.retryAt = t
	}
}

// rearmHolds gives a hold that was tried, and whose rebuild ended with no verdict on it (the
// node failed, the slot did not start), its next time; without one nothing would ask again.
// One that came due while the request ran and was not part of it keeps its time, which is
// past: it is tried now, or each unrelated rebuild would put it off by a whole back-off.
func (m *Manager) rearmHolds(tried map[string]bool) {
	m.freeOrphanHolds()
	now := m.opt.Now()
	for id, h := range m.holds {
		c := m.wanted[id]
		if c == nil || m.held(c) == nil || h.onDeath {
			continue
		}
		if tried[id] && !h.until.After(now) {
			h.until = now.Add(m.holdWait(id, h.tries))
		}
		m.retryBy(h.until)
	}
}
