package agent

import (
	"context"
	"io"

	"google.golang.org/protobuf/proto"

	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	"github.com/Kup1ng/CtrlZ-Shared/quarantine"
	"github.com/Kup1ng/CtrlZ-Shared/reason"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/alert"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/transfer"
	"github.com/Kup1ng/CtrlZ-Node/internal/catalog"
	"github.com/Kup1ng/CtrlZ-Node/internal/store"
)

// The agent's end of the catalogue (p6-catalog 11.3). The reference lives in the applied state;
// the manager of internal/catalog fetches its files and judges the set outside Apply, and this
// file joins it to the rest of the agent: the socket (the set goes to dns before the first image,
// and dns's ack becomes the Heartbeat's catalog_version), the hub (the QuarantineReport of bytes
// that do not open) and the alerts.

// catSource is the manager's way to the hub: FetchBlob on the transfer connection, from an offset.
type catSource struct{ x *transfer.Client }

func (s catSource) OpenAt(ctx context.Context, h [32]byte, offset uint64, limit int64) (io.ReadCloser, error) {
	return s.x.OpenBlobAt(ctx, h, offset, limit)
}

// newCatalogManager builds the manager over the store. Nothing is started.
func (a *Agent) newCatalogManager() *catalog.Manager {
	return catalog.New(catalog.Config{
		Dir: a.root.Path(store.DirCatalog), W: a.fsw, Source: catSource{x: a.xfer}, Decoder: a.cfg.Version,
		Serve: a.serveCatalog, Quarantine: a.reportCatalogBlob,
		Alert:     func(code, detail string) { a.al.Alert(alert.Alert{Code: code, Detail: detail}) },
		Clear:     func(code string) { alert.Clear(a.al, code) },
		FreeBytes: catalog.FreeBytes,
	})
}

// serveCatalog hands a set the manager judged usable to dns. The message is a state slot, so a dns
// that restarts gets it again before the image. The first image goes only when dns acknowledges the
// set (onCatalogAck): a set dns could not open must not release an image that would then answer
// every filter with no match.
//
// The socket refuses a message with more than MaxCatalogPaths paths or a reference over MaxCatalogRef,
// which wire.ValidateCatalog does not bound. Publish would drop such a message without a word, and
// the manager would count the set as served while dns never saw it, so the message is checked first
// and the error goes back: the manager sets the reference aside and raises catalog_refused, and the
// first image's gate stays shut.
func (a *Agent) serveCatalog(ref *policyv1.CatalogRef, paths []string) error {
	b, err := proto.MarshalOptions{Deterministic: true}.Marshal(ref)
	if err != nil {
		return err
	}
	m := &sock.Msg{Type: sock.TypeCatalog, Catalog: &sock.Catalog{Ref: b, Paths: paths}}
	if err := sock.Check(m); err != nil {
		return err
	}
	a.publish("catalog", m)
	return nil
}

// reportCatalogBlob tells the hub that a table matched its hash and did not open: a QuarantineReport
// of scope blob, with the table's hash as the item (p6-catalog 11.3, Judging).
func (a *Agent) reportCatalogBlob(file [32]byte, code reason.Code) {
	if a.ctl == nil {
		return
	}
	a.ctl.Report(quarantineMsg(nonzero(a.app.AppliedSeq()), quarantine.Failure{
		Scope: quarantine.ScopeBlob, Item: file[:], Reason: code, Section: "catalog"}))
}

// onCatalogAck is dns's answer to a catalog message. The Heartbeat's catalog_version is the last
// version dns took; a refusal keeps the one before and raises an alert, because the manager judged
// the set usable and dns, which opens the same files, did not.
func (a *Agent) onCatalogAck(version uint64, errCode string) {
	if errCode == "" {
		a.catAcked.Store(version)
		a.catRetries.Store(0)
		a.catRetryAt.Store(0)
		alert.Clear(a.al, alert.CatalogDNSRefused)
		// dns has a set, so the first image may follow it on the socket. This runs on the socket's
		// reader, which must not wait on the disk (the held image is read from it), so the release
		// is its own goroutine, and only for the ack that opens the gate.
		if !a.catGateOpen.Load() {
			go a.releaseImageGate()
		}
		return
	}
	a.al.Alert(alert.Alert{Code: alert.CatalogDNSRefused, Detail: "dns did not take a catalogue set (" + errCode + ")"})
	switch errCode {
	case catalog.CodeIO, catalog.CodeFault, catalog.CodeMissing:
		// A reason of dns's host (descriptors, memory, a failing disk), which the manager cannot see
		// and which may pass. The agent does not send an identical message twice, so without this the
		// set is never offered again; retry with the manager's backoff, 1 s to 5 min.
		n := min(a.catRetries.Add(1)-1, 20)
		wait := catalog.BackoffMin << n
		if wait > catalog.BackoffMax || wait <= 0 {
			wait = catalog.BackoffMax
		}
		a.catRetryAt.Store(int64(a.elapsed() + wait))
	}
}

// catalogRetryTick is run on the sweep's tick: it sends the set in use to dns again when dns refused
// it for a reason of its own host and the wait is over.
func (a *Agent) catalogRetryTick() {
	at := a.catRetryAt.Load()
	if at == 0 || int64(a.elapsed()) < at || a.cat == nil || !a.catRetryAt.CompareAndSwap(at, 0) {
		return
	}
	ref := a.cat.Serving()
	if ref == nil {
		return
	}
	a.mu.Lock()
	delete(a.lastPub, "catalog")
	a.mu.Unlock()
	_ = a.serveCatalog(ref, catalog.Paths(a.root.Path(store.DirCatalog), ref))
}

// ---- the first image waits for the first set

// firstSetWait is how long the first image of a new node waits for its first set (D31);
// Config.FirstSetWait replaces it in a test.
const firstSetWait = catalog.FirstSetWait

// imageGateOpen reports whether an image may be handed to dns. The first image of a node that has
// never served one waits for the first set, when the log names one: with an image and no set, every
// filter would match nothing and every Redirect would be Bypass for as long as the fetch takes. A
// node whose dns ever acknowledged an image (persisted, imageServedPath) is not held, because a revocation or a policy change must
// reach it whatever the catalogue is doing. The wait ends at the first set served, or
// FirstSetWait after the log first named a reference.
func (a *Agent) imageGateOpen() bool {
	if a.catGateOpen.Load() || a.imageServed.Load() || !a.catWanted.Load() {
		return true
	}
	wait := a.cfg.FirstSetWait
	if wait == 0 {
		wait = firstSetWait
	}
	// Elapsed time: after a clock set back, a new node would otherwise keep its first
	// image, and refuse every name, for the length of the step.
	if at := a.catWantedAt.Load(); at != 0 && a.since(at) >= wait {
		a.catGateOpen.Store(true)
		return true
	}
	return false
}

// holdImage is publishImage's question: may the image go now? When it may not, the gate remembers
// that it kept one, so that only a held image is sent when the gate opens (a gate that sent the
// current image at every tick would end a revocation before dns confirmed the image of its entry).
func (a *Agent) holdImage() bool {
	if a.imageGateOpen() {
		return false
	}
	a.imageHeld.Store(true)
	// The gate may have opened between the two looks; then nobody else would send the image
	// before the next tick.
	if a.imageGateOpen() {
		a.imageHeld.Store(false)
		return false
	}
	return true
}

// releaseImageGate opens the gate and gives dns the image it was kept from, if it kept one. It is
// called after the set was published, so on the socket the set is before the image.
func (a *Agent) releaseImageGate() {
	a.catGateOpen.Store(true)
	a.sendHeldImage()
}

func (a *Agent) sendHeldImage() {
	if !a.imageHeld.Swap(false) {
		return
	}
	if n := a.currentImage(); n != "" {
		a.publishImage(n)
	}
}

// gateTick is the timeout of the gate, run on the sweep's tick. It does nothing unless an image
// is being held.
func (a *Agent) gateTick() {
	if a.imageHeld.Load() && a.imageGateOpen() {
		a.sendHeldImage()
	}
}

// catalogWanted is called with the applied state's reference at each refresh: the manager follows
// the log, and the gate learns whether there is a set to wait for. It runs before an image of the
// same apply is published (afterApply), so the first image of a node is judged with the reference
// that came with it.
func (a *Agent) catalogWanted(ref *policyv1.CatalogRef) {
	if ref != nil {
		a.catWantedAt.CompareAndSwap(0, a.stamp())
	}
	a.catWanted.Store(ref != nil)
	if a.cat != nil {
		a.cat.SetTarget(ref)
	}
}

// catalogLoop runs the manager until ctx ends.
func (a *Agent) catalogLoop(ctx context.Context) { a.cat.Run(ctx) }

// startCatalog serves what the last run left, before the agent socket carries anything.
func (a *Agent) startCatalog() { a.cat.Start() }
