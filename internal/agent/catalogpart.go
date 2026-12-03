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
		Dir: a.root.Path(store.DirCatalog), W: a.fsw, Source: catSource{x: a.xfer},
		Serve: a.serveCatalog, Quarantine: a.reportCatalogBlob,
		Alert:     func(code, detail string) { a.al.Alert(alert.Alert{Code: code, Detail: detail}) },
		Clear:     func(code string) { alert.Clear(a.al, code) },
		FreeBytes: catalog.FreeBytes,
	})
}

// serveCatalog hands a set the manager judged usable to dns. The message is a state slot, so a dns
// that restarts gets it again before the image. After it the first image may go (imageGate).
func (a *Agent) serveCatalog(ref *policyv1.CatalogRef, paths []string) {
	b, err := proto.MarshalOptions{Deterministic: true}.Marshal(ref)
	if err != nil {
		return
	}
	a.publish("catalog", &sock.Msg{Type: sock.TypeCatalog, Catalog: &sock.Catalog{Ref: b, Paths: paths}})
	a.releaseImageGate()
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
		alert.Clear(a.al, alert.CatalogRefused)
		return
	}
	a.al.Alert(alert.Alert{Code: alert.CatalogRefused, Detail: "dns did not take a catalogue set (" + errCode + ")"})
}

// ---- the first image waits for the first set

// firstSetWait is how long the first image of a new node waits for its first set (D31);
// Config.FirstSetWait replaces it in a test.
const firstSetWait = catalog.FirstSetWait

// imageGateOpen reports whether an image may be handed to dns. The first image of a node that has
// never served one waits for the first set, when the log names one: with an image and no set, every
// filter would match nothing and every Redirect would be Bypass for as long as the fetch takes. A
// node that already serves an image is not held, because a revocation or a policy change must
// reach it whatever the catalogue is doing. The wait ends at the first set served, or after
// FirstSetWait.
func (a *Agent) imageGateOpen() bool {
	if a.catGateOpen.Load() || a.hadImage || !a.catWanted.Load() {
		return true
	}
	wait := a.cfg.FirstSetWait
	if wait == 0 {
		wait = firstSetWait
	}
	if a.now().Sub(a.started) >= wait {
		a.catGateOpen.Store(true)
		return true
	}
	return false
}

// releaseImageGate opens the gate and gives dns the image it was kept from. It is called after the
// set was published, so on the socket the set is before the image.
func (a *Agent) releaseImageGate() {
	if a.catGateOpen.Swap(true) {
		return
	}
	if n := a.currentImage(); n != "" {
		a.publishImage(n)
	}
}

// gateTick is the timeout of the gate, run on the sweep's tick.
func (a *Agent) gateTick() {
	if !a.catGateOpen.Load() && a.imageGateOpen() {
		a.releaseImageGate()
	}
}

// catalogWanted is called with the applied state's reference at each refresh: the manager follows
// the log, and the gate learns whether there is a set to wait for.
func (a *Agent) catalogWanted(ref *policyv1.CatalogRef) {
	a.catWanted.Store(ref != nil)
	if a.cat != nil {
		a.cat.SetTarget(ref)
	}
}

// catalogLoop runs the manager until ctx ends.
func (a *Agent) catalogLoop(ctx context.Context) { a.cat.Run(ctx) }

// startCatalog serves what the last run left, before the agent socket carries anything.
func (a *Agent) startCatalog() { a.cat.Start() }
