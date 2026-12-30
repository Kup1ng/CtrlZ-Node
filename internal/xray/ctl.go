package xray

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/xrayrun"
)

// Ctl is the manager's way to the Xray binary: one operation at a time through
// ctrlz-xrayctl. A non-zero exit of the child is a *CtlError; any other error means
// the call itself did not work (the socket, the timeout).
type Ctl interface {
	Do(ctx context.Context, r sock.CtlRun) error
}

// CtlError is a child that ended with a status other than 0. Text is the child's
// own words and untrusted: it may repeat what the admin pasted, so it is redacted
// before it is kept (redact) and never logged.
type CtlError struct {
	Exit int32
	Text string
	// Stalled marks a refusal that the agent made itself from repeated timeouts or kills
	// (stallVerdict): the binary never said it. It refuses the config, but it must not cost
	// a good file, since a node-wide stall looks the same (B5 r2-2).
	Stalled bool
}

func (e *CtlError) Error() string {
	return fmt.Sprintf("xray: the binary exited with status %d", e.Exit)
}

// SockCtl is the Ctl of the real node: it dials /run/ctrlz-xrayctl/ctl.sock for
// each call. A call takes at most 15 s, which is the 10 s kill of xrayctl and a
// margin for the queue behind another call.
type SockCtl struct {
	Path string
	ids  atomic.Uint64
}

// Do implements Ctl.
func (s *SockCtl) Do(ctx context.Context, r sock.CtlRun) error {
	r.ID = s.ids.Add(1)
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	var d net.Dialer
	c, err := d.DialContext(ctx, "unix", s.Path)
	if err != nil {
		return errors.New("xray: ctl.sock does not answer")
	}
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}
	if err := sock.CtlCodec.Write(c, &sock.CtlMsg{Type: sock.CtlTypeRun, Run: &r}); err != nil {
		return errors.New("xray: a ctl frame was refused")
	}
	m, err := sock.CtlCodec.Read(c)
	if err != nil || m.Type != sock.CtlTypeResult || m.Result == nil || m.Result.ID != r.ID {
		return errors.New("xray: ctl.sock gave no answer")
	}
	if m.Result.Exit != 0 {
		return &CtlError{Exit: m.Result.Exit, Text: m.Result.Error}
	}
	return nil
}

// binaryRefused is a judgment of the Xray binary: it ran and exited with its own non-zero
// status. xrayctl answers a status below 0 for a timeout, a binary that did not run, a
// child a signal ended, a release the allow file does not name and a cancelled call, and
// none of those says anything about the fragment on its own, so nothing may be refused or
// deleted on one of them (B5 r2-4). The two that can be the fragment's doing, a timeout and
// a signal, are counted by stallVerdict and become a verdict when they repeat.
func binaryRefused(err error) bool {
	var ce *CtlError
	return asCtl(err, &ce) && ce.Exit > 0
}

// `xray api` exits 1 when the slot's API did not take or did not answer the call, the same
// status as when the API refused it (main/commands/all/api of the pinned release: every
// failure ends in base.Fatalf). Only its words tell the two apart, and with them what may
// be concluded: nothing was refused, and nothing is known to have been done.
const (
	// The dial blocks until the server answers, so a process that is stalled, starved or
	// not listening yet ends here: nothing was sent.
	apiNotDialled = "failed to dial unix://"
	// The call was sent and no answer came within the client's limit, or the connection
	// broke under it.
	apiDeadline    = "rpc error: code = DeadlineExceeded"
	apiUnavailable = "rpc error: code = Unavailable"
	// common.ErrNoClue is what `rmi` of a tag that is not there answers (B0 E05).
	apiNoSuchInbound = "not enough information for making a decision"
)

func ctlText(err error) string {
	var ce *CtlError
	if asCtl(err, &ce) {
		return ce.Text
	}
	return ""
}

// apiUnanswered is an `api` call that got no answer: it says nothing about the fragment.
func apiUnanswered(err error) bool {
	if !binaryRefused(err) {
		return false
	}
	t := ctlText(err)
	return strings.Contains(t, apiNotDialled) || strings.Contains(t, apiDeadline) || strings.Contains(t, apiUnavailable)
}

// removalDone reports whether a removal call is known to have taken effect: it ran and
// said so, or it said there is nothing under that tag. Anything else, a text this agent
// does not know included, leaves the handler and the credential in it possibly live.
func removalDone(op string, err error) bool {
	if err == nil {
		return true
	}
	return op == sock.OpRmIn && binaryRefused(err) && strings.Contains(ctlText(err), apiNoSuchInbound)
}

// stalled is a child that ran past its limit or that a signal ended, or a call that was
// sent to the API and not answered in time. A dial that failed is not one: the fragment
// never left this side.
func stalled(err error) bool {
	var ce *CtlError
	if !asCtl(err, &ce) {
		return false
	}
	return ce.Exit == xrayrun.CtlTimeout || ce.Exit == xrayrun.CtlSignal || (ce.Exit > 0 && strings.Contains(ce.Text, apiDeadline))
}

// releaseRefused is ctrlz-xrayctl saying that it does not know the release: the call never
// reached the binary, and it answers so until the list it reads names the release.
func releaseRefused(err error) bool {
	var ce *CtlError
	return asCtl(err, &ce) && ce.Exit == xrayrun.CtlNotJudged && ce.Text == xrayrun.RefusedRelease
}

// binaryMissing is a binary that could not be executed at all.
func binaryMissing(err error) bool {
	var ce *CtlError
	return asCtl(err, &ce) && ce.Exit == xrayrun.CtlNoRun
}
