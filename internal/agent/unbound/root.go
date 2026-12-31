package unbound

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/alert"
)

// RootWait is how long ApplyRoot waits for both processes to show the new serial (p6-ops 8.3:
// within 10 s `list_auth_zones` must show it on both).
const RootWait = 10 * time.Second

// rootPoll is the pause between two looks at list_auth_zones.
const rootPoll = 250 * time.Millisecond

// ApplyRoot moves both running processes to a root zone shape (p6-ops 8.3, Apply): render, write,
// `reload_keep_cache` on each, then, when the shape has the block, `list_auth_zones` must show
// serial on both within RootWait. When anything fails, the previous files come back, both
// processes are reloaded onto them, and the error says which step failed; the caller keeps its
// previous state and the zone file it wrote is its to put back.
//
// Both processes are changed or neither is kept: a node whose identified process held the zone
// and whose free one did not would answer the same name two ways. A kind that has not been
// started yet needs nothing here, its Start renders the mode that is set.
//
// The pinned-settings check of every file comes first, as in reconcile: a file whose pinned
// setting was changed by hand is not written over, which is the silent overwrite 7.3 forbids.
func (s *Supervisor) ApplyRoot(ctx context.Context, mode RootMode, serial uint32) error {
	if mode > RootIsolated {
		return errors.New("unbound: unknown root zone shape")
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	s.mu.Lock()
	prev := s.root
	s.root = mode
	var kinds []Kind
	for _, k := range []Kind{Identified, Free} {
		if s.started[k] {
			kinds = append(kinds, k)
		}
	}
	s.mu.Unlock()

	type saved struct {
		k   Kind
		old []byte
		had bool
	}
	var done []saved
	fail := func(err error) error {
		s.mu.Lock()
		s.root = prev
		s.mu.Unlock()
		// Best effort: the point is that the processes end on the files that were there. The
		// next pass of Check retries whatever this cannot do.
		for _, sv := range done {
			if sv.had {
				_ = s.cfg.Files.WriteFile(s.confPath(sv.k), sv.old, 0o640)
			}
			_, _ = s.cfg.Runner.Run(ctx, nil, s.cfg.Control, "-c", s.confPath(sv.k), "reload_keep_cache")
		}
		return err
	}
	for _, k := range kinds {
		old, rerr := s.cfg.Files.ReadFile(s.confPath(k))
		if rerr == nil {
			if verr := Verify(string(old), s.params(k)); verr != nil {
				s.cfg.Alert.Alert(alert.Alert{Code: alert.UnboundRefused, Subject: k.String(), Detail: k.String() + ": pinned setting changed"})
				s.cfg.Alert.Alert(alert.Alert{Code: alert.UnboundUnsupervised, Subject: k.String(), Detail: k.String() + ": running, root zone not applied"})
				return fail(fmt.Errorf("unbound: %s: %w", k, verr))
			}
		}
		conf, err := Render(s.params(k))
		if err != nil {
			return fail(err)
		}
		if err := s.cfg.Files.WriteFile(s.confPath(k), []byte(conf), 0o640); err != nil {
			return fail(fmt.Errorf("unbound: write the configuration of %s: %w", k, err))
		}
		done = append(done, saved{k: k, old: old, had: rerr == nil})
		if _, err := s.cfg.Runner.Run(ctx, nil, s.cfg.Control, "-c", s.confPath(k), "reload_keep_cache"); err != nil {
			s.cfg.Alert.Alert(alert.Alert{Code: alert.UnboundReloadFail, Subject: k.String(), Detail: k.String()})
			return fail(fmt.Errorf("unbound: reload %s: %w", k, err))
		}
	}
	if mode == RootOff {
		return nil
	}
	for _, k := range kinds {
		if err := s.waitSerial(ctx, k, serial); err != nil {
			return fail(err)
		}
	}
	return nil
}

// waitSerial polls list_auth_zones of k until the root shows serial or RootWait is over.
func (s *Supervisor) waitSerial(ctx context.Context, k Kind, serial uint32) error {
	wait := s.cfg.RootWait
	if wait == 0 {
		wait = RootWait
	}
	poll := s.cfg.RootPoll
	if poll == 0 {
		poll = rootPoll
	}
	deadline := time.Now().Add(wait)
	for {
		out, err := s.cfg.Runner.Run(ctx, nil, s.cfg.Control, "-c", s.confPath(k), "list_auth_zones")
		if err == nil {
			if got, ok := AuthSerial(out, "."); ok && got == serial {
				return nil
			}
		}
		if !time.Now().Before(deadline) {
			return fmt.Errorf("unbound: %s does not hold the root zone at the new serial", k)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(poll):
		}
	}
}

// AuthSerial reads the serial of the zone `name` out of the output of
// `unbound-control list_auth_zones`, whose lines are `name<TAB>serial N<TAB>time` (a zone that
// is not loaded says `expired` or `no serial` instead, and gives false here). The reader takes
// the word after `serial` and nothing else of the line, so a change of the time format after it
// cannot make a zone look absent.
func AuthSerial(out []byte, name string) (uint32, bool) {
	for _, line := range bytes.Split(out, []byte("\n")) {
		f := strings.Fields(string(line))
		if len(f) < 3 || f[0] != name {
			continue
		}
		for i := 1; i+1 < len(f); i++ {
			if f[i] == "serial" {
				n, err := strconv.ParseUint(f[i+1], 10, 32)
				return uint32(n), err == nil
			}
		}
	}
	return 0, false
}

// SetRoot sets the shape the next start renders, with no reload: the agent calls it before the
// units start, from the zone it read from disk, so a restart of the agent does not flap the
// shape. A running process is changed by ApplyRoot.
func (s *Supervisor) SetRoot(mode RootMode) {
	s.mu.Lock()
	s.root = mode
	s.mu.Unlock()
}

// Root is the shape the supervisor renders now.
func (s *Supervisor) Root() RootMode {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.root
}
