package unbound

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/alert"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sysx/fake"
)

func renderRoot(t *testing.T, k Kind, m RootMode) string {
	t.Helper()
	p := DefaultParams(k)
	p.Root = m
	s, err := Render(p)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// The zero value of Params renders what P4 rendered: no block, no date override, and the one
// blank line before remote-control that the template always had.
func TestRootOffIsTheConfigurationOfP4(t *testing.T) {
	for _, k := range []Kind{Identified, Free} {
		s := renderRoot(t, k, RootOff)
		for _, banned := range []string{"auth-zone", "zonefile", "val-override-date", "zonemd"} {
			if strings.Contains(s, banned) {
				t.Errorf("%s: the off shape holds %q", k, banned)
			}
		}
		if !strings.Contains(s, "\n\nremote-control:\n") {
			t.Errorf("%s: the layout before remote-control changed", k)
		}
	}
}

// 8.3: the block, exactly, for fresh; and the date override only in the isolated shape. The free
// process gets the same block (T-559).
func TestRootBlockShapes(t *testing.T) {
	block := `auth-zone:
    name: "."
    zonefile: "/etc/ctrlz/unbound/root.zone"
    for-downstream: no
    for-upstream: yes
    fallback-enabled: yes
`
	for _, k := range []Kind{Identified, Free} {
		fresh := renderRoot(t, k, RootFresh)
		if !strings.Contains(fresh, block+"    zonemd-check: yes\n    zonemd-reject-absence: yes\n") {
			t.Errorf("%s: the fresh block is not the one of 8.3:\n%s", k, fresh)
		}
		if strings.Contains(fresh, "val-override-date") {
			t.Errorf("%s: fresh must validate against the real date", k)
		}
		iso := renderRoot(t, k, RootIsolated)
		if !strings.Contains(iso, block) || !strings.Contains(iso, `val-override-date: "-1"`) {
			t.Errorf("%s: the isolated shape lacks the block or the override:\n%s", k, iso)
		}
		// Until O0 shows that the override covers Unbound's own ZONEMD proof, the isolated
		// block has no reject line (the agent's own proof stands).
		if strings.Contains(iso, "zonemd-reject-absence") || !strings.Contains(iso, "zonemd-check: no") {
			t.Errorf("%s: the isolated zonemd lines", k)
		}
		// Validation is never turned off in any shape.
		for _, s := range []string{fresh, iso} {
			if strings.Contains(s, "module-config") || strings.Contains(s, "val-permissive-mode") || strings.Contains(s, "trust-anchor-file") == false {
				t.Errorf("%s: validation is changed", k)
			}
		}
	}
}

// The pinned-settings check admits exactly the three shapes, whichever the caller expects, and
// nothing in between: a block with a changed zonefile, a lone override and an added setting fail.
func TestVerifyAdmitsExactlyTheRootShapes(t *testing.T) {
	for _, k := range []Kind{Identified, Free} {
		for _, have := range []RootMode{RootOff, RootFresh, RootIsolated} {
			conf := renderRoot(t, k, have)
			for _, want := range []RootMode{RootOff, RootFresh, RootIsolated} {
				p := DefaultParams(k)
				p.Root = want
				if err := Verify(conf, p); err != nil {
					t.Errorf("%s: a file of shape %d was refused by a caller on shape %d: %v", k, have, want, err)
				}
			}
		}
		fresh := renderRoot(t, k, RootFresh)
		for name, conf := range map[string]string{
			"another zonefile":         strings.Replace(fresh, "/etc/ctrlz/unbound/root.zone", "/tmp/root.zone", 1),
			"a transfer from a master": strings.Replace(fresh, "    for-upstream: yes\n", "    for-upstream: yes\n    master: 192.0.2.1\n", 1),
			"downstream answers":       strings.Replace(fresh, "for-downstream: no", "for-downstream: yes", 1),
			"no fallback":              strings.Replace(fresh, "    fallback-enabled: yes\n", "", 1),
			"zonemd off in fresh":      strings.Replace(fresh, "zonemd-check: yes", "zonemd-check: no", 1),
			"override with no zone":    strings.Replace(renderRoot(t, k, RootOff), "root-hints:", "val-override-date: \"-1\"\n    root-hints:", 1),
			"a second zone":            fresh + "auth-zone:\n    name: \"ir.\"\n    zonefile: \"/tmp/ir.zone\"\n",
			"an include":               fresh + "include: \"/tmp/x\"\n",
		} {
			if err := Verify(conf, DefaultParams(k)); !errors.Is(err, ErrPinned) {
				t.Errorf("%s: %s was admitted (%v)", k, name, err)
			}
		}
	}
}

func TestAuthSerial(t *testing.T) {
	out := []byte(".\tserial 2026120500\tMon Dec  5 10:00:00 2026\nexample.com.\texpired\tx\nir.\tno serial\tx\n")
	if n, ok := AuthSerial(out, "."); !ok || n != 2026120500 {
		t.Errorf("root: %d %v", n, ok)
	}
	for _, name := range []string{"example.com.", "ir.", "org."} {
		if _, ok := AuthSerial(out, name); ok {
			t.Errorf("%s has no serial", name)
		}
	}
	if _, ok := AuthSerial([]byte(".\tserial 99999999999\tx\n"), "."); ok {
		t.Error("a serial over 32 bits was read")
	}
}

// rootHost is a fake host for ApplyRoot: each control socket answers list_auth_zones with the
// serial its last reload loaded, and a reload can be made to fail or to load nothing.
type rootHost struct {
	mu      sync.Mutex
	loaded  map[string]uint32 // conf path -> serial it shows, 0 for none
	failOn  string            // conf path whose reload fails
	noLoad  string            // conf path whose reload leaves the zone unloaded
	zone    uint32            // the serial the zone file holds
	reloads []string
	files   *fake.Files
	// held, when set, stops every list_auth_zones until it is closed; entered says one is waiting.
	held    chan struct{}
	entered chan struct{}
}

func (h *rootHost) reply(units *fake.Units) func(c fake.Call) ([]byte, error) {
	return func(c fake.Call) ([]byte, error) {
		if out, err, ok := units.Handle(c); ok {
			return out, err
		}
		switch c.Name {
		case "unbound":
			return []byte("Version 1.19.2\n"), nil
		case "dpkg-query":
			return []byte(DistroFloor), nil
		}
		if c.Name == "unbound-control" && len(c.Args) == 3 {
			conf := c.Args[1]
			if c.Args[2] == "list_auth_zones" && h.held != nil {
				select {
				case h.entered <- struct{}{}:
				default:
				}
				<-h.held
			}
			h.mu.Lock()
			defer h.mu.Unlock()
			switch c.Args[2] {
			case "reload_keep_cache":
				h.reloads = append(h.reloads, conf)
				if conf == h.failOn {
					return nil, errors.New("reload failed")
				}
				if strings.Contains(h.files.Get(conf), "auth-zone:") && conf != h.noLoad {
					h.loaded[conf] = h.zone
				} else {
					h.loaded[conf] = 0
				}
			case "list_auth_zones":
				if n := h.loaded[conf]; n != 0 {
					return []byte(".\tserial " + strconv.FormatUint(uint64(n), 10) + "\tnow\n"), nil
				}
				return nil, nil
			}
		}
		return nil, nil
	}
}

func newRootSup(t *testing.T) (*Supervisor, *rootHost, *fake.Files, *alert.Memory) {
	t.Helper()
	files := fake.NewFiles(map[string]string{EphemeralPath: "32768 39999\n"})
	h := &rootHost{loaded: map[string]uint32{}, zone: 2026120500, files: files}
	units := &fake.Units{}
	r := &fake.Runner{Reply: h.reply(units)}
	al := &alert.Memory{}
	s := New(Config{Runner: r, Files: files, Alert: al, ConfDir: "/etc/ctrlz/unbound",
		Identified: DefaultParams(Identified), Free: DefaultParams(Free),
		RootWait: 60 * time.Millisecond, RootPoll: 5 * time.Millisecond})
	ctx := context.Background()
	for _, k := range []Kind{Identified, Free} {
		if err := s.Start(ctx, k, nil); err != nil {
			t.Fatal(err)
		}
	}
	return s, h, files, al
}

const (
	idConf   = "/etc/ctrlz/unbound/identified.conf"
	freeConf = "/etc/ctrlz/unbound/free.conf"
)

func TestApplyRootBothProcessesHoldTheSerial(t *testing.T) {
	s, h, f, _ := newRootSup(t)
	if err := s.ApplyRoot(context.Background(), RootFresh, 2026120500); err != nil {
		t.Fatal(err)
	}
	for _, c := range []string{idConf, freeConf} {
		if !strings.Contains(f.Get(c), `zonefile: "/etc/ctrlz/unbound/root.zone"`) {
			t.Errorf("%s has no block", c)
		}
		if h.loaded[c] != 2026120500 {
			t.Errorf("%s: serial %d", c, h.loaded[c])
		}
	}
	// And back to none: the block goes and the files are the ones of P4 again.
	if err := s.ApplyRoot(context.Background(), RootOff, 0); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(f.Get(idConf), "auth-zone") || s.Root() != RootOff {
		t.Error("the block stayed")
	}
}

// A process that does not show the serial within the wait puts both files and both processes
// back: the node never ends with one process on the zone and the other not.
func TestApplyRootRollsBackWhenOneProcessDoesNotHoldTheZone(t *testing.T) {
	s, h, f, _ := newRootSup(t)
	before := map[string]string{idConf: f.Get(idConf), freeConf: f.Get(freeConf)}
	h.noLoad = freeConf
	err := s.ApplyRoot(context.Background(), RootFresh, 2026120500)
	if err == nil {
		t.Fatal("a process that never showed the serial was accepted")
	}
	for c, want := range before {
		if f.Get(c) != want {
			t.Errorf("%s was not put back", c)
		}
		if h.loaded[c] != 0 {
			t.Errorf("%s still holds the zone", c)
		}
	}
	if s.Root() != RootOff {
		t.Error("the supervisor keeps the new shape")
	}
}

func TestApplyRootRollsBackOnAFailedReload(t *testing.T) {
	s, h, f, al := newRootSup(t)
	before := f.Get(idConf)
	h.failOn = freeConf
	if err := s.ApplyRoot(context.Background(), RootIsolated, 2026120500); err == nil {
		t.Fatal("a failed reload was accepted")
	}
	if f.Get(idConf) != before || strings.Contains(f.Get(freeConf), "val-override-date") {
		t.Error("a file was not put back")
	}
	if h.loaded[idConf] != 0 {
		t.Error("the identified process stayed on the zone")
	}
	if al.Count(alert.UnboundReloadFail) == 0 {
		t.Error("no alert for the failed reload")
	}
}

// A file whose pinned setting was changed by hand is not written over (7.3), whatever the zone.
func TestApplyRootDoesNotWriteOverAChangedPinnedSetting(t *testing.T) {
	s, _, f, al := newRootSup(t)
	bad := strings.Replace(f.Get(idConf), "ratelimit", "ratelimit", 1)
	bad = strings.Replace(bad, "num-threads: 2", "num-threads: 9", 1)
	f.Set(idConf, bad)
	if err := s.ApplyRoot(context.Background(), RootFresh, 2026120500); err == nil {
		t.Fatal("a changed file was written over")
	}
	if f.Get(idConf) != bad {
		t.Error("the changed file was rewritten")
	}
	if al.Count(alert.UnboundRefused) == 0 {
		t.Error("no alert")
	}
}

// A unit that is not started has nothing to reload, and its Start renders the shape that is set.
func TestSetRootIsRenderedByTheNextStart(t *testing.T) {
	s, _, f, _ := newSup(t, "1.19.2", "32768 39999\n")
	s.SetRoot(RootFresh)
	if err := s.Start(context.Background(), Identified, nil); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(f.Get(idConf), "auth-zone:") {
		t.Error("the first start did not carry the block")
	}
	// A second start over a file of another shape is not a pinned-setting change.
	s.SetRoot(RootOff)
	if err := s.Start(context.Background(), Identified, nil); err != nil {
		t.Fatalf("a file of another admitted shape was refused: %v", err)
	}
}

// A Start that the retry pass runs during an ApplyRoot waits for it: it renders the shape that is
// committed when ApplyRoot is over, not the one ApplyRoot was trying and then put back.
func TestStartDuringAFailingApplyRootRendersTheShapeThatStays(t *testing.T) {
	files := fake.NewFiles(map[string]string{EphemeralPath: "32768 39999\n"})
	h := &rootHost{loaded: map[string]uint32{}, zone: 2026120500, files: files,
		held: make(chan struct{}), entered: make(chan struct{}, 1), noLoad: idConf}
	units := &fake.Units{}
	s := New(Config{Runner: &fake.Runner{Reply: h.reply(units)}, Files: files, Alert: &alert.Memory{}, ConfDir: "/etc/ctrlz/unbound",
		Identified: DefaultParams(Identified), Free: DefaultParams(Free),
		RootWait: 60 * time.Millisecond, RootPoll: 5 * time.Millisecond})
	ctx := context.Background()
	if err := s.Start(ctx, Identified, nil); err != nil {
		t.Fatal(err)
	}
	applied := make(chan error, 1)
	go func() { applied <- s.ApplyRoot(ctx, RootIsolated, 2026120500) }()
	<-h.entered // ApplyRoot is inside, holding the operation lock, on the isolated shape

	started := make(chan error, 1)
	go func() { started <- s.Start(ctx, Free, nil) }()
	select {
	case <-started:
		t.Fatal("Start ran during ApplyRoot")
	case <-time.After(50 * time.Millisecond):
	}
	close(h.held)
	if err := <-applied; err == nil {
		t.Fatal("the apply was meant to fail")
	}
	if err := <-started; err != nil {
		t.Fatal(err)
	}
	if strings.Contains(files.Get(freeConf), "val-override-date") {
		t.Error("the free process was started on the shape that was put back")
	}
	if s.Root() != RootOff {
		t.Error("the supervisor keeps the new shape")
	}
}
