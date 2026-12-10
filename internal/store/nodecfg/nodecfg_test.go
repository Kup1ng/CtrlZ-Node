package nodecfg_test

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"

	"github.com/Kup1ng/CtrlZ-Node/internal/store/fsx"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/nodecfg"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/storetest"
)

// The second argument is a leftover of the proof key that D82 removed; it is ignored.
func cfg(version uint64) *hubv1.NodeConfig {
	return &hubv1.NodeConfig{
		Version: version, DnsBindIp: []byte{10, 0, 0, 5}, DnsAdvertisedIp: []byte{8, 8, 8, 8}, ProxyBindIp: []byte{10, 0, 0, 5}, ProxyAdvertisedIp: []byte{8, 8, 8, 8},
		Zones: []string{"ctrlz.example"}, PanelHostnames: []string{"panel.example"},
		Mode: commonv1.ResolveMode_RESOLVE_MODE_RECURSIVE,
	}
}

func agentConf(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "agent.conf")
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

const goodConf = "# written by the install script\ndns_advertised_ip=8.8.8.8\ndns_bind_ip = 10.0.0.5\nproxy_bind_ip=10.0.0.5\n"

func TestSaveAndLoadBack(t *testing.T) {
	dir := t.TempDir()
	s := nodecfg.New(dir, nil)
	c := cfg(7)
	if err := s.Save(c); err != nil {
		t.Fatal(err)
	}
	if c.Version != 7 {
		t.Fatal("Save edited the caller's config")
	}
	got, err := s.LoadServing(agentConf(t, goodConf))
	if err != nil || got.Source != nodecfg.Current || got.Reason != "" {
		t.Fatalf("%+v %v", got, err)
	}
	if got.Config.Version != 7 {
		t.Fatalf("%+v", got.Config)
	}
}

func TestSaveRefusesAConfigThatDoesNotValidate(t *testing.T) {
	dir := t.TempDir()
	s := nodecfg.New(dir, nil)
	bad := cfg(1)
	bad.Zones = nil
	if err := s.Save(bad); err == nil {
		t.Fatal("saved an invalid config")
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 0 {
		t.Fatal("an invalid config left files")
	}
}

func TestTwoGenerations(t *testing.T) {
	dir := t.TempDir()
	s := nodecfg.New(dir, nil)
	for v := uint64(1); v <= 3; v++ {
		if err := s.Save(cfg(v)); err != nil {
			t.Fatal(err)
		}
	}
	conf := agentConf(t, goodConf)
	cur, _ := s.LoadServing(conf)
	if cur.Source != nodecfg.Current || cur.Config.Version != 3 {
		t.Fatalf("%+v", cur)
	}
	// Corrupt the current file: the previous (version 2) is used, with the reason.
	p := filepath.Join(dir, "current")
	b, _ := os.ReadFile(p)
	b[len(b)-3] ^= 0xff
	_ = os.WriteFile(p, b, 0o640)
	prev, err := s.LoadServing(conf)
	if err != nil || prev.Source != nodecfg.Previous || prev.Config.Version != 2 || prev.Reason == "" {
		t.Fatalf("%+v %v", prev, err)
	}
	// Both corrupt: Plain-only on the bind address of agent.conf.
	pp := filepath.Join(dir, "previous")
	_ = os.WriteFile(pp, []byte("not a config"), 0o640)
	plain, err := s.LoadServing(conf)
	if err != nil || plain.Source != nodecfg.PlainOnly || plain.Config != nil || plain.PlainBind.String() != "10.0.0.5" || plain.Reason == "" {
		t.Fatalf("%+v %v", plain, err)
	}
	// None at all (a new node): the same fallback, and the reason says none exist.
	empty := nodecfg.New(t.TempDir(), nil)
	none, err := empty.LoadServing(conf)
	if err != nil || none.Source != nodecfg.PlainOnly {
		t.Fatalf("%+v %v", none, err)
	}
}

// A generation that is intact as a file but does not pass ValidateNodeConfig is
// refused like a corrupt one: the validator is the door (N1), whoever wrote the file.
func TestAGenerationThatFailsValidationIsRefused(t *testing.T) {
	dir := t.TempDir()
	s := nodecfg.New(dir, nil)
	if err := s.Save(cfg(1)); err != nil {
		t.Fatal(err)
	}
	if err := s.Save(cfg(2)); err != nil {
		t.Fatal(err)
	}
	// Re-seal a valid frame around an invalid config.
	bad := nodecfg.Redact(cfg(9))
	bad.Zones = []string{"a.example", "b.example", "c.example"}
	body, _ := proto.Marshal(bad)
	_ = os.WriteFile(filepath.Join(dir, "current"), fsx.Seal("CZNC", body), 0o640)
	got, err := s.LoadServing(agentConf(t, goodConf))
	if err != nil || got.Source != nodecfg.Previous || got.Config.Version != 1 {
		t.Fatalf("%+v %v", got, err)
	}
}

// A corrupt current file is never copied over a good previous one.
func TestACorruptCurrentIsNotPromotedToPrevious(t *testing.T) {
	dir := t.TempDir()
	s := nodecfg.New(dir, nil)
	_ = s.Save(cfg(1))
	_ = s.Save(cfg(2))
	_ = os.WriteFile(filepath.Join(dir, "current"), []byte("junk"), 0o640)
	if err := s.Save(cfg(3)); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(filepath.Join(dir, "current"))
	got, _ := s.LoadServing(agentConf(t, goodConf))
	if got.Source != nodecfg.Previous || got.Config.Version != 1 {
		t.Fatalf("%+v", got)
	}
}

// A write cut at any step of a Save leaves a config that loads: the new one or
// the old one, never none.
func TestSaveInterruptedAtEveryStepStillLoads(t *testing.T) {
	conf := agentConf(t, goodConf)
	for _, step := range fsx.Steps() {
		for _, which := range []string{"previous", "current"} {
			dir := t.TempDir()
			base := nodecfg.New(dir, nil)
			_ = base.Save(cfg(1))
			_ = base.Save(cfg(2))
			w := &fsx.Writer{Hook: func(p string, s fsx.Step) error {
				if s == step && filepath.Base(p) == which {
					return fsx.ErrInjected
				}
				return nil
			}}
			_ = nodecfg.New(dir, w).Save(cfg(3))
			// A restart: leftovers are cleaned and the node loads.
			if _, err := fsx.CleanTemps(dir, false); err != nil {
				t.Fatal(err)
			}
			got, err := nodecfg.New(dir, nil).LoadServing(conf)
			if err != nil || got.Source == nodecfg.PlainOnly {
				t.Fatalf("%v/%s: %+v %v", step, which, got, err)
			}
			if v := got.Config.Version; v != 2 && v != 3 {
				t.Fatalf("%v/%s: loaded version %d", step, which, v)
			}
		}
	}
}

func TestReadBindIP(t *testing.T) {
	for _, c := range []struct {
		body string
		want string
		err  bool
	}{
		{goodConf, "10.0.0.5", false},
		{"dns_bind_ip=2001:db8::1\n", "2001:db8::1", false},
		{"dns_bind_ip=::ffff:10.0.0.5\n", "10.0.0.5", false},
		{"", "", true},
		{"dns_bind_ip=\n", "", true},
		{"dns_bind_ip=not-an-ip\n", "", true},
		{"dns_bind_ip=0.0.0.0\n", "", true},
		{"dns_bind_ip=224.0.0.1\n", "", true},
		{"# dns_bind_ip=10.0.0.5\n", "", true},
		{"dns_advertised_ip=8.8.8.8\n", "", true},
	} {
		got, err := nodecfg.ReadBindIP(agentConf(t, c.body))
		if (err != nil) != c.err || (err == nil && got.String() != c.want) {
			t.Errorf("%q: %v %v", c.body, got, err)
		}
	}
	if _, err := nodecfg.ReadBindIP(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("a missing file gave an address")
	}
	// No fallback address and no config: an error, still with the source and reason.
	s := nodecfg.New(t.TempDir(), nil)
	got, err := s.LoadServing(filepath.Join(t.TempDir(), "missing"))
	if err == nil || got.Source != nodecfg.PlainOnly || got.Reason == "" {
		t.Fatalf("%+v %v", got, err)
	}
	if errors.Is(err, os.ErrNotExist) == false {
		t.Logf("error: %v", err)
	}
}

// A fragment holds the credentials of an exit. It must reach neither the stored
// file (which dns may read) nor the copy Strip makes for dns (p4b-proxy 7.5), and
// the caller's own config must keep it, because the Xray manager takes it from there.
func TestSaveAndStripHoldNoXrayFragment(t *testing.T) {
	dir := t.TempDir()
	s := nodecfg.New(dir, nil)
	secret := []byte(`{"outbounds":[{"settings":{"password":"hunter2-not-a-real-secret"}}]}`)
	c := cfg(9)
	c.XrayConfigs = []*hubv1.XrayConfig{{Id: bytes.Repeat([]byte{1}, 16), Location: 3, Tag: "exit-a", Priority: 1, Enabled: true, FragmentJson: secret}}
	if err := s.Save(c); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(c.XrayConfigs[0].FragmentJson, secret) {
		t.Fatal("Save edited the caller's fragment")
	}
	if storetest.Contains(t, dir, []byte("hunter2-not-a-real-secret")) {
		t.Fatal("a fragment reached a file")
	}
	got, err := s.LoadServing(agentConf(t, goodConf))
	if err != nil || got.Source != nodecfg.Current {
		t.Fatalf("%+v %v", got, err)
	}
	x := got.Config.XrayConfigs
	if len(x) != 1 || x[0].Tag != "exit-a" || x[0].Location != 3 || len(x[0].FragmentJson) != 0 {
		t.Fatalf("the stored row is not the row without its fragment: %+v", x)
	}
	st := nodecfg.Strip(c)
	if len(st.XrayConfigs[0].FragmentJson) != 0 {
		t.Fatal("Strip must drop the fragment")
	}
	if len(c.XrayConfigs[0].FragmentJson) == 0 {
		t.Fatal("Strip edited its argument")
	}
}

// S-r1-1: a hub from before D82 puts its proof_key at field 12 of NodeConfig, which is reserved now and so decodes as an
// unknown field. A clone keeps unknown fields, so the key would reach config/ and the copy that goes to dns. The same holds
// for an unknown field of a nested message, and for a file an earlier build wrote with a key in it.
func TestAnUnknownFieldNeverReachesAFileOrDNS(t *testing.T) {
	key := bytes.Repeat([]byte{0xAB}, 32)
	withKey := func(c *hubv1.NodeConfig) *hubv1.NodeConfig {
		raw, err := proto.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		raw = protowire.AppendTag(raw, 12, protowire.BytesType)
		raw = protowire.AppendBytes(raw, key)
		out := &hubv1.NodeConfig{}
		if err := proto.Unmarshal(raw, out); err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(out.ProtoReflect().GetUnknown(), key) {
			t.Fatal("the setup did not leave the key as an unknown field")
		}
		return out
	}
	holds := func(b []byte) bool { return bytes.Contains(b, key) }

	c := withKey(cfg(3))
	c.XrayConfigs = []*hubv1.XrayConfig{{Id: bytes.Repeat([]byte{1}, 16), Location: 3, Tag: "exit-a", Priority: 1, Enabled: true, FragmentJson: []byte(`{"secret":1}`)}}
	// A nested message with an unknown field of its own.
	nested := c.XrayConfigs[0].ProtoReflect()
	nested.SetUnknown(protowire.AppendBytes(protowire.AppendTag(nil, 99, protowire.BytesType), key))

	// What dns gets over agent.sock is Strip's copy.
	for name, form := range map[string]*hubv1.NodeConfig{"Strip": nodecfg.Strip(c), "Redact": nodecfg.Redact(c)} {
		b, err := proto.Marshal(form)
		if err != nil {
			t.Fatal(err)
		}
		if holds(b) {
			t.Errorf("%s kept the key bytes", name)
		}
		if holds(c.ProtoReflect().GetUnknown()) == false {
			t.Fatalf("%s edited the caller's config", name)
		}
	}

	// What is written to config/current and config/previous.
	dir := t.TempDir()
	s := nodecfg.New(dir, nil)
	if err := s.Save(c); err != nil {
		t.Fatal(err)
	}
	if err := s.Save(withKey(cfg(4))); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"current", "previous"} {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if holds(b) {
			t.Errorf("config/%s holds the key bytes", name)
		}
	}

	// A file an earlier build wrote with the key in it is cleaned when it is loaded.
	body, err := proto.Marshal(withKey(cfg(9)))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "current"), fsx.Seal("CZNC", body), 0o640); err != nil {
		t.Fatal(err)
	}
	got, err := s.LoadServing(agentConf(t, goodConf))
	if err != nil || got.Source != nodecfg.Current || got.Config.Version != 9 {
		t.Fatalf("%+v %v", got, err)
	}
	if b, _ := proto.Marshal(got.Config); holds(b) {
		t.Error("a loaded config still holds the key bytes")
	}
}

// O13b: number 18 of NodeConfig was xray_fetch_version and is reserved. A hub from before the release still sends it, so it
// reaches the node as an unknown field. The node neither acts on it (a bundle is fetched only for wanted_bundles) nor keeps
// it: the stored config holds none of its bytes.
func TestAnOldHubsXrayFetchVersionIsDroppedAtField18(t *testing.T) {
	tag := []byte("v26.11.9")
	raw, err := proto.Marshal(cfg(3))
	if err != nil {
		t.Fatal(err)
	}
	raw = protowire.AppendTag(raw, 18, protowire.BytesType)
	raw = protowire.AppendBytes(raw, tag)
	c := &hubv1.NodeConfig{}
	if err := proto.Unmarshal(raw, c); err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(c.ProtoReflect().GetUnknown(), tag) {
		t.Fatal("field 18 did not arrive as an unknown field: the number is not reserved")
	}
	dir := t.TempDir()
	if err := nodecfg.New(dir, nil).Save(c); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "current"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(b, tag) {
		t.Error("config/current holds the release of a removed field")
	}
}
