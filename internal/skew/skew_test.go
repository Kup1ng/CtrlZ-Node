package skew

// The version skew test of the Node (p7-admin-ops 13.5), the part that needs no running node: the
// record itself, the messages a panel of this tree makes against the validators of N-1, the wire
// schema, and the JSON files that N-1's reader does not load. What a node of this tree does on the
// files of N-1, and what N-1 makes of the files it then writes, is in internal/agent
// (skew_internal_test.go).

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	telemetryv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/telemetry/v1"
	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Node/internal/store/storetest"
)

func previous(t *testing.T) (Meta, []Entry) {
	t.Helper()
	meta, es, err := Load("testdata/previous")
	if err != nil {
		t.Fatal(err)
	}
	return meta, es
}

// The record is small, holds no private key, and its text files are text: the publisher refuses a
// control byte in one, and the record is published.
//
// Catches: a recorder that keeps keys/node.key, copies the whole repository as the reader's source
// or writes a source file with a control byte in it.
func TestTheRecordIsSmallAndHoldsNoPrivateKey(t *testing.T) {
	meta, es := previous(t)
	if len(meta.Commit) != 40 || meta.Shared == "" || len(meta.Answers) != len(Questions()) {
		t.Fatalf("the record names commit %q, shared %q and %d answers", meta.Commit, meta.Shared, len(meta.Answers))
	}
	for _, e := range es {
		if e.Path == NodeKeyPath {
			t.Errorf("the record holds %s", e.Path)
		}
		if bytes.Contains(e.Data, []byte("PRIVATE KEY")) {
			t.Errorf("%s holds a private key in PEM", e.Path)
		}
	}
	total := 0
	err := filepath.WalkDir("testdata/previous", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		total += len(b)
		if d.Name() == RecordFile {
			return nil
		}
		if i := slices.IndexFunc(b, func(c byte) bool { return c < 0x20 && c != '\t' && c != '\n' && c != '\f' && c != '\r' }); i >= 0 {
			t.Errorf("%s has the control byte %#x at %d", p, b[i], i)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if total > 2<<20 {
		t.Errorf("the record is %d bytes, over 2 MB", total)
	}
}

// The reader built from the recorded source reads the record of its own release without a
// complaint. The tests of the way back trust what it says only because of this.
//
// Catches: a reader that does not build (a source file left out of the record), or one that finds
// problems in what its own release wrote, which would hide a real one.
func TestTheReaderOfThePreviousReleaseReadsItsOwnRecord(t *testing.T) {
	meta, es := previous(t)
	dir := t.TempDir()
	node, err := Materialize(dir, Redate(es, time.Now()))
	if err != nil {
		t.Fatal(err)
	}
	bin := BuildReader(t, "testdata/previous")
	var got struct {
		Problems []string          `json:"problems"`
		Facts    Facts             `json:"facts"`
		Highest  uint64            `json:"push_highest"`
		Certs    int               `json:"zone_certs"`
		Revoked  int               `json:"revocations"`
		LogFiles int               `json:"spool_log_files"`
		CntFiles int               `json:"spool_counter_files"`
		Taken    []string          `json:"spool_taken"`
		SpoolBad int               `json:"spool_bad"`
		Decide   map[string]string `json:"decisions"`
	}
	RunReader(t, bin, map[string]any{"mode": "state", "dir": node.Dir}, &got)
	if len(got.Problems) != 0 {
		t.Errorf("N-1 finds problems in its own record: %q", got.Problems)
	}
	if got.Facts != meta.Node {
		t.Errorf("N-1 reads %+v, and said %+v while it ran", got.Facts, meta.Node)
	}
	if got.Highest != meta.Node.TableVersion || got.Certs != 1 || got.Revoked != 1 || got.LogFiles == 0 || got.CntFiles == 0 {
		t.Errorf("push %d, %d certificates, %d revocations, %d log and %d counter spool files", got.Highest, got.Certs, got.Revoked, got.LogFiles, got.CntFiles)
	}
	if len(got.Taken) != got.LogFiles+got.CntFiles || got.SpoolBad != 0 {
		t.Errorf("N-1 takes %q of its %d spool files and sets %d aside", got.Taken, got.LogFiles+got.CntFiles, got.SpoolBad)
	}
	if len(got.Decide) != 16 {
		t.Errorf("%d decisions", len(got.Decide))
	}
}

// fromThisPanel is one message of each kind a panel of this tree sends a node, made with the
// shared module of this tree. It fills the fields that came after N-1 too.
func fromThisPanel(t *testing.T) []map[string]any {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	cfg, err := NodeConfig(3)
	must(err)
	cfg.NodeTargetVersion = 6
	profile, err := BlockProfile(NameBlocked)
	must(err)
	ref, tables, err := Catalog(8)
	must(err)
	pairs := storetest.Table(3, 101)
	pairs.ExpiresAt = 4_000_000_000
	var eps []*policyv1.EndpointRecord
	var claims []*policyv1.ClaimRecord
	for _, n := range Endpoints() {
		ep, cl := Endpoint(n, profile, commonv1.AdminState_ADMIN_STATE_ENABLED)
		eps, claims = append(eps, ep), append(claims, cl)
	}
	entry := &policyv1.ConfigEntry{Seq: 3, PrevHash: make([]byte, 32), Class: commonv1.EntryClass_ENTRY_CLASS_POLICY,
		PutBlobs: []*policyv1.BlobRef{storetest.Ref(profile)}, PutEndpoints: eps, PutClaims: claims, PairTable: storetest.Table(3, 0), Catalog: ref}
	// The panel refuses to send what its own validator refuses; so does this list.
	must(wire.ValidateNodeConfig(cfg))
	must(wire.ValidateEntry(entry))
	must(wire.ValidatePairTablePush(pairs))
	must(wire.ValidateCatalog(ref))
	key, err := NodeKey()
	must(err)
	cert, _, err := Zone(&key.PublicKey)
	must(err)
	digest := wire.RoleAddrsDigest(cfg)
	var out []map[string]any
	add := func(name, kind string, m proto.Message) {
		b, err := proto.MarshalOptions{Deterministic: true}.Marshal(m)
		must(err)
		out = append(out, map[string]any{"name": name, "kind": kind, "data": b})
	}
	add("node_config", "node_config", cfg)
	add("entry", "entry", entry)
	add("pair_table", "pair_table", pairs)
	add("catalog", "catalog", ref)
	add("revocation", "revocation", &policyv1.Revocation{RevSeq: 1001, Kind: policyv1.RevocationKind_REVOCATION_KIND_ENDPOINT,
		Ids: [][]byte{EndpointID(EndpointTwo)}, IssuedAt: 1, ExpiresAt: 2})
	add("role_hold", "role_hold", &hubv1.RoleHold{Held: true, RoleAddrsSha256: digest[:]})
	add("cert_bundle", "cert_bundle", cert)
	out = append(out, map[string]any{"name": "profile", "kind": "profile", "data": profile})
	i := 0
	for _, b := range tables {
		out = append(out, map[string]any{"name": fmt.Sprintf("table %d", i), "kind": "table", "data": b})
		i++
	}
	return out
}

// refused are the messages of this tree that N-1 does not take, each with why the pair still
// works.
var refused = map[string]string{}

// Catches: a validator of N-1 that refuses what a panel of this tree sends (a field that became
// required, an enum value or a table format N-1 does not know). A panel is upgraded after its
// nodes, and a node that was rolled back meets a panel of N.
func TestThePreviousReleaseTakesWhatThisPanelSends(t *testing.T) {
	msgs := fromThisPanel(t)
	bin := BuildReader(t, "testdata/previous")
	got := map[string]string{}
	RunReader(t, bin, map[string]any{"mode": "wire", "messages": msgs}, &got)
	for _, m := range msgs {
		name := m["name"].(string)
		verdict, ok := got[name]
		switch {
		case !ok:
			t.Errorf("%s: N-1 gave no verdict", name)
		case verdict != "ok" && refused[name] == "":
			t.Errorf("%s: N-1 %s", name, verdict)
		case verdict == "ok" && refused[name] != "":
			t.Errorf("%s is declared as refused and N-1 takes it", name)
		}
	}
}

// added are the fields and enum values of what a panel sends that N-1 does not have, each with
// why a node of N-1 keeps working when the panel sets it.
var added = map[string]string{
	"ctrlz.hub.v1.NodeConfig.node_target_version": "the version a node should upgrade itself to. N-1 has no self-upgrade: it drops the " +
		"unknown field from the NodeConfig it stores (nodecfg.DropUnknown) and is upgraded by the admin's command as before",
}

// schemaFindings compares the schema of N-1 with the one of this tree: what went or changed, and
// what came.
func schemaFindings(old, now map[string]string) (broken, came []string) {
	for _, k := range Sorted(old) {
		if v, ok := now[k]; !ok || v != old[k] {
			broken = append(broken, fmt.Sprintf("%s: N-1 has %q, this tree %q", k, old[k], v))
		}
	}
	for _, k := range Sorted(now) {
		if _, ok := old[k]; !ok {
			came = append(came, k)
		}
	}
	return broken, came
}

// Catches: a field of what a panel sends that went, moved or changed its type since N-1, and a new
// field or enum value nobody has judged for a node of N-1. A new field of the trust root is never
// right: N-1 reads keys/root.json strictly, and the agent writes a newer root there.
func TestThePanelSchemaKeepsWhatThePreviousReleaseReads(t *testing.T) {
	bin := BuildReader(t, "testdata/previous")
	old := map[string]string{}
	RunReader(t, bin, map[string]any{"mode": "schema"}, &old)
	if len(old) < 200 {
		t.Fatalf("N-1 named only %d fields and values", len(old))
	}
	broken, came := schemaFindings(old, Schema(FromPanel()))
	for _, b := range broken {
		t.Error(b)
	}
	// Everything in root.json: the Root, the messages inside it and their enum values.
	trust := Schema([]proto.Message{&signv1.Root{}})
	for _, k := range came {
		switch {
		case trust[k] != "":
			t.Errorf("%s: N-1 refuses a trust root with a field or value it does not know", k)
		case added[k] == "":
			t.Errorf("%s came after N-1: say in `added` why a node of N-1 works with it", k)
		}
	}
	for k := range added {
		if !slices.Contains(came, k) {
			t.Errorf("`added` names %s, which N-1 has or this tree has not", k)
		}
	}
}

// Catches: the comparison passing a field that changed or went.
func TestSchemaFindings(t *testing.T) {
	broken, came := schemaFindings(map[string]string{"a.x": "1 optional string", "a.y": "2 optional bytes"},
		map[string]string{"a.x": "1 optional bytes", "a.z": "3 optional string"})
	if len(broken) != 2 || !slices.Equal(came, []string{"a.z"}) {
		t.Fatalf("broken %q, came %q", broken, came)
	}
}

// newFields are the fields of the JSON state files (JSONTypes) that came after N-1, which ignores
// them, each with why that is safe.
var newFields = map[string]string{
	"internal/xray.persisted.Held":          "the changes that wait for an exit to answer; N-1 has no waiting: it tries such a change at once, which is what it always did with an edit",
	"internal/xray.persisted.Leaving":       "what was removed and may still be in the process, port included; a way back stops both slots (apply.sh quiesce) before N-1 runs, so that process is gone and N-1 starts one from a file it renders from Running",
	"internal/xray.persisted.Stale":         "the slot's file could not be written last time; N-1 writes that file again at its next change and renders it from Running, which is right in the state",
	"internal/xray.persisted.NodeAddrs":     "the node's own addresses for a file written before the panel is heard; N-1 writes that file from agent.conf, the hub and the member table until the NodeConfig comes, as it always did",
	"internal/xray.persisted.RestoreSearch": "which owed good fragments the crash search wrote; N-1 writes no debt from its search and treats this one like that of a failed start: it tests the fragment and puts it back",
	"internal/xray.persisted.Healthy":       "which configs answered last, with the process they were asked through; N-1 starts each one as not healthy after a restart of the agent and probes it, as it always did",
	"internal/xray.persisted.Bare":          "the active slot's process has carried no exit, so it may stop with no drain; N-1 drains by the rule it always had, and the state it writes lacks the field, which reads as may have carried one",
	"internal/xray.goodRec.Unproven":        "a file kept for a later edit and not proved by a quiet hour; N-1 takes it for a good one and puts it back at a third end; when it ends the process again, N-1's search takes it out",
}

// structFindings compares the recorded fields with the ones of this tree.
func structFindings(old, now map[string][]string) (broken, came []string) {
	for _, typ := range Sorted(old) {
		for _, line := range old[typ] {
			if !slices.Contains(now[typ], line) {
				broken = append(broken, typ+": "+line)
			}
		}
		for _, line := range now[typ] {
			if !slices.Contains(old[typ], line) {
				name, _, _ := strings.Cut(line, " ")
				came = append(came, typ+"."+name)
			}
		}
	}
	return broken, came
}

// The Xray manager's state and the hub addresses are JSON that both releases read leniently. A
// field that keeps its name and type keeps its meaning across a way back; one that does not is read
// as empty, and the manager would start another Xray or forget a good configuration.
//
// Catches: a renamed JSON key or a retyped field in those files.
func TestTheJSONStateFilesKeepTheirFields(t *testing.T) {
	meta, _ := previous(t)
	now, err := Structs("../..")
	if err != nil {
		t.Fatal(err)
	}
	for dir, types := range JSONTypes {
		for _, typ := range types {
			if len(meta.Structs[dir+"."+typ]) == 0 || len(now[dir+"."+typ]) == 0 {
				t.Errorf("%s.%s: no fields recorded or read", dir, typ)
			}
		}
	}
	broken, came := structFindings(meta.Structs, now)
	for _, b := range broken {
		t.Errorf("a field of N-1 changed or went: %s", b)
	}
	for _, c := range came {
		if newFields[c] == "" {
			t.Errorf("%s came after N-1: say in `newFields` why N-1 may ignore it", c)
		}
	}
	for c := range newFields {
		if !slices.Contains(came, c) {
			t.Errorf("`newFields` names %s, which did not come", c)
		}
	}
}

// The bytes of the record are pinned by meta, so a record changed by hand is seen.
//
// Catches: a state.rec that Pack would not write (hand-edited, cut or reordered).
func TestTheRecordIsWhatPackWrites(t *testing.T) {
	_, es := previous(t)
	b, err := os.ReadFile(filepath.Join("testdata/previous", RecordFile))
	if err != nil {
		t.Fatal(err)
	}
	if sha256.Sum256(Pack(es)) != sha256.Sum256(b) {
		t.Fatal("packing the entries of the record again gives other bytes")
	}
}

// The record is months old when most of its readers run, and a spool drops what is older than
// thirty days: the spool files are moved to the present before a node is started on them. A
// counter file says its window inside too, and the agent sets aside one whose name disagrees.
//
// Catches: a redate that leaves a spool file behind (the spool tests of this package would then
// fail thirty days after a recording), moves another file, moves a counter window off its
// boundary, or renames a counter file without the time in it.
func TestRedateMovesOnlyTheSpool(t *testing.T) {
	now := time.Unix(2_000_000_000, 0)
	batch, err := proto.Marshal(&telemetryv1.CountersBatch{BatchId: 1, Window: 300, BucketStart: 1798117200})
	if err != nil {
		t.Fatal(err)
	}
	in := []Entry{
		{Path: NodeRoot + "/spool/log/1798117360658-cb80d43f56039a00-20.lb"},
		{Path: NodeRoot + "/spool/cnt/0001798117200-0300-f755a423d21125c3.cb", Data: batch},
		{Path: NodeRoot + "/log/00000000000000000001.entry"},
	}
	out := Redate(in, now)
	age := now.Unix() - 1798117360
	shift := age - age%3600
	want := []string{
		fmt.Sprintf("%s/spool/log/%013d-cb80d43f56039a00-20.lb", NodeRoot, 1798117360658+shift*1000),
		fmt.Sprintf("%s/spool/cnt/%013d-0300-f755a423d21125c3.cb", NodeRoot, 1798117200+shift),
		in[2].Path,
	}
	for i, w := range want {
		if out[i].Path != w {
			t.Errorf("%s became %s, want %s", in[i].Path, out[i].Path, w)
		}
	}
	var moved telemetryv1.CountersBatch
	if err := proto.Unmarshal(out[1].Data, &moved); err != nil {
		t.Fatal(err)
	}
	if moved.BucketStart != 1798117200+shift || moved.BatchId != 1 || moved.Window != 300 {
		t.Errorf("the counter file says %v after the move of %d s", &moved, shift)
	}
	if in[0].Path == out[0].Path {
		t.Error("the log file kept its old time")
	}
}
