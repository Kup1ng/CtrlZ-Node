package main

import (
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/Kup1ng/CtrlZ-Shared/blob"
	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/gtable"
	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/conf"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/hubconn"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/spooler"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/zonekeys"
	"github.com/Kup1ng/CtrlZ-Node/internal/catalog"
	"github.com/Kup1ng/CtrlZ-Node/internal/skew"
	"github.com/Kup1ng/CtrlZ-Node/internal/store"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/apply"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/fsx"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/nodecfg"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/push"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/rolehold"
)

type request struct {
	Mode     string    `json:"mode"`
	Dir      string    `json:"dir,omitempty"`
	Messages []message `json:"messages,omitempty"`
}

type message struct {
	Name string `json:"name"`
	Kind string `json:"kind"`
	Data []byte `json:"data"`
}

type state struct {
	Problems []string   `json:"problems"`
	Facts    skew.Facts `json:"facts"`
	Highest  uint64     `json:"push_highest"`
	Config   string     `json:"config_source"`
	Held     bool       `json:"role_held"`
	Certs    int        `json:"zone_certs"`
	Revoked  int        `json:"revocations"`
	LogFiles int        `json:"spool_log_files"`
	CntFiles int        `json:"spool_counter_files"`
	SpoolBad int        `json:"spool_bad"`

	Taken []string `json:"spool_taken"`

	Installed uint64            `json:"installed"`
	Decisions map[string]string `json:"decisions"`
}

type noFetch struct{}

func (noFetch) Fetch([32]byte, policyv1.BlobKind, uint64) ([]byte, bool) { return nil, false }

func (s *state) problem(format string, a ...any) {
	s.Problems = append(s.Problems, fmt.Sprintf(format, a...))
}

func readState(dir string) (*state, error) {
	s := &state{Problems: []string{}}
	root := filepath.Join(dir, skew.NodeRoot)
	ac, err := conf.Read(filepath.Join(dir, filepath.FromSlash(skew.ConfFile)))
	if err != nil {
		s.problem("agent.conf: %v", err)
	}
	r, err := store.Open(root, &fsx.Writer{})
	if err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	keys := r.Path(store.DirKeys)
	trust := func() (*signv1.Root, error) { return hubconn.LoadRoot(filepath.Join(keys, hubconn.RootFile)) }
	if _, err := trust(); err != nil {
		s.problem("root.json: %v", err)
	}
	id, err := hubconn.LoadIdentity(keys, ac.HubHost())
	if err != nil {
		s.problem("identity: %v", err)
	}

	images := r.Path(store.DirImage)
	s.Decisions, err = skew.Decisions(images)
	if err != nil {
		s.problem("image: %v", err)
	}

	pw := push.New(push.Config{Dir: r.Path(store.DirPush), W: r.W, Root: trust})
	ap, rep, err := apply.Open(apply.Config{Root: r, Fetcher: noFetch{}, Tables: pw})
	if err != nil {
		return nil, fmt.Errorf("apply: %w", err)
	}
	if rep.Load.Fresh {
		s.problem("the applied state is absent or set aside: %v", rep.Load.Corrupt)
	}
	if n := len(rep.Load.Lost); n != 0 {
		s.problem("%d blobs the state names are lost", n)
	}
	if ap.Floor() != 0 {
		s.problem("the image is ahead of the state (floor %d)", ap.Floor())
	}
	if rep.Push.Dropped != nil {
		s.problem("the stored push was dropped: %v", rep.Push.Dropped)
	}
	ap.Inspect(func(a *store.Applied) {
		s.Facts.AppliedSeq = a.Q.AppliedSeq
		s.Facts.EntryHash = fmt.Sprintf("%x", a.Q.Head)
		if a.Catalog != nil {
			s.Facts.CatalogVersion = a.Catalog.CatalogVersion
		}
	})
	s.Facts.TableVersion = pw.Status().Version
	s.Highest = pw.Status().Highest

	cfg, err := nodecfg.New(r.Path(store.DirConfig), r.W).LoadServing(filepath.Join(dir, filepath.FromSlash(skew.ConfFile)))
	switch {
	case err != nil || cfg.Config == nil:
		s.problem("NodeConfig: Plain-only: %s %v", cfg.Reason, err)
	case cfg.Reason != "":
		s.problem("NodeConfig: %s", cfg.Reason)
	}
	if cfg.Config != nil {
		s.Config = cfg.Source.String()
		s.Facts.NodeConfigVersion = cfg.Config.Version
	}
	hold, err := rolehold.New(r.Path(store.DirConfig), r.W).Load()
	if err != nil {
		s.problem("role hold: %v", err)
	}
	s.Held = rolehold.Held(hold, cfg.Config)

	use, _ := catalog.LoadStored(r.Path(store.DirCatalog))
	switch {
	case use == nil:
		s.problem("catalogue: no reference in use")
	default:
		for _, t := range use.Tables {
			b, err := os.ReadFile(catalog.PathOf(r.Path(store.DirCatalog), [32]byte(t.Hash)))
			if err == nil {
				_, err = gtable.Open(b)
			}
			if err != nil {
				s.problem("catalogue table of kind %d: %v", t.Kind, err)
			}
		}
		s.Facts.CatalogVersion = use.CatalogVersion
	}

	var key *ecdsa.PrivateKey
	if id != nil {
		key, _ = id.Key().PrivateKey.(*ecdsa.PrivateKey)
	}
	if key != nil {
		var zones []string
		if cfg.Config != nil {
			zones = cfg.Config.Zones
		}
		zk := &zonekeys.Store{Root: r, Key: key, Zones: func() []string { return zones }, Now: time.Now}
		certs, bad := zk.LoadAll()
		s.Certs = len(certs)
		if bad != 0 {
			s.problem("%d zone certificate files do not load", bad)
		}
	}

	b, err := os.ReadFile(filepath.Join(r.Path(store.DirConfig), "revocations.json"))
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		s.problem("revocations: %v", err)
	default:
		var l sock.Revocations
		if err := json.Unmarshal(b, &l); err != nil {
			s.problem("revocations: %v", err)
		}
		s.Revoked = len(l.Items)
	}

	sp, err := spooler.New(spooler.Config{Dir: r.Path("spool"), Now: time.Now,
		FS: func(string) (uint64, uint64, error) { return 1 << 40, 1 << 41, nil }})
	if err != nil {
		s.problem("spool: %v", err)
	} else {
		sp.Scan()
		st := sp.Stats()
		s.LogFiles, s.CntFiles = st.Files[0], st.Files[1]

		end := time.Now().Add(30 * time.Second)
		for st.Files[0]+st.Files[1] > 0 && time.Now().Before(end) {
			got := sp.TakeLogs(st.Files[0])
			if it := sp.TakeCounter(); it != nil {
				got = append(got, it)
			}
			for _, it := range got {
				dir := "log/"
				if it.Kind == spooler.KindCnt {
					dir = "cnt/"
				}
				s.Taken = append(s.Taken, dir+it.Name)
			}
			if len(got) == 0 {
				time.Sleep(100 * time.Millisecond)
			}
			st = sp.Stats()
		}
		if n := st.Files[0] + st.Files[1]; n != 0 {
			s.problem("spool: %d files were not taken", n)
		}
		bad, err := os.ReadDir(filepath.Join(r.Path("spool"), "bad"))
		if err != nil {
			s.problem("spool: %v", err)
		}
		s.SpoolBad = len(bad)
		_ = sp.Close()
	}

	if v, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(skew.VersionsDir), "node")); err == nil {
		s.Installed, _ = strconv.ParseUint(strings.TrimSpace(string(v)), 10, 64)
	}

	rebuilt, err := skew.Decisions(images)
	if err != nil {
		s.problem("image after the start: %v", err)
	} else if !maps.Equal(rebuilt, s.Decisions) {
		s.problem("the image N-1 has after its start decides otherwise than the one it found")
	}
	return s, nil
}

func validate(m message) string {
	check := func(msg proto.Message, v func() error) string {
		if err := proto.Unmarshal(m.Data, msg); err != nil {
			return "does not decode: " + err.Error()
		}
		if v != nil {
			if err := v(); err != nil {
				return "refused: " + err.Error()
			}
		}
		return "ok"
	}
	switch m.Kind {
	case "node_config":
		c := &hubv1.NodeConfig{}
		return check(c, func() error { return wire.ValidateNodeConfig(c) })
	case "entry":
		e := &policyv1.ConfigEntry{}
		return check(e, func() error { return wire.ValidateEntry(e) })
	case "pair_table":
		p := &policyv1.PairTable{}
		return check(p, func() error { return wire.ValidatePairTablePush(p) })
	case "catalog":
		c := &policyv1.CatalogRef{}
		return check(c, func() error { return wire.ValidateCatalog(c) })
	case "revocation":
		r := &policyv1.Revocation{}
		return check(r, func() error { return wire.ValidateRevocation(r) })
	case "role_hold":
		r := &hubv1.RoleHold{}
		return check(r, func() error { return wire.ValidateRoleHold(r) })
	case "cert_bundle":
		c := &hubv1.CertBundle{}
		return check(c, func() error { return wire.ValidateCertBundle(c) })
	case "profile":
		if _, err := blob.Open(m.Data); err != nil {
			return "refused: " + err.Error()
		}
		return "ok"
	case "table":
		if _, err := gtable.Open(m.Data); err != nil {
			return "refused: " + err.Error()
		}
		return "ok"
	}
	return "unknown kind"
}

func run() error {
	b, err := io.ReadAll(io.LimitReader(os.Stdin, 64<<20))
	if err != nil {
		return err
	}
	var req request
	if err := json.Unmarshal(b, &req); err != nil {
		return err
	}
	var res any
	switch {
	case req.Mode == "state" && strings.TrimSpace(req.Dir) != "":
		s, err := readState(req.Dir)
		if err != nil {
			return err
		}
		res = s
	case req.Mode == "wire":
		out := map[string]string{}
		for _, m := range req.Messages {
			out[m.Name] = validate(m)
		}
		res = out
	case req.Mode == "schema":
		res = skew.Schema(skew.FromPanel())
	default:
		return errors.New("unknown request")
	}
	return json.NewEncoder(os.Stdout).Encode(res)
}

func main() {
	if err := run(); err != nil {

		fmt.Println("n1 reader:", err)
		os.Exit(1)
	}
}
