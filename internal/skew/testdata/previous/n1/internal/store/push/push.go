package push

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"

	"google.golang.org/protobuf/proto"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"
	"github.com/Kup1ng/CtrlZ-Shared/wire"
	"github.com/Kup1ng/CtrlZ-Shared/zone"

	"github.com/Kup1ng/CtrlZ-Node/internal/store/fsx"
)

const (
	usedFile  = "used"
	pushFile  = "push"
	usedMagic = "CZPU"
	pushMagic = "CZPE"
)

type RootFunc func() (*signv1.Root, error)

type Config struct {
	Dir  string
	W    *fsx.Writer
	Root RootFunc
}

type Writer struct {
	cfg Config

	mu        sync.Mutex
	member    *policyv1.PairTable
	flags     zone.FlagMap
	version   uint64
	highest   uint64
	expiresAt int64
	envelope  []byte

	table atomic.Pointer[zone.Table]

	rm sync.Mutex
	v  view

	started int64

	acceptedSinceStart bool
	refusals           uint64
	lastRefusal        hubv1.PushRefusal
	latestRefusal      hubv1.PushRefusal
}

type view struct {
	member                     *policyv1.PairTable
	flags                      zone.FlagMap
	version, highest           uint64
	expiresAt                  int64
	started                    int64
	acceptedSinceStart         bool
	refusals                   uint64
	lastRefusal, latestRefusal hubv1.PushRefusal
}

func (w *Writer) publish() {
	v := view{member: w.member, flags: w.flags, version: w.version, highest: w.highest, expiresAt: w.expiresAt,
		started: w.started, acceptedSinceStart: w.acceptedSinceStart, refusals: w.refusals,
		lastRefusal: w.lastRefusal, latestRefusal: w.latestRefusal}
	w.rm.Lock()
	w.v = v
	w.rm.Unlock()
}

func (w *Writer) view() view {
	w.rm.Lock()
	defer w.rm.Unlock()
	return w.v
}

func New(cfg Config) *Writer {
	if cfg.W == nil {
		cfg.W = &fsx.Writer{}
	}
	return &Writer{cfg: cfg, flags: zone.FlagMap{}}
}

func (w *Writer) Table() *zone.Table { return w.table.Load() }

const InUseDelay = 30

func (w *Writer) TableInUse(now int64) *zone.Table {
	t := w.table.Load()
	if t == nil {
		return nil
	}
	v := w.view()
	if v.acceptedSinceStart || now-v.started >= InUseDelay {
		return t
	}
	return nil
}

func (w *Writer) Member() *policyv1.PairTable { return w.view().member }

type Status struct {
	Version uint64

	Highest uint64

	ExpiresAt int64

	AcceptedSinceStart bool

	Refusals    uint64
	LastRefusal hubv1.PushRefusal

	LatestRefusal hubv1.PushRefusal
}

func (w *Writer) Status() Status {
	v := w.view()
	return Status{Version: v.version, Highest: v.highest, ExpiresAt: v.expiresAt, AcceptedSinceStart: v.acceptedSinceStart,
		Refusals: v.refusals, LastRefusal: v.lastRefusal, LatestRefusal: v.latestRefusal}
}

func (w *Writer) Flags() zone.FlagMap {
	flags := w.view().flags
	out := make(zone.FlagMap, len(flags))
	for k, v := range flags {
		out[k] = v
	}
	return out
}

func buildTable(member *policyv1.PairTable, version uint64, flags zone.FlagMap) (t *zone.Table, err error) {
	defer func() {
		if r := recover(); r != nil {
			t, err = nil, errors.New("push: zone build panicked")
		}
	}()
	return zone.Build(zone.WithFlags(wire.ZoneInput(member), version, flags))
}

func (w *Writer) CheckMembership(pt *policyv1.PairTable) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	_, err := buildTable(pt, w.version, w.flags)
	return err
}

func (w *Writer) SetMembership(pt *policyv1.PairTable) (undo func(), err error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	t, err := buildTable(pt, w.version, w.flags)
	if err != nil {
		return nil, err
	}
	old := w.member
	w.member = pt
	w.table.Store(t)
	w.publish()
	return func() {
		w.mu.Lock()
		defer w.mu.Unlock()
		w.member = old
		defer w.publish()
		if old == nil {
			w.table.Store(nil)
			return
		}
		if t, err := buildTable(old, w.version, w.flags); err == nil {
			w.table.Store(t)
		}
	}, nil
}

type Result struct {
	Accepted bool

	Redelivery bool

	Refusal hubv1.PushRefusal

	Err error

	PersistErr error
}

func (w *Writer) ApplyPush(env *signv1.Envelope, hubNow int64) (res Result) {
	w.mu.Lock()
	defer w.mu.Unlock()
	defer func() {
		if r := recover(); r != nil {
			res = Result{Refusal: hubv1.PushRefusal_PUSH_REFUSAL_BUILD, Err: errors.New("push: panic while applying")}
		}
		w.record(&res)
		w.publish()
	}()
	return w.apply(env, hubNow)
}

func (w *Writer) markAccepted() {
	w.acceptedSinceStart = true
	w.latestRefusal = hubv1.PushRefusal_PUSH_REFUSAL_UNSPECIFIED
	w.publish()
}

func (w *Writer) record(res *Result) {
	if res.Accepted {
		w.acceptedSinceStart = true
		w.latestRefusal = hubv1.PushRefusal_PUSH_REFUSAL_UNSPECIFIED
		return
	}
	w.refusals++
	w.lastRefusal = res.Refusal

	if res.Refusal != hubv1.PushRefusal_PUSH_REFUSAL_LOWER_VERSION {
		w.latestRefusal = res.Refusal
	}
}

func refuse(r hubv1.PushRefusal, format string, a ...any) Result {
	return Result{Refusal: r, Err: fmt.Errorf(format, a...)}
}

func (w *Writer) apply(env *signv1.Envelope, hubNow int64) Result {

	if env == nil || len(env.Payload) == 0 {
		return refuse(hubv1.PushRefusal_PUSH_REFUSAL_SIGNATURE, "push: empty envelope or payload")
	}
	if w.cfg.Root == nil {
		return refuse(hubv1.PushRefusal_PUSH_REFUSAL_SIGNATURE, "push: no trust root")
	}
	root, err := w.cfg.Root()
	if err != nil || root == nil {
		return refuse(hubv1.PushRefusal_PUSH_REFUSAL_SIGNATURE, "push: trust root unavailable")
	}
	payload, err := manifest.Verify(env, root, signv1.Role_ROLE_POLICY, manifest.TypePairTable, hubNow)
	if err != nil {
		return refuse(hubv1.PushRefusal_PUSH_REFUSAL_SIGNATURE, "push: %v", err)
	}

	pt := &policyv1.PairTable{}
	if err := proto.Unmarshal(payload, pt); err != nil {
		return refuse(hubv1.PushRefusal_PUSH_REFUSAL_INVALID, "push: payload is not a PairTable")
	}
	if err := wire.ValidatePairTablePush(pt); err != nil {
		return refuse(hubv1.PushRefusal_PUSH_REFUSAL_INVALID, "push: %v", err)
	}

	if pt.Version == 0 {
		return refuse(hubv1.PushRefusal_PUSH_REFUSAL_INVALID, "push: version 0")
	}
	if pt.ExpiresAt <= hubNow {
		return refuse(hubv1.PushRefusal_PUSH_REFUSAL_EXPIRED, "push: expired")
	}
	if pt.Version < w.highest {
		return refuse(hubv1.PushRefusal_PUSH_REFUSAL_LOWER_VERSION, "push: version %d below %d", pt.Version, w.highest)
	}

	pushed := wire.PushFlags(pt)
	envBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(env)
	if err != nil {
		return refuse(hubv1.PushRefusal_PUSH_REFUSAL_INVALID, "push: envelope")
	}

	if w.version != 0 && pt.Version == w.version {
		if !w.flags.Redelivery(pushed) {
			return refuse(hubv1.PushRefusal_PUSH_REFUSAL_FLAG_CONFLICT, "push: version %d with other flags", pt.Version)
		}
		w.markAccepted()
		res := Result{Accepted: true, Redelivery: true}
		if pt.ExpiresAt > w.expiresAt {
			w.expiresAt, w.envelope = pt.ExpiresAt, envBytes
			w.publish()
			res.PersistErr = w.persistPush()
		}
		return res
	}

	next := w.flags.Take(pushed, memberIDs(w.member))
	var t *zone.Table
	if w.member != nil {
		t, err = buildTable(w.member, pt.Version, next)
		if err != nil {
			return refuse(hubv1.PushRefusal_PUSH_REFUSAL_BUILD, "push: %v", err)
		}
	}
	w.flags, w.version, w.expiresAt, w.envelope = next, pt.Version, pt.ExpiresAt, envBytes
	if pt.Version > w.highest {
		w.highest = pt.Version
	}
	if t != nil {
		w.table.Store(t)
	}
	w.markAccepted()

	res := Result{Accepted: true}
	if err := w.persistUsed(); err != nil {
		res.PersistErr = err
	} else if err := w.persistPush(); err != nil {
		res.PersistErr = err
	}
	return res
}

func memberIDs(pt *policyv1.PairTable) []zone.NodeID {
	var ids []zone.NodeID
	for _, n := range pt.GetNodes() {
		if len(n.GetNodeId()) == 16 {
			ids = append(ids, zone.NodeID(n.GetNodeId()))
		}
	}
	return ids
}

type usedJSON struct {
	Highest uint64          `json:"highest"`
	Version uint64          `json:"version"`
	Flags   map[string]bool `json:"flags"`
}

func (w *Writer) persistUsed() error {
	u := usedJSON{Highest: w.highest, Version: w.version, Flags: make(map[string]bool, len(w.flags))}
	for id, f := range w.flags {
		u.Flags[hex.EncodeToString(id[:])] = f
	}
	b, err := json.Marshal(u)
	if err != nil {
		return err
	}
	return w.cfg.W.WriteFile(filepath.Join(w.cfg.Dir, usedFile), fsx.Seal(usedMagic, b), 0o600)
}

func (w *Writer) persistPush() error {
	if w.envelope == nil {
		return nil
	}
	return w.cfg.W.WriteFile(filepath.Join(w.cfg.Dir, pushFile), fsx.Seal(pushMagic, w.envelope), 0o600)
}

type LoadResult struct {
	Dropped error

	Version uint64
}

func (w *Writer) Load(member *policyv1.PairTable, now int64) LoadResult {
	w.mu.Lock()
	defer w.mu.Unlock()
	defer w.publish()
	w.started = now
	w.member = member
	w.flags, w.version, w.highest, w.expiresAt, w.envelope = zone.FlagMap{}, 0, 0, 0, nil
	w.table.Store(nil)

	var res LoadResult
	flags, version, highest, usedErr := w.readUsed()
	w.highest = highest
	if usedErr != nil {
		res.Dropped = usedErr

		var envBytes []byte
		var expires int64
		var pushVersion uint64
		if w.checkPersistedPush(now, &envBytes, &expires, &pushVersion) == nil && pushVersion > w.highest {
			w.highest = pushVersion
		}
		w.dropFiles()
		w.rebuild()
		return res
	}
	var envBytes []byte
	var expires int64
	var pushVersion uint64
	if err := w.checkPersistedPush(now, &envBytes, &expires, &pushVersion); err != nil {
		res.Dropped = err
		w.dropFiles()
		w.rebuild()
		return res
	}

	w.flags, w.version, w.envelope, w.expiresAt = flags, version, envBytes, expires
	if pushVersion > w.highest {

		w.highest = pushVersion
		_ = w.persistUsed()
	}
	if member != nil {
		t, err := buildTable(member, version, flags)
		if err != nil {
			res.Dropped = err
			w.flags, w.version, w.envelope, w.expiresAt = zone.FlagMap{}, 0, nil, 0
			w.dropFiles()
			w.rebuild()
			return res
		}
		w.table.Store(t)
	}
	res.Version = w.version
	return res
}

func (w *Writer) rebuild() {
	if w.member == nil {
		return
	}
	if t, err := buildTable(w.member, 0, zone.FlagMap{}); err == nil {
		w.table.Store(t)
	}
}

func (w *Writer) dropFiles() {
	_ = os.Remove(filepath.Join(w.cfg.Dir, pushFile))
	_ = os.Remove(filepath.Join(w.cfg.Dir, usedFile))
	if w.highest > 0 {
		w.flags, w.version = zone.FlagMap{}, 0
		_ = w.persistUsed()
	}
}

func (w *Writer) readUsed() (flags zone.FlagMap, version, highest uint64, err error) {
	flags = zone.FlagMap{}
	raw, err := os.ReadFile(filepath.Join(w.cfg.Dir, usedFile))
	if errors.Is(err, fs.ErrNotExist) {
		return flags, 0, 0, nil
	}
	if err != nil {
		return nil, 0, 0, err
	}
	body, err := fsx.Unseal(usedMagic, raw)
	if err != nil {
		return nil, 0, 0, err
	}
	var u usedJSON
	if err := json.Unmarshal(body, &u); err != nil {
		return nil, 0, 0, fmt.Errorf("push: used file: %w", err)
	}
	for k, f := range u.Flags {
		b, err := hex.DecodeString(k)
		if err != nil || len(b) != 16 {
			return nil, 0, 0, errors.New("push: used file: bad node id")
		}
		flags[zone.NodeID(b)] = f
	}
	if u.Version > u.Highest {
		return nil, 0, 0, errors.New("push: used file: version above highest")
	}
	return flags, u.Version, u.Highest, nil
}

func (w *Writer) checkPersistedPush(now int64, envBytes *[]byte, expires *int64, version *uint64) error {
	raw, err := os.ReadFile(filepath.Join(w.cfg.Dir, pushFile))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	body, err := fsx.Unseal(pushMagic, raw)
	if err != nil {
		return err
	}
	env := &signv1.Envelope{}
	if err := proto.Unmarshal(body, env); err != nil {
		return errors.New("push: persisted push is not an envelope")
	}
	if w.cfg.Root == nil {
		return errors.New("push: no trust root")
	}
	root, err := w.cfg.Root()
	if err != nil || root == nil {
		return errors.New("push: trust root unavailable")
	}
	payload, err := manifest.Verify(env, root, signv1.Role_ROLE_POLICY, manifest.TypePairTable, now)
	if err != nil {
		return fmt.Errorf("push: persisted push: %w", err)
	}
	pt := &policyv1.PairTable{}
	if err := proto.Unmarshal(payload, pt); err != nil {
		return errors.New("push: persisted payload is not a PairTable")
	}
	if err := wire.ValidatePairTablePush(pt); err != nil {
		return fmt.Errorf("push: persisted push: %w", err)
	}
	*envBytes, *expires, *version = body, pt.ExpiresAt, pt.Version
	return nil
}
