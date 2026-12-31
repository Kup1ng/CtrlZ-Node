// Package nodecfg keeps the applied NodeConfig on disk in two generations and
// decides what the node serves with after a restart (spec p4-nodes 7.2, T-074).
//
// Since D82 a NodeConfig holds no proof key (SC 3.5 is withdrawn), and Save
// strips the Xray fragments (Redact). Every load goes through
// wire.ValidateNodeConfig like any door (N1), whatever wrote the file.
//
// LoadServing is the one decision that both dns and the agent make, so they
// cannot disagree: the current generation if it loads, else the previous, else
// the Plain-only fallback, which binds only Plain UDP and TCP 53 on the
// dns_bind_ip the install script wrote into /etc/ctrlz/agent.conf and serves from
// image/ with no zone answers. The returned Reason says which, for the alert.
package nodecfg

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Node/internal/store/fsx"
)

const (
	currentFile  = "current"
	previousFile = "previous"
	magic        = "CZNC"

	// maxFile bounds what a load reads. A NodeConfig is a few kilobytes plus the
	// resolver rules and Xray configs; a file far above that is damaged.
	maxFile = 8 << 20
)

// Source says what LoadServing chose.
type Source uint8

const (
	// Current is the current generation.
	Current Source = iota + 1
	// Previous is the previous generation, used because the current failed.
	Previous
	// PlainOnly is the fallback: no valid NodeConfig is on disk.
	PlainOnly
)

func (s Source) String() string {
	switch s {
	case Current:
		return "current"
	case Previous:
		return "previous"
	case PlainOnly:
		return "plain-only"
	}
	return "source?"
}

// Store is the config/ directory.
type Store struct {
	dir string
	w   *fsx.Writer
	// readFile reads one generation: os.ReadFile of dir/name, unless a caller that is root supplies its
	// own because the files belong to the agent.
	readFile func(dir, name string) ([]byte, error)
}

// New returns the store for dir (the config/ directory of the root).
func New(dir string, w *fsx.Writer) *Store {
	if w == nil {
		w = &fsx.Writer{}
	}
	return &Store{dir: dir, w: w, readFile: readPlain}
}

func readPlain(dir, name string) ([]byte, error) { return os.ReadFile(filepath.Join(dir, name)) }

// NewReadOnly returns a store for loading only, which reads each generation through read. The root
// upgrade unit uses it to learn what the node serves: the files are the agent's, and read opens them
// without following a link or blocking and bounds the size, none of which os.ReadFile does.
func NewReadOnly(dir string, read func(dir, name string) ([]byte, error)) *Store {
	return &Store{dir: dir, w: &fsx.Writer{}, readFile: read}
}

// MaxFile is the most a generation may hold, for a reader that bounds what it reads.
const MaxFile = maxFile

// Strip returns a copy of c without the Xray fragments (p4b-proxy 7.5, finding 15).
// A fragment holds the credentials of an exit. The agent keeps them in the Xray
// manager's own 0600 files, and neither this store, which dns may read, nor the copy
// dns gets over agent.sock holds one. The rest of each XrayConfig row stays: dns and
// the validators need the ids, locations and priorities.
func Strip(c *hubv1.NodeConfig) *hubv1.NodeConfig {
	out := proto.Clone(c).(*hubv1.NodeConfig)
	DropUnknown(out)
	for _, x := range out.XrayConfigs {
		if x != nil {
			x.FragmentJson = nil
		}
	}
	return out
}

// Redact returns a copy of c with the fragments stripped and every unknown field dropped. It is the only form that
// reaches a file. Since D82 no NodeConfig holds a key, but a hub from before D82 still sends its proof_key at field 12,
// which is reserved here and so arrives as an unknown field that a clone keeps: Strip drops it, so the key never reaches
// config/ or the copy dns gets (S-r1-1).
func Redact(c *hubv1.NodeConfig) *hubv1.NodeConfig {
	return Strip(c)
}

func encode(c *hubv1.NodeConfig) ([]byte, error) {
	b, err := proto.MarshalOptions{Deterministic: true}.Marshal(c)
	if err != nil {
		return nil, err
	}
	return fsx.Seal(magic, b), nil
}

// decode reads and validates one generation.
func decode(file []byte) (*hubv1.NodeConfig, error) {
	if len(file) > maxFile {
		return nil, errors.New("nodecfg: file over the cap")
	}
	body, err := fsx.Unseal(magic, file)
	if err != nil {
		return nil, err
	}
	c := &hubv1.NodeConfig{}
	if err := proto.Unmarshal(body, c); err != nil {
		return nil, fmt.Errorf("nodecfg: %w", err)
	}
	// A file an earlier build wrote may still hold a key at field 12: what is read is what is handed to dns.
	DropUnknown(c)
	if err := wire.ValidateNodeConfig(c); err != nil {
		return nil, fmt.Errorf("nodecfg: %w", err)
	}
	return c, nil
}

func (s *Store) read(name string) (*hubv1.NodeConfig, error) {
	b, err := s.readFile(s.dir, name)
	if err != nil {
		return nil, err
	}
	return decode(b)
}

// Save makes c the current generation and the one it replaces the previous one.
// It refuses a config that ValidateNodeConfig refuses, and writes nothing then.
//
// The order is what keeps a loadable config at every instant. The current file
// is copied to previous first (atomically) and only then replaced (atomically),
// so a cut between the two leaves current and previous equal and both valid. A
// current file that does not load is not copied over a good previous.
func (s *Store) Save(c *hubv1.NodeConfig) error {
	// The config as given is checked first, and the redacted copy too, because
	// that is what is stored.
	if err := wire.ValidateNodeConfig(c); err != nil {
		return fmt.Errorf("nodecfg: refusing to store a config that does not validate: %w", err)
	}
	red := Redact(c)
	if err := wire.ValidateNodeConfig(red); err != nil {
		return fmt.Errorf("nodecfg: refusing to store a config that does not validate: %w", err)
	}
	b, err := encode(red)
	if err != nil {
		return err
	}
	if old, err := os.ReadFile(filepath.Join(s.dir, currentFile)); err == nil {
		if _, derr := decode(old); derr == nil {
			if err := s.w.WriteFile(filepath.Join(s.dir, previousFile), old, 0o640); err != nil {
				return fmt.Errorf("nodecfg: keep previous: %w", err)
			}
		}
	}
	return s.w.WriteFile(filepath.Join(s.dir, currentFile), b, 0o640)
}

// Serving is what dns and the agent start from.
type Serving struct {
	Source Source
	// Config is the loaded NodeConfig, with no Xray fragment and no unknown field. Nil for PlainOnly.
	Config *hubv1.NodeConfig
	// PlainBind is the address Plain-only mode binds, set for PlainOnly only.
	PlainBind netip.Addr
	// Reason says why the node is not on its current generation: empty for
	// Current, and for the others the failure of each generation tried. It
	// holds no config content, only error text of the validator.
	Reason string
}

// LoadServing returns the current generation, else the previous, else the
// Plain-only fallback with dns_bind_ip read from agentConf. It returns an error
// only when even the fallback is impossible (no valid bind address), because
// then dns has nothing to bind and the agent must alert and keep retrying.
func (s *Store) LoadServing(agentConf string) (Serving, error) {
	cur, curErr := s.read(currentFile)
	if curErr == nil {
		return Serving{Source: Current, Config: cur}, nil
	}
	prev, prevErr := s.read(previousFile)
	if prevErr == nil {
		return Serving{Source: Previous, Config: prev, Reason: "current: " + describe(curErr)}, nil
	}
	reason := "current: " + describe(curErr) + "; previous: " + describe(prevErr)
	ip, err := ReadBindIP(agentConf)
	if err != nil {
		return Serving{Source: PlainOnly, Reason: reason}, fmt.Errorf("nodecfg: no valid NodeConfig and no bind address for Plain-only mode: %w", err)
	}
	return Serving{Source: PlainOnly, PlainBind: ip, Reason: reason}, nil
}

func describe(err error) string {
	if errors.Is(err, fs.ErrNotExist) {
		return "none"
	}
	return err.Error()
}

// ReadBindIP reads dns_bind_ip from the agent's local configuration. The install
// script writes the file as lines of key=value (blank lines and lines starting
// with # are ignored), next to the other three enrolled addresses; only
// dns_bind_ip is read here. The agent configuration is written by root at
// install and is not tenant or network input, but it is still parsed strictly: an
// unspecified or multicast address is no address to bind.
func ReadBindIP(path string) (netip.Addr, error) {
	f, err := os.Open(path)
	if err != nil {
		return netip.Addr{}, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 4096), 64<<10)
	var got string
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if ok && strings.TrimSpace(k) == "dns_bind_ip" {
			got = strings.TrimSpace(v)
		}
	}
	if err := sc.Err(); err != nil {
		return netip.Addr{}, err
	}
	a, err := netip.ParseAddr(got)
	if err != nil {
		return netip.Addr{}, errors.New("dns_bind_ip missing or not an address")
	}
	a = a.Unmap()
	if a.IsUnspecified() || a.IsMulticast() {
		return netip.Addr{}, errors.New("dns_bind_ip is not a bindable address")
	}
	return a, nil
}

// DropUnknown removes every unknown field of m and of each message nested in it, in place. A node keeps only what its
// own schema names: a field this build does not know is either from a newer hub, which the node ignores until it is
// upgraded, or a reserved one of an older hub, such as the proof_key a hub from before D82 puts at field 12 of
// NodeConfig. Protobuf keeps such bytes and writes them back, so without this they reach config/ (mode 0640) and the
// copy that goes to dns, the internet-facing process (S-r1-1).
func DropUnknown(m proto.Message) {
	if m == nil {
		return
	}
	dropUnknown(m.ProtoReflect())
}

func dropUnknown(m protoreflect.Message) {
	if !m.IsValid() {
		return
	}
	m.SetUnknown(nil)
	m.Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		switch {
		case fd.IsMap():
			if fd.MapValue().Message() != nil {
				v.Map().Range(func(_ protoreflect.MapKey, mv protoreflect.Value) bool {
					dropUnknown(mv.Message())
					return true
				})
			}
		case fd.Message() != nil && fd.IsList():
			l := v.List()
			for i := 0; i < l.Len(); i++ {
				dropUnknown(l.Get(i).Message())
			}
		case fd.Message() != nil:
			dropUnknown(v.Message())
		}
		return true
	})
}
