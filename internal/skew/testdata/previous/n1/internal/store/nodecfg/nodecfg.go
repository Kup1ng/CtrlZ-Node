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

	maxFile = 8 << 20
)

type Source uint8

const (
	Current Source = iota + 1

	Previous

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

type Store struct {
	dir string
	w   *fsx.Writer
}

func New(dir string, w *fsx.Writer) *Store {
	if w == nil {
		w = &fsx.Writer{}
	}
	return &Store{dir: dir, w: w}
}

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

	DropUnknown(c)
	if err := wire.ValidateNodeConfig(c); err != nil {
		return nil, fmt.Errorf("nodecfg: %w", err)
	}
	return c, nil
}

func (s *Store) read(name string) (*hubv1.NodeConfig, error) {
	b, err := os.ReadFile(filepath.Join(s.dir, name))
	if err != nil {
		return nil, err
	}
	return decode(b)
}

func (s *Store) Save(c *hubv1.NodeConfig) error {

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

type Serving struct {
	Source Source

	Config *hubv1.NodeConfig

	PlainBind netip.Addr

	Reason string
}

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
