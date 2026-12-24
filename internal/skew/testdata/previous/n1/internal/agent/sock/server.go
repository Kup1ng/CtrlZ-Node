package sock

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"os/user"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type PeerCheck func(c net.Conn) error

type Handlers struct {
	ImageAck   func(name string)
	FreeCounts func(items []FreeCount)
	Activity   func(items []ActivityItem)
	Stats      func(s Stats)
	Outbound   func(nodeMessage []byte)

	Message func(m *Msg)

	CatalogAck func(version uint64, errCode string)

	DomainTestResult func(result []byte)

	Connected func(up bool)
}

type ServerConfig struct {
	Path string

	Mode fs.FileMode

	Group string

	Check PeerCheck
	RunID uint64
	H     Handlers
}

const (
	writeTimeout = 10 * time.Second
	sendQueue    = 256
)

type Server struct {
	cfg ServerConfig
	ln  net.Listener

	mu        sync.Mutex
	state     map[string]*Msg
	cur       *conn
	rejected  int
	closed    bool
	closeOnce sync.Once
	wg        sync.WaitGroup
}

type conn struct {
	c      net.Conn
	out    chan *Msg
	done   chan struct{}
	closer sync.Once
}

func (c *conn) close() { c.closer.Do(func() { close(c.done); _ = c.c.Close() }) }

func Listen(cfg ServerConfig) (*Server, error) {
	if cfg.Check == nil {
		return nil, errors.New("sock: a peer check is required")
	}
	if cfg.Mode == 0 {
		cfg.Mode = 0o660
	}
	if fi, err := os.Lstat(cfg.Path); err == nil {
		if fi.Mode()&fs.ModeSocket == 0 {
			return nil, errors.New("sock: the path exists and is not a socket")
		}
		if err := os.Remove(cfg.Path); err != nil {
			return nil, fmt.Errorf("sock: remove the stale socket: %w", err)
		}
	}
	ln, err := net.Listen("unix", cfg.Path)
	if err != nil {
		return nil, fmt.Errorf("sock: listen: %w", err)
	}

	if err := os.Chmod(cfg.Path, cfg.Mode); err != nil {
		ln.Close()
		return nil, fmt.Errorf("sock: chmod: %w", err)
	}
	if cfg.Group != "" {
		g, err := user.LookupGroup(cfg.Group)
		if err != nil {
			ln.Close()
			return nil, fmt.Errorf("sock: group %q: %w", cfg.Group, err)
		}
		gid, err := strconv.Atoi(g.Gid)
		if err == nil {
			err = os.Chown(cfg.Path, -1, gid)
		}
		if err != nil {
			ln.Close()
			return nil, fmt.Errorf("sock: chown: %w", err)
		}
	}
	return &Server{cfg: cfg, ln: ln, state: map[string]*Msg{}}, nil
}

func (s *Server) Serve(ctx context.Context) {
	go func() {
		<-ctx.Done()
		s.Close()
	}()
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}

		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			_ = c.Close()
			return
		}
		s.wg.Add(1)
		s.mu.Unlock()
		go func() {
			defer s.wg.Done()
			s.handle(c)
		}()
	}
}

func (s *Server) Close() {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closed = true
		cur := s.cur
		s.mu.Unlock()
		_ = s.ln.Close()
		if cur != nil {
			cur.close()
		}
		s.wg.Wait()
		_ = os.Remove(s.cfg.Path)
	})
}

func (s *Server) Rejected() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rejected
}

func (s *Server) Connected() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cur != nil
}

func keyOf(m *Msg) (string, bool) {
	switch m.Type {
	case TypeImage, TypeTable, TypeFacts, TypeConfig, TypeRevocations, TypeLocations, TypeRoleHold, TypeCatalog, TypeGeoIP:
		return m.Type, true
	case TypeZoneKey:
		if m.ZoneKey == nil {
			return "", false
		}
		sans := append([]string(nil), m.ZoneKey.SANs...)
		sort.Strings(sans)
		return "zonekey:" + strings.Join(sans, ","), true
	case TypeAcme:
		if m.Acme == nil {
			return "", false
		}
		return "acme:" + hex.EncodeToString(m.Acme.TokenID), true
	}
	return "", false
}

var snapshotOrder = []string{TypeRoleHold, TypeConfig, "zonekey:", TypeCatalog, TypeGeoIP, TypeImage, TypeTable, TypeRevocations, "acme:", TypeFacts}

func snapRank(k string) int {
	for i, p := range snapshotOrder {
		if k == p || strings.HasPrefix(k, p) && strings.HasSuffix(p, ":") {
			return i
		}
	}
	return len(snapshotOrder)
}

func (s *Server) Publish(m *Msg) error {
	k, ok := keyOf(m)
	if !ok {
		return errors.New("sock: a message of this type cannot be published")
	}
	if err := checkEnvelope(m); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.state[k] = m
	if s.cur != nil {
		s.enqueue(s.cur, m)
	}
	return nil
}

func (s *Server) Forget(m *Msg) {
	if k, ok := keyOf(m); ok {
		s.mu.Lock()
		delete(s.state, k)
		s.mu.Unlock()
	}
}

func (s *Server) enqueue(c *conn, m *Msg) {
	select {
	case c.out <- m:
	case <-c.done:
	default:
		c.close()
	}
}

func (s *Server) handle(nc net.Conn) {
	if err := s.cfg.Check(nc); err != nil {
		s.mu.Lock()
		s.rejected++
		s.mu.Unlock()
		_ = nc.Close()
		return
	}
	c := &conn{c: nc, out: make(chan *Msg, sendQueue), done: make(chan struct{})}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = nc.Close()
		return
	}
	old := s.cur
	s.cur = c
	snap := make([]string, 0, len(s.state))
	for k := range s.state {
		snap = append(snap, k)
	}
	sort.Slice(snap, func(i, j int) bool {
		ri, rj := snapRank(snap[i]), snapRank(snap[j])
		if ri != rj {
			return ri < rj
		}
		return snap[i] < snap[j]
	})
	first := []*Msg{{Type: TypeHello, Hello: &Hello{Version: Version, RunID: s.cfg.RunID}}}
	for _, k := range snap {
		first = append(first, s.state[k])
	}

	for _, m := range first {
		select {
		case c.out <- m:
		default:
			c.close()
		}
	}
	s.mu.Unlock()
	if old != nil {
		old.close()
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer c.close()
		for {
			select {
			case m := <-c.out:
				_ = nc.SetWriteDeadline(time.Now().Add(writeTimeout))
				if err := Write(nc, m, MaxFrameToDNS); err != nil {
					return
				}
			case <-c.done:
				return
			}
		}
	}()
	if s.cfg.H.Connected != nil {
		s.cfg.H.Connected(true)
	}
	s.readLoop(c)
	c.close()
	wg.Wait()
	s.mu.Lock()
	last := s.cur == c
	if last {
		s.cur = nil
	}
	s.mu.Unlock()

	if last && s.cfg.H.Connected != nil {
		s.cfg.H.Connected(false)
	}
}

func (s *Server) readLoop(c *conn) {
	for {
		m, err := Read(c.c, MaxFrameFromDNS)
		if err != nil {
			return
		}
		if !s.dispatch(m) {
			return
		}
	}
}

func (s *Server) dispatch(m *Msg) (ok bool) {
	defer func() {
		if recover() != nil {
			ok = true
		}
	}()
	h := s.cfg.H
	switch m.Type {
	case TypeImageAck:
		if m.ImageAck != nil && h.ImageAck != nil {
			h.ImageAck(m.ImageAck.Name)
		}
	case TypeFreeCounts:
		if m.FreeCounts != nil && h.FreeCounts != nil && len(m.FreeCounts.Items) <= MaxItems {
			h.FreeCounts(m.FreeCounts.Items)
		}
	case TypeActivity:
		if m.Activity != nil && h.Activity != nil && len(m.Activity.Items) <= MaxItems {
			h.Activity(m.Activity.Items)
		}
	case TypeStats:
		if m.Stats != nil && h.Stats != nil {
			h.Stats(*m.Stats)
		}
	case TypeOutbound:
		if m.Outbound != nil && h.Outbound != nil {
			h.Outbound(m.Outbound.NodeMessage)
		}
	case TypeGrantRes, TypeGrantOut, TypeProxyState:
		if h.Message != nil {
			h.Message(m)
		}
	case TypeCatalogAck:
		if m.CatalogAck != nil && h.CatalogAck != nil {
			h.CatalogAck(m.CatalogAck.Version, m.CatalogAck.Err)
		}
	case TypeDomainTestResult:
		if m.DomainTestResult != nil && h.DomainTestResult != nil {
			h.DomainTestResult(m.DomainTestResult.Result)
		}
	default:
		return false
	}
	return true
}

func (s *Server) Send(m *Msg) bool {
	if m.Type != TypeGrantIn && m.Type != TypeGrantSent && m.Type != TypeDomainTest {
		return false
	}

	if err := checkEnvelope(m); err != nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cur == nil {
		return false
	}
	select {
	case s.cur.out <- m:
		return true
	default:

		if m.Type != TypeDomainTest {
			s.cur.close()
		}
		return false
	}
}
