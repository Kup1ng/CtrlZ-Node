package dnsrole

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/dns/cookie"
	"github.com/Kup1ng/CtrlZ-Node/internal/dns/limits"
	"github.com/Kup1ng/CtrlZ-Node/internal/dns/listen"
	"github.com/Kup1ng/CtrlZ-Node/internal/store"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/image"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/nodecfg"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/rolehold"
)

// HandlerFactory builds the query path. It is the one seam between this package
// and the query path of SC 5.2: the factory gets the Env to read and the Sink to
// report to, and returns the Handler and the verify hook (nil for none).
type HandlerFactory func(env *Env, sink *Sink) (listen.Handler, listen.VerifyHandler, error)

// Config is what the role needs.
type Config struct {
	// Root is /var/lib/ctrlz (dns reads image/, blobs/ and config/ there and nothing else).
	Root string
	// AgentConf is /etc/ctrlz/agent.conf, for the Plain-only fallback's bind address.
	AgentConf string
	// SockPath is /run/ctrlz/agent.sock.
	SockPath string
	// Ports defaults to 53, 853 and 443.
	Ports listen.Ports
	// Build builds the query path; nil means RefuseHandler.
	Build HandlerFactory
	// Observer receives the listeners' counts, optional.
	Observer listen.Observer
	// Cookies makes and checks the DNS cookies; nil makes a jar with a random secret,
	// which is what a node does. A test gives one whose secret it knows.
	Cookies *cookie.Jar
	// Drain overrides the numbers of the drain rule; a test shortens them. Nil takes
	// the rule's own (SC 8a.6).
	Drain *DrainTimes
	// OnReady, when set, is called with the bound addresses once the listeners are up.
	OnReady func(*listen.Server)
	// OnFreeReady, when set, is called with the FREE_IP server each time it is opened
	// (a NodeConfig that sets or moves free_bind_ip opens a new one).
	OnFreeReady func(*listen.Server)
}

// RefuseHandler answers every Plain, DoT and DoQ query REFUSED and every DoH
// request with 404. It is what the node runs until the query path is joined:
// nothing it says is wrong, because it says nothing.
func RefuseHandler(*Env, *Sink) (listen.Handler, listen.VerifyHandler, error) {
	return listen.HandlerFunc(func(_ context.Context, r *listen.Request) listen.Reply {
		if r.HTTP != nil {
			return listen.Reply{Status: http.StatusNotFound}
		}
		return listen.Reply{Msg: listen.Refused(r.Msg)}
	}), nil, nil
}

// Run is the dns role. It returns when ctx ends or a listener cannot start.
func Run(ctx context.Context, cfg Config) error {
	if cfg.Ports == (listen.Ports{}) {
		cfg.Ports = listen.DefaultPorts()
	}
	if cfg.Build == nil {
		cfg.Build = RefuseHandler
	}
	env := newEnv()
	env.ctx = ctx
	defer env.endServed() // an early return must not leave a task that waits on it
	env.root = cfg.Root
	env.SetStoreRoot(cfg.Root)
	imagesDir := filepath.Join(cfg.Root, store.DirImage)

	serving, err := nodecfg.New(filepath.Join(cfg.Root, store.DirConfig), nil).LoadServing(cfg.AgentConf)
	if err != nil {
		return fmt.Errorf("dnsrole: no address to bind: %w", err)
	}
	// Stopped last of all, so the line it writes then covers the servers' last queries.
	unanswered := &drops{}
	defer unanswered.start(dropReport)()
	lcfg := listen.Config{Ports: cfg.Ports, Observer: unanswered.observer(cfg.Observer)}
	// The role-check hold starts from the record on disk and the config dns serves, the
	// same two things the agent decides it from, so no query is answered in the gap before
	// the agent's first message (SC 5.2b, S-r2-4). A record that does not read holds.
	env.SetHeld(startHeld(filepath.Join(cfg.Root, store.DirConfig), serving.Config))
	switch serving.Source {
	case nodecfg.PlainOnly:
		// No valid NodeConfig on disk: Plain UDP and TCP on the address the install
		// wrote, serving from image/ with no zone answers (7.2).
		lcfg.Bind = serving.PlainBind
		lcfg.Transports = []listen.Transport{listen.UDP, listen.TCP}
	default:
		ip, ok := addrOf(serving.Config.DnsBindIp)
		if !ok {
			return errors.New("dnsrole: the NodeConfig has no bind address")
		}
		lcfg.Bind = ip
		if b, err := marshalConfig(serving.Config); err == nil {
			env.setConfig(b)
		}
	}
	// A node whose dns never acknowledged an image serves none from disk. Apply writes the first
	// image and makes it current before the agent's catalogue gate decides to hand it over, so on
	// such a node image/current may be an image the agent is still holding back for the first set.
	// The agent sends the image over the socket when the gate opens, and in every snapshot after.
	if _, err := os.Stat(filepath.Join(cfg.Root, store.DirConfig, store.ImageServedFile)); err == nil {
		if im, err := image.OpenCurrent(imagesDir); err == nil {
			env.image.Store(im)
		}
	}

	// The set the agent was serving, opened before the first query (G-NG1-5).
	env.openStored()

	exempt := limits.NewExemption()
	exempt.SetZones(env.Zones())
	set, err := limits.NewSet(limits.Default())
	if err != nil {
		return fmt.Errorf("dnsrole: limits: %w", err)
	}
	jar := cfg.Cookies
	if jar == nil {
		if jar, err = cookie.New(); err != nil {
			return fmt.Errorf("dnsrole: cookies: %w", err)
		}
	}
	go rotateCookies(ctx, jar)

	var free atomic.Pointer[freeListeners]
	// main follows a moved dns_bind_ip without a restart (9.1); nil for a Plain-only dns.
	var main atomic.Pointer[mainListeners]
	drain := newDrainCtl(env)
	if cfg.Drain != nil {
		drain.times = *cfg.Drain
	}
	var cl *sock.Client
	sink := newSink(func(m *sock.Msg) bool { return cl != nil && cl.Send(m) })
	env.cs.reply = func(m *sock.Msg) { _ = cl != nil && cl.Send(m) }
	handler, verify, err := cfg.Build(env, sink)
	if err != nil {
		return fmt.Errorf("dnsrole: query path: %w", err)
	}

	cl = sock.NewClient(cfg.SockPath, sock.ClientHandlers{
		Message: func(m *sock.Msg) {
			env.apply(m, imagesDir, func(n string) { cl.Send(ackMsg(n)) }, exempt)
			if m.Type == sock.TypeConfig {
				// A NodeConfig that sets, moves or clears free_bind_ip opens, moves or closes
				// the FREE_IP listeners alone, with no restart (p4-nodes 7.9a, Listeners).
				if f := free.Load(); f != nil {
					f.Set(freeBindOf(env.Config()))
				}
				if ml := main.Load(); ml != nil {
					followConfigBind(ml, env)
				}
			}
			if m.Type == sock.TypeTable {
				drain.sync() // the drain rule follows drain_since (SC 8a.6)
			}
		},
		State: env.setLink,
	})
	go cl.Run(ctx)
	go sink.run(ctx)

	lcfg.Handler, lcfg.Verify = handler, verify
	lcfg.Limits, lcfg.Exempt, lcfg.Cookies = set, exempt, jar
	// rotateCookies is the only rotator of the jar: the FREE_IP servers are opened and
	// moved at any time and would each start a ticker of their own (N-r1-2, N-r1-9).
	lcfg.NoRotate = true
	lcfg.GetCertificate, lcfg.ServesName = env.GetCertificate, env.ServesName
	srv, err := listen.Start(ctx, lcfg)
	if err != nil {
		return fmt.Errorf("dnsrole: listeners: %w", err)
	}
	drain.attach(srv)
	if serving.Source != nodecfg.PlainOnly {
		ml := newMainListeners(ctx, lcfg, srv, lcfg.Bind, drain, env, cfg.OnReady, bindRetry)
		main.Store(ml)
		// A config that arrived before main was published skipped its Set above.
		followConfigBind(ml, env)
	} else {
		env.setBound(lcfg.Bind)
	}
	// The FREE_IP listeners are a second server, opened after the DNS_IP one so a free
	// bind that fails cannot stop the node's identified service.
	fl := newFreeListeners(ctx, lcfg, sink, cfg.OnFreeReady)
	free.Store(fl)
	fl.Set(freeBindOf(env.Config()))
	if cfg.OnReady != nil {
		cfg.OnReady(srv)
	}
	<-ctx.Done()
	if f := free.Load(); f != nil {
		f.Close()
	}
	if ml := main.Load(); ml != nil {
		ml.Close()
	} else {
		srv.Close()
	}
	env.endServed() // only now: queries answered while the servers drained are counted
	env.waitBackground(5 * time.Second)
	return nil
}

func ackMsg(name string) *sock.Msg {
	return &sock.Msg{Type: sock.TypeImageAck, ImageAck: &sock.ImageAck{Name: name}}
}

// apply folds one message of the agent into the Env.
func (e *Env) apply(m *sock.Msg, imagesDir string, ack func(string), exempt *limits.Exemption) {
	switch m.Type {
	case sock.TypeImage:
		if m.Image == nil {
			return
		}
		if im, err := openImage(imagesDir, m.Image.Name); err == nil {
			e.image.Store(im)
			n := m.Image.Name
			e.imgName.Store(&n)
			// The query path swaps to the image before dns confirms it: the agent ends
			// a revocation on the confirmation, so it has to mean "served from this".
			e.applied(m.Type)
			ack(n)
		}
		// An image that does not open leaves the last one serving.
	case sock.TypeTable:
		if m.Table != nil {
			e.setTable(m.Table)
		}
	case sock.TypeFacts:
		if m.Facts != nil {
			e.setFacts(*m.Facts)
		}
	case sock.TypeRoleHold:
		if m.RoleHold != nil {
			e.SetHeld(m.RoleHold.Held)
		}
	case sock.TypeConfig:
		if m.Config != nil {
			e.setConfig(m.Config.NodeConfig)
			exempt.SetZones(e.Zones())
		}
	case sock.TypeZoneKey:
		if m.ZoneKey != nil {
			_ = e.setZoneKey(m.ZoneKey)
		}
	case sock.TypeRevocations:
		if m.Revocations != nil {
			items := append([]sock.RevItem(nil), m.Revocations.Items...)
			e.revs.Store(&items)
		}
	case sock.TypeAcme:
		if m.Acme != nil {
			e.setAcme(m.Acme)
		}
	case sock.TypeCatalog:
		if m.Catalog != nil {
			ack, swapped := e.setCatalog(m.Catalog)
			if swapped {
				// The query path learns of the swap before the agent is told the set is served,
				// as for an image: the Heartbeat's catalog_version then means "queries are
				// judged by this set".
				e.applied(m.Type)
			}
			e.sendAck(ack)
		}
	case sock.TypeGeoIP:
		if m.GeoIP != nil {
			e.setGeoIP(m.GeoIP)
		}
	case sock.TypeDomainTest:
		// An event with no state: the query path takes it through the hook, and it is not one of
		// the messages onApply syncs from, so it must not wait for the sync lock (p5-analytics 10.2).
		if f := e.onMsg.Load(); f != nil {
			(*f)(m)
		}
		return
	case sock.TypeLocations, sock.TypePeerRun, sock.TypeGrantIn, sock.TypeGrantSent:
		// The P4b messages carry no state the Env keeps: the query path's Grants take
		// them (querypath), through the hook.
		if f := e.onMsg.Load(); f != nil {
			(*f)(m)
		}
	}
	if m.Type != sock.TypeImage && m.Type != sock.TypeCatalog { // an image and a set report themselves above, before their ack
		e.applied(m.Type)
	}
}

// openImage opens the image the agent named. The agent publishes after it has
// made the image current, so the link normally points at it; a link that has
// moved on again is followed by name.
func openImage(imagesDir, name string) (*image.Image, error) {
	if cur, err := image.CurrentName(imagesDir); err == nil && cur == name {
		if im, err := image.OpenCurrent(imagesDir); err == nil {
			return im, nil
		}
	}
	if name == "" || name != filepath.Base(name) {
		return nil, errors.New("dnsrole: not an image name")
	}
	return image.Open(filepath.Join(imagesDir, name))
}

// startHeld is the hold dns starts with: the stored record against the config it serves.
// A record that does not read comes back as a hold, which is why its error is not used.
func startHeld(configDir string, cfg *hubv1.NodeConfig) bool {
	rec, _ := rolehold.New(configDir, nil).Load()
	return rolehold.Held(rec, cfg)
}

func rotateCookies(ctx context.Context, j *cookie.Jar) {
	t := time.NewTicker(24 * time.Hour)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			_ = j.Rotate()
		}
	}
}

var _ = dns.TypeSOA
