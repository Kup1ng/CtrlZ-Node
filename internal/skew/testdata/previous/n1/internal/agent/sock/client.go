package sock

import (
	"context"
	"net"
	"sync"
	"time"
)

type ClientHandlers struct {
	Message func(m *Msg)

	State func(up bool)
}

type Client struct {
	path string
	h    ClientHandlers

	mu  sync.Mutex
	out chan *Msg
	up  bool
}

func NewClient(path string, h ClientHandlers) *Client {
	return &Client{path: path, h: h}
}

func (c *Client) Up() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.up
}

func (c *Client) Send(m *Msg) bool {

	if checkEnvelope(m) != nil {
		return false
	}
	c.mu.Lock()
	out := c.out
	c.mu.Unlock()
	if out == nil {
		return false
	}
	select {
	case out <- m:
		return true
	default:
		return false
	}
}

func (c *Client) Run(ctx context.Context) {
	backoff := 100 * time.Millisecond
	for ctx.Err() == nil {
		nc, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "unix", c.path)
		if err != nil {
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			if backoff < 5*time.Second {
				backoff *= 2
			}
			continue
		}
		backoff = 100 * time.Millisecond
		c.session(ctx, nc)
	}
}

func (c *Client) session(ctx context.Context, nc net.Conn) {
	out := make(chan *Msg, sendQueue)
	done := make(chan struct{})
	var once sync.Once
	stop := func() { once.Do(func() { close(done); _ = nc.Close() }) }
	defer stop()
	go func() {
		select {
		case <-ctx.Done():
			stop()
		case <-done:
		}
	}()
	go func() {
		for {
			select {
			case m := <-out:
				_ = nc.SetWriteDeadline(time.Now().Add(writeTimeout))
				if err := Write(nc, m, MaxFrameFromDNS); err != nil {
					stop()
					return
				}
			case <-done:
				return
			}
		}
	}()
	c.mu.Lock()
	c.out, c.up = out, true
	c.mu.Unlock()
	if c.h.State != nil {
		c.h.State(true)
	}
	for {
		m, err := Read(nc, MaxFrameToDNS)
		if err != nil {
			break
		}
		if c.h.Message != nil {
			func() {
				defer func() { _ = recover() }()
				c.h.Message(m)
			}()
		}
	}
	stop()
	c.mu.Lock()
	c.out, c.up = nil, false
	c.mu.Unlock()
	if c.h.State != nil {
		c.h.State(false)
	}
}
