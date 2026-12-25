package sock

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

const Version = 1

const (
	MaxFrameToDNS   = 8 << 20
	MaxFrameFromDNS = 4 << 20

	MaxItems = 5000
)

const (
	TypeHello       = "hello"
	TypeImage       = "image"
	TypeTable       = "table"
	TypeFacts       = "facts"
	TypeZoneKey     = "zonekey"
	TypeConfig      = "config"
	TypeRevocations = "revocations"
	TypeAcme        = "acme"
	TypeRoleHold    = "role_hold"

	TypeImageAck   = "image_ack"
	TypeFreeCounts = "free_counts"
	TypeActivity   = "activity"
	TypeStats      = "stats"
	TypeOutbound   = "outbound"
)

type Msg struct {
	Type string `json:"t"`

	Hello       *Hello       `json:"hello,omitempty"`
	Image       *Image       `json:"image,omitempty"`
	Table       *Table       `json:"table,omitempty"`
	Facts       *Facts       `json:"facts,omitempty"`
	ZoneKey     *ZoneKey     `json:"zonekey,omitempty"`
	Config      *Config      `json:"config,omitempty"`
	Revocations *Revocations `json:"revocations,omitempty"`
	Acme        *Acme        `json:"acme,omitempty"`
	RoleHold    *RoleHold    `json:"role_hold,omitempty"`

	ImageAck   *ImageAck   `json:"image_ack,omitempty"`
	FreeCounts *FreeCounts `json:"free_counts,omitempty"`
	Activity   *Activity   `json:"activity,omitempty"`
	Stats      *Stats      `json:"stats,omitempty"`
	Outbound   *Outbound   `json:"outbound,omitempty"`

	Locations  *Locations  `json:"locations,omitempty"`
	GrantIn    *GrantIn    `json:"grant_in,omitempty"`
	GrantSent  *GrantSent  `json:"grant_sent,omitempty"`
	GrantRes   *GrantRes   `json:"grant_res,omitempty"`
	GrantOut   *GrantOut   `json:"grant_out,omitempty"`
	ProxyState *ProxyState `json:"proxy_state,omitempty"`

	DomainTest       *DomainTest       `json:"domain_test,omitempty"`
	DomainTestResult *DomainTestResult `json:"domain_test_result,omitempty"`

	Catalog    *Catalog    `json:"catalog,omitempty"`
	CatalogAck *CatalogAck `json:"catalog_ack,omitempty"`
	GeoIP      *GeoIP      `json:"geoip,omitempty"`
}

type Hello struct {
	Version int    `json:"v"`
	RunID   uint64 `json:"run"`
}

type Image struct {
	Name string `json:"name"`
}

type ImageAck struct {
	Name string `json:"name"`
}

type Flag struct {
	Node      []byte `json:"n"`
	Withdrawn bool   `json:"w"`
}

type Table struct {
	Member     []byte   `json:"member,omitempty"`
	Version    uint64   `json:"version"`
	Flags      []Flag   `json:"flags,omitempty"`
	InUse      bool     `json:"in_use"`
	PanelStale bool     `json:"panel_stale"`
	PeerDown   [][]byte `json:"peer_down,omitempty"`
	Self       []byte   `json:"self,omitempty"`

	DrainSince int64 `json:"drain_since,omitempty"`
}

type RoleHold struct {
	Held bool `json:"held"`
}

type Facts struct {
	ServerTimeSeen bool   `json:"st"`
	OffFloor       uint64 `json:"floor"`
	FreeSet        bool   `json:"fset"`
	FreeEnabled    bool   `json:"fon"`
	FreeQPS        uint32 `json:"fqps"`
	FreeVersion    uint64 `json:"fver"`

	HubOffset int64 `json:"off,omitempty"`
}

func (f Facts) FreeOn() bool {
	return f.FreeSet && f.FreeEnabled && f.FreeVersion >= f.OffFloor
}

func (f Facts) FreeCaughtUp() bool { return f.ServerTimeSeen }

func (f Facts) FreeOK() bool { return f.FreeOn() && f.FreeCaughtUp() }

type ZoneKey struct {
	SANs     []string `json:"sans"`
	ChainPEM []byte   `json:"chain"`
	Key      []byte   `json:"key"`
	NotAfter int64    `json:"na"`
}

type Config struct {
	NodeConfig []byte `json:"nc"`
}

type RevItem struct {
	Seq       uint64   `json:"seq"`
	Kind      int32    `json:"kind"`
	IDs       [][]byte `json:"ids"`
	ExpiresAt int64    `json:"exp"`
}

type Revocations struct {
	Items []RevItem `json:"items"`

	Saved int64 `json:"saved,omitempty"`
}

const AcmeRemoved int64 = 1

type Acme struct {
	TokenID   []byte `json:"tok"`
	FQDN      string `json:"fqdn"`
	Value     string `json:"val"`
	ExpiresAt int64  `json:"exp"`
}

type FreeCount struct {
	Proto   int32  `json:"p"`
	Outcome int32  `json:"o"`
	Rcode   uint32 `json:"r"`
	Count   uint64 `json:"c"`
}

type FreeCounts struct {
	Items []FreeCount `json:"items"`
}

type ActivityItem struct {
	Endpoint     []byte `json:"ep"`
	Label        string `json:"l"`
	Claim        []byte `json:"c,omitempty"`
	SourceIPHash []byte `json:"h,omitempty"`
	Proto        int32  `json:"p"`
	At           int64  `json:"at"`
}

type Activity struct {
	Items []ActivityItem `json:"items"`
}

type Health struct {
	ID        []byte `json:"id"`
	Healthy   bool   `json:"ok"`
	LatencyMS uint32 `json:"ms"`
}

type Stats struct {
	QPS              uint32   `json:"qps"`
	CacheHitPermille uint32   `json:"hit"`
	Isolated         bool     `json:"iso"`
	Upstreams        []Health `json:"up,omitempty"`

	FreeBindFailed bool `json:"fbf,omitempty"`

	ActivityDropped uint64 `json:"ad,omitempty"`
}

type Outbound struct {
	NodeMessage []byte `json:"nm"`
}

var errFrame = errors.New("sock: frame over the size cap")

func Write(w io.Writer, m *Msg, max int) error {
	if err := checkEnvelope(m); err != nil {
		return err
	}
	b, err := json.Marshal(m)
	if err != nil {
		return fmt.Errorf("sock: marshal: %w", err)
	}
	if len(b) > max || isP4bType(m.Type) && len(b) > MaxFrame {
		return errFrame
	}
	var h [4]byte
	binary.BigEndian.PutUint32(h[:], uint32(len(b)))
	if _, err := w.Write(append(h[:], b...)); err != nil {
		return err
	}
	return nil
}

func Read(r io.Reader, max int) (*Msg, error) {
	var h [4]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(h[:])
	if n == 0 || int64(n) > int64(max) {
		return nil, errFrame
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return nil, err
	}
	m := &Msg{}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(m); err != nil {
		return nil, decodeErr(err)
	}
	if m.Type == "" {
		return nil, errors.New("sock: frame without a type")
	}
	if isP4bType(m.Type) && len(b) > MaxFrame {
		return nil, errFrame
	}

	if isP4bType(m.Type) || isP5Type(m.Type) || isP6Type(m.Type) {
		if err := noTrailing(dec); err != nil {
			return nil, err
		}
	}
	if err := checkEnvelope(m); err != nil {
		return nil, err
	}
	return m, nil
}
