package policy

import (
	"context"
	"errors"
	"net/netip"

	"github.com/Kup1ng/CtrlZ-Shared/blob"
	"github.com/Kup1ng/CtrlZ-Shared/gtable"
	"github.com/Kup1ng/CtrlZ-Shared/names"
	"github.com/Kup1ng/CtrlZ-Shared/noredirect"
)

type Action = blob.Action
type TargetKind = blob.TargetKind

const (
	ActionNone     = blob.ActNone
	ActionBlock    = blob.ActBlock
	ActionBypass   = blob.ActBypass
	ActionRedirect = blob.ActRedirect

	TargetNone     = blob.TargetNone
	TargetLocation = blob.TargetLocation
	TargetAuto     = blob.TargetAuto
	TargetRandom   = blob.TargetRandom
	TargetIP       = blob.TargetIP
	TargetHost     = blob.TargetHost
)

type Stage uint8

const (
	StageNone         Stage = 0
	StageRule         Stage = 1
	StageGeo          Stage = 2
	StageService      Stage = 3
	StageFilter       Stage = 4
	StageDefault      Stage = 5
	StageSystem       Stage = 6
	StageSoftDisabled Stage = 7
)

func (s Stage) String() string {
	switch s {
	case StageRule:
		return "rule"
	case StageGeo:
		return "geo"
	case StageService:
		return "service"
	case StageFilter:
		return "filter"
	case StageDefault:
		return "default"
	case StageSystem:
		return "system"
	case StageSoftDisabled:
		return "soft_disabled"
	}
	return "none"
}

type Protocol uint8

const (
	ProtoUDP Protocol = 1
	ProtoTCP Protocol = 2
	ProtoDoH Protocol = 3
	ProtoDoT Protocol = 4
	ProtoDoQ Protocol = 5

	ProtoDoH3 Protocol = 6
)

type Validation uint8

const (
	Indeterminate Validation = 0
	Secure        Validation = 1
	Insecure      Validation = 2
	Bogus         Validation = 3
)

type RefKind uint8

const (
	RefNone         RefKind = 0
	RefRule         RefKind = 1
	RefService      RefKind = 2
	RefFilter       RefKind = 3
	RefExfiltration RefKind = 4
	RefDefault      RefKind = 5
	RefSystem       RefKind = 6

	RefDegraded RefKind = 7
)

type Ref struct {
	Kind RefKind
	ID   [16]byte
	Wire uint32
}

type Flags uint16

const (
	FlagLocationUnavailable Flags = 1 << iota
	FlagDoNotLog
	FlagViaCNAME
	FlagRebindBlocked
	FlagSafeSearch
	FlagDeferred

	FlagGrantRefused
)

var flagNames = [...]string{"location_unavailable", "do_not_log", "via_cname", "rebind_blocked", "safe_search", "deferred", "grant_refused"}

func (f Flags) Names() []string {
	out := []string{}
	for i, n := range flagNames {
		if f&(1<<uint(i)) != 0 {
			out = append(out, n)
		}
	}
	return out
}

const (
	TypeA     = 1
	TypeNS    = 2
	TypeCNAME = 5
	TypeSOA   = 6
	TypePTR   = 12
	TypeHINFO = 13
	TypeMX    = 15
	TypeTXT   = 16
	TypeNULL  = 10
	TypeAAAA  = 28
	TypeDS    = 43
	TypeRRSIG = 46
	TypeNSEC  = 47
	TypeNSEC3 = 50
	TypeSVCB  = 64
	TypeHTTPS = 65
	TypeANY   = 255

	ClassIN = 1

	RCodeNoError  = 0
	RCodeServFail = 2
	RCodeNXDomain = 3
	RCodeRefused  = 5
)

type RR struct {
	Name  names.Name
	Type  uint16
	Class uint16
	TTL   uint32
	Data  []byte
}

func (r *RR) Addr() (netip.Addr, bool) {
	switch {
	case r.Type == TypeA && len(r.Data) == 4:
		return netip.AddrFrom4([4]byte(r.Data)), true
	case r.Type == TypeAAAA && len(r.Data) == 16:
		return netip.AddrFrom16([16]byte(r.Data)), true
	}
	return netip.Addr{}, false
}

type Input struct {
	Name       names.Name
	QType      uint16
	Now        int64
	Src        netip.Addr
	SrcCountry [2]byte
	Protocol   Protocol
	EndpointID [16]byte
	CD, DO, AD bool
	Trace      bool
}

type Stack struct {
	Slots      [2]*blob.Profile
	Merged     *blob.Options
	HasDestGeo bool
	Explicit   bool
	MaxDepth   uint8
	PairLocs   []uint64

	ProfileIDs [2][16]byte

	eff [3]blob.Effective
}

type ResolveParams struct {
	EffectiveCD bool
	ECS         netip.Prefix
}

type TrueAnswer struct {
	RCode      uint16
	Failed     bool
	Chain      []names.Name
	Answer     []RR
	Authority  []RR
	Validation Validation

	ECSScope uint8
}

type Resolver interface {
	Lookup(ctx context.Context, n names.Name, qtype uint16, p ResolveParams) (*TrueAnswer, error)
}

type GeoView interface {
	Country(addr netip.Addr) [2]byte
	ASN(addr netip.Addr) uint32
}

type LocationView interface {
	Healthy(wire uint16) bool

	Auto(candidates []uint16) (uint16, bool)
}

type SelfAddrs struct {
	DNSIP           netip.Addr
	ProxyIP         netip.Addr
	PeerProxyIP     netip.Addr
	PeerProxyUsable bool

	ProxyBlocked bool

	ProxyDown bool
}

type Rewrite struct {
	SafeSearch map[string]names.Name
	YouTube    map[string]names.Name
}

type Catalog struct {
	Services *gtable.Table

	Filters  map[uint32]*gtable.Table
	Category *gtable.Table

	NoRedirect *gtable.Table
	Rewrite    Rewrite

	Key [16]byte

	MaxDepth int

	Version uint64
}

type CatalogSet struct {
	Cat *Catalog

	NoRedirect noredirect.List
	Version    uint64
}

func NewCatalogSet(c *Catalog) (*CatalogSet, error) {
	if c == nil {
		return nil, errors.New("policy: no catalog")
	}
	cs := &CatalogSet{Cat: c, Version: c.Version}
	if c.NoRedirect != nil {
		if c.NoRedirect.Count() == 0 {
			return nil, errors.New("policy: the never-proxied table has no entry")
		}
		l, err := noredirect.FromTable(c.NoRedirect)
		if err != nil {
			return nil, err
		}
		cs.NoRedirect = l
	}
	return cs, nil
}

func (cs *CatalogSet) NeverProxied(n names.Name) bool {
	if cs == nil || cs.NoRedirect == nil {
		return true
	}
	return noredirect.NameIn(n, cs.NoRedirect)
}

type Env struct {
	Cat  *Catalog
	Geo  GeoView
	Locs LocationView
	Self SelfAddrs

	NeverProxied func(n names.Name) bool
}

type Answer struct {
	RCode     uint16
	AD        bool
	Answer    []RR
	Authority []RR

	ECS *ECSEcho
}

type ECSEcho struct {
	Source netip.Prefix
	Scope  uint8
}

type TraceStep struct {
	Level  uint8
	Stage  Stage
	Slot   uint8
	Hit    bool
	Detail string
}

type PreResult struct {
	Done     bool
	Final    Final
	Params   ResolveParams
	Deferred bool
	Walk     bool
	Opts     *blob.Options

	SynthOnly bool

	held decision
}

type Final struct {
	Action    Action
	Stage     Stage
	Ref       Ref
	Slot      uint8
	Target    TargetKind
	Location  uint16
	Effective []uint16
	DialHost  names.Name
	WantGrant bool
	Widenable bool
	GrantKind uint8

	PageHash   [32]byte
	Flags      Flags
	HopIndex   uint8
	TrafficCat uint16
	Answer     Answer
	Trace      []TraceStep

	TableMissing bool
}

const MaxProxyTTL = 3600

const (
	GrantRedirect  uint8 = 1
	GrantBlockPage uint8 = 2
)
