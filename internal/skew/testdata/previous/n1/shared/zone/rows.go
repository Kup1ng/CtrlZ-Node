package zone

import "time"

const (
	F0 = "F0"
	F1 = "F1"
	F2 = "F2"
	F3 = "F3"
	F4 = "F4"
	F5 = "F5"
	F6 = "F6"
	F7 = "F7"
)

type RowKind uint8

const (
	RowMembership RowKind = iota + 1

	RowNode

	RowRequest

	RowRefresh
)

type Role uint8

const (
	X Role = iota + 1
	Y
)

type Pred string

const (
	PredHasPeer     Pred = "has_peer"
	PredWithdrawn   Pred = "withdrawn"
	PredHeld        Pred = "held"
	PredDead        Pred = "dead"
	PredReady       Pred = "ready"
	PredFit         Pred = "fit"
	PredResolveDown Pred = "rd"
	PredViewUp      Pred = "view_up"
	PredPeerDiffers Pred = "peer_differs"
)

type Cond struct {
	Pred   Pred
	Of     Role
	Not    bool
	Reason string
}

const (
	ReasonNotPaired     = "not_paired"
	ReasonPeerNotFit    = "peer_not_fit"
	ReasonPeerWithdrawn = "peer_withdrawn"
	ReasonNotHeld       = "not_held"
	ReasonNotWithdrawn  = "not_withdrawn"
	ReasonNotFit        = "not_fit"
)

type RequestKind string

const (
	ReqHold          RequestKind = "hold"
	ReqRelease       RequestKind = "release"
	ReqForceFailback RequestKind = "force_failback"
)

type Timer struct {
	Seconds int
	Stable  bool
}

type Op string

const (
	OpWithdraw        Op = "withdraw"
	OpClearWithdrawal Op = "clear_withdrawal"
	OpSetHold         Op = "set_hold"
	OpClearHold       Op = "clear_hold"
	OpSetFailbackAt   Op = "set_failback_at"
	OpMembership      Op = "membership"
	OpRefresh         Op = "refresh"
)

type Step struct {
	Op             Op
	On             Role
	Flap           bool
	IfWasWithdrawn bool
}

const (
	AlertMembership        = "membership"
	AlertWithdrawal        = "withdrawal"
	AlertWithdrawalResolve = "withdrawal_resolve"
	AlertFailback          = "failback"
	AlertHold              = "hold"
	AlertRelease           = "release"
	AlertForceFailback     = "force_failback"
	AlertFlapping          = "flapping"
)

type Row struct {
	ID    string
	Name  string
	Kind  RowKind
	State []Cond

	Inputs  []Cond
	For     Timer
	Request RequestKind
	Action  []Step
	Alert   string
}

func Rows() []Row {

	withdrawX := []Step{
		{Op: OpWithdraw, On: X, Flap: true},
		{Op: OpClearWithdrawal, On: Y},
		{Op: OpClearHold, On: Y},
		{Op: OpSetFailbackAt, On: Y, IfWasWithdrawn: true},
	}
	return []Row{
		{
			ID: F0, Name: "Membership", Kind: RowMembership,
			State:  []Cond{{Pred: PredPeerDiffers, Of: X}},
			Action: []Step{{Op: OpMembership}},
			Alert:  AlertMembership,
		},
		{
			ID: F1, Name: "Dead", Kind: RowNode,
			State:  []Cond{{Pred: PredHasPeer, Of: X}, {Pred: PredWithdrawn, Of: X, Not: true}},
			Inputs: []Cond{{Pred: PredDead, Of: X}, {Pred: PredReady, Of: Y}},
			For:    Timer{Seconds: 5},
			Action: withdrawX,
			Alert:  AlertWithdrawal,
		},
		{
			ID: F2, Name: "Cannot resolve", Kind: RowNode,
			State:  []Cond{{Pred: PredHasPeer, Of: X}, {Pred: PredWithdrawn, Of: X, Not: true}},
			Inputs: []Cond{{Pred: PredResolveDown, Of: X}, {Pred: PredReady, Of: Y}},
			For:    Timer{Seconds: 30},
			Action: withdrawX,
			Alert:  AlertWithdrawalResolve,
		},
		{
			ID: F3, Name: "Failback", Kind: RowNode,
			State:  []Cond{{Pred: PredHasPeer, Of: X}, {Pred: PredWithdrawn, Of: X}, {Pred: PredHeld, Of: X, Not: true}},
			Inputs: []Cond{{Pred: PredFit, Of: X}, {Pred: PredViewUp, Of: X}},
			For:    Timer{Stable: true},
			Action: []Step{{Op: OpClearWithdrawal, On: X}, {Op: OpSetFailbackAt, On: X}},
			Alert:  AlertFailback,
		},
		{
			ID: F4, Name: "Hold", Kind: RowRequest, Request: ReqHold,
			Inputs: []Cond{
				{Pred: PredHasPeer, Of: X, Reason: ReasonNotPaired},
				{Pred: PredFit, Of: Y, Reason: ReasonPeerNotFit},
				{Pred: PredWithdrawn, Of: Y, Not: true, Reason: ReasonPeerWithdrawn},
			},
			Action: []Step{{Op: OpWithdraw, On: X}, {Op: OpSetHold, On: X}},
			Alert:  AlertHold,
		},
		{
			ID: F5, Name: "Release", Kind: RowRequest, Request: ReqRelease,
			Inputs: []Cond{{Pred: PredHeld, Of: X, Reason: ReasonNotHeld}},
			Action: []Step{{Op: OpClearHold, On: X}},
			Alert:  AlertRelease,
		},
		{
			ID: F6, Name: "Force failback", Kind: RowRequest, Request: ReqForceFailback,
			Inputs: []Cond{
				{Pred: PredHasPeer, Of: X, Reason: ReasonNotPaired},
				{Pred: PredWithdrawn, Of: X, Reason: ReasonNotWithdrawn},
				{Pred: PredFit, Of: X, Reason: ReasonNotFit},
			},
			Action: []Step{{Op: OpClearWithdrawal, On: X}, {Op: OpClearHold, On: X}, {Op: OpSetFailbackAt, On: X}},
			Alert:  AlertForceFailback,
		},
		{
			ID: F7, Name: "Refresh", Kind: RowRefresh,
			Action: []Step{{Op: OpRefresh}},
		},
	}
}

type Limit struct {
	D      time.Duration
	Strict bool
}

func (l Limit) Passed(age time.Duration) bool {
	if l.Strict {
		return age > l.D
	}
	return age >= l.D
}

type InputSpec struct {
	Tick time.Duration

	HeartbeatEvery time.Duration
	ProbeEvery     time.Duration

	HeartbeatStale Limit

	ViewStale Limit

	ProbeRounds  int
	ProbeUnknown Limit

	HeadNoticeGrace Limit

	Stable         time.Duration
	StableFlapping time.Duration

	FlapWindow time.Duration
	FlapFor    time.Duration

	RefreshEvery time.Duration

	RequestMaxAge Limit

	PeerDownAfter   time.Duration
	PeerUpAfter     time.Duration
	PanelStaleAfter time.Duration

	DrainFrom   time.Duration
	DrainSpread time.Duration
	DrainDone   time.Duration
}

func Inputs() InputSpec {
	return InputSpec{
		Tick:            time.Second,
		HeartbeatEvery:  5 * time.Second,
		ProbeEvery:      5 * time.Second,
		HeartbeatStale:  Limit{D: 15 * time.Second},
		ViewStale:       Limit{D: 10 * time.Second},
		ProbeRounds:     3,
		ProbeUnknown:    Limit{D: 15 * time.Second},
		HeadNoticeGrace: Limit{D: 30 * time.Second, Strict: true},
		Stable:          300 * time.Second,
		StableFlapping:  1800 * time.Second,
		FlapWindow:      3600 * time.Second,
		FlapFor:         24 * time.Hour,
		RefreshEvery:    10 * time.Minute,
		RequestMaxAge:   Limit{D: 10 * time.Second, Strict: true},
		PeerDownAfter:   90 * time.Second,
		PeerUpAfter:     300 * time.Second,
		PanelStaleAfter: 30 * time.Second,
		DrainFrom:       60 * time.Second,
		DrainSpread:     300 * time.Second,
		DrainDone:       360 * time.Second,
	}
}
