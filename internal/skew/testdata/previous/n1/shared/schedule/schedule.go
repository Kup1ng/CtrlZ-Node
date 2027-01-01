package schedule

import (
	"errors"
	"sort"
	"time"
)

const (
	Cells = 336

	MinutesPerCell = 30
	weekMinutes    = 7 * 24 * 60
)

type Transition struct {
	At     int64
	Offset int32
}

type Schedule struct {
	BaseOffset  int32
	Transitions []Transition
	Grid        [Cells]byte
}

var (
	ErrGridSize        = errors.New("schedule: grid must be exactly 336 bytes")
	ErrTransitionOrder = errors.New("schedule: transitions must be strictly ascending")
	ErrWindowRange     = errors.New("schedule: grid value refers to a window that does not exist")
)

func New(baseOffset int32, trans []Transition, grid []byte, windows int) (*Schedule, error) {
	if len(grid) != Cells {
		return nil, ErrGridSize
	}
	for i := 1; i < len(trans); i++ {
		if trans[i].At <= trans[i-1].At {
			return nil, ErrTransitionOrder
		}
	}
	s := &Schedule{BaseOffset: baseOffset, Transitions: append([]Transition(nil), trans...)}
	copy(s.Grid[:], grid)
	for _, v := range s.Grid {
		if int(v) > windows {
			return nil, ErrWindowRange
		}
	}
	return s, nil
}

func (s *Schedule) Offset(now int64) int32 {
	i := sort.Search(len(s.Transitions), func(i int) bool { return s.Transitions[i].At > now })
	if i == 0 {
		return s.BaseOffset
	}
	return s.Transitions[i-1].Offset
}

func (s *Schedule) CellIndex(now int64) int {
	t := now + int64(s.Offset(now))
	minute := floorDiv(t, 60) + 4*1440
	minute = ((minute % weekMinutes) + weekMinutes) % weekMinutes
	return int(minute / MinutesPerCell)
}

func (s *Schedule) Cell(now int64) uint16 { return uint16(s.Grid[s.CellIndex(now)]) }

func floorDiv(a, b int64) int64 {
	q := a / b
	if (a%b != 0) && ((a < 0) != (b < 0)) {
		q--
	}
	return q
}

func BuildTransitions(loc *time.Location, from, to int64) (base int32, out []Transition) {
	_, b := time.Unix(from, 0).In(loc).Zone()
	base = int32(b)
	prev := base
	const step = 3600
	for t := from; t < to; t += step {
		_, off := time.Unix(t+step, 0).In(loc).Zone()
		if int32(off) == prev {
			continue
		}
		lo, hi := t, t+step
		for hi-lo > 1 {
			mid := lo + (hi-lo)/2
			if _, o := time.Unix(mid, 0).In(loc).Zone(); int32(o) == prev {
				lo = mid
			} else {
				hi = mid
			}
		}
		out = append(out, Transition{At: hi, Offset: int32(off)})
		prev = int32(off)
	}
	return base, out
}
