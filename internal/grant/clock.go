package grant

import "time"

// Everything this package measures is a length of time: how long a holder lives, how
// many connections opened in the last 30 s, how long a left dial holds its place,
// when a holder may be offered again. None of it may move when a clock is set.
//
// So the clock handed in must be one of elapsed time (time.Now in production), never
// hub time: time.Now().Add(offset) moves its monotonic reading with the offset, and a
// panel clock set back would then hold every rate and pass for the length of the step
// (NODE-STATE-1). The times that cross to the hub or to the peer are converted at
// that edge (Table.Left, Table.After).

// steady reads now once and from then on moves only as far as elapsed time does. The
// tables keep Unix seconds, and Unix() reads the wall clock alone, so without this a
// node clock that is set back would do the same as a hub offset.
func steady(now func() time.Time) func() time.Time {
	if now == nil {
		now = time.Now
	}
	start := now()
	// Sub uses the monotonic readings when both sides have one, so the sum is the wall
	// time of the start plus what has passed since.
	return func() time.Time { return start.Add(now().Sub(start)) }
}
