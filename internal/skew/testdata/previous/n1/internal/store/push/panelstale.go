package push

import (
	"time"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
)

const PanelStaleAfter = 30 * time.Second

type StaleClocks struct {
	StreamDownFor time.Duration

	SinceServerTime time.Duration

	HubNow int64
}

func (s Status) PanelStale(c StaleClocks) bool {
	if c.StreamDownFor >= PanelStaleAfter || c.SinceServerTime >= PanelStaleAfter {
		return true
	}
	if !s.AcceptedSinceStart {
		return true
	}
	if s.ExpiresAt != 0 && s.ExpiresAt <= c.HubNow {
		return true
	}
	return s.LatestRefusal != hubv1.PushRefusal_PUSH_REFUSAL_UNSPECIFIED && s.LatestRefusal != hubv1.PushRefusal_PUSH_REFUSAL_LOWER_VERSION
}
