package agent_test

// The sweep says that CertBundles were dropped (p4-nodes 7.3, lane PROXYPLACES).

import (
	"context"
	"testing"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/alert"
)

// stalledBundles is a part that takes block intermediates and does not come back
// until release is closed, as one whose disk stands still.
type stalledBundles struct{ release chan struct{} }

func (s *stalledBundles) Run(ctx context.Context)        { <-ctx.Done() }
func (s *stalledBundles) Config(*hubv1.NodeConfig)       {}
func (s *stalledBundles) Heartbeat(*hubv1.Heartbeat)     {}
func (s *stalledBundles) Bundle(*hubv1.CertBundle) error { <-s.release; return nil }

// Mutation: the sweep does not look at the drops.
func TestTheSweepSaysThatCertBundlesWereDropped(t *testing.T) {
	part := &stalledBundles{release: make(chan struct{})}
	l := newLab(t)
	l.cfg.Parts = append([]agent.Part{part}, l.cfg.Parts...)
	l.start()
	// Registered after start, so it runs before the lab waits for the agent to end.
	t.Cleanup(func() { close(part.release) })
	s := l.session()
	_ = s.Send(serverTime())
	// One is with its worker and 16 wait, so some of these are dropped.
	for range 32 {
		_ = s.Send(&hubv1.HubMessage{Body: &hubv1.HubMessage_CertBundle{CertBundle: &hubv1.CertBundle{
			Use: hubv1.CertUse_CERT_USE_BLOCK_INTERMEDIATE}}})
	}
	eventually(t, "the line about the dropped bundles", func() bool { return l.alerts.Count(alert.CertBundlesDropped) > 0 })
}
