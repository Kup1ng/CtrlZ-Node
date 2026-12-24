package policy_test

import (
	"context"
	"net/netip"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Shared/blob"
	"github.com/Kup1ng/CtrlZ-Shared/names"
	"github.com/Kup1ng/CtrlZ-Shared/policy"
	"github.com/Kup1ng/CtrlZ-Shared/rules"
)

// identifiedQuery is the node's hot path in miniature: one identified query
// whose profile has a few rules, matched by no level, so Pre ends at the
// default and Post walks the answer (a cache hit, the answer is fixed).
func identifiedQuery(tb testing.TB) (*policy.Input, *policy.Stack, *policy.Env, *policy.TrueAnswer) {
	tb.Helper()
	spec := &blob.Spec{}
	for i, tok := range []string{"ads.example.com", "*.tracker.example.net", "x-*.a.com", "b.a.com"} {
		p, err := rules.Parse(tok)
		if err != nil {
			tb.Fatal(err)
		}
		spec.Rules = append(spec.Rules, blob.RuleSpec{ID: [16]byte{byte(i + 1)}, Pattern: p, Action: blob.ActBlock})
	}
	raw, err := blob.Build(spec)
	if err != nil {
		tb.Fatal(err)
	}
	prof, err := blob.Open(raw)
	if err != nil {
		tb.Fatal(err)
	}
	n := names.MustString("www.shop.example.org")
	in := &policy.Input{
		Name: n, QType: policy.TypeA, Now: 1_794_000_000, Src: netip.MustParseAddr("5.160.0.1"),
		SrcCountry: [2]byte{'I', 'R'}, Protocol: policy.ProtoDoH, EndpointID: [16]byte{1},
	}
	cname := names.MustString("edge.cdn.example.org")
	ans := &policy.TrueAnswer{
		Chain: []names.Name{n, cname},
		Answer: []policy.RR{
			{Name: n, Type: policy.TypeCNAME, Class: policy.ClassIN, TTL: 60, Data: cname.Wire()},
			{Name: cname, Type: policy.TypeA, Class: policy.ClassIN, TTL: 60, Data: []byte{93, 184, 216, 34}},
		},
	}
	env := &policy.Env{Geo: fuzzGeo{}, Locs: fuzzLocs{mask: 0xff}}
	return in, policy.NewStack(prof, nil, nil), env, ans
}

func onePrePost(ctx context.Context, in *policy.Input, st *policy.Stack, env *policy.Env, ans *policy.TrueAnswer) policy.Final {
	pre := policy.Pre(in, st, env)
	return policy.Post(ctx, in, st, env, &pre, ans, fuzzResolver{})
}

func BenchmarkIdentifiedPrePost(b *testing.B) {
	in, st, env, ans := identifiedQuery(b)
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = onePrePost(ctx, in, st, env, ans)
	}
}

// The ceiling sits two above what the evaluator costs now (5 allocs per Pre
// plus Post). Before the name context was made small it was 8, so a return to
// one heap context per name fails it. Only the allocation count is checked:
// testing.AllocsPerRun is exact, while a byte total read from runtime.MemStats
// is process-wide and flakes when an earlier test leaves a goroutine running.
const maxAllocsPerQuery = 7

func TestIdentifiedQueryAllocationsStaySmall(t *testing.T) {
	in, st, env, ans := identifiedQuery(t)
	ctx := context.Background()
	if f := onePrePost(ctx, in, st, env, ans); f.Action != blob.ActBypass {
		t.Fatalf("the query must reach the default and walk the chain, got action %d", f.Action)
	}
	if got := testing.AllocsPerRun(200, func() { _ = onePrePost(ctx, in, st, env, ans) }); got > maxAllocsPerQuery {
		t.Errorf("%v allocations per identified query, ceiling %d", got, maxAllocsPerQuery)
	}
}

// A name with more labels than the inline cache holds must still match, at the
// depth the rule sits and with every suffix hashed once.
func TestDeepNameMatchesPastTheInlineSuffixCache(t *testing.T) {
	deep := strings.Repeat("l.", 18) + "example.org" // 20 labels
	p, err := rules.Parse(strings.Repeat("l.", 14) + "example.org")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := blob.Build(&blob.Spec{Rules: []blob.RuleSpec{{ID: [16]byte{1}, Pattern: p, Action: blob.ActBlock}}})
	if err != nil {
		t.Fatal(err)
	}
	prof, err := blob.Open(raw)
	if err != nil {
		t.Fatal(err)
	}
	st := policy.NewStack(prof, nil, nil)
	env := &policy.Env{Geo: fuzzGeo{}, Locs: fuzzLocs{mask: 0xff}}
	for name, want := range map[string]blob.Action{
		deep:              blob.ActBlock,  // the rule is a suffix of it, 16 labels deep
		"x.l.example.org": blob.ActBypass, // shorter than the rule: no match
	} {
		in := &policy.Input{Name: names.MustString(name), QType: policy.TypeA, Now: 1_794_000_000, Protocol: policy.ProtoDoH}
		pre := policy.Pre(in, st, env)
		if pre.Final.Action != want {
			t.Errorf("%s: Pre action %d, want %d", name, pre.Final.Action, want)
		}
	}
}
