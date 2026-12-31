package grant

import (
	"sync"
	"sync/atomic"
)

// What the pair peer holds is memory of its dns process (4.1): it is empty after a restart, and it
// is another node's after that node has taken the peer's place. Neither says so to a holder, and
// an acceptance learnt before would keep an answer naming a copy that is gone (4.5, T404-HARD-1).
//
// So the table numbers the peer's memory with an epoch, each holder carries the epoch of what it
// learnt from the peer, and a holder of an older one is a new holder at its next deciding query.
// Nothing walks the table: a restart of the peer costs the queries that come anyway, and no more.
type peerMemory struct {
	mu sync.Mutex
	// paired says a served image has named the pair peer, which is node (zero for none).
	paired bool
	node   [16]byte
	// run is the run of node's dns that a stream has told, zero for none.
	run [16]byte
	// told, tnode and trun are the last run any stream told. It is kept while the served image
	// names another node, since the agent may apply a new table before dns serves its image.
	told        bool
	tnode, trun [16]byte

	epoch atomic.Uint64
}

// Pair says which node the served image pairs this one with, zero for none. Another node than
// before is another memory. The first image moves nothing: there is nothing learnt before it.
func (t *Table) Pair(node [16]byte) {
	m := &t.peer
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.paired && m.node == node {
		return
	}
	if m.paired {
		m.epoch.Add(1)
	}
	m.paired, m.node, m.run = true, node, [16]byte{}
	if m.told && m.tnode == node {
		m.run = m.trun
	}
}

// PeerRun takes the run of node's dns as the stream to it told it (agent.sock peer_run). A run
// other than the known one is another memory. The first run after none is not: it is the first
// word of the memory that was there all along, so a restart of this node's agent moves nothing.
func (t *Table) PeerRun(node, run [16]byte) {
	m := &t.peer
	m.mu.Lock()
	defer m.mu.Unlock()
	m.told, m.tnode, m.trun = true, node, run
	if !m.paired || node != m.node {
		return
	}
	if m.run != ([16]byte{}) && m.run != run {
		m.epoch.Add(1)
	}
	m.run = run
}

// PeerAnswers says whether what a forward was answered can be believed: the last stream that told
// its run goes to the node the served image pairs this one with, or none has told one. An answer
// of the node that was the peer before says nothing of the one that is now.
func (t *Table) PeerAnswers() bool {
	m := &t.peer
	m.mu.Lock()
	defer m.mu.Unlock()
	return !m.told || !m.paired || m.tnode == m.node
}

func (t *Table) peerEpoch() uint64 { return t.peer.epoch.Load() }

// relearn forgets what a holder learnt of a memory that is gone, before it learns of the present
// one: it is then offered at once and answered as a new holder.
func (h *Holder) relearn(epoch uint64) {
	if h.epoch == epoch {
		return
	}
	h.Alone, h.OfferAt, h.SentAt, h.AskAt, h.Unsure = false, 0, 0, 0, false
	h.epoch = epoch
}
