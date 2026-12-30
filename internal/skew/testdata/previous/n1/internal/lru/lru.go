package lru

import "container/list"

type item[K comparable, V any] struct {
	k    K
	v    V
	cost int64
}

type Cache[K comparable, V any] struct {
	budget int64
	used   int64
	ll     *list.List
	m      map[K]*list.Element
}

func New[K comparable, V any](budget int64) *Cache[K, V] {
	return &Cache[K, V]{budget: budget, ll: list.New(), m: map[K]*list.Element{}}
}

func (c *Cache[K, V]) Get(k K) (v V, ok bool) {
	e, ok := c.m[k]
	if !ok {
		return v, false
	}
	c.ll.MoveToFront(e)
	return e.Value.(*item[K, V]).v, true
}

func (c *Cache[K, V]) Peek(k K) (v V, ok bool) {
	e, ok := c.m[k]
	if !ok {
		return v, false
	}
	return e.Value.(*item[K, V]).v, true
}

func (c *Cache[K, V]) Add(k K, v V, cost int64) (evicted int) {
	if cost > c.budget {
		c.Remove(k)
		return 0
	}
	if e, ok := c.m[k]; ok {
		it := e.Value.(*item[K, V])
		c.used += cost - it.cost
		it.v, it.cost = v, cost
		c.ll.MoveToFront(e)
	} else {
		c.m[k] = c.ll.PushFront(&item[K, V]{k: k, v: v, cost: cost})
		c.used += cost
	}
	for c.used > c.budget {
		back := c.ll.Back()
		if back == nil {
			break
		}
		c.removeElement(back)
		evicted++
	}
	return evicted
}

func (c *Cache[K, V]) Remove(k K) {
	if e, ok := c.m[k]; ok {
		c.removeElement(e)
	}
}

func (c *Cache[K, V]) removeElement(e *list.Element) {
	it := e.Value.(*item[K, V])
	c.ll.Remove(e)
	delete(c.m, it.k)
	c.used -= it.cost
}

func (c *Cache[K, V]) Len() int { return len(c.m) }

func (c *Cache[K, V]) Used() int64 { return c.used }

func (c *Cache[K, V]) Clear() {
	c.ll.Init()
	c.m = map[K]*list.Element{}
	c.used = 0
}
