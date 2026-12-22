package decoyinference

import (
	"container/list"
	"net"
	"net/netip"
	"sync"
	"time"
)

// maxTrackedSources bounds per-source state. The oldest source is dropped first.
const maxTrackedSources = 4096

// lru is a bounded map that drops the least recently used key.
type lru[V any] struct {
	mu    sync.Mutex
	max   int
	order *list.List
	items map[string]*list.Element
}

type lruItem[V any] struct {
	key   string
	value V
}

func newLRU[V any](limit int) *lru[V] {
	return &lru[V]{max: limit, order: list.New(), items: make(map[string]*list.Element)}
}

// update calls fn with the stored value of key (the zero value when missing) and stores what it returns.
func (l *lru[V]) update(key string, fn func(v V, found bool) V) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if el, ok := l.items[key]; ok {
		item := el.Value.(*lruItem[V])
		item.value = fn(item.value, true)
		l.order.MoveToFront(el)
		return
	}
	var zero V
	l.items[key] = l.order.PushFront(&lruItem[V]{key: key, value: fn(zero, false)})
	if l.order.Len() > l.max {
		last := l.order.Back()
		l.order.Remove(last)
		delete(l.items, last.Value.(*lruItem[V]).key)
	}
}

// Requests per source: an interactive agent sends one request every few seconds and a parallel one a few
// per second. 120 at once and 5 per second stay above both, and stop a flood before it reaches the store.
const (
	rateBurst     = 120
	ratePerSecond = 5
)

type tokenBucket struct {
	tokens float64
	last   time.Time
}

// allow takes one request from the source's bucket and returns the requests left.
func allowRequest(l *lru[tokenBucket], source string, now time.Time) (bool, int) {
	ok, left := false, 0
	l.update(source, func(b tokenBucket, found bool) tokenBucket {
		if !found {
			b = tokenBucket{tokens: rateBurst, last: now}
		}
		if d := now.Sub(b.last).Seconds(); d > 0 {
			b.tokens = min(rateBurst, b.tokens+d*ratePerSecond)
		}
		b.last = now
		if b.tokens >= 1 {
			b.tokens--
			ok = true
		}
		left = int(b.tokens)
		return b
	})
	return ok, left
}

// sourceKey groups addresses for limits: an IPv4 address, or the /64 of an IPv6 address.
func sourceKey(ip string) string {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return "unknown"
	}
	addr = addr.Unmap().WithZone("")
	if addr.Is4() {
		return addr.String()
	}
	p, err := addr.Prefix(64)
	if err != nil {
		return addr.String()
	}
	return p.String()
}

// connLimiter is a listener that closes connections over the total limit, or over one source's share of it,
// as soon as they are accepted.
type connLimiter struct {
	net.Listener
	total    int
	share    int
	exempt   func(netip.Addr) bool // reverse proxies carry many clients
	mu       sync.Mutex
	open     int
	bySource map[string]int
}

// newConnLimiter gives one source a quarter of the connections, and at least four: SDKs open a small pool.
func newConnLimiter(ln net.Listener, total int, exempt func(netip.Addr) bool) *connLimiter {
	return &connLimiter{Listener: ln, total: total, share: min(total, max(4, total/4)), exempt: exempt, bySource: make(map[string]int)}
}

// Accept returns the next connection within the limits.
func (l *connLimiter) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		source := ""
		if host, _, splitErr := net.SplitHostPort(c.RemoteAddr().String()); splitErr == nil {
			source = sourceKey(host)
			if addr, parseErr := netip.ParseAddr(host); parseErr == nil && l.exempt(addr.Unmap()) {
				source = ""
			}
		}
		l.mu.Lock()
		if l.open >= l.total || (source != "" && l.bySource[source] >= l.share) {
			l.mu.Unlock()
			_ = c.Close()
			continue
		}
		l.open++
		if source != "" {
			l.bySource[source]++
		}
		l.mu.Unlock()
		return &limitedConn{Conn: c, release: func() { l.release(source) }}, nil
	}
}

func (l *connLimiter) release(source string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.open--
	if source != "" {
		if l.bySource[source]--; l.bySource[source] <= 0 {
			delete(l.bySource, source)
		}
	}
}

type limitedConn struct {
	net.Conn
	once    sync.Once
	release func()
}

// Close closes the connection and frees its place.
func (c *limitedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}
