//go:build ignore

package main

// Seams for the shadow copy of golang.zx2c4.com/wireguard/device: a
// deterministic random stream, a manual clock with synchronous timers, and
// recording fakes of conn.Bind and tun.Device. The C# twins are in
// tests/Gvx.Tests/WireguardDeviceGoldenTests.cs; keep them identical.

import (
	"encoding/binary"
	"net/netip"
	"os"
	"sort"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/tai64n"
	"golang.zx2c4.com/wireguard/tun"
)

// wgRand is an xorshift64* stream; each byte is the top byte of one step.
type wgRand struct{ s uint64 }

func (r *wgRand) next() uint64 {
	r.s ^= r.s >> 12
	r.s ^= r.s << 25
	r.s ^= r.s >> 27
	return r.s * 0x2545F4914F6CDD1D
}

var (
	seamMu    sync.Mutex
	seamRand  = &wgRand{s: 1}
	seamNowNs int64
	seamSeq   int
	seamTimers []*wgFakeTimer
)

const seamBaseUnix = 1700000000

func wgSeamReset(seed uint64) {
	seamMu.Lock()
	seamRand = &wgRand{s: seed}
	seamNowNs = 0
	seamTimers = nil
	seamMu.Unlock()
}

func wgSeamRandRead(b []byte) (int, error) {
	seamMu.Lock()
	defer seamMu.Unlock()
	for i := range b {
		b[i] = byte(seamRand.next() >> 56)
	}
	return len(b), nil
}

func wgSeamFastrandn(n uint32) uint32 {
	seamMu.Lock()
	defer seamMu.Unlock()
	return uint32(seamRand.next() % uint64(n))
}

func wgSeamNow() time.Time {
	seamMu.Lock()
	defer seamMu.Unlock()
	return time.Unix(seamBaseUnix, seamNowNs).UTC()
}

func wgSeamSince(t time.Time) time.Duration { return wgSeamNow().Sub(t) }

func wgSeamTai64n() tai64n.Timestamp {
	// tai64n.stamp, which tai64n.Now applies to time.Now.
	now := wgSeamNow()
	var ts tai64n.Timestamp
	binary.BigEndian.PutUint64(ts[:], 0x400000000000000a+uint64(now.Unix()))
	binary.BigEndian.PutUint32(ts[8:], uint32(now.Nanosecond())&^(0x1000000-1))
	return ts
}

// wgFakeTimer fires on wgSeamAdvance, in deadline order and then arm order.
type wgFakeTimer struct {
	f     func()
	armed bool
	when  int64
	seq   int
}

func wgSeamAfterFunc(d time.Duration, f func()) *wgFakeTimer {
	t := &wgFakeTimer{f: f}
	t.Reset(d)
	return t
}

func (t *wgFakeTimer) Reset(d time.Duration) bool {
	seamMu.Lock()
	defer seamMu.Unlock()
	was := t.armed
	t.armed = true
	t.when = seamNowNs + int64(d)
	seamSeq++
	t.seq = seamSeq
	if !was {
		seamTimers = append(seamTimers, t)
	}
	return was
}

func (t *wgFakeTimer) Stop() bool {
	seamMu.Lock()
	defer seamMu.Unlock()
	was := t.armed
	t.armed = false
	return was
}

// wgSeamAdvance moves the clock by d, firing due timers on this goroutine.
func wgSeamAdvance(d time.Duration) {
	seamMu.Lock()
	end := seamNowNs + int64(d)
	seamMu.Unlock()
	for {
		seamMu.Lock()
		live := seamTimers[:0]
		for _, t := range seamTimers {
			if t.armed {
				live = append(live, t)
			}
		}
		seamTimers = live
		sort.Slice(seamTimers, func(i, j int) bool {
			if seamTimers[i].when != seamTimers[j].when {
				return seamTimers[i].when < seamTimers[j].when
			}
			return seamTimers[i].seq < seamTimers[j].seq
		})
		if len(seamTimers) == 0 || seamTimers[0].when > end {
			seamNowNs = end
			seamMu.Unlock()
			return
		}
		t := seamTimers[0]
		t.armed = false
		if t.when > seamNowNs {
			seamNowNs = t.when
		}
		seamMu.Unlock()
		t.f()
	}
}

// fakeBind records sends; it has no receivers.
type fakeBind struct {
	mu    sync.Mutex
	sends [][]byte
	open  bool
}

func (b *fakeBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	b.open = true
	b.mu.Unlock()
	if port == 0 {
		port = 51820
	}
	return nil, port, nil
}

func (b *fakeBind) Close() error {
	b.mu.Lock()
	b.open = false
	b.mu.Unlock()
	return nil
}

func (b *fakeBind) SetMark(uint32) error { return nil }

func (b *fakeBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, x := range bufs {
		b.sends = append(b.sends, append([]byte(nil), x...))
	}
	return nil
}

func (b *fakeBind) take() [][]byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	s := b.sends
	b.sends = nil
	return s
}

func (b *fakeBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, err
	}
	return &conn.StdNetEndpoint{AddrPort: ap}, nil
}

func (b *fakeBind) BatchSize() int { return 1 }

// fakeTUN never yields packets; Close ends Read and Events.
type fakeTUN struct {
	events chan tun.Event
	closed chan struct{}
	once   sync.Once
}

func newFakeTUN() *fakeTUN {
	return &fakeTUN{events: make(chan tun.Event, 1), closed: make(chan struct{})}
}

func (t *fakeTUN) File() *os.File { return nil }

func (t *fakeTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	<-t.closed
	return 0, os.ErrClosed
}

func (t *fakeTUN) Write(bufs [][]byte, offset int) (int, error) { return len(bufs), nil }
func (t *fakeTUN) MTU() (int, error)                              { return 1420, nil }
func (t *fakeTUN) Name() (string, error)                          { return "fake0", nil }
func (t *fakeTUN) Events() <-chan tun.Event                       { return t.events }
func (t *fakeTUN) BatchSize() int                                 { return 1 }

func (t *fakeTUN) Close() error {
	t.once.Do(func() {
		close(t.closed)
		close(t.events)
	})
	return nil
}
