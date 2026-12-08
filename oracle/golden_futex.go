package main

import (
	"bufio"

	"fmt"
	"math/rand/v2"
	"path/filepath"
	"sort"
	"strings"

	gctx "z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/kernel/futex"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
)

func init() { registerGolden("futex", goldenFutex) }

// fxMappable stands in for a shared Mappable. Only its identity matters.
type fxMappable struct {
	memmap.Mappable
	id int
}

// fxIdentity counts references taken by futex keys.
type fxIdentity struct{ refs int }

func (i *fxIdentity) IncRef()                                      { i.refs++ }
func (i *fxIdentity) DecRef(gctx.Context)                          { i.refs-- }
func (*fxIdentity) MappedName(gctx.Context) string                 { return "" }
func (*fxIdentity) DeviceID() uint64                               { return 0 }
func (*fxIdentity) InodeID() uint64                                { return 0 }
func (*fxIdentity) Msync(gctx.Context, memmap.MappableRange) error { return nil }

// fxTarget is a futex.Target over a sparse word memory. Addresses at or
// above fxFault fault. Shared keys: [0x10000, 0x30000) map to two
// Mappables with 64 KiB each; other addresses are shared-private.
type fxTarget struct {
	gctx.Context
	mem  map[hostarch.Addr]uint32
	maps [2]*fxMappable
	ids  [2]*fxIdentity
}

const fxFault = 0xf0000000

func (t *fxTarget) SwapUint32(addr hostarch.Addr, v uint32) (uint32, error) {
	if addr >= fxFault {
		return 0, linuxerr.EFAULT
	}
	old := t.mem[addr]
	t.mem[addr] = v
	return old, nil
}

func (t *fxTarget) CompareAndSwapUint32(addr hostarch.Addr, old, v uint32) (uint32, error) {
	if addr >= fxFault {
		return 0, linuxerr.EFAULT
	}
	prev := t.mem[addr]
	if prev == old {
		t.mem[addr] = v
	}
	return prev, nil
}

func (t *fxTarget) LoadUint32(addr hostarch.Addr) (uint32, error) {
	if addr >= fxFault {
		return 0, linuxerr.EFAULT
	}
	return t.mem[addr], nil
}

func (t *fxTarget) GetSharedKey(addr hostarch.Addr) (futex.Key, error) {
	if addr >= fxFault {
		return futex.Key{}, linuxerr.EFAULT
	}
	if addr >= 0x10000 && addr < 0x30000 {
		i := int(addr-0x10000) >> 16
		t.ids[i].IncRef()
		return futex.Key{Kind: futex.KindSharedMappable, Mappable: t.maps[i], MappingIdentity: t.ids[i], Offset: uint64(addr & 0xffff)}, nil
	}
	return futex.Key{Kind: futex.KindSharedPrivate, Offset: uint64(addr)}, nil
}

func fxErr(err error) string {
	if err == nil {
		return "ok"
	}
	return err.Error()
}

// goldenFutex writes scripts.txt: blocks starting with "new", then one
// operation per line, "<op> <args> => <result>". The results append the
// woken flags of live waiters ("w" woken, "-" queued) and the identities'
// reference counts.
func goldenFutex(dir string) error {
	r := rand.New(rand.NewPCG(301, 302))
	addrs := []hostarch.Addr{0x1000, 0x1004, 0x2000, 0x1000 + 4096*1024, 0x1002, 0x10000, 0x10004, 0x20000, 0x20008, 0x30000, fxFault}
	hot := addrs[:4]
	return createText(filepath.Join(dir, "scripts.txt"), func(wr *bufio.Writer) {
		for script := 0; script < 60; script++ {
			t := &fxTarget{Context: gctx.Background(), mem: map[hostarch.Addr]uint32{}}
			for i := range t.maps {
				t.maps[i] = &fxMappable{id: i}
				t.ids[i] = &fxIdentity{}
			}
			m := futex.NewManager()
			if r.IntN(2) == 0 {
				m = m.Fork()
			}
			waiters := map[int]*futex.Waiter{}
			next := 0
			addr := func() hostarch.Addr {
				if r.IntN(2) == 0 {
					return hot[r.IntN(len(hot))]
				}
				return addrs[r.IntN(len(addrs))]
			}
			priv := func() bool { return r.IntN(3) != 0 }
			small := func() uint32 { return uint32(r.IntN(4)) }
			fmt.Fprintln(wr, "new")
			for step := 0; step < 120; step++ {
				var line, res string
				switch op := r.IntN(12); op {
				case 0, 1, 2:
					w := futex.NewWaiter()
					a, p, v := addr(), priv(), small()
					if r.IntN(4) != 0 {
						v = t.mem[a]
					}
					bm := ^uint32(0)
					if r.IntN(3) == 0 {
						bm = uint32(r.IntN(4))
					}
					line = fmt.Sprintf("wait %d %d %t %d %d", next, a, p, v, bm)
					err := m.WaitPrepare(w, t, a, p, v, bm)
					if err == nil {
						waiters[next] = w
					}
					next++
					res = fxErr(err)
				case 3, 4:
					a, p := addr(), priv()
					bm := ^uint32(0)
					if r.IntN(3) == 0 {
						bm = uint32(r.IntN(4))
					}
					n := r.IntN(4)
					line = fmt.Sprintf("wake %d %t %d %d", a, p, bm, n)
					c, err := m.Wake(t, a, p, bm, n)
					res = fmt.Sprintf("%d %s", c, fxErr(err))
				case 5:
					a, b, p := addr(), addr(), priv()
					nw, nr := r.IntN(3), r.IntN(4)
					if r.IntN(2) == 0 {
						v := small()
						line = fmt.Sprintf("requeuecmp %d %d %t %d %d %d", a, b, p, v, nw, nr)
						c, err := m.RequeueCmp(t, a, b, p, v, nw, nr)
						res = fmt.Sprintf("%d %s", c, fxErr(err))
					} else {
						line = fmt.Sprintf("requeue %d %d %t %d %d", a, b, p, nw, nr)
						c, err := m.Requeue(t, a, b, p, nw, nr)
						res = fmt.Sprintf("%d %s", c, fxErr(err))
					}
				case 6:
					a, b, p := addr(), addr(), priv()
					n1, n2 := r.IntN(3), r.IntN(3)
					opv := r.Uint32()
					if r.IntN(2) == 0 {
						// Mostly valid ops and comparisons with small arguments.
						opv = uint32(r.IntN(10))<<28 | uint32(r.IntN(7))<<24 | uint32(r.IntN(8))<<12 | uint32(r.IntN(4))
					}
					line = fmt.Sprintf("wakeop %d %d %t %d %d %d", a, b, p, n1, n2, opv)
					c, err := m.WakeOp(t, a, b, p, n1, n2, opv)
					res = fmt.Sprintf("%d %s %d", c, fxErr(err), t.mem[b])
				case 7:
					w := futex.NewWaiter()
					a, p := addr(), priv()
					tid := uint32(1 + r.IntN(3))
					try := r.IntN(3) == 0
					line = fmt.Sprintf("lockpi %d %d %d %t %t", next, a, tid, p, try)
					ok, err := m.LockPI(w, t, a, tid, p, try)
					if err == nil && !ok && !try {
						waiters[next] = w
					}
					next++
					res = fmt.Sprintf("%t %s %#x", ok, fxErr(err), t.mem[a])
				case 8:
					a, p := addr(), priv()
					tid := uint32(1 + r.IntN(3))
					line = fmt.Sprintf("unlockpi %d %d %t", a, tid, p)
					err := m.UnlockPI(t, a, tid, p)
					res = fmt.Sprintf("%s %#x", fxErr(err), t.mem[a])
				case 9:
					a := addr()
					v := small()
					if r.IntN(4) == 0 {
						v = uint32(1+r.IntN(3)) | uint32(r.IntN(4))<<30
					}
					line = fmt.Sprintf("store %d %d", a, v)
					if a < fxFault {
						t.mem[a] = v
					}
					res = "ok"
				default:
					if len(waiters) == 0 {
						line = "complete -1"
						res = "ok"
						break
					}
					keys := make([]int, 0, len(waiters))
					for k := range waiters {
						keys = append(keys, k)
					}
					sort.Ints(keys)
					k := keys[r.IntN(len(keys))]
					w := waiters[k]
					woken := len(w.C) != 0
					m.WaitComplete(w, t)
					delete(waiters, k)
					line = fmt.Sprintf("complete %d", k)
					res = fmt.Sprintf("%t", woken)
				}
				keys := make([]int, 0, len(waiters))
				for k := range waiters {
					keys = append(keys, k)
				}
				sort.Ints(keys)
				var st []string
				for _, k := range keys {
					f := "-"
					if len(waiters[k].C) != 0 {
						f = "w"
					}
					st = append(st, fmt.Sprintf("%d%s", k, f))
				}
				fmt.Fprintf(wr, "%s => %s | [%s] %d %d\n", line, res, strings.Join(st, " "), t.ids[0].refs, t.ids[1].refs)
			}
		}
	})
}
