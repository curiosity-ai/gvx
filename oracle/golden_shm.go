package main

// Golden data for pkg/sentry/kernel/shm. A random scenario driver calls the
// real registry over a memfd-backed pgalloc.MemoryFile and prints every
// input it draws, then the result. tests/Gvx.Tests/ShmGoldenTests.cs
// replays it. Attach models what the memory manager does with the mmap
// options: it takes a reference on the identity and adds a mapping;
// detach removes the mapping and drops the reference.

import (
	"bufio"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/memutil"
	"z.gfire.dev/gvx/pkg/sentry/kernel/ipc"
	"z.gfire.dev/gvx/pkg/sentry/kernel/shm"
	"z.gfire.dev/gvx/pkg/sentry/ktime"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/pgalloc"
	"z.gfire.dev/gvx/pkg/sentry/usage"
)

func init() { registerGolden("shm", goldenShm) }

type shmHandle struct {
	s        *shm.Shm
	attached bool
	ar       hostarch.AddrRange
	writable bool
}

// shmIdle waits for the memory file's releaser, so freed pages are
// reusable at a fixed point and allocation offsets do not depend on timing.
func shmIdle(mf *pgalloc.MemoryFile) {
	if err := mf.WaitReleaserIdle(context.Background()); err != nil {
		panic(err)
	}
}

func shmInfo(w *bufio.Writer, reg *shm.Registry) {
	fmt.Fprintf(w, "shminfo\n")
	si := reg.ShmInfo()
	ii := reg.IPCInfo()
	fmt.Fprintf(w, "= used=%d tot=%d rss=%d swp=%d / %d %d %d %d %d\n", si.UsedIDs, si.ShmTot, si.ShmRss, si.ShmSwp, ii.ShmMax, ii.ShmMin, ii.ShmMni, ii.ShmSeg, ii.ShmAll)
}

func goldenShm(dir string) error {
	if hostarch.PageSize != 4096 {
		return fmt.Errorf("shm golden needs 4 KiB pages")
	}
	r := rand.New(rand.NewPCG(91, 92))
	return createText(filepath.Join(dir, "trace.txt"), func(w *bufio.Writer) {
		for sc := 0; sc < 30; sc++ {
			shmScenario(w, r, sc)
		}
		shmFillScenario(w)
	})
}

func shmScenario(w *bufio.Writer, r *rand.Rand, sc int) {
	fd, err := memutil.CreateMemFD("shm-golden", 0)
	if err != nil {
		panic(err)
	}
	mf, err := pgalloc.NewMemoryFile(os.NewFile(uintptr(fd), "shm-golden"), pgalloc.MemoryFileOpts{
		DelayedEviction:      pgalloc.DelayedEvictionManual,
		DisableIMAWorkAround: true,
		Accounting:           usage.NewMemoryLocked(),
	})
	if err != nil {
		panic(err)
	}
	defer mf.Destroy()
	creds := ipcMakeCreds()
	clock := &ktime.SyntheticClock{}
	clock.Store(ktime.FromNanoseconds(1_700_000_000_000_000_000 + r.Int64N(1<<40)))
	devID := uint32(r.IntN(100))
	ctx := &ipcCtx{Context: context.Background(), creds: creds[0], clock: clock,
		extra: map[any]any{pgalloc.CtxMemoryFile: mf, shm.CtxDeviceID: devID}}
	fmt.Fprintf(w, "scenario %d %d %d\n", sc, clock.Now().Nanoseconds(), devID)
	reg := shm.NewRegistry(creds[0].UserNamespace)
	var hs []*shmHandle
	keys := []ipc.Key{linux.IPC_PRIVATE, 1, 2, 3, -7}
	modes := []linux.FileMode{0o600, 0o666, 0o640, 0o644, 0o604, 0o400, 0o000}
	pickH := func() (int, *shmHandle) {
		var live []int
		for i, h := range hs {
			if h != nil {
				live = append(live, i)
			}
		}
		if len(live) == 0 {
			return -1, nil
		}
		i := live[r.IntN(len(live))]
		return i, hs[i]
	}
	b := func(x bool) int {
		if x {
			return 1
		}
		return 0
	}
	for op := 0; op < 120; op++ {
		switch k := r.IntN(100); {
		case k < 4:
			i := r.IntN(len(creds))
			ctx.creds = creds[i]
			fmt.Fprintf(w, "as %s\n", ipcCredNames[i])
		case k < 8:
			d := r.Int64N(5_000_000_000)
			clock.Add(time.Duration(d))
			fmt.Fprintf(w, "tick %d\n", d)
		case k < 11:
			tg := int32(r.IntN(3))
			ctx.tgid, ctx.hasTgid = tg, tg != 0
			fmt.Fprintf(w, "tgid %d\n", tg)
		case k < 28:
			key := keys[r.IntN(len(keys))]
			size := []uint64{0, 1, 100, 4096, 4097, 3 * 4096, 65536, 1 << 20, 1 << 24, linux.SHMMAX + 1, 1<<64 - 1}[r.IntN(11)]
			mode := modes[r.IntN(len(modes))]
			// As in shmget(2): a removed private segment leaves a stale
			// IPC_PRIVATE entry in the key map, which Find must never see.
			priv, create, excl := key == linux.IPC_PRIVATE, r.IntN(3) != 0, r.IntN(3) == 0
			pid := int32(r.IntN(100))
			fmt.Fprintf(w, "shmget %d %d %o %d %d %d %d\n", key, size, mode, b(priv), b(create), b(excl), pid)
			s, err := reg.FindOrCreate(ctx, pid, key, size, mode, priv, create, excl)
			if err != nil {
				fmt.Fprintf(w, "= %s\n", ipcErr(err))
			} else {
				hs = append(hs, &shmHandle{s: s})
				fmt.Fprintf(w, "= h%d id=%d eff=%d refs=%d\n", len(hs)-1, s.ID(), s.EffectiveSize(), s.ReadRefs())
			}
		case k < 33:
			id := ipc.ID(r.IntN(6) - 1)
			fmt.Fprintf(w, "shmfind %d\n", id)
			if s := reg.FindByID(id); s != nil {
				hs = append(hs, &shmHandle{s: s})
				fmt.Fprintf(w, "= h%d refs=%d\n", len(hs)-1, s.ReadRefs())
			} else {
				fmt.Fprintf(w, "= nil\n")
			}
		case k < 43:
			i, h := pickH()
			if h == nil {
				break
			}
			fmt.Fprintf(w, "shmstat h%d\n", i)
			ds, err := h.s.IPCStat(ctx)
			if err != nil {
				fmt.Fprintf(w, "= %s\n", ipcErr(err))
			} else {
				fmt.Fprintf(w, "= %s segsz=%d atime=%d dtime=%d ctime=%d cpid=%d lpid=%d nattach=%d\n",
					ipcPerm(ds.ShmPerm), ds.ShmSegsz, ds.ShmAtime, ds.ShmDtime, ds.ShmCtime, ds.ShmCpid, ds.ShmLpid, ds.ShmNattach)
			}
		case k < 47:
			i, h := pickH()
			if h == nil {
				break
			}
			uid, gid := []uint32{0, 1000, 2000, 5}[r.IntN(4)], []uint32{0, 1000, 3000}[r.IntN(3)]
			mode := uint16(r.IntN(0o10000))
			fmt.Fprintf(w, "shmset h%d %d %d %o\n", i, uid, gid, mode)
			fmt.Fprintf(w, "= %s\n", ipcErr(h.s.Set(ctx, &linux.ShmidDS{ShmPerm: linux.IPCPerm{UID: uid, GID: gid, Mode: mode}})))
		case k < 53:
			i, h := pickH()
			if h == nil {
				break
			}
			fmt.Fprintf(w, "shmrmid h%d\n", i)
			err := h.s.MarkDestroyed(ctx)
			shmIdle(mf)
			fmt.Fprintf(w, "= %s refs=%d\n", ipcErr(err), h.s.ReadRefs())
		case k < 65:
			i, h := pickH()
			if h == nil || h.attached {
				break
			}
			addr := hostarch.Addr(r.IntN(16)) * 0x10000
			ro, ex, remap := r.IntN(3) == 0, r.IntN(4) == 0, r.IntN(2) == 0
			fmt.Fprintf(w, "shmat h%d %#x %d %d %d\n", i, addr, b(ro), b(ex), b(remap))
			opts, err := h.s.ConfigureAttach(ctx, addr, shm.AttachOpts{Execute: ex, Readonly: ro, Remap: remap})
			if err != nil {
				fmt.Fprintf(w, "= %s\n", ipcErr(err))
				break
			}
			opts.MappingIdentity.IncRef()
			h.ar = hostarch.AddrRange{Start: addr, End: addr + hostarch.Addr(h.s.EffectiveSize())}
			h.writable = opts.Perms.Write
			err = opts.Mappable.AddMapping(ctx, nil, h.ar, 0, h.writable)
			h.attached = true
			fmt.Fprintf(w, "= len=%d off=%d addr=%#x fixed=%v perms=%s max=%s same=%v %s refs=%d\n",
				opts.Length, opts.Offset, opts.Addr, opts.Fixed, opts.Perms, opts.MaxPerms,
				opts.Mappable == memmap.Mappable(h.s), ipcErr(err), h.s.ReadRefs())
		case k < 72:
			i, h := pickH()
			if h == nil || !h.attached {
				break
			}
			fmt.Fprintf(w, "shmdt h%d\n", i)
			h.s.RemoveMapping(ctx, nil, h.ar, 0, h.writable)
			h.s.DecRef(ctx)
			shmIdle(mf)
			h.attached = false
			fmt.Fprintf(w, "= refs=%d\n", h.s.ReadRefs())
		case k < 80:
			i, h := pickH()
			if h == nil || h.attached {
				break
			}
			fmt.Fprintf(w, "shmput h%d\n", i)
			h.s.DecRef(ctx)
			shmIdle(mf)
			hs[i] = nil
			fmt.Fprintf(w, "= ok\n")
		case k < 88:
			i, h := pickH()
			if h == nil {
				break
			}
			eff := h.s.EffectiveSize()
			rs := uint64(r.IntN(int(eff/4096)+2)) * 4096
			re := rs + uint64(1+r.IntN(3))*4096
			ost := uint64(r.IntN(2)) * 4096
			oe := re + uint64(r.IntN(3))*4096
			fmt.Fprintf(w, "translate h%d %d %d %d %d\n", i, rs, re, ost, oe)
			ts, err := h.s.Translate(ctx, memmap.MappableRange{Start: rs, End: re}, memmap.MappableRange{Start: ost, End: oe}, hostarch.Read)
			bus := "ok"
			if err != nil {
				if be, ok := err.(*memmap.BusError); ok {
					bus = "bus=" + ipcErr(be.Err)
				} else {
					bus = ipcErr(err)
				}
			}
			out := fmt.Sprintf("= %s n=%d", bus, len(ts))
			for _, t := range ts {
				out += fmt.Sprintf(" [%d,%d)@%d/%s", t.Source.Start, t.Source.End, t.Offset, t.Perms)
			}
			fmt.Fprintf(w, "%s\n", out)
		case k < 92:
			i, h := pickH()
			if h == nil {
				break
			}
			fmt.Fprintf(w, "shmname h%d\n", i)
			fmt.Fprintf(w, "= %s dev=%d ino=%d huge=%v\n", h.s.MappedName(ctx), h.s.DeviceID(), h.s.InodeID(), h.s.MayUseHugepages())
		case k < 96:
			shmInfo(w, reg)
		default:
			v := int32(r.IntN(3))
			fmt.Fprintf(w, "rmidforced %d\n", v)
			old := reg.RmidForced()
			reg.SetRmidForced(v)
			fmt.Fprintf(w, "= %d\n", old)
		}
	}
	// Release runs at namespace teardown; a later IPC_RMID would drop the
	// registry's reference twice. Then drop every handle.
	fmt.Fprintf(w, "release\n")
	reg.Release(ctx)
	shmIdle(mf)
	fmt.Fprintf(w, "= tot=%d\n", reg.ShmInfo().ShmTot)
	for i, h := range hs {
		if h == nil {
			continue
		}
		if h.attached {
			fmt.Fprintf(w, "shmdt h%d\n", i)
			h.s.RemoveMapping(ctx, nil, h.ar, 0, h.writable)
			h.s.DecRef(ctx)
			shmIdle(mf)
			fmt.Fprintf(w, "= refs=%d\n", h.s.ReadRefs())
		}
		fmt.Fprintf(w, "shmput h%d\n", i)
		h.s.DecRef(ctx)
		shmIdle(mf)
		fmt.Fprintf(w, "= ok\n")
	}
	shmInfo(w, reg)
}

// shmFillScenario creates private segments until the registry is full
// (ENOSPC). Its inputs are fixed.
func shmFillScenario(w *bufio.Writer) {
	fd, err := memutil.CreateMemFD("shm-golden", 0)
	if err != nil {
		panic(err)
	}
	mf, err := pgalloc.NewMemoryFile(os.NewFile(uintptr(fd), "shm-golden"), pgalloc.MemoryFileOpts{
		DelayedEviction:      pgalloc.DelayedEvictionManual,
		DisableIMAWorkAround: true,
		Accounting:           usage.NewMemoryLocked(),
	})
	if err != nil {
		panic(err)
	}
	defer mf.Destroy()
	creds := ipcMakeCreds()
	clock := &ktime.SyntheticClock{}
	clock.Store(ktime.FromNanoseconds(1_700_000_000_000_000_000))
	ctx := &ipcCtx{Context: context.Background(), creds: creds[0], clock: clock,
		extra: map[any]any{pgalloc.CtxMemoryFile: mf, shm.CtxDeviceID: uint32(9)}}
	fmt.Fprintf(w, "scenario fill %d 9\n", clock.Now().Nanoseconds())
	reg := shm.NewRegistry(creds[0].UserNamespace)
	fmt.Fprintf(w, "shmfill\n")
	n := 0
	for {
		if _, err := reg.FindOrCreate(ctx, 1, linux.IPC_PRIVATE, 4096, 0o600, true, true, false); err != nil {
			fmt.Fprintf(w, "= %d %s\n", n, ipcErr(err))
			break
		}
		n++
	}
	shmInfo(w, reg)
	fmt.Fprintf(w, "release\n")
	reg.Release(ctx)
	shmIdle(mf)
	fmt.Fprintf(w, "= tot=%d\n", reg.ShmInfo().ShmTot)
}
