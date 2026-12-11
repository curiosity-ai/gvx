//go:build ignore

// This file is not part of the oracle build. oracle/golden_systrapwin.go
// copies it next to the bookkeeping declarations of the Windows engine
// files of pkg/sentry/platform/systrap, renamed to package main.

package main

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

func main() {
	f, err := os.Create(filepath.Join(os.Args[1], "winpure.txt"))
	if err != nil {
		panic(err)
	}
	w := bufio.NewWriter(f)
	r := rand.New(rand.NewPCG(0x9e5, 0x7a1))
	emitDebug(w, r)
	emitSpin(w)
	emitAlias(w, r)
	emitResidency(w, r)
	emitSections(w, r)
	if err := w.Flush(); err != nil {
		panic(err)
	}
	if err := f.Close(); err != nil {
		panic(err)
	}
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

func emitDebug(w *bufio.Writer, r *rand.Rand) {
	fmt.Fprintf(w, "consts %x %x %x %x %x %x %x %x %x %x %x %d %d %d %d %d\n", dbgContinue, dbgNotHandled, statusTimeout,
		statusAlerted, statusUserAPC, statusBreakpoint, statusSingleStep, statusAccessViol, statusInPageError,
		threadAllAccess, debugAllAccess, debugRecordSize, execRetryLimit, staleRetryLimit, storeFaultLimit, storeRepeatLimit)
	codes := []uint32{statusBreakpoint, statusSingleStep, statusAccessViol, statusIllegalInsn, statusPrivInsn,
		statusIntDivZero, statusFltDivZero, statusFltInvalid, statusInPageError, statusDatatypeMis, 0x12345}
	for i := range 60 {
		var rec [debugRecordSize]byte
		for j := range rec {
			rec[j] = byte(r.Uint32())
		}
		binary.LittleEndian.PutUint32(rec[0:], uint32(i%12))
		if i%2 == 0 {
			binary.LittleEndian.PutUint32(rec[24:], codes[r.IntN(len(codes))])
			binary.LittleEndian.PutUint64(rec[56:], []uint64{avRead, avWrite, avExecute, 3}[r.IntN(4)])
		}
		ev := parseDebugEvent(&rec)
		fmt.Fprintf(w, "debug %x %d %d %d %x %x %x,%x,%x %d %d %s\n", rec[:184], ev.State, ev.PID, ev.TID, ev.Code, ev.Addr,
			ev.Info[0], ev.Info[1], ev.Info[2], ev.FirstChance, kindOf(ev), stopKindNames[kindOf(ev)])
	}
}

func emitSpin(w *bufio.Writer) {
	rates := []float64{0, 2.5, 24, 3000.7}
	for _, env := range []string{"", "1,2", " 64 , 8 ", "0,0", "1", "a,b", "-1,2", "1.5,0.25", "1,2,3", "1e3,4"} {
		if env == "" {
			os.Unsetenv(spinEnv)
		} else {
			os.Setenv(spinEnv, env)
		}
		if env != "" {
			s, se, err := parseSpinEnv(env)
			e := "<nil>"
			if err != nil {
				e = err.Error()
			}
			fmt.Fprintf(w, "spinparse %q %v %v %q\n", env, s, se, e)
		}
		for ri := range rates {
			for _, cpus := range []int{1, 2, 8} {
				sw, err := newSpinWindowsForCPUs(rates[ri], cpus)
				e := "<nil>"
				if err != nil {
					e = err.Error()
				}
				fmt.Fprintf(w, "spin %q %d %d %d %d %d %q\n", env, ri, cpus, sw.stub, sw.sentry, sw.yield, e)
			}
		}
	}
	os.Unsetenv(spinEnv)
	for _, v := range []string{"", "0", "1", "2", "auto"} {
		fmt.Fprintf(w, "fastpath %q %d\n", v, parseFastPathMode(v))
	}
}

func emitAlias(w *bufio.Writer, r *rand.Rand) {
	var x aliasIndex
	spaces := []*addressSpace{{id: 0}, {id: 1}, {id: 2}}
	var entries []*copyEntry
	var views []*writeView
	idxOf := func(e *copyEntry) int {
		for i, o := range entries {
			if o == e {
				return i
			}
		}
		return -1
	}
	randKey := func() frameKey {
		return frameKey{file: uintptr(1 + r.IntN(3)), off: uint64(r.IntN(768)) << 12}
	}
	for range 600 {
		switch op := r.IntN(11); op {
		case 0:
			as := spaces[r.IntN(3)]
			e := &copyEntry{as: as, base: 0x10000 + uint64(r.IntN(64))<<12, key: randKey()}
			entries = append(entries, e)
			hits := x.begin(e)
			var hs []string
			for _, h := range hits {
				hs = append(hs, fmt.Sprintf("%d:%x", h.as.id, h.va))
			}
			fmt.Fprintf(w, "begin %d %d %x %d %x [%s]\n", len(entries)-1, as.id, e.base, e.key.file, e.key.off, strings.Join(hs, " "))
		case 1, 2:
			if len(entries) == 0 {
				continue
			}
			i := r.IntN(len(entries))
			if op == 1 {
				fmt.Fprintf(w, "install %d %d\n", i, b2i(x.install(entries[i])))
			} else {
				x.remove(entries[i])
				fmt.Fprintf(w, "remove %d\n", i)
			}
		case 3, 4:
			key := randKey()
			if len(entries) > 0 && r.IntN(2) == 0 {
				key = entries[r.IntN(len(entries))].key
			}
			if op == 3 {
				var ids []int
				for _, e := range x.invalidate(key) {
					ids = append(ids, idxOf(e))
				}
				sort.Ints(ids)
				fmt.Fprintf(w, "invalidate %d %x %v\n", key.file, key.off, ids)
			} else {
				err := x.dropAll(key)
				var ds []string
				for _, as := range spaces {
					for _, k := range as.drops {
						ds = append(ds, fmt.Sprintf("%d:%d:%x", as.id, k.file, k.off))
					}
					as.drops = nil
				}
				sort.Strings(ds)
				fmt.Fprintf(w, "dropall %d %x %v [%s]\n", key.file, key.off, err, strings.Join(ds, " "))
			}
		case 5:
			key := randKey()
			as := spaces[r.IntN(3)]
			va := 0x10000 + uint64(r.IntN(64))<<12
			if len(entries) > 0 && r.IntN(2) == 0 {
				e := entries[r.IntN(len(entries))]
				key = e.key
				if r.IntN(2) == 0 {
					as, va = e.as, e.base
				}
			}
			fmt.Fprintf(w, "other %d %x %d %x %d\n", key.file, key.off, as.id, va, b2i(x.otherCopy(key, as, va)))
		case 6, 7:
			file := uintptr(1 + r.IntN(3))
			off := uint64(r.IntN(768)) << 12
			length := uint64(1+r.IntN(400)) << 12
			if op == 6 {
				type pair struct {
					off uint64
					i   int
				}
				var ps []pair
				for _, e := range x.copiesIn(file, off, length) {
					ps = append(ps, pair{e.key.off, idxOf(e)})
				}
				sort.Slice(ps, func(a, b int) bool {
					if ps[a].off != ps[b].off {
						return ps[a].off < ps[b].off
					}
					return ps[a].i < ps[b].i
				})
				fmt.Fprintf(w, "copies %d %x %x %v\n", file, off, length, ps)
			} else {
				var ks []string
				for _, k := range x.framesIn(file, off, length) {
					ks = append(ks, fmt.Sprintf("%d:%x", k.file, k.off))
				}
				fmt.Fprintf(w, "frames %d %x %x [%s]\n", file, off, length, strings.Join(ks, " "))
			}
		case 8:
			v := &writeView{as: spaces[r.IntN(3)], va: 0x10000 + uint64(r.IntN(64))<<12, file: uintptr(1 + r.IntN(3)),
				off: uint64(r.IntN(700)) << 12, size: uint64(1+r.IntN(600)) << 12}
			views = append(views, v)
			x.addView(v)
			fmt.Fprintf(w, "addview %d %d %x %d %x %x\n", len(views)-1, v.as.id, v.va, v.file, v.off, v.size)
		case 9:
			if len(views) == 0 {
				continue
			}
			i := r.IntN(len(views))
			x.removeView(views[i])
			fmt.Fprintf(w, "removeview %d\n", i)
		case 10:
			file := uintptr(1 + r.IntN(3))
			fmt.Fprintf(w, "count %d %d %d\n", file, x.copyCount(file).Load(), len(x.buckets))
		}
	}
}

func emitResidency(w *bufio.Writer, r *rand.Rand) {
	var x residencyIndex
	var views []*memView
	id := map[*memView]int{}
	newView := func() *memView {
		v := &memView{file: uintptr(1 + r.IntN(2)), va: uint64(r.IntN(1000)) << 12, fileOff: uint64(r.IntN(1000)) << 12, size: uint64(r.IntN(700)) << 12}
		views = append(views, v)
		id[v] = len(views) - 1
		return v
	}
	dump := func() {
		type key struct {
			file uintptr
			n    uint64
		}
		var keys []key
		for k := range x.buckets {
			keys = append(keys, key{k.file, k.n})
		}
		sort.Slice(keys, func(a, b int) bool {
			if keys[a].file != keys[b].file {
				return keys[a].file < keys[b].file
			}
			return keys[a].n < keys[b].n
		})
		var parts []string
		for _, k := range keys {
			var ids []string
			for _, v := range x.buckets[bucketKey{k.file, k.n}] {
				ids = append(ids, fmt.Sprint(id[v]))
			}
			parts = append(parts, fmt.Sprintf("%d.%d=%s", k.file, k.n, strings.Join(ids, ".")))
		}
		fmt.Fprintf(w, "buckets %s\n", strings.Join(parts, " "))
	}
	for range 120 {
		switch r.IntN(3) {
		case 0:
			v := newView()
			x.addView(v)
			fmt.Fprintf(w, "radd %d %d %x %x %x\n", id[v], v.file, v.va, v.fileOff, v.size)
		case 1:
			if len(views) == 0 {
				continue
			}
			v := views[r.IntN(len(views))]
			x.removeView(v)
			fmt.Fprintf(w, "rremove %d\n", id[v])
		case 2:
			v := newView()
			var rm []*memView
			var rs []string
			for range r.IntN(3) {
				if len(views) > 1 {
					o := views[r.IntN(len(views)-1)]
					rm = append(rm, o)
					rs = append(rs, fmt.Sprint(id[o]))
				}
			}
			x.replaceViews(v, rm...)
			fmt.Fprintf(w, "rreplace %d %d %x %x %x [%s]\n", id[v], v.file, v.va, v.fileOff, v.size, strings.Join(rs, " "))
		}
		dump()
	}
	for range 30 {
		b := make([]byte, r.IntN(6))
		for i := range b {
			b[i] = byte(r.IntN(4))
		}
		fmt.Fprintf(w, "bits %x %d %d\n", b, b2i(allResidentBitsSet(b)), b2i(anyResidentBitSet(b)))
	}
}

func emitSections(w *bufio.Writer, r *rand.Rand) {
	var c sectionCache
	var refs []*sectionRef
	idx := func(ref *sectionRef) int {
		for i, o := range refs {
			if o == ref {
				return i
			}
		}
		refs = append(refs, ref)
		return len(refs) - 1
	}
	for range 60 {
		h := uintptr(0x100 + r.IntN(4)*4)
		ext := uintptr(0x9000 + r.IntN(3))
		base := uint64(r.IntN(4)) << 22
		size := uint64(1+r.IntN(2)) << 22
		ref := c.forChunk(h, ext, base, size)
		fmt.Fprintf(w, "chunk %x %x %x %x %d %x %d %x %x %d\n", h, ext, base, size, idx(ref), ref.h, ref.file, ref.fileBase, ref.size, b2i(ref.owned))
	}
}
