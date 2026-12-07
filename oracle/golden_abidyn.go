package main

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"math"
	"math/rand/v2"
	"path/filepath"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/marshal"
	"z.gfire.dev/gvx/pkg/marshal/primitive"
)

func init() { registerGolden("abidyn", goldenABIDyn) }

// hx encodes b as hex behind an "x" prefix, so empty byte strings stay a field.
func hx(b []byte) string { return "x" + hex.EncodeToString(b) }

// dynRand wraps the seeded generator with byte helpers.
type dynRand struct{ *rand.Rand }

func (r dynRand) bytes(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(r.Uint32())
	}
	return b
}

// name returns a guest name: random bytes, sometimes holding NUL or high bytes.
func (r dynRand) name(max int) []byte {
	b := make([]byte, r.IntN(max+1))
	for i := range b {
		switch r.IntN(8) {
		case 0:
			b[i] = 0
		case 1:
			b[i] = byte(0x80 + r.IntN(0x80))
		default:
			b[i] = byte('a' + r.IntN(26))
		}
	}
	return b
}

func fill(n int, v byte) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = v
	}
	return b
}

// panicText runs fn and returns its panic message, or "" if it returned.
func panicText(fn func()) (msg string) {
	defer func() {
		if p := recover(); p != nil {
			msg = fmt.Sprint(p)
		}
	}()
	fn()
	return ""
}

// goldenABIDyn records the +marshal dynamic types and String methods of
// pkg/abi/linux/{fuse,netfilter,netfilter_ipv6}.go. Byte fields are hx-encoded.
func goldenABIDyn(dir string) error {
	r := dynRand{rand.New(rand.NewPCG(21, 22))}
	return createText(filepath.Join(dir, "vectors.txt"), func(w *bufio.Writer) {
		// CString.MarshalBytes into a 0xee-filled buffer, including short ones.
		for i := 0; i < 60; i++ {
			name := r.name(20)
			if i == 0 {
				name = nil
			}
			s := linux.CString(name)
			n := len(name) + 1 + r.IntN(4)
			if i%5 == 4 {
				n = r.IntN(len(name) + 1)
			}
			dst := fill(n, 0xee)
			rem := -1
			if panicText(func() { rem = len(s.MarshalBytes(dst)) }) != "" {
				rem = -1
			}
			fmt.Fprintf(w, "cs %s %d %d %d %s\n", hx(name), n, s.SizeBytes(), rem, hx(dst))
		}

		// FUSE requests, marshalled into a zeroed buffer with spare room.
		type req struct {
			kind string
			hdr  []byte
			a, b []byte
			m    marshal.Marshallable
		}
		meta := func(m marshal.Marshallable) []byte {
			b := make([]byte, m.SizeBytes())
			m.MarshalBytes(b)
			return b
		}
		var reqs []req
		for i := 0; i < 15; i++ {
			a, b := r.name(24), r.name(24)
			if i == 0 {
				a, b = nil, nil
			}
			reqs = append(reqs,
				req{"lookup", nil, a, nil, &linux.FUSELookupIn{Name: linux.CString(a)}},
				req{"rmdir", nil, a, nil, &linux.FUSERmDirIn{Name: linux.CString(a)}},
				req{"unlink", nil, a, nil, &linux.FUSEUnlinkIn{Name: linux.CString(a)}},
				req{"symlink", nil, a, b, &linux.FUSESymlinkIn{Name: linux.CString(a), Target: linux.CString(b)}},
				req{"empty", nil, nil, nil, &linux.FUSEEmptyIn{}},
			)
			nd := primitive.Uint64(r.Uint64())
			reqs = append(reqs, req{"rename", meta(&nd), a, b, &linux.FUSERenameIn{Newdir: nd, Oldname: linux.CString(a), Newname: linux.CString(b)}})
			od := primitive.Uint64(r.Uint64() >> r.IntN(64))
			reqs = append(reqs, req{"link", meta(&od), a, nil, &linux.FUSELinkIn{OldNodeID: od, Name: linux.CString(a)}})
			cm := linux.FUSECreateMeta{Flags: r.Uint32(), Mode: r.Uint32(), Umask: r.Uint32()}
			reqs = append(reqs, req{"create", meta(&cm), a, nil, &linux.FUSECreateIn{CreateMeta: cm, Name: linux.CString(a)}})
			mm := linux.FUSEMknodMeta{Mode: r.Uint32(), Rdev: r.Uint32(), Umask: r.Uint32()}
			reqs = append(reqs, req{"mknod", meta(&mm), a, nil, &linux.FUSEMknodIn{MknodMeta: mm, Name: linux.CString(a)}})
			dm := linux.FUSEMkdirMeta{Mode: r.Uint32(), Umask: r.Uint32()}
			reqs = append(reqs, req{"mkdir", meta(&dm), a, nil, &linux.FUSEMkdirIn{MkdirMeta: dm, Name: linux.CString(a)}})
			gh := linux.FUSEGetXattrHdr{Size: r.Uint32()}
			reqs = append(reqs, req{"getxattr", meta(&gh), a, nil, &linux.FUSEGetXattrIn{Hdr: gh, Name: linux.CString(a)}})
			sh := linux.FUSESetXattrHdr{Size: r.Uint32(), Flags: r.Uint32()}
			val := r.bytes(r.IntN(30))
			if i == 0 {
				val = nil
			}
			reqs = append(reqs, req{"setxattr", meta(&sh), a, val, &linux.FUSESetXattrIn{Hdr: sh, Name: linux.CString(a), Value: val}})
			wh := linux.FUSEWriteIn{Fh: r.Uint64(), Offset: r.Uint64(), Size: r.Uint32(), WriteFlags: r.Uint32(), LockOwner: r.Uint64(), Flags: r.Uint32()}
			pl := r.bytes(r.IntN(40))
			if i == 0 {
				pl = nil
			}
			reqs = append(reqs, req{"write", meta(&wh), pl, nil, &linux.FUSEWritePayloadIn{Header: wh, Payload: primitive.ByteSlice(pl)}})
		}
		for _, q := range reqs {
			n := q.m.SizeBytes() + r.IntN(9)
			dst := make([]byte, n)
			rem := len(q.m.MarshalBytes(dst))
			fmt.Fprintf(w, "fr %s %s %s %s %d %d %d %s\n", q.kind, hx(q.hdr), hx(q.a), hx(q.b), n, q.m.SizeBytes(), rem, hx(dst))
		}
		// Short buffers: FUSESetXattrIn and FUSEWritePayloadIn copy what fits.
		for i := 0; i < 10; i++ {
			sh := linux.FUSESetXattrHdr{Size: r.Uint32(), Flags: r.Uint32()}
			a, val := r.name(8), r.bytes(1+r.IntN(20))
			m := &linux.FUSESetXattrIn{Hdr: sh, Name: linux.CString(a), Value: val}
			n := m.SizeBytes() - 1 - r.IntN(len(val))
			dst := fill(n, 0xee)
			p := panicText(func() { m.MarshalBytes(dst) }) != ""
			fmt.Fprintf(w, "fx %s %s %s %d %t %s\n", hx(meta(&sh)), hx(a), hx(val), n, p, hx(dst))
			wh := linux.FUSEWriteIn{Fh: r.Uint64(), Size: r.Uint32()}
			pl := r.bytes(1 + r.IntN(20))
			wm := &linux.FUSEWritePayloadIn{Header: wh, Payload: primitive.ByteSlice(pl)}
			n = wm.SizeBytes() - 1 - r.IntN(len(pl))
			dst = fill(n, 0xee)
			rem := len(wm.MarshalBytes(dst))
			fmt.Fprintf(w, "fw %s %s %d %d %s\n", hx(meta(&wh)), hx(pl), n, rem, hx(dst))
		}
		fmt.Fprintf(w, "fn %d\n", (*linux.FUSEWritePayloadIn)(nil).SizeBytes())
		// Unimplemented directions panic with fixed messages.
		unimpl := []struct {
			kind string
			fn   func()
		}{
			{"cstring", func() { var s linux.CString; s.UnmarshalBytes(make([]byte, 8)) }},
			{"lookup", func() { var m linux.FUSELookupIn; m.UnmarshalBytes(make([]byte, 8)) }},
			{"write", func() { var m linux.FUSEWritePayloadIn; m.UnmarshalBytes(make([]byte, 64)) }},
			{"rename", func() { var m linux.FUSERenameIn; m.UnmarshalBytes(make([]byte, 16)) }},
			{"create", func() { var m linux.FUSECreateIn; m.UnmarshalBytes(make([]byte, 32)) }},
			{"mknod", func() { var m linux.FUSEMknodIn; m.UnmarshalBytes(make([]byte, 32)) }},
			{"symlink", func() { var m linux.FUSESymlinkIn; m.UnmarshalBytes(make([]byte, 8)) }},
			{"link", func() { var m linux.FUSELinkIn; m.UnmarshalBytes(make([]byte, 16)) }},
			{"empty", func() { var m linux.FUSEEmptyIn; m.UnmarshalBytes(nil) }},
			{"mkdir", func() { var m linux.FUSEMkdirIn; m.UnmarshalBytes(make([]byte, 16)) }},
			{"rmdir", func() { var m linux.FUSERmDirIn; m.UnmarshalBytes(make([]byte, 8)) }},
			{"getxattr", func() { var m linux.FUSEGetXattrIn; m.UnmarshalBytes(make([]byte, 16)) }},
			{"setxattr", func() { var m linux.FUSESetXattrIn; m.UnmarshalBytes(make([]byte, 16)) }},
			{"unlink", func() { var m linux.FUSEUnlinkIn; m.UnmarshalBytes(make([]byte, 8)) }},
			{"dirents", func() { var m linux.FUSEDirents; m.MarshalBytes(make([]byte, 64)) }},
			{"dirent", func() { var m linux.FUSEDirent; m.MarshalBytes(make([]byte, 64)) }},
		}
		for _, u := range unimpl {
			fmt.Fprintf(w, "up %s %s\n", u.kind, panicText(u.fn))
		}

		// FUSEAttr time helpers.
		u64 := []uint64{0, 1, 999999999, math.MaxInt64 / 1000000000, math.MaxInt64/1000000000 + 1, math.MaxInt64, math.MaxUint64}
		u32 := []uint32{0, 1, 999999999, 1e9, math.MaxUint32}
		for i := 0; i < 40; i++ {
			u64 = append(u64, r.Uint64()>>r.IntN(64))
			u32 = append(u32, r.Uint32()>>r.IntN(32))
		}
		for i := range u64 {
			a := linux.FUSEAttr{
				Atime: u64[i], AtimeNsec: u32[i%len(u32)],
				Mtime: u64[(i+3)%len(u64)], MtimeNsec: u32[(i+1)%len(u32)],
				Ctime: u64[(i+5)%len(u64)], CtimeNsec: u32[(i+2)%len(u32)],
			}
			fmt.Fprintf(w, "fa %d %d %d %d %d %d %d %d %d\n", a.Atime, a.AtimeNsec, a.Mtime, a.MtimeNsec, a.Ctime, a.CtimeNsec, a.ATimeNsec(), a.MTimeNsec(), a.CTimeNsec())
		}

		// FUSEDirent and FUSEDirents.UnmarshalBytes over well-formed, corrupt,
		// truncated, and random streams.
		dirent := func(nameLen int, declared uint32) []byte {
			m := linux.FUSEDirentMeta{Ino: r.Uint64(), Off: r.Uint64(), NameLen: declared, Type: r.Uint32() & 0xf}
			b := meta(&m)
			name := r.bytes(nameLen)
			b = append(b, name...)
			for len(b)%linux.FUSE_DIRENT_ALIGN != 0 {
				b = append(b, byte(r.Uint32()))
			}
			return b
		}
		var srcs [][]byte
		for i := 0; i < 80; i++ {
			var s []byte
			for k := r.IntN(5); k >= 0; k-- {
				nl := 1 + r.IntN(40)
				switch r.IntN(12) {
				case 0:
					s = append(s, dirent(nl, 0)...)
				case 1:
					s = append(s, dirent(nl, linux.FUSE_NAME_MAX+1+uint32(r.IntN(3)))...)
				case 2:
					s = append(s, dirent(nl, uint32(nl+8+r.IntN(40)))...)
				case 3:
					nl = linux.FUSE_NAME_MAX - r.IntN(2)
					s = append(s, dirent(nl, uint32(nl))...)
				default:
					s = append(s, dirent(nl, uint32(nl))...)
				}
			}
			switch i % 6 {
			case 1:
				s = s[:r.IntN(len(s)+1)]
			case 2:
				s = append(s, r.bytes(r.IntN(24))...)
			case 3:
				s = r.bytes(r.IntN(80))
			}
			srcs = append(srcs, s)
		}
		srcs = append(srcs, nil, make([]byte, 23), make([]byte, 24), make([]byte, 32))
		for _, s := range srcs {
			var d linux.FUSEDirent
			rem := len(d.UnmarshalBytes(s))
			fmt.Fprintf(w, "fd %s %d %d %d %d %d %d %s\n", hx(s), rem, d.Meta.Ino, d.Meta.Off, d.Meta.NameLen, d.Meta.Type, d.SizeBytes(), hx([]byte(d.Name)))
			var ds linux.FUSEDirents
			rem = len(ds.UnmarshalBytes(s))
			fmt.Fprintf(w, "fs %s %d %d %d", hx(s), rem, len(ds.Dirents), ds.SizeBytes())
			for _, e := range ds.Dirents {
				fmt.Fprintf(w, " %d %d %d %d %s", e.Meta.Ino, e.Meta.Off, e.Meta.NameLen, e.Meta.Type, hx([]byte(e.Name)))
			}
			fmt.Fprintln(w)
		}

		// KernelIPTEntry and KernelIP6TEntry.
		for _, v6 := range []bool{false, true} {
			tag := "4"
			esz := linux.SizeOfIPTEntry
			if v6 {
				tag, esz = "6", linux.SizeOfIP6TEntry
			}
			newEntry := func(raw []byte, elems []byte) marshal.Marshallable {
				if v6 {
					e := &linux.KernelIP6TEntry{Elems: primitive.ByteSlice(elems)}
					e.Entry.UnmarshalUnsafe(raw)
					return e
				}
				e := &linux.KernelIPTEntry{Elems: primitive.ByteSlice(elems)}
				e.Entry.UnmarshalUnsafe(raw)
				return e
			}
			for i := 0; i < 25; i++ {
				raw, elems := r.bytes(esz), r.bytes(r.IntN(48))
				if i == 0 {
					elems = nil
				}
				e := newEntry(raw, elems)
				n := esz + r.IntN(len(elems)+9)
				dst := fill(n, 0xee)
				rem := len(e.MarshalBytes(dst))
				fmt.Fprintf(w, "k%sm %s %s %d %d %d %s\n", tag, hx(raw), hx(elems), n, e.SizeBytes(), rem, hx(dst))
			}
			for i := 0; i < 25; i++ {
				src := r.bytes(esz + r.IntN(48))
				el := r.IntN(48)
				e := newEntry(make([]byte, esz), make([]byte, el))
				rem := len(e.UnmarshalBytes(src))
				out := make([]byte, e.SizeBytes())
				e.MarshalBytes(out)
				fmt.Fprintf(w, "k%su %s %d %d %s\n", tag, hx(src), el, rem, hx(out))
			}
			// KernelIPTGetEntries and KernelIP6TGetEntries.
			newGet := func(hdr []byte, elemLens []int, raws [][]byte, fillElems bool) marshal.Marshallable {
				var g4 linux.KernelIPTGetEntries
				var g6 linux.KernelIP6TGetEntries
				g4.IPTGetEntries.UnmarshalUnsafe(hdr)
				g6.IPTGetEntries.UnmarshalUnsafe(hdr)
				for j, l := range elemLens {
					elems := make([]byte, l)
					if fillElems {
						elems = r.bytes(l)
					}
					if v6 {
						e := linux.KernelIP6TEntry{Elems: elems}
						e.Entry.UnmarshalUnsafe(raws[j])
						g6.Entrytable = append(g6.Entrytable, e)
					} else {
						e := linux.KernelIPTEntry{Elems: elems}
						e.Entry.UnmarshalUnsafe(raws[j])
						g4.Entrytable = append(g4.Entrytable, e)
					}
				}
				if v6 {
					return &g6
				}
				return &g4
			}
			for i := 0; i < 15; i++ {
				hdr := r.bytes(linux.SizeOfIPTGetEntries)
				cnt := r.IntN(4)
				lens := make([]int, cnt)
				raws := make([][]byte, cnt)
				for j := range lens {
					lens[j], raws[j] = r.IntN(24), r.bytes(esz)
				}
				g := newGet(hdr, lens, raws, true)
				out := make([]byte, g.SizeBytes())
				g.MarshalBytes(out)
				fmt.Fprintf(w, "g%sm %d %s", tag, g.SizeBytes(), hx(out))
				for j := range lens {
					fmt.Fprintf(w, " %d", lens[j])
				}
				fmt.Fprintln(w)
			}
			for i := 0; i < 15; i++ {
				cnt := r.IntN(4)
				lens := make([]int, cnt)
				raws := make([][]byte, cnt)
				total := linux.SizeOfIPTGetEntries
				for j := range lens {
					lens[j], raws[j] = r.IntN(24), make([]byte, esz)
					total += esz + lens[j]
				}
				src := r.bytes(total + r.IntN(16))
				g := newGet(make([]byte, linux.SizeOfIPTGetEntries), lens, raws, false)
				rem := len(g.UnmarshalBytes(src))
				out := make([]byte, g.SizeBytes())
				g.MarshalBytes(out)
				fmt.Fprintf(w, "g%su %s %d %s", tag, hx(src), rem, hx(out))
				for j := range lens {
					fmt.Fprintf(w, " %d", lens[j])
				}
				fmt.Fprintln(w)
			}
		}

		// ExtensionName, TableName, and ErrorName String methods.
		for i := 0; i < 30; i++ {
			var en linux.ExtensionName
			var tn linux.TableName
			var er linux.ErrorName
			for _, b := range [][]byte{en[:], tn[:], er[:]} {
				switch i % 4 {
				case 0:
					copy(b, r.name(len(b)))
				case 1:
					for j := range b {
						b[j] = byte('A' + r.IntN(26))
					}
				case 2:
					copy(b, r.bytes(len(b)))
				}
			}
			fmt.Fprintf(w, "nx %s %s\n", hx(en[:]), hx([]byte(en.String())))
			fmt.Fprintf(w, "nt %s %s\n", hx(tn[:]), hx([]byte(tn.String())))
			fmt.Fprintf(w, "ne %s %s\n", hx(er[:]), hx([]byte(er.String())))
		}
	})
}
