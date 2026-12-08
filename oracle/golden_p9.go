package main

import (
	"bufio"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"syscall"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/p9"
)

func init() { registerGolden("p9", goldenP9) }

// p9Bool renders a bool as 0 or 1.
func p9Bool(b bool) int {
	if b {
		return 1
	}
	return 0
}

// p9MaskBits packs an AttrMask into 14 bits, Mode first.
func p9MaskBits(a p9.AttrMask) uint32 {
	bs := []bool{a.Mode, a.NLink, a.UID, a.GID, a.RDev, a.ATime, a.MTime, a.CTime, a.INo, a.Size, a.Blocks, a.BTime, a.Gen, a.DataVersion}
	var v uint32
	for i, b := range bs {
		if b {
			v |= 1 << i
		}
	}
	return v
}

func p9MaskFrom(v uint32) p9.AttrMask {
	b := func(i int) bool { return v&(1<<i) != 0 }
	return p9.AttrMask{Mode: b(0), NLink: b(1), UID: b(2), GID: b(3), RDev: b(4), ATime: b(5), MTime: b(6), CTime: b(7), INo: b(8), Size: b(9), Blocks: b(10), BTime: b(11), Gen: b(12), DataVersion: b(13)}
}

// goldenP9 writes vectors.txt for the p9 type helpers.
//
//	of <flags> <String>
//	fm <mode> <type> <perm> <writable> <r> <w> <x> <reg> <dir> <pipe> <chr> <blk> <sock> <lnk> <OSMode>
//	os <os.FileMode> <ModeFromOS>
//	am <a bits> <b bits> <Contains> <Empty> <String>
//	st <mode> <nlink> <uid> <gid> <rdev> <size> <blksize> <blocks> <at s> <at ns> <mt s> <mt ns> <ct s> <ct ns> <req bits> | <valid bits> <Attr.String>
//	al <mode> <ToLinux after ToAllocateMode>
//	sk <type> <ToLinux ok> | <linux> <FromLinux ok>
func goldenP9(dir string) error {
	r := rand.New(rand.NewPCG(51, 52))
	return createText(filepath.Join(dir, "vectors.txt"), func(w *bufio.Writer) {
		for i := 0; i < 200; i++ {
			f := p9.OpenFlags(r.Uint32() >> r.IntN(32))
			if i < 8 {
				f = p9.OpenFlags(i) | p9.OpenFlags(i/4)*p9.OpenTruncate
			}
			fmt.Fprintf(w, "of %d %s\n", f, f.String())
		}
		for i := 0; i < 300; i++ {
			m := p9.FileMode(r.Uint32() & 0xffff)
			if i%3 == 0 {
				m = p9.FileMode(uint32(r.IntN(16))<<12 | r.Uint32()&07777)
			}
			fmt.Fprintf(w, "fm %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d\n", m, m.FileType(), m.Permissions(), m.Writable(),
				p9Bool(m.IsReadable()), p9Bool(m.IsWritable()), p9Bool(m.IsExecutable()), p9Bool(m.IsRegular()), p9Bool(m.IsDir()),
				p9Bool(m.IsNamedPipe()), p9Bool(m.IsCharacterDevice()), p9Bool(m.IsBlockDevice()), p9Bool(m.IsSocket()), p9Bool(m.IsSymlink()), uint32(m.OSMode()))
		}
		for i := 0; i < 200; i++ {
			m := os.FileMode(r.Uint32())
			if i%2 == 0 {
				m = os.FileMode(r.Uint32()&0777) | os.FileMode(1)<<(19+r.IntN(13))
			}
			fmt.Fprintf(w, "os %d %d\n", uint32(m), p9.ModeFromOS(m))
		}
		for i := 0; i < 200; i++ {
			a, b := r.Uint32()&0x3fff, r.Uint32()&0x3fff
			if i%4 == 0 {
				b &= a
			}
			if i == 1 {
				a = 0
			}
			fmt.Fprintf(w, "am %d %d %d %d %s\n", a, b, p9Bool(p9MaskFrom(a).Contains(p9MaskFrom(b))), p9Bool(p9MaskFrom(a).Empty()), p9MaskFrom(a).String())
		}
		fmt.Fprintf(w, "am %d 0 1 0 %s\n", p9MaskBits(p9.AttrMaskAll()), p9.AttrMaskAll().String())
		for i := 0; i < 100; i++ {
			s := syscall.Stat_t{
				Mode: r.Uint32(), Nlink: r.Uint64() >> r.IntN(64), Uid: r.Uint32(), Gid: r.Uint32(), Rdev: r.Uint64(),
				Size: int64(r.Uint64()), Blksize: int64(r.Uint64() >> 40), Blocks: int64(r.Uint64()),
			}
			s.Atim.Sec, s.Atim.Nsec = int64(r.Uint64()), int64(r.IntN(1e9))
			s.Mtim.Sec, s.Mtim.Nsec = int64(r.Uint64()), int64(r.IntN(1e9))
			s.Ctim.Sec, s.Ctim.Nsec = -int64(r.IntN(1e9)), int64(r.IntN(1e9))
			req := r.Uint32() & 0x3fff
			attr, valid := p9.StatToAttr(&s, p9MaskFrom(req))
			fmt.Fprintf(w, "st %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d | %d %s\n", s.Mode, s.Nlink, s.Uid, s.Gid, s.Rdev, s.Size, s.Blksize, s.Blocks,
				s.Atim.Sec, s.Atim.Nsec, s.Mtim.Sec, s.Mtim.Nsec, s.Ctim.Sec, s.Ctim.Nsec, req, p9MaskBits(valid), attr.String())
		}
		for i := 0; i < 130; i++ {
			mode := uint64(i)
			if i >= 128 {
				mode = r.Uint64()
			}
			a := p9.ToAllocateMode(mode)
			fmt.Fprintf(w, "al %d %d\n", mode, a.ToLinux())
		}
		for i := uint32(0); i < 8; i++ {
			l, ok := p9.SocketType(i).ToLinux()
			st, ok2 := p9.SocketTypeFromLinux(linux.SockType(i))
			fmt.Fprintf(w, "sk %d %d %d | %d %d %d\n", i, l, p9Bool(ok), i, st, p9Bool(ok2))
		}
	})
}
