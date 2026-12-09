//go:build ignore

// This file is not part of the oracle build. See emit.go. It writes
// windows.txt: the pure-logic functions of the Windows backend that
// golden_hostfswin.go extracts (name rules, FILETIME conversion, symbolic
// link reparse buffers, directory listing buffers, error tables, and the
// root containment check) over fixed and random inputs.

package main

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/rand"
	"strconv"
	"syscall"
	"time"
	"unicode/utf16"

	"z.gfire.dev/gvx/hostfsshadow/winstub/windows"
	gerrors "z.gfire.dev/gvx/pkg/errors"
)

func winErrText(err error) string {
	if err == nil {
		return "ok"
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return fmt.Sprintf("win%d", uint32(errno))
	}
	if e, ok := err.(*gerrors.Error); ok {
		return fmt.Sprintf("e%d", e.Errno())
	}
	if e, ok := TranslateError(err).(*gerrors.Error); ok {
		return fmt.Sprintf("e%d", e.Errno())
	}
	return "eio"
}

func winUTF16(s string) []byte {
	u := utf16.Encode([]rune(s))
	b := make([]byte, 2*len(u))
	for i, v := range u {
		binary.LittleEndian.PutUint16(b[2*i:], v)
	}
	return b
}

// winReparse builds a symbolic link reparse buffer: tag, data length,
// reserved, substitute name offset and length, print name offset and length,
// flags, and the path buffer.
func winReparse(tag uint32, sub, print string, flags uint32, subOffAdj int) []byte {
	s, p := winUTF16(sub), winUTF16(print)
	buf := make([]byte, 20+len(s)+len(p))
	binary.LittleEndian.PutUint32(buf, tag)
	binary.LittleEndian.PutUint16(buf[4:], uint16(12+len(s)+len(p)))
	binary.LittleEndian.PutUint16(buf[8:], uint16(len(p)+subOffAdj))
	binary.LittleEndian.PutUint16(buf[10:], uint16(len(s)))
	binary.LittleEndian.PutUint16(buf[12:], 0)
	binary.LittleEndian.PutUint16(buf[14:], uint16(len(p)))
	binary.LittleEndian.PutUint32(buf[16:], flags)
	copy(buf[20:], p)
	copy(buf[20+len(p):], s)
	return buf
}

type winDirRec struct {
	name   string
	attrs  uint32
	eaSize uint32
	id     uint64
}

// winDirBuffer lays out FILE_ID_BOTH_DIR_INFO records, each 8-byte aligned.
func winDirBuffer(recs []winDirRec) []byte {
	var out []byte
	for i, r := range recs {
		n := winUTF16(r.name)
		size := (104 + len(n) + 7) &^ 7
		rec := make([]byte, size)
		if i < len(recs)-1 {
			binary.LittleEndian.PutUint32(rec, uint32(size))
		}
		binary.LittleEndian.PutUint32(rec[56:], r.attrs)
		binary.LittleEndian.PutUint32(rec[60:], uint32(len(n)))
		binary.LittleEndian.PutUint32(rec[64:], r.eaSize)
		binary.LittleEndian.PutUint64(rec[96:], r.id)
		copy(rec[104:], n)
		out = append(out, rec...)
	}
	return out
}

func emitWin(w *bufio.Writer) {
	for _, n := range []string{"a.txt", "", "CON", "con.txt", "a:b", "tab\tx", "q?", "trail.", "trail ", "ok name", "caf\xc3\xa9", "bad\xff", "COM1", "LPT9.x", "x|y", "\x1f"} {
		fmt.Fprintf(w, "name %q %s\n", n, winErrText(validateWindowsName(n)))
	}
	for _, t := range []uint64{0, 1, 116444736000000000, 116444736000000001, 116444736009999999, 1<<63 - 1, 1<<64 - 1, 133000000001234567} {
		tm := filetimeToTime(t)
		fmt.Fprintf(w, "ft2t %d %d %d\n", t, tm.Unix(), tm.Nanosecond())
	}
	for _, ts := range [][2]int64{{0, 0}, {-11644473600, 0}, {-11644473599, 0}, {-11644473600, 100}, {1700000000, 123456789}, {922337203685, 0}, {-20000000000, 0}} {
		ft, err := timeToFiletime(time.Unix(ts[0], ts[1]))
		fmt.Fprintf(w, "t2ft %d %d %d %d %s\n", ts[0], ts[1], ft.LowDateTime, ft.HighDateTime, winErrText(err))
	}
	const symTag = 0xA000000C
	reparses := []struct {
		name string
		buf  []byte
	}{
		{"rel", winReparse(symTag, `sub\x`, `sub\x`, 1, 0)},
		{"abs", winReparse(symTag, `\??\C:\dir\f`, `C:\dir\f`, 0, 0)},
		{"unc", winReparse(symTag, `\??\UNC\srv\share\f`, `\\srv\share\f`, 0, 0)},
		{"nodrive", winReparse(symTag, `dir\f`, `dir\f`, 0, 0)},
		{"junction", winReparse(0xA0000003, `x`, `x`, 0, 0)},
		{"odd", winReparse(symTag, `ab`, `ab`, 1, 1)},
		{"short", []byte{0x0C, 0, 0, 0xA0, 0, 0}},
		{"tiny", []byte{1}},
		{"over", winReparse(symTag, `abc`, ``, 1, 100)},
	}
	for _, r := range reparses {
		t, err := parseSymlinkReparse(r.buf)
		fmt.Fprintf(w, "reparse %s %s %q %s\n", r.name, hex.EncodeToString(r.buf), t, winErrText(err))
	}
	dirs := [][]winDirRec{
		{{".", 0x10, 0, 1}, {"..", 0x10, 0, 2}, {"a.txt", 0x20, 0, 3}, {"d", 0x10, 0, 4}, {"ln", 0x420, symTag, 5}, {"j", 0x410, 0xA0000003, 6}, {"dev", 0x40, 0, 7}, {"bad:x", 0x20, 0, 8}, {"caf\u00e9", 0x80, 0, 9}},
		{{"only", 0x0, 0, 1 << 60}},
	}
	for i, d := range dirs {
		buf := winDirBuffer(d)
		out, err := parseDirBuffer(buf, nil)
		fmt.Fprintf(w, "dir %d %s %s", i, hex.EncodeToString(buf), winErrText(err))
		for _, e := range out {
			fmt.Fprintf(w, " %q:%d:%d", e.name, e.kind, e.ino)
		}
		fmt.Fprintln(w)
	}
	// A truncated and an odd-length listing are malformed.
	buf := winDirBuffer([]winDirRec{{"abc", 0x20, 0, 1}})
	_, err := parseDirBuffer(buf[:100], nil)
	fmt.Fprintf(w, "dirbad short %s\n", winErrText(err))
	binary.LittleEndian.PutUint32(buf[60:], 3)
	_, err = parseDirBuffer(buf, nil)
	fmt.Fprintf(w, "dirbad odd %s\n", winErrText(err))
	for _, a := range [][2]uint32{{0, 0}, {0x10, 0}, {0x20, 0}, {0x40, 0}, {0x50, 0}, {0x400, symTag}, {0x410, symTag}, {0x400, 0xA0000003}, {0x400, 0}} {
		fmt.Fprintf(w, "kind %#x %#x %d\n", a[0], a[1], dirEntryKind(a[0], a[1]))
	}
	for _, st := range []uint32{0xC0000034, 0xC000003A, 0xC000000F, 0xC0000033, 0xC0000039, 0xC000003B, 0xC0000103, 0xC00000BA, 0xC0000035, 0xC0000101, 0xC00000BB, 0xC0000010, 0xC0000022, 0} {
		e, ok := ntStatusErrno(windows.NTStatus(st))
		fmt.Fprintf(w, "nt %#x %t %s\n", st, ok, winErrText(e))
	}
	for i := uint32(0); i < 5000; i++ {
		if e, ok := win32Errno(syscall.Errno(i)); ok {
			fmt.Fprintf(w, "win32 %d %s\n", i, winErrText(e))
		}
	}
	for _, p := range [][2]string{{`\ws`, `\ws`}, {`\ws\a`, `\ws`}, {`\ws2`, `\ws`}, {`\WS\a`, `\ws\`}, {`\ws`, `\ws\a`}, {``, ``}, {`\`, ``}, {"\\\u00c4\\x", "\\\u00e4"}, {`\K\x`, "\\\u212a"}} {
		fmt.Fprintf(w, "below %q %q %t\n", p[0], p[1], pathAtOrBelow(p[0], p[1]))
	}
	rng := rand.New(rand.NewSource(int64(len("windows.txt"))))
	for i := 0; i < 200; i++ {
		b := make([]byte, rng.Intn(40))
		rng.Read(b)
		if len(b) >= 4 && rng.Intn(2) == 0 {
			binary.LittleEndian.PutUint32(b, symTag)
		}
		t, err := parseSymlinkReparse(b)
		fmt.Fprintf(w, "reparse rand %s %q %s\n", hex.EncodeToString(b), t, winErrText(err))
	}
	for i := 0; i < 100; i++ {
		var s []byte
		for j := rng.Intn(6); j >= 0; j-- {
			const alphabet = "aZ.:? \x00\x7f\xc3\xa9\\/|<>"
			s = append(s, alphabet[rng.Intn(len(alphabet))])
		}
		fmt.Fprintf(w, "name rand %s %s\n", strconv.Quote(string(s)), winErrText(validateWindowsName(string(s))))
	}
}
