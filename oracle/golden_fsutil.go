package main

// Golden data for pkg/fsutil: ParseDirents over synthetic getdents64
// buffers, and scripts over a scratch directory (see golden_hostscript.go).
//
//	dirents.txt: <hex buffer> | <ino>/<off>/<type>/<hex name>/<reclen> ...

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"syscall"
	"unsafe"

	"z.gfire.dev/gvx/pkg/fsutil"
)

const hostFsutilScript = `
mkfile a 1 10
mkfile b 2 20
mkdir sub
dir d
dirnames d
statat d a
statat d sub
statat d missing
statat d @300
renameat d a d c 0
exists a
exists c
renameat d c d b 1
renameat d c d b 2
exists c
renameat d missing d x 0
renameat d c d sub 0
dirnames d
mkfile b 2 20
utimens d b 1000 5 0
statat d b
mtimeat d b
utimens d b 2000 0x3ffffffe 0
mtimeat d b
utimens d b 7 1000000000 0
utimens d missing 1 1 0
open f b 0 0
utimens f - 3000 9 0
mtimeat d b
mkfile e 3 0
dirnames d
open g a 0 0
dirnames f
`

func init() {
	registerGolden("fsutil", func(dir string) error {
		if err := runHostScript(filepath.Join(dir, "script.txt"), hostFsutilScript); err != nil {
			return err
		}
		return createText(filepath.Join(dir, "dirents.txt"), goldenFsutilDirents)
	})

	hostOps["dirnames"] = func(s *hostState, a []string) string {
		names, err := fsutil.DirentNames(s.raw(a[0]))
		if err != nil {
			return hostErr(err)
		}
		sort.Strings(names)
		return fmt.Sprintf("%d %s", len(names), strings.Join(names, ","))
	}
	hostOps["statat"] = func(s *hostState, a []string) string {
		st, err := fsutil.StatAt(s.raw(a[0]), hostName(a[1]))
		if err != nil {
			return hostErr(err)
		}
		// Directory sizes and link counts depend on the file system.
		if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
			return fmt.Sprintf("%#o", st.Mode&syscall.S_IFMT)
		}
		return fmt.Sprintf("%#o %#o %d %d", st.Mode&syscall.S_IFMT, st.Mode&0o7777&^0o022, st.Size, st.Nlink)
	}
	hostOps["mtimeat"] = func(s *hostState, a []string) string {
		st, err := fsutil.StatAt(s.raw(a[0]), hostName(a[1]))
		if err != nil {
			return hostErr(err)
		}
		return fmt.Sprintf("%d.%09d", st.Mtim.Sec, st.Mtim.Nsec)
	}
	hostOps["renameat"] = func(s *hostState, a []string) string {
		return hostErr(fsutil.RenameAt2(s.raw(a[0]), a[1], s.raw(a[2]), a[3], uint32(hostAtoi(a[4]))))
	}
	hostOps["utimens"] = func(s *hostState, a []string) string {
		name := a[1]
		if name == "-" {
			name = ""
		}
		ts := syscall.Timespec{Sec: int64(hostAtoi(a[2])), Nsec: int64(hostAtoi(a[3]))}
		return hostUtimensat(s.raw(a[0]), name, ts, hostAtoi(a[4]))
	}
}

// goldenFsutilDirents runs ParseDirents over valid, truncated, and corrupt buffers.
func goldenFsutilDirents(w *bufio.Writer) {
	r := rand.New(rand.NewPCG(31, 32))
	record := func(ino uint64, off int64, reclen uint16, typ byte, name string, pad int) []byte {
		b := make([]byte, 19+len(name)+pad)
		binary.LittleEndian.PutUint64(b[0:], ino)
		binary.LittleEndian.PutUint64(b[8:], uint64(off))
		binary.LittleEndian.PutUint16(b[16:], reclen)
		b[18] = typ
		copy(b[19:], name)
		return b
	}
	aligned := func(ino uint64, off int64, typ byte, name string) []byte {
		n := 19 + len(name) + 1
		n = (n + 7) &^ 7
		return record(ino, off, uint16(n), typ, name, n-19-len(name))
	}
	var bufs [][]byte
	bufs = append(bufs, nil, []byte{1, 2, 3})
	bufs = append(bufs, append(append(aligned(1, 1, 4, "."), aligned(2, 2, 4, "..")...), aligned(3, 3, 8, "file")...))
	bufs = append(bufs, aligned(7, -1, 10, "a-very-long-name-with.dots"))
	bufs = append(bufs, record(5, 5, 0, 8, "zero", 1))
	bufs = append(bufs, record(5, 5, 10, 8, "short", 1))
	bufs = append(bufs, record(5, 5, 200, 8, "past", 1))
	bufs = append(bufs, record(6, 6, 24, 8, "nonul", 0))
	bufs = append(bufs, record(6, 6, 19, 8, "", 0))
	bufs = append(bufs, append(aligned(9, 9, 8, "x\xff\x00y"), 0, 0, 0))
	for i := 0; i < 20; i++ {
		var b []byte
		for j := r.IntN(6); j > 0; j-- {
			name := string(patternBytes(1+r.IntN(30), uint64(i*10+j)))
			name = strings.ReplaceAll(name, "\x00", "z")
			b = append(b, aligned(r.Uint64(), int64(r.Uint64()), byte(r.IntN(16)), name)...)
		}
		if r.IntN(3) == 0 && len(b) > 0 {
			b = b[:r.IntN(len(b))]
		}
		bufs = append(bufs, b)
	}
	for _, b := range bufs {
		var out []string
		fsutil.ParseDirents(b, func(ino uint64, off int64, ftype uint8, name string, reclen uint16) {
			out = append(out, fmt.Sprintf("%d/%d/%d/%s/%d", ino, off, ftype, hex.EncodeToString([]byte(name)), reclen))
		})
		fmt.Fprintf(w, "%s | %s\n", hex.EncodeToString(b), strings.Join(out, " "))
	}
}

// hostUtimensat calls fsutil.Utimensat with times set to ts for both atime
// and mtime. The times type lives in an internal package, so the call goes
// through reflection.
func hostUtimensat(dirfd int, name string, ts syscall.Timespec, flags int) string {
	fn := reflect.ValueOf(fsutil.Utimensat)
	times := reflect.New(fn.Type().In(2)).Elem()
	for i := 0; i < 2; i++ {
		times.Index(i).Set(reflect.NewAt(times.Index(i).Type(), unsafe.Pointer(&ts)).Elem())
	}
	out := fn.Call([]reflect.Value{reflect.ValueOf(dirfd), reflect.ValueOf(name), times, reflect.ValueOf(flags)})
	err, _ := out[0].Interface().(error)
	return hostErr(err)
}
