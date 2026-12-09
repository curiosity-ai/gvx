//go:build ignore

// This file is not part of the oracle build. oracle/golden_hostfsshadow.go
// copies it next to the Linux sources of .references/pkg/sentry/fsimpl/hostfs
// into a temporary main package, so it reaches the unexported journal codec,
// the orphan collector, and the internal open options.
//
// It writes codec.txt (record encodings and parses of crafted .gvx_meta
// files) and journal.txt (scripts over a workspace with a manual flush, whose
// output prints no inode number). tests/Gvx.Tests/HostfsShadowTests.cs
// replays both.

package main

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	gerrors "z.gfire.dev/gvx/pkg/errors"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
)

func main() {
	dir := os.Args[1]
	if err := os.MkdirAll(dir, 0o755); err != nil {
		panic(err)
	}
	write(filepath.Join(dir, "codec.txt"), emitCodec)
	write(filepath.Join(dir, "journal.txt"), emitJournal)
	write(filepath.Join(dir, "names.txt"), emitNames)
	write(filepath.Join(dir, "volume.txt"), emitVolume)
	write(filepath.Join(dir, "windows.txt"), emitWin)
}

func write(path string, fn func(w *bufio.Writer)) {
	f, err := os.Create(path)
	if err != nil {
		panic(err)
	}
	w := bufio.NewWriter(f)
	fn(w)
	if err := w.Flush(); err != nil {
		panic(err)
	}
	if err := f.Close(); err != nil {
		panic(err)
	}
}

// shadowRecs are fixed records for the encoding lines.
func shadowRecs() []metaOp {
	fk := fileKey{dev: 0, ino: 12345, ino2: 0, btime: 1_700_000_000_123}
	return []metaOp{
		{key: recKey{kind: kindInode, id: fk}, r: &rec{attr: POSIXAttr{Mode: 0o100644, UID: 1000, GID: 1000, Ctime: 5}, hint: "a.txt", parent: fileKey{ino: 2}, leaf: "a.txt"}},
		{key: recKey{kind: kindName, id: fileKey{dev: 7, ino: 2}, name: "ln"}, r: &rec{attr: POSIXAttr{Mode: 0o120777, Symlink: "target/x", Atime: -1, Mtime: 1 << 40, Ctime: -(1 << 62)}, hint: "ln"}},
		{key: recKey{kind: kindPath, path: "sub/b"}, r: &rec{attr: POSIXAttr{Mode: 0o20644, Rdev: 1<<32 | 3, Xattrs: map[string][]byte{"user.z": []byte("zz"), "trusted.a": {0, 1, 2}, "user.e": {}}}, hint: "sub/b"}},
		{key: recKey{kind: kindPathName, path: "sub", name: "l\xff"}, r: &rec{attr: POSIXAttr{Mode: 0o120777, Symlink: "\x01\xfe"}, hint: "sub/l\xff"}},
		{key: recKey{kind: kindInode, id: fk}},
		{key: recKey{kind: kindPathName, path: "d", name: "n"}},
	}
}

func opString(op metaOp) string {
	k := op.key
	s := fmt.Sprintf("k=%d id=%d/%d/%d/%d path=%q name=%q", k.kind, k.id.dev, k.id.ino, k.id.ino2, k.id.btime, k.path, k.name)
	if op.r == nil {
		return s + " del"
	}
	r := op.r
	a := r.attr
	var xs []string
	for n, v := range a.Xattrs {
		xs = append(xs, n+"="+hex.EncodeToString(v))
	}
	sort.Strings(xs)
	return s + fmt.Sprintf(" mode=%o uid=%d gid=%d rdev=%d a=%d m=%d c=%d sym=%q hint=%q x=[%s] parent=%d/%d/%d/%d leaf=%q",
		a.Mode, a.UID, a.GID, a.Rdev, a.Atime, a.Mtime, a.Ctime, a.Symlink, r.hint, strings.Join(xs, ","),
		r.parent.dev, r.parent.ino, r.parent.ino2, r.parent.btime, r.leaf)
}

func imageString(img metaImage, err error) string {
	if err != nil {
		return "error " + err.Error()
	}
	var lines []string
	for k, r := range img.recs {
		lines = append(lines, opString(metaOp{key: k, r: r}))
	}
	for p, a := range img.paths {
		lines = append(lines, fmt.Sprintf("path %q mode=%o uid=%d gid=%d sym=%q x=%d rdev=%d c=%d", p, a.Mode, a.UID, a.GID, a.Symlink, len(a.Xattrs), a.Rdev, a.Ctime))
	}
	sort.Strings(lines)
	return fmt.Sprintf("legacy=%t size=%d ops=%d torn=%t recs=%d paths=%t [%s]", img.legacy, img.size, img.ops, img.torn, len(img.recs), img.paths != nil, strings.Join(lines, "; "))
}

func frame(payload []byte) []byte {
	return appendFrame(nil, payload)
}

func v3op(op byte, key string, body string) []byte {
	b := []byte{op}
	b = binary.AppendUvarint(b, uint64(len(key)))
	b = append(b, key...)
	if op == 1 {
		b = binary.AppendUvarint(b, uint64(len(body)))
		b = append(b, body...)
	}
	return b
}

func emitCodec(w *bufio.Writer) {
	ops := shadowRecs()
	var all []byte
	for i, op := range ops {
		b := appendOp(nil, op)
		all = append(all, b...)
		fmt.Fprintf(w, "op %d %s\n", i, hex.EncodeToString(b))
	}
	fmt.Fprintf(w, "frame %s\n", hex.EncodeToString(frame(all)))
	tmp, err := os.CreateTemp("", "hostfs-shadow-")
	if err != nil {
		panic(err)
	}
	size, err := writeSnapshot(tmp, ops[:4])
	if err != nil {
		panic(err)
	}
	tmp.Close()
	snap, _ := os.ReadFile(tmp.Name())
	os.Remove(tmp.Name())
	fmt.Fprintf(w, "snapshot %d %s\n", size, hex.EncodeToString(snap))

	header := []byte(journalMagic + string(rune(journalVersion)))
	j := func(frames ...[]byte) []byte {
		b := append([]byte{}, header...)
		for _, f := range frames {
			b = append(b, f...)
		}
		return b
	}
	put0 := appendOp(nil, ops[0])
	put1 := appendOp(nil, ops[1])
	del0 := appendOp(nil, ops[4])
	bad := frame(put0)
	bad[5] ^= 1
	escKey := appendOp(nil, metaOp{key: recKey{kind: kindPath, path: "../x"}, r: &rec{}})
	escName := appendOp(nil, metaOp{key: recKey{kind: kindName, name: "a/b"}, r: &rec{}})
	escHint := appendOp(nil, metaOp{key: recKey{kind: kindPath, path: "x"}, r: &rec{hint: "/abs"}})
	unknownKind := []byte{1, 9, 0}
	badOp := append([]byte{3}, put0[1:]...)
	// A body with fields that a later release appended decodes.
	extra := []byte{opPut}
	extra = appendKey(extra, recKey{kind: kindPath, path: "e"})
	body := appendBody(nil, &rec{attr: POSIXAttr{Mode: 0o100600}, hint: "e"})
	body = append(body, 0xAA, 0xBB)
	extra = binary.AppendUvarint(extra, uint64(len(body)))
	extra = append(extra, body...)
	// A body that ends before the parent and leaf, as an older release wrote.
	short := []byte{opPut}
	short = appendKey(short, recKey{kind: kindPath, path: "s"})
	sbody := binary.AppendUvarint(nil, 0o100644)
	for range 3 {
		sbody = binary.AppendUvarint(sbody, 0)
	}
	for range 3 {
		sbody = binary.AppendVarint(sbody, 0)
	}
	sbody = append(sbody, 0, 0, 0)
	short = binary.AppendUvarint(short, uint64(len(sbody)))
	short = append(short, sbody...)
	cases := []struct {
		name string
		raw  []byte
	}{
		{"empty", nil},
		{"header", j()},
		{"prefix", []byte("GVXM")},
		{"prefix-full7", []byte("GVXMETA")},
		{"bad-prefix", []byte("GVXN")},
		{"unknown", []byte("hello world")},
		{"version9", []byte("GVXMETA9")},
		{"puts", j(frame(put0), frame(put1))},
		{"put-del", j(frame(append(append([]byte{}, put0...), put1...)), frame(del0))},
		{"torn-len", append(j(frame(put0)), 1, 2, 3)},
		{"torn-crc", j(frame(put1), bad, frame(put0))},
		{"esc-key", j(frame(escKey))},
		{"esc-name", j(frame(escName))},
		{"esc-hint", j(frame(escHint))},
		{"unknown-kind", j(frame(unknownKind))},
		{"bad-op", j(frame(badOp))},
		{"extra-fields", j(frame(extra))},
		{"short-body", j(frame(short))},
		{"v3", append([]byte(journalMagic+"\x03"), frame(append(v3op(1, "a.txt", `{"mode":33188,"uid":3,"xattrs":{"user.k":"dmFs"}}`), v3op(1, "../x", `{"mode":1}`)...))...)},
		{"v3-del", append([]byte(journalMagic+"\x03"), append(frame(v3op(1, "b", `{"mode":33188}`)), frame(v3op(2, "b", ""))...)...)},
		{"v3-badop", append([]byte(journalMagic+"\x03"), frame(v3op(5, "b", ""))...)},
		{"json-v1", []byte(`{"version":1,"entries":{"a":{"mode":33188,"uid":1,"gid":2},"/abs":{"mode":1},"./b//c":{"MODE":420,"Symlink":"t"},".":{"mode":1},".GVX_META.lock":{"mode":2}}}`)},
		{"json-v2-x", []byte(`{"version":2,"entries":{"d":{"mode":16877,"xattrs":{"user.a":"AAEC","user.n":null},"rdev":7,"atime":-5,"mtime":6}}}`)},
		{"json-null-entry", []byte(`{"version":2,"entries":{"n":null}}`)},
		{"json-v3num", []byte(`{"version":3,"entries":{}}`)},
		{"json-noversion", []byte(`{"entries":{"a":{"mode":1}}}`)},
	}
	for _, c := range cases {
		img, err := parseMeta(c.raw)
		fmt.Fprintf(w, "parse %s => %s\n", c.name, imageString(img, err))
	}
	for _, name := range []string{".gvx_meta", ".GVX_Meta", ".gvx_meta.lock", ".gvx_meta.tmp", ".gvx_meta.tmp.abc", ".gvx_meta.tmpx", "sub/.gvx_meta", ".gvx_metaX"} {
		fmt.Fprintf(w, "reserved %q => %t\n", name, isReservedPath(name))
	}
}

// journalScripts drive a workspace without the background flusher or
// collector. Each script starts from the fixed tree of shadowTree.
var journalScripts = []string{
	`open
chmod a.txt 600
chmod sub/c.txt 640
symlink t1 sub/l1
flush
frames
chown a.txt 5 6
flush
frames
reopen
paths
chmod b.txt 604
unlink sub/l1
flush
frames
close`,
	`open slack=2
chmod a.txt 600
flush
chmod b.txt 600
flush
chmod sub/c.txt 600
flush
chmod sub/deep/d.txt 600
flush
frames
reopen slack=2
paths
close`,
	`open
chmod a.txt 600
flush
chmod b.txt 601
fault 5
flush
frames
paths
flush
frames
reopen
paths
close`,
	`open
chmod a.txt 600
chmod sub/deep/d.txt 600
symlink t sub/deep/l
chmod sub 700
flush
hostrm a.txt
hostrmdir sub/deep
orphanpass
count
paths
orphanpass
count
paths
flush
frames
close`,
	`open
chmod a.txt 600
chmod b.txt 600
mkdir n 700
flush
hostmv a.txt sub/moved.txt
hostrm b.txt
hostwrite b.txt
orphanpass
count
paths
close`,
	`open pathkeys
chmod a.txt 600
symlink x sub/pl
chmod sub/c.txt 611
rename sub sub2
paths
flush
frames
hostrm sub2/c.txt
orphanpass
count
paths
reopen
paths
close`,
	`open
chmod a.txt 600
flush
reopen pathkeys
paths
count
chmod b.txt 602
flush
frames
reopen
paths
count
close`,
}

func init() {
	journalScripts = append(journalScripts, `open clock
lookup sub/deep/d.txt
pins
advance 4
sweep
pins
advance 2
sweep
pins
lookup sub/c.txt
pins
lookup missing/x
pins
close`)
}

var shadowTree = []string{"a.txt", "b.txt", "sub/", "sub/c.txt", "sub/deep/", "sub/deep/d.txt"}

type shadowState struct {
	base   string
	w      *Workspace
	fault  int
	opts   workspaceOptions
	result string
	now    int64
}

func errText(err error) string {
	if err == nil {
		return "ok"
	}
	if e, ok := TranslateError(err).(*gerrors.Error); ok {
		return fmt.Sprintf("e%d", e.Errno())
	}
	return "eio"
}

func (s *shadowState) parseOpts(f []string) workspaceOptions {
	opts := workspaceOptions{noOrphanGC: true}
	for _, o := range f {
		k, v, _ := strings.Cut(o, "=")
		switch k {
		case "slack":
			opts.journalSlack, _ = strconv.Atoi(v)
		case "pathkeys":
			opts.pathKeys = true
		case "clock":
			opts.clock = func() int64 { return s.now }
		}
	}
	opts.appendFault = func(frame []byte) (int, error) {
		if s.fault == 0 {
			return len(frame), nil
		}
		n := s.fault
		s.fault = 0
		return min(n, len(frame)), errors.New("fault")
	}
	return opts
}

func (s *shadowState) run(line string) string {
	f := strings.Fields(line)
	ws := filepath.Join(s.base, "ws")
	switch f[0] {
	case "open":
		base, err := os.MkdirTemp("", "hostfs-shadow-")
		if err != nil {
			panic(err)
		}
		s.base = base
		ws = filepath.Join(base, "ws")
		for _, e := range append([]string{""}, shadowTree...) {
			p := filepath.Join(ws, e)
			if e == "" || strings.HasSuffix(e, "/") {
				if err := os.Mkdir(p, 0o755); err != nil {
					panic(err)
				}
				continue
			}
			if err := os.WriteFile(p, []byte(e), 0o644); err != nil {
				panic(err)
			}
		}
		fallthrough
	case "reopen":
		if s.w != nil {
			s.w.Close()
		}
		s.opts = s.parseOpts(f[1:])
		w, err := openWorkspace(ws, false, s.opts)
		if err != nil {
			return "error " + err.Error()
		}
		s.w = w
		return "ok"
	case "close":
		err := s.w.Close()
		s.w = nil
		os.RemoveAll(s.base)
		return errText(err)
	case "mkdir":
		return errText(s.w.Mkdir(f[1], 0o700))
	case "chmod":
		m, _ := strconv.ParseUint(f[2], 8, 32)
		return errText(s.w.Chmod(f[1], uint32(m)))
	case "chown":
		u, _ := strconv.Atoi(f[2])
		g, _ := strconv.Atoi(f[3])
		return errText(s.w.Chown(f[1], uint32(u), uint32(g)))
	case "symlink":
		return errText(s.w.Symlink(f[1], f[2]))
	case "unlink":
		return errText(s.w.Unlink(f[1]))
	case "rename":
		return errText(s.w.Rename(f[1], f[2]))
	case "hostrm":
		return errText(os.Remove(filepath.Join(ws, f[1])))
	case "hostrmdir":
		return errText(os.RemoveAll(filepath.Join(ws, f[1])))
	case "hostmv":
		return errText(os.Rename(filepath.Join(ws, f[1]), filepath.Join(ws, f[2])))
	case "hostwrite":
		return errText(os.WriteFile(filepath.Join(ws, f[1]), []byte("new"), 0o644))
	case "fault":
		s.fault, _ = strconv.Atoi(f[1])
		return "ok"
	case "flush":
		err := s.w.flushMeta()
		res := "ok"
		if err != nil {
			res = "error"
		}
		s.w.flushMu.Lock()
		defer s.w.flushMu.Unlock()
		return fmt.Sprintf("%s ops=%d compact=%t pending=%d", res, s.w.journal.ops, s.w.journal.compact, s.w.meta.pending())
	case "frames":
		return framesString(filepath.Join(ws, MetaFileName))
	case "advance":
		sec, _ := strconv.Atoi(f[1])
		s.now += int64(sec) * int64(time.Second)
		return "ok"
	case "sweep":
		s.w.sweepPins()
		return "ok"
	case "pins":
		s.w.pinMu.Lock()
		defer s.w.pinMu.Unlock()
		return strconv.Itoa(len(s.w.pins))
	case "lookup":
		_, _, err := s.w.Stat(f[1])
		return errText(err)
	case "orphanpass":
		s.w.orphanPass()
		return "ok"
	case "count":
		return strconv.Itoa(s.w.meta.size())
	case "paths":
		p := s.w.meta.paths()
		sort.Strings(p)
		return "[" + strings.Join(p, " ") + "]"
	}
	panic("unknown command " + f[0])
}

// framesString lists the operations of each frame of a journal file.
func framesString(path string) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "missing"
	}
	if len(raw) < journalHeader {
		return fmt.Sprintf("short %d", len(raw))
	}
	var counts []string
	off := journalHeader
	torn := false
	for off < len(raw) {
		payload, ok := nextFrame(raw[off:])
		if !ok {
			torn = true
			break
		}
		var puts, dels int
		for p := payload; len(p) > 0; {
			op, rest, ok := readOp(p)
			if !ok {
				break
			}
			if op.r == nil {
				dels++
			} else {
				puts++
			}
			p = rest
		}
		counts = append(counts, fmt.Sprintf("%d+%d", puts, dels))
		off += frameHeader + len(payload)
	}
	return fmt.Sprintf("v%d [%s] torn=%t", raw[len(journalMagic)], strings.Join(counts, " "), torn)
}

func emitJournal(w *bufio.Writer) {
	for _, script := range journalScripts {
		s := &shadowState{}
		for _, line := range strings.Split(script, "\n") {
			fmt.Fprintf(w, "%s => %s\n", line, s.run(line))
		}
	}
}

var _ = linuxerr.ENOENT
