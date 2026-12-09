//go:build ignore

// This file is not part of the oracle build. oracle/golden_hostfskqueue.go
// runs it with .references/pkg/sentry/fsimpl/hostfs/watcher_darwin.go and
// watcher_diff.go (see runOSShadow), built against the scripted kernel of
// oracle/kqfakeunix. It supplies the watch entries, the workspace, and the
// host kinds that the copied files need, drives add, synced, remove, and
// close of kqBackend, and prints every host call after each operation. The
// goroutine of the backend never runs: it waits in kevent, which needs a
// Darwin kernel; oracle/hostgolden covers it on macOS runners.
// tests/Gvx.Tests/HostfsKqueueGoldenTests.cs replays the scenarios.

package main

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	unix "gvx.oracle/kqfakeunix"
)

type hostKind uint8

const (
	hostKindRegular hostKind = iota + 1
	hostKindDir
	hostKindSymlink
	hostKindOther
)

type hostID struct {
	dev uint64
	ino uint64
}

type hostInfo struct {
	kind         hostKind
	id           hostID
	size         int64
	mtime, ctime time.Time
	nlink        uint32
}

type dirPin struct{ h int }

type inode struct{ id hostID }

type entry struct{}

// kqWs is the workspace of a watched file: lookupIn and openRegularWithAttr.
type kqWs struct {
	// files maps a guest path to a host file that the open returns, or to
	// nil for a failed lookup.
	files map[string]*os.File
}

func (w *kqWs) lookupIn(parent, name string) (entry, error) {
	if w.files[joinRelPath(parent, name)] == nil {
		unix.Note(fmt.Sprintf("lookupIn %s %s -> enoent", parent, name))
		return entry{}, os.ErrNotExist
	}
	unix.Note(fmt.Sprintf("lookupIn %s %s -> ok", parent, name))
	return entry{}, nil
}

func (w *kqWs) openRegularWithAttr(rel string, e entry, flags int) (*os.File, error) {
	f := w.files[rel]
	unix.Fake.Labels[int(f.Fd())] = "file:" + rel
	return f, nil
}

func joinRelPath(parent, name string) string {
	if parent == "." {
		return name
	}
	return parent + "/" + name
}

type watchEntry struct {
	name        string
	isDir       bool
	dead        atomic.Bool
	pin         *dirPin
	ws          *kqWs
	ino         *inode
	seq         uint64
	parent      string
	hasParent   bool
	backendData any
}

func (e *watchEntry) selfNames() (string, string, bool) {
	return e.parent, e.name, e.hasParent
}

func (e *watchEntry) scheduleRetry() { unix.Note("retry " + e.name) }

func (e *watchEntry) rescan() { unix.Note("rescan " + e.name) }

// watchBackend is the result type of newWatchBackend.
type watchBackend interface{ holdsPins() bool }

type hostWatcher struct{}

func (*hostWatcher) pollInterval() time.Duration { return 200 * time.Millisecond }

const pollDutyFactor = 3

func pollDelay(interval, pass time.Duration) time.Duration {
	return max(interval, pollDutyFactor*pass)
}

var (
	w       *bufio.Writer
	entries = map[string]*watchEntry{}
	be      *kqBackend
	seq     uint64
)

func out(format string, args ...any) { fmt.Fprintf(w, format+"\n", args...) }

func errText(err error) string {
	if err == nil {
		return "ok"
	}
	if errors.Is(err, os.ErrClosed) {
		return "closed"
	}
	if errors.Is(err, os.ErrInvalid) {
		return "invalid"
	}
	var en syscall.Errno
	if errors.As(err, &en) {
		return fmt.Sprintf("errno %d", int(en))
	}
	return "error " + err.Error()
}

// state prints the bookkeeping of the backend: the registrations, the
// fallback set, and the children of each directory entry.
func state() {
	var fb []string
	for e := range be.fallback {
		fb = append(fb, e.name)
	}
	sort.Strings(fb)
	var names []string
	for n := range entries {
		names = append(names, n)
	}
	sort.Strings(names)
	var parts []string
	for _, n := range names {
		st, _ := entries[n].backendData.(*kqState)
		if st == nil {
			parts = append(parts, n+"=-")
			continue
		}
		self := "-"
		if st.self != nil {
			self = unix.Fake.Labels[st.self.fd]
		}
		var kids []string
		for c, r := range st.children {
			kids = append(kids, c+":"+unix.Fake.Labels[r.fd])
		}
		sort.Strings(kids)
		if len(kids) > 8 {
			kids = []string{fmt.Sprintf("%d children", len(kids))}
		}
		parts = append(parts, fmt.Sprintf("%s=%s[%s]", n, self, strings.Join(kids, ",")))
	}
	out("  state regs=%d fallback=[%s] idle=%t %s", be.kqueueRegistrations(), strings.Join(fb, ","), be.idle(), strings.Join(parts, " "))
}

func flush() {
	for _, l := range unix.Flush() {
		out("  %s", l)
	}
}

// dir adds a scripted host directory whose pin is descriptor h.
func dir(h int, label string, files map[string]unix.HostFile) {
	unix.Fake.Dirs[h] = files
	unix.Fake.Labels[h] = label
}

func newDirEntry(name string, h int, id uint64) *watchEntry {
	seq++
	e := &watchEntry{name: name, isDir: true, pin: &dirPin{h: h}, ino: &inode{id: hostID{dev: 1, ino: id}}, seq: seq, hasParent: true, parent: "."}
	entries[name] = e
	return e
}

func newFileEntry(name string, ws *kqWs, id uint64) *watchEntry {
	seq++
	e := &watchEntry{name: name, ws: ws, ino: &inode{id: hostID{dev: 1, ino: id}}, seq: seq, hasParent: true, parent: "."}
	entries[name] = e
	return e
}

func add(e *watchEntry) {
	err := be.add(e)
	out("add %s => %s", e.name, errText(err))
	flush()
	state()
}

func remove(e *watchEntry) {
	be.remove(e)
	out("remove %s", e.name)
	flush()
	state()
}

// snap builds a snapshot: each item is name:kind:ino:size:mtime, with kind
// r (regular), d (dir), l (symlink), or h (hidden regular).
func snap(items ...string) dirSnapshot {
	s := make(dirSnapshot)
	for _, it := range items {
		var name, kind string
		var ino uint64
		var size, mtime int64
		f := strings.Split(it, ":")
		name, kind = f[0], f[1]
		fmt.Sscan(f[2], &ino)
		fmt.Sscan(f[3], &size)
		fmt.Sscan(f[4], &mtime)
		st := nameStat{id: hostID{dev: 1, ino: ino}, size: size, mtime: mtime, guest: name}
		switch kind {
		case "r":
			st.kind = hostKindRegular
		case "d":
			st.kind = hostKindDir
		case "l":
			st.kind = hostKindSymlink
		case "h":
			st.kind = hostKindRegular
			st.hidden = true
		}
		s[name] = st
	}
	return s
}

func synced(e *watchEntry, label string, s dirSnapshot) {
	be.synced(e, s)
	out("synced %s %s", e.name, label)
	flush()
	state()
}

func newBackend(label string) {
	unix.Reset()
	entries = map[string]*watchEntry{}
	seq = 0
	kq, _ := unix.Kqueue()
	unix.CloseOnExec(kq)
	be = &kqBackend{hw: &hostWatcher{}, kq: kq, regs: make(map[int]*kqReg), fallback: make(map[*watchEntry]struct{})}
	out("== %s", label)
	flush()
}

func hf(ino uint64, size, mtime int64) unix.HostFile {
	return unix.HostFile{Dev: 1, Ino: ino, Size: size, Mtim: mtime}
}

func scenarioBasic() {
	newBackend("basic")
	dir(100, "d1", map[string]unix.HostFile{
		".": hf(10, 0, 0),
		"a": hf(11, 1, 5), "b": hf(12, 2, 5), "c": hf(13, 3, 5),
	})
	e := newDirEntry("d1", 100, 10)
	add(e)
	synced(e, "first", snap("a:r:11:1:5", "b:r:12:2:5", "c:h:13:3:5", "s:d:14:0:5", "l:l:15:0:5"))
	synced(e, "again", snap("a:r:11:1:5", "b:r:12:2:5", "c:h:13:3:5", "s:d:14:0:5", "l:l:15:0:5"))
	// b replaced by another file, c no longer hidden, a gone, d new and
	// written between the scan and the open, e missing on the host, f
	// replaced between the scan and the open.
	unix.Fake.Dirs[100]["b"] = hf(16, 2, 5)
	unix.Fake.Dirs[100]["c"] = hf(13, 3, 5)
	unix.Fake.Dirs[100]["d"] = hf(17, 9, 6)
	unix.Fake.Dirs[100]["f"] = hf(19, 1, 5)
	delete(unix.Fake.Dirs[100], "a")
	synced(e, "changes", snap("b:r:16:2:5", "c:r:13:3:5", "d:r:17:1:5", "e:r:18:1:5", "f:r:20:1:5"))
	// The missing names arrive; f has its scanned identity now.
	unix.Fake.Dirs[100]["e"] = hf(18, 1, 5)
	unix.Fake.Dirs[100]["f"] = hf(20, 1, 5)
	synced(e, "complete", snap("b:r:16:2:5", "c:r:13:3:5", "d:r:17:9:6", "e:r:18:1:5", "f:r:20:1:5"))
	// A registration fails, and an fstat fails.
	unix.Fake.Dirs[100]["g"] = hf(21, 1, 5)
	unix.Fake.Dirs[100]["h"] = hf(22, 1, 5)
	unix.Fake.FailKevent[unix.Fake.Next] = syscall.ENOMEM
	unix.Fake.FailFstat[unix.Fake.Next+1] = syscall.EIO
	synced(e, "failures", snap("b:r:16:2:5", "c:r:13:3:5", "d:r:17:9:6", "e:r:18:1:5", "f:r:20:1:5", "g:r:21:1:5", "h:r:22:1:5"))
	// A file turns into a directory, and an interrupted registration
	// repeats.
	unix.Fake.IntrKevent = 1
	synced(e, "kinds", snap("b:d:16:2:5", "c:r:13:3:5", "d:r:17:9:6", "e:r:18:1:5", "f:r:20:1:5", "g:r:21:1:5", "h:r:22:1:5"))
	e.dead.Store(true)
	synced(e, "dead", snap())
	e.dead.Store(false)
	pin := e.pin
	e.pin = nil
	synced(e, "nopin", snap())
	e.pin = pin
	remove(e)
	synced(e, "removed", snap("c:r:13:3:5"))
	remove(e)
}

func scenarioBounds() {
	newBackend("children bound")
	files := map[string]unix.HostFile{".": hf(10, 0, 0)}
	var items []string
	for i := 0; i < 300; i++ {
		n := fmt.Sprintf("n%03d", i)
		files[n] = hf(uint64(1000+i), 1, 5)
		items = append(items, fmt.Sprintf("%s:r:%d:1:5", n, 1000+i))
	}
	dir(100, "d1", files)
	e := newDirEntry("d1", 100, 10)
	add(e)
	unix.Fake.Quiet = true
	synced(e, "300 files", snap(items...))
	synced(e, "300 files again", snap(items...))
	synced(e, "250 files", snap(items[50:]...))
	unix.Fake.Quiet = false
	remove(e)

	newBackend("registration bound")
	unix.Fake.Quiet = true
	var es []*watchEntry
	for d := 0; d < 17; d++ {
		files := map[string]unix.HostFile{".": hf(uint64(10+d), 0, 0)}
		var items []string
		for i := 0; i < 250; i++ {
			n := fmt.Sprintf("n%03d", i)
			ino := uint64(100000 + d*1000 + i)
			files[n] = hf(ino, 1, 5)
			items = append(items, fmt.Sprintf("%s:r:%d:1:5", n, ino))
		}
		h := 100 + d
		dir(h, fmt.Sprintf("d%d", d), files)
		e := newDirEntry(fmt.Sprintf("d%02d", d), h, uint64(10+d))
		es = append(es, e)
		add(e)
		synced(e, "250 files", snap(items...))
	}
	unix.Fake.Quiet = false
	remove(es[0])
	unix.Fake.Quiet = true
	synced(es[16], "after a removal", snapOf(116))
	unix.Fake.Quiet = false
	be.close()
	out("close")
	flush()
	state()
}

// snapOf rebuilds the snapshot of scripted directory h.
func snapOf(h int) dirSnapshot {
	var items []string
	for n, f := range unix.Fake.Dirs[h] {
		if n == "." {
			continue
		}
		items = append(items, fmt.Sprintf("%s:r:%d:%d:%d", n, f.Ino, f.Size, f.Mtim))
	}
	return snap(items...)
}

func scenarioFiles() {
	newBackend("files")
	tmp, err := os.MkdirTemp("", "kqshadow-")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(tmp)
	p := filepath.Join(tmp, "x")
	if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
		panic(err)
	}
	fx, err := os.Open(p)
	if err != nil {
		panic(err)
	}
	ws := &kqWs{files: map[string]*os.File{"x": fx}}
	x := newFileEntry("x", ws, 30)
	add(x)
	missing := newFileEntry("y", ws, 31)
	add(missing)
	root := newFileEntry("root", ws, 32)
	root.hasParent = false
	add(root)
	synced(x, "file", snap("q:r:1:1:1"))
	remove(missing)
	remove(x)
	_, ferr := fx.Stat()
	out("  file x closed=%t", ferr != nil)
	remove(root)
}

func scenarioErrors() {
	newBackend("errors")
	dir(100, "d1", map[string]unix.HostFile{".": {Err: syscall.EACCES}})
	e := newDirEntry("d1", 100, 10)
	add(e)
	dir(101, "d2", map[string]unix.HostFile{".": hf(11, 0, 0)})
	e2 := newDirEntry("d2", 101, 11)
	unix.Fake.FailKevent[unix.Fake.Next] = syscall.EBADF
	add(e2)
	unix.Fake.IntrKevent = 2
	add(e2)
	dir(102, "d3", map[string]unix.HostFile{".": hf(12, 0, 0), "a": hf(13, 1, 1)})
	e3 := newDirEntry("d3", 102, 12)
	add(e3)
	synced(e3, "one", snap("a:r:13:1:1"))
	be.close()
	out("close")
	flush()
	state()
	dir(103, "d4", map[string]unix.HostFile{".": hf(14, 0, 0)})
	e4 := newDirEntry("d4", 103, 14)
	add(e4)
	synced(e3, "closed", snap("a:r:13:1:1", "b:r:14:1:1"))
	be.close()
	out("close again")
	flush()
	state()
}

func main() {
	f, err := os.Create(os.Args[1])
	if err != nil {
		panic(err)
	}
	w = bufio.NewWriter(f)
	scenarioBasic()
	scenarioBounds()
	scenarioFiles()
	scenarioErrors()
	if err := w.Flush(); err != nil {
		panic(err)
	}
	if err := f.Close(); err != nil {
		panic(err)
	}
}
