// Package unix is a scripted stand-in for the kqueue calls of
// internal/xsys/unix on darwin. The hostfskqueue golden step builds
// pkg/sentry/fsimpl/hostfs/watcher_darwin.go on Linux against it (see
// oracle/golden_hostfskqueue.go), so the bookkeeping of the macOS watcher
// backend runs without a Darwin kernel. Every call goes to a log that the
// emitter prints; tests/Gvx.Tests/HostfsKqueueGoldenTests.cs keeps an
// identical fake.
//
// The constants carry the darwin values; oracle/golden_hostfsdarwin.go pins
// them against the real package.
package unix

import (
	"fmt"
	"sort"
	"strings"
	"syscall"
)

// Darwin values of the kqueue and open constants.
const (
	EVFILT_VNODE = -0x4
	EVFILT_USER  = -0xa
	EV_ADD       = 0x1
	EV_ENABLE    = 0x4
	EV_CLEAR     = 0x20
	NOTE_DELETE  = 0x1
	NOTE_WRITE   = 0x2
	NOTE_EXTEND  = 0x4
	NOTE_ATTRIB  = 0x8
	NOTE_LINK    = 0x10
	NOTE_RENAME  = 0x20
	NOTE_REVOKE  = 0x40
	NOTE_TRIGGER = 0x1000000
	O_EVTONLY    = 0x8000
	O_DIRECTORY  = 0x100000
	O_NOFOLLOW   = 0x100
	O_CLOEXEC    = 0x1000000
)

// EINTR is the errno of an interrupted call (4 on Linux and darwin).
const EINTR = syscall.EINTR

// Kevent_t is the darwin struct kevent.
type Kevent_t struct {
	Ident  uint64
	Filter int16
	Flags  uint16
	Fflags uint32
	Data   int64
	Udata  *byte
}

// Timespec is the darwin struct timespec.
type Timespec struct {
	Sec  int64
	Nsec int64
}

// Stat_t holds the fields of struct stat that the backend reads.
type Stat_t struct {
	Dev  int32
	Ino  uint64
	Size int64
	Mtim Timespec
}

// NsecToTimespec converts nanoseconds to a Timespec.
func NsecToTimespec(n int64) Timespec { return Timespec{Sec: n / 1e9, Nsec: n % 1e9} }

// TimespecToNsec converts a Timespec to nanoseconds.
func TimespecToNsec(ts Timespec) int64 { return ts.Sec*1e9 + ts.Nsec }

// HostFile is one name of a scripted host directory.
type HostFile struct {
	Dev  int32
	Ino  uint64
	Size int64
	Mtim int64
	// Err fails the open with this errno.
	Err syscall.Errno
}

// Fake is the scripted kernel.
var Fake = struct {
	// Dirs maps a directory descriptor to its names.
	Dirs map[int]map[string]HostFile
	// Labels names descriptors in the log.
	Labels map[int]string
	// Open maps an open descriptor to the state it was opened at.
	Open map[int]HostFile
	// Next is the next descriptor that an open returns.
	Next int
	// FailKevent fails the next registration of these descriptors.
	FailKevent map[int]syscall.Errno
	// IntrKevent interrupts the next n change calls once each.
	IntrKevent int
	// FailFstat fails fstat of these descriptors.
	FailFstat map[int]syscall.Errno
	// Quiet counts calls instead of logging them.
	Quiet  bool
	Counts map[string]int
	Log    []string
	closed []string
}{}

// Reset clears the fake.
func Reset() {
	Fake.Dirs = map[int]map[string]HostFile{}
	Fake.Labels = map[int]string{}
	Fake.Open = map[int]HostFile{}
	Fake.Next = 1000
	Fake.FailKevent = map[int]syscall.Errno{}
	Fake.IntrKevent = 0
	Fake.FailFstat = map[int]syscall.Errno{}
	Fake.Quiet = false
	Fake.Counts = map[string]int{}
	Fake.Log = nil
	Fake.closed = nil
}

func label(fd int) string {
	if l, ok := Fake.Labels[fd]; ok {
		return l
	}
	return fmt.Sprint(fd)
}

func logf(kind, format string, args ...any) {
	if Fake.Quiet {
		Fake.Counts[kind]++
		return
	}
	Fake.Log = append(Fake.Log, fmt.Sprintf(format, args...))
}

// Note logs a call of the emitter in the order of the host calls.
func Note(s string) { logf("note", "%s", s) }

// Flush returns the log of the last operation. Closes come last and sorted,
// because the backend closes descriptors in map order.
func Flush() []string {
	out := Fake.Log
	sort.Strings(Fake.closed)
	switch n := len(Fake.closed); {
	case n > 16:
		out = append(out, fmt.Sprintf("close %d descriptors", n))
	case n > 0:
		out = append(out, "close "+strings.Join(Fake.closed, " "))
	}
	if Fake.Quiet {
		var keys []string
		for k := range Fake.Counts {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var parts []string
		for _, k := range keys {
			parts = append(parts, fmt.Sprintf("%s=%d", k, Fake.Counts[k]))
		}
		if len(parts) > 0 {
			out = append(out, "counts "+strings.Join(parts, " "))
		}
		Fake.Counts = map[string]int{}
	}
	Fake.Log = nil
	Fake.closed = nil
	return out
}

// Kqueue returns the kqueue descriptor.
func Kqueue() (int, error) {
	fd := Fake.Next
	Fake.Next++
	Fake.Labels[fd] = "kq"
	logf("kqueue", "kqueue -> kq")
	return fd, nil
}

// CloseOnExec logs the flag.
func CloseOnExec(fd int) { logf("cloexec", "cloexec %s", label(fd)) }

// Kevent logs the changes and fails as scripted. A wait for events is not
// scripted: the emitter never runs the goroutine of the backend.
func Kevent(kq int, changes, events []Kevent_t, timeout *Timespec) (int, error) {
	if len(events) > 0 {
		panic("kqfake: a wait for events")
	}
	var parts []string
	var fail syscall.Errno
	for _, c := range changes {
		parts = append(parts, fmt.Sprintf("%s/%d/%#x/%#x", label(int(c.Ident)), c.Filter, c.Flags, c.Fflags))
		if c.Filter == EVFILT_VNODE {
			if e, ok := Fake.FailKevent[int(c.Ident)]; ok {
				delete(Fake.FailKevent, int(c.Ident))
				fail = e
			}
		}
	}
	if Fake.IntrKevent > 0 {
		Fake.IntrKevent--
		logf("kevent", "kevent %s [%s] -> errno %d", label(kq), strings.Join(parts, " "), int(EINTR))
		return -1, EINTR
	}
	if fail != 0 {
		logf("kevent", "kevent %s [%s] -> errno %d", label(kq), strings.Join(parts, " "), int(fail))
		return -1, fail
	}
	logf("kevent", "kevent %s [%s] -> 0", label(kq), strings.Join(parts, " "))
	return 0, nil
}

// OpenatRetry opens a scripted name below dirfd.
func OpenatRetry(dirfd int, name string, flags int, perm uint32) (int, error) {
	f, ok := Fake.Dirs[dirfd][name]
	if !ok {
		f.Err = syscall.ENOENT
	}
	if f.Err != 0 {
		logf("openat", "openat %s %q %#x -> errno %d", label(dirfd), name, flags, int(f.Err))
		return -1, f.Err
	}
	fd := Fake.Next
	Fake.Next++
	Fake.Labels[fd] = fmt.Sprintf("f%d", fd-1000)
	Fake.Open[fd] = f
	logf("openat", "openat %s %q %#x -> %s", label(dirfd), name, flags, label(fd))
	return fd, nil
}

// Fstat returns the state that the descriptor was opened at.
func Fstat(fd int, st *Stat_t) error {
	if e, ok := Fake.FailFstat[fd]; ok {
		logf("fstat", "fstat %s -> errno %d", label(fd), int(e))
		return e
	}
	f := Fake.Open[fd]
	*st = Stat_t{Dev: f.Dev, Ino: f.Ino, Size: f.Size, Mtim: NsecToTimespec(f.Mtim)}
	logf("fstat", "fstat %s -> ok", label(fd))
	return nil
}

// Close logs the close of a descriptor.
func Close(fd int) error {
	if Fake.Quiet {
		Fake.Counts["close"]++
	} else {
		Fake.closed = append(Fake.closed, label(fd))
	}
	delete(Fake.Open, fd)
	return nil
}
