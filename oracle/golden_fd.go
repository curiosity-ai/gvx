package main

// Golden data for pkg/fd: scripts over pipes, socketpairs, and temporary
// files (see golden_hostscript.go).

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"z.gfire.dev/gvx/pkg/fd"
)

const hostFdScript = `
# Blocking pipe: write, read, EOF after the writer closes.
pipe r w
write w 1 10
read r 4
read r 64
write w 2 0
read r 0
close w
read r 16
close w
close r
read r 4
write r 1 4
valid r

reset
# Broken pipe and pipes that do not seek.
pipe r w
close r
write w 3 5
pipe r w
readat r 4 0
writeat w 1 4 0

reset
# Non-blocking pipe: EAGAIN on an empty pipe, a partial write when full.
pipe r w nb
read r 8
write w 4 70000
read r 65536
read r 10
write w 5 100
read r 100
read r 1

reset
# Regular files: ReadAt, WriteAt, short reads, negative offsets.
tmp f
write f 6 100
readat f 10 0
readat f 50 90
readat f 10 100
readat f 10 1000
writeat f 7 20 200
readat f 300 0
readat f 120 100
writeat f 7 5 -1
readat f 5 -1
read f 10
writeat f 8 0 5
readat f 0 0

reset
# Release and File.
tmp f
write f 9 32
file f g
readat g 32 0
release f
valid f
read f 4
close f
file g h
close g
readat h 8 8

reset
# Open and OpenAt.
mkfile a 10 40
open f a 0 0
read f 40
open g missing 0 0
open g a 0xc2 0o644
open g new 0xc2 0o600
write g 11 7
dir d
openat h d a 0 0
read h 8
openat h d nope 0 0
openat h d new 0 0
read h 100
close d
openat h d a 0 0
openat h f x 0x40 0o644
mkdir dir1
open g dir1 0 0
read g 10
open g dir1 2 0

reset
# Socketpairs.
spair a b stream
write a 13 50
read b 20
read b 100
shutdown a wr
read b 10
spair a b dgram
write a 14 30
write a 15 40
read b 10
read b 100
spair a b seqpacket nb
read b 10
write a 16 0
read b 10
close a
read b 10

reset
# HostHandle.
mkfile img 17 64
hh h img 0 0
hhreadat h 16 8
hhreadat h 16 60
hhreadat h 16 64
hhwriteat h 18 4 0
hh w img 2 0
hhwriteat w 18 4 0
hhreadat h 8 0
hhdup w x
hhclose w
hhclose w
hhreadat w 4 0
hhwriteat w 1 1 0
hhdup w y
hhrelease w
hhrawvalid w
hhreadat x 4 0
hhrelease x
hhrawvalid x
hhrelease x
hh m missing 0 0
`

func init() {
	registerGolden("fd", func(dir string) error {
		return runHostScript(filepath.Join(dir, "script.txt"), hostFdScript)
	})

	hostOps["tmp"] = func(s *hostState, a []string) string {
		f, err := os.CreateTemp(s.dir, "tmp")
		if err != nil {
			return hostErr(err)
		}
		defer f.Close()
		nf, err := fd.NewFromFile(f)
		if err != nil {
			return hostErr(err)
		}
		if old, ok := s.fds[a[0]]; ok {
			old.Close()
		}
		s.fds[a[0]] = nf
		return "0"
	}
	hostOps["write"] = func(s *hostState, a []string) string {
		n, err := s.fd(a[0]).Write(hostPattern(hostAtoi(a[2]), hostAtoi(a[1])))
		return fmt.Sprintf("%d %s", n, hostErr(err))
	}
	hostOps["read"] = func(s *hostState, a []string) string {
		b := make([]byte, hostAtoi(a[1]))
		n, err := s.fd(a[0]).Read(b)
		return fmt.Sprintf("%d %s %s", n, hostErr(err), hostDigest(b[:n]))
	}
	hostOps["readat"] = func(s *hostState, a []string) string {
		b := make([]byte, hostAtoi(a[1]))
		n, err := s.fd(a[0]).ReadAt(b, int64(hostAtoi(a[2])))
		return fmt.Sprintf("%d %s %s", n, hostErr(err), hostDigest(b[:n]))
	}
	hostOps["writeat"] = func(s *hostState, a []string) string {
		n, err := s.fd(a[0]).WriteAt(hostPattern(hostAtoi(a[2]), hostAtoi(a[1])), int64(hostAtoi(a[3])))
		return fmt.Sprintf("%d %s", n, hostErr(err))
	}
	hostOps["close"] = func(s *hostState, a []string) string {
		return hostErr(s.fd(a[0]).Close())
	}
	hostOps["release"] = func(s *hostState, a []string) string {
		raw := s.fd(a[0]).Release()
		if raw < 0 {
			return "-1"
		}
		return hostErr(syscall.Close(raw))
	}
	hostOps["valid"] = func(s *hostState, a []string) string {
		return fmt.Sprint(s.raw(a[0]) >= 0)
	}
	hostOps["file"] = func(s *hostState, a []string) string {
		f, err := s.fd(a[0]).File()
		if err != nil {
			return hostErr(err)
		}
		defer f.Close()
		nf, err := fd.NewFromFile(f)
		if err != nil {
			return hostErr(err)
		}
		if old, ok := s.fds[a[1]]; ok {
			old.Close()
		}
		s.fds[a[1]] = nf
		return "0"
	}
	hostOps["open"] = func(s *hostState, a []string) string {
		f, err := fd.Open(filepath.Join(s.dir, a[1]), hostAtoi(a[2]), uint32(hostOctal(a[3])))
		if err != nil {
			return hostErr(err)
		}
		if old, ok := s.fds[a[0]]; ok {
			old.Close()
		}
		s.fds[a[0]] = f
		return "0"
	}
	hostOps["dir"] = func(s *hostState, a []string) string {
		f, err := fd.Open(s.dir, syscall.O_RDONLY|syscall.O_DIRECTORY, 0)
		if err != nil {
			return hostErr(err)
		}
		if old, ok := s.fds[a[0]]; ok {
			old.Close()
		}
		s.fds[a[0]] = f
		return "0"
	}
	hostOps["openat"] = func(s *hostState, a []string) string {
		f, err := fd.OpenAt(s.fd(a[1]), a[2], hostAtoi(a[3]), uint32(hostOctal(a[4])))
		if err != nil {
			return hostErr(err)
		}
		if old, ok := s.fds[a[0]]; ok {
			old.Close()
		}
		s.fds[a[0]] = f
		return "0"
	}

	hostOps["hh"] = func(s *hostState, a []string) string {
		h, err := fd.OpenHostPath(filepath.Join(s.dir, a[1]), hostAtoi(a[2]), uint32(hostOctal(a[3])))
		if err != nil {
			return hostHHErr(err)
		}
		s.extra[a[0]] = hostHandleSlot{h}
		return "0"
	}
	hostOps["hhreadat"] = func(s *hostState, a []string) string {
		b := make([]byte, hostAtoi(a[1]))
		n, err := s.extra[a[0]].(hostHandleSlot).ReadAt(b, int64(hostAtoi(a[2])))
		return fmt.Sprintf("%d %s %s", n, hostHHErr(err), hostDigest(b[:max(n, 0)]))
	}
	hostOps["hhwriteat"] = func(s *hostState, a []string) string {
		n, err := s.extra[a[0]].(hostHandleSlot).WriteAt(hostPattern(hostAtoi(a[2]), hostAtoi(a[1])), int64(hostAtoi(a[3])))
		return fmt.Sprintf("%d %s", n, hostHHErr(err))
	}
	hostOps["hhdup"] = func(s *hostState, a []string) string {
		h, err := s.extra[a[0]].(hostHandleSlot).Dup()
		if err != nil {
			return hostHHErr(err)
		}
		s.extra[a[1]] = hostHandleSlot{h}
		return "0"
	}
	hostOps["hhclose"] = func(s *hostState, a []string) string {
		return hostHHErr(s.extra[a[0]].(hostHandleSlot).Close())
	}
	hostOps["hhrelease"] = func(s *hostState, a []string) string {
		raw, err := s.extra[a[0]].(hostHandleSlot).Release()
		if err != nil {
			return hostHHErr(err)
		}
		return hostErr(syscall.Close(int(raw)))
	}
	hostOps["hhrawvalid"] = func(s *hostState, a []string) string {
		_, err := s.extra[a[0]].(hostHandleSlot).RawHandle()
		return hostHHErr(err)
	}
}

type hostHandleSlot struct{ *fd.HostHandle }

func (h hostHandleSlot) hostCleanup() { h.Close() }

// hostHHErr formats HostHandle errors: "closed" for the closed-handle error,
// otherwise the wrapped errno.
func hostHHErr(err error) string {
	if err != nil && strings.Contains(err.Error(), "host handle is closed") {
		return "closed"
	}
	return hostErr(err)
}

func hostOctal(s string) int {
	if strings.HasPrefix(s, "0o") {
		var v int
		fmt.Sscanf(s[2:], "%o", &v)
		return v
	}
	return hostAtoi(s)
}
