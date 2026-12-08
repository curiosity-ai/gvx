package main

// Golden data for pkg/rawfile: scripts over pipes, socketpairs, and eventfds
// (see golden_hostscript.go), plus iovec list shapes.

import (
	"encoding/binary"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"z.gfire.dev/gvx/pkg/rawfile"
)

const hostRawfileScript = `
# NonBlockingWrite and NonBlockingWriteIovec.
pipe r w nb
nbwrite w 1 10
nbwrite w 1 0
read r 100
nbwritev w 2 5,0,7,1
read r 100
nbwrite w 3 70000
nbwrite w 3 1
nbwritev w 3 1,2
read r 65536
close r
nbwrite w 4 4
nbwritev w 4 4

reset
# BlockingRead returns data at once or after a delayed writer.
pipe r w nb
write w 5 20
blockingread r 8
blockingread r 100
bgwrite w 6 33 30
blockingread r 100
close w
blockingread r 10

reset
# BlockingPoll.
pipe r w nb
blockingpoll r 1 0
blockingpoll w 4 0
write w 7 3
blockingpoll r 1 0
blockingpoll r 1 -1
close w
blockingpoll r 1 0
blockingpoll r 4 0

reset
# BlockingPollUntilStopped and the readers built on it.
eventfd e
pipe r w nb
write w 8 6
pollstop e r 1
read r 6
bgwrite w 9 12 30
pollstop e r 1
read r 100
bgsignal e 30
pollstop e r 1
pollstop e r 1
readvstop e r 4,4
spair a b dgram nb
recvmmsgstop e b 4 16
eventfd e
write a 10 5
write a 11 30
write a 12 0
recvmmsgstop e b 4 16
bgwrite a 13 9 30
recvmmsgstop e b 2 16
bgwrite w 14 10 30
readvstop e r 3,0,4
read r 10
close w
pollstop e r 1
readvstop e r 4

reset
# NonBlockingSendMMsg.
spair a b dgram nb
sendmmsg a 3 15 20
read b 100
read b 100
read b 100
read b 100
close b
sendmmsg a 2 16 4

reset
# AppendIovecFromBytes.
appendiov 4 3,0,5
appendiov 2 3,4,5,6
appendiov 1 1,2,0,3
appendiov 3 7,7,7,7,7

reset
# GetMTU of a missing device.
getmtu gvx-no-such0
getmtu 0123456789abcdefXYZ
`

func init() {
	registerGolden("rawfile", func(dir string) error {
		return runHostScript(filepath.Join(dir, "script.txt"), hostRawfileScript)
	})

	// appendiov <max> <lens> appends pattern pieces with AppendIovecFromBytes
	// and prints the iovec lengths and the digest of their joined contents.
	hostOps["appendiov"] = func(s *hostState, a []string) string {
		max := hostAtoi(a[0])
		parts := hostSplit(hostPattern(hostSum(a[1]), 99), a[1])
		iovs := rawfile.AppendIovecFromBytes(nil, []byte{0}, 1)[:0]
		for _, p := range parts {
			iovs = rawfile.AppendIovecFromBytes(iovs, p, max)
		}
		var lens []string
		var all []byte
		for _, iov := range iovs {
			lens = append(lens, fmt.Sprint(iov.Len))
			all = append(all, unsafe.Slice(iov.Base, iov.Len)...)
		}
		return fmt.Sprintf("%d %s %s", len(iovs), strings.Join(lens, ","), hostDigest(all))
	}

	hostOps["nbwrite"] = func(s *hostState, a []string) string {
		return hostErr(errnoOrNil(rawfile.NonBlockingWrite(s.raw(a[0]), hostPattern(hostAtoi(a[2]), hostAtoi(a[1])))))
	}
	hostOps["nbwritev"] = func(s *hostState, a []string) string {
		parts := hostSplit(hostPattern(hostSum(a[2]), hostAtoi(a[1])), a[2])
		iovs := rawfile.AppendIovecFromBytes(nil, []byte{0}, 1)[:0]
		for _, p := range parts {
			iovs = rawfile.AppendIovecFromBytes(iovs, p, rawfile.MaxIovs)
		}
		return hostErr(errnoOrNil(rawfile.NonBlockingWriteIovec(s.raw(a[0]), iovs)))
	}
	hostOps["blockingread"] = func(s *hostState, a []string) string {
		b := make([]byte, hostAtoi(a[1]))
		n, e := rawfile.BlockingRead(s.raw(a[0]), b)
		return fmt.Sprintf("%d %s %s", n, hostErr(errnoOrNil(e)), hostDigest(b[:max(n, 0)]))
	}
	// bgwrite <slot> <seed> <len> <ms> writes from another goroutine after ms milliseconds.
	hostOps["bgwrite"] = func(s *hostState, a []string) string {
		fdv, data, ms := s.raw(a[0]), hostPattern(hostAtoi(a[2]), hostAtoi(a[1])), hostAtoi(a[3])
		go func() {
			time.Sleep(time.Duration(ms) * time.Millisecond)
			syscall.Write(fdv, data)
		}()
		return "0"
	}
	hostOps["blockingpoll"] = func(s *hostState, a []string) string {
		ev := rawfile.PollEvent{FD: int32(s.raw(a[0])), Events: int16(hostAtoi(a[1]))}
		var ts *syscall.Timespec
		if ms := hostAtoi(a[2]); ms >= 0 {
			t := syscall.NsecToTimespec(int64(ms) * 1e6)
			ts = &t
		}
		// A signal (Go's preemption, .NET's GC) can interrupt ppoll at any
		// time; the result then depends on timing, so retry as callers do.
		n, e := hostBlockingPoll(&ev, ts)
		for e == syscall.EINTR {
			n, e = hostBlockingPoll(&ev, ts)
		}
		return fmt.Sprintf("%d %s %#x", n, hostErr(errnoOrNil(e)), uint16(ev.Revents))
	}
	hostOps["eventfd"] = func(s *hostState, a []string) string {
		r, _, e := syscall.Syscall(syscall.SYS_EVENTFD2, 0, syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
		if e != 0 {
			return hostErr(e)
		}
		s.put(a[0], int(r))
		return "0"
	}
	hostOps["bgsignal"] = func(s *hostState, a []string) string {
		fdv, ms := s.raw(a[0]), hostAtoi(a[1])
		go func() {
			time.Sleep(time.Duration(ms) * time.Millisecond)
			var b [8]byte
			binary.NativeEndian.PutUint64(b[:], 1)
			syscall.Write(fdv, b[:])
		}()
		return "0"
	}
	hostOps["pollstop"] = func(s *hostState, a []string) string {
		// Retry EINTR, as BlockingReadvUntilStopped and friends do.
		stopped, e := rawfile.BlockingPollUntilStopped(s.raw(a[0]), s.raw(a[1]), int16(hostAtoi(a[2])))
		for e == syscall.EINTR {
			stopped, e = rawfile.BlockingPollUntilStopped(s.raw(a[0]), s.raw(a[1]), int16(hostAtoi(a[2])))
		}
		return fmt.Sprintf("%t %s", stopped, hostErr(errnoOrNil(e)))
	}
	hostOps["readvstop"] = func(s *hostState, a []string) string {
		bufs := hostSplit(make([]byte, hostSum(a[2])), a[2])
		iovs := rawfile.AppendIovecFromBytes(nil, []byte{0}, 1)[:0]
		for _, b := range bufs {
			if len(b) == 0 {
				// IovecFromBytes needs a non-empty slice; clear a placeholder instead.
				iovs = append(iovs, rawfile.IovecFromBytes([]byte{0}))
				iovs[len(iovs)-1].Base = nil
				iovs[len(iovs)-1].SetLen(0)
				continue
			}
			iovs = append(iovs, rawfile.IovecFromBytes(b))
		}
		n, e := rawfile.BlockingReadvUntilStopped(s.raw(a[0]), s.raw(a[1]), iovs)
		var got []byte
		for _, b := range bufs {
			got = append(got, b...)
		}
		return fmt.Sprintf("%d %s %s", n, hostErr(errnoOrNil(e)), hostDigest(got[:max(n, 0)]))
	}
	hostOps["recvmmsgstop"] = func(s *hostState, a []string) string {
		count, size := hostAtoi(a[2]), hostAtoi(a[3])
		msgs := make([]rawfile.MMsgHdr, count)
		bufs := make([][]byte, count)
		iovs := rawfile.AppendIovecFromBytes(nil, []byte{0}, 1)[:0]
		for i := range msgs {
			bufs[i] = make([]byte, size)
			iovs = append(iovs, rawfile.IovecFromBytes(bufs[i]))
		}
		for i := range msgs {
			msgs[i].Msg.Iov = &iovs[i]
			msgs[i].Msg.SetIovlen(1)
		}
		n, e := rawfile.BlockingRecvMMsgUntilStopped(s.raw(a[0]), s.raw(a[1]), msgs)
		out := []string{fmt.Sprint(n), hostErr(errnoOrNil(e))}
		for i := 0; i < n; i++ {
			out = append(out, fmt.Sprintf("%d:%s", msgs[i].Len, hostDigest(bufs[i][:msgs[i].Len])))
		}
		return strings.Join(out, " ")
	}
	hostOps["sendmmsg"] = func(s *hostState, a []string) string {
		count, seed, size := hostAtoi(a[1]), hostAtoi(a[2]), hostAtoi(a[3])
		msgs := make([]rawfile.MMsgHdr, count)
		iovs := rawfile.AppendIovecFromBytes(nil, []byte{0}, 1)[:0]
		for i := range msgs {
			iovs = append(iovs, rawfile.IovecFromBytes(hostPattern(size+i, seed+i)))
		}
		for i := range msgs {
			msgs[i].Msg.Iov = &iovs[i]
			msgs[i].Msg.SetIovlen(1)
		}
		n, e := rawfile.NonBlockingSendMMsg(s.raw(a[0]), msgs)
		out := []string{fmt.Sprint(n), hostErr(errnoOrNil(e))}
		for i := 0; i < max(n, 0); i++ {
			out = append(out, fmt.Sprint(msgs[i].Len))
		}
		return strings.Join(out, " ")
	}
	hostOps["getmtu"] = func(s *hostState, a []string) string {
		mtu, err := rawfile.GetMTU(a[0])
		return fmt.Sprintf("%d %s", mtu, hostErr(err))
	}
}

// errnoOrNil converts a zero errno to a nil error.
func errnoOrNil(e syscall.Errno) error {
	if e == 0 {
		return nil
	}
	return e
}

// hostSum parses "a,b,c" and returns a+b+c.
func hostSum(list string) int {
	t := 0
	for _, f := range strings.Split(list, ",") {
		t += hostAtoi(f)
	}
	return t
}

// hostSplit cuts b into consecutive pieces with the lengths in list.
func hostSplit(b []byte, list string) [][]byte {
	var out [][]byte
	for _, f := range strings.Split(list, ",") {
		n := hostAtoi(f)
		out = append(out, b[:n:n])
		b = b[n:]
	}
	return out
}

// hostBlockingPoll calls rawfile.BlockingPoll. Its timeout type lives in an
// internal package, so the call goes through reflection.
func hostBlockingPoll(ev *rawfile.PollEvent, ts *syscall.Timespec) (int, syscall.Errno) {
	fn := reflect.ValueOf(rawfile.BlockingPoll)
	tsArg := reflect.Zero(fn.Type().In(2))
	if ts != nil {
		tsArg = reflect.NewAt(fn.Type().In(2).Elem(), unsafe.Pointer(ts))
	}
	out := fn.Call([]reflect.Value{reflect.ValueOf(ev), reflect.ValueOf(1), tsArg})
	return int(out[0].Int()), syscall.Errno(out[1].Uint())
}
