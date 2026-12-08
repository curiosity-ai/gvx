package main

// Go side of the pkg/sentry/seccheck benchmarks. The C# twins live in
// bench/Gvx.Benchmarks/SeccheckBench.cs under the same names.

import (
	"testing"

	"golang.org/x/sys/unix"

	"z.gfire.dev/gvx/pkg/fd"
	"z.gfire.dev/gvx/pkg/sentry/seccheck"
	pb "z.gfire.dev/gvx/pkg/sentry/seccheck/points/points_go_proto"
)

// seccheckBenchState enables execve, clone, openat enter, and raw read
// enter, as SeccheckBench.State does.
func seccheckBenchState(b *testing.B) *seccheck.State {
	s := &seccheck.State{}
	sink, err := seccheck.Sinks["null"].New(nil, nil)
	if err != nil {
		b.Fatal(err)
	}
	s.AppendSink(sink, []seccheck.PointReq{
		{Pt: seccheck.PointExecve},
		{Pt: seccheck.PointClone},
		{Pt: seccheck.GetPointForSyscall(seccheck.SyscallEnter, 257)},
		{Pt: seccheck.GetPointForSyscall(seccheck.SyscallRawEnter, 0)},
	})
	return s
}

var seccheckBenchSink int

// BenchmarkSeccheckEnabled checks the first 64 points.
func BenchmarkSeccheckEnabled(b *testing.B) {
	s := seccheckBenchState(b)
	for b.Loop() {
		n := 0
		for p := seccheck.Point(0); p < 64; p++ {
			if s.Enabled(p) {
				n++
			}
		}
		seccheckBenchSink += n
	}
}

// BenchmarkSeccheckSyscallEnabled checks syscalls 0 to 63 and one past the table.
func BenchmarkSeccheckSyscallEnabled(b *testing.B) {
	s := seccheckBenchState(b)
	for b.Loop() {
		n := 0
		for sysno := uintptr(0); sysno < 64; sysno++ {
			if s.SyscallEnabled(seccheck.SyscallEnter, sysno) {
				n++
			}
		}
		if s.SyscallEnabled(seccheck.SyscallEnter, 5000) {
			n++
		}
		seccheckBenchSink += n
	}
}

// seccheckBenchRemote returns a remote sink over a SOCK_SEQPACKET pair whose
// buffer is full, so each point is framed, refused with EAGAIN, and dropped.
func seccheckBenchRemote(b *testing.B) seccheck.Sink {
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { unix.Close(pair[1]) })
	for {
		if err := unix.Sendmsg(pair[0], []byte{0}, nil, nil, unix.MSG_DONTWAIT); err != nil {
			break
		}
	}
	sink, err := seccheck.Sinks["remote"].New(map[string]any{}, fd.New(pair[0]))
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(sink.Stop)
	return sink
}

// seccheckBenchClone is SeccheckBench.CloneInfo.
func seccheckBenchClone() *pb.CloneInfo {
	return &pb.CloneInfo{
		ContextData:              &pb.ContextData{TimeNs: 1700000000123456789, ThreadId: 42, ThreadGroupId: 40, ContainerId: "abcdef0123456789", Cwd: "/home/user", ProcessName: "bash"},
		CreatedThreadId:          43,
		CreatedThreadGroupId:     40,
		CreatedThreadStartTimeNs: 1700000000223456789,
	}
}

// BenchmarkSeccheckRemoteClone frames one sentry/clone point.
func BenchmarkSeccheckRemoteClone(b *testing.B) {
	sink := seccheckBenchRemote(b)
	info := seccheckBenchClone()
	for b.Loop() {
		sink.Clone(nil, seccheck.FieldSet{}, info)
	}
}

// BenchmarkSeccheckRemoteOpen frames one syscall/openat point.
func BenchmarkSeccheckRemoteOpen(b *testing.B) {
	sink := seccheckBenchRemote(b)
	open := &pb.Open{
		ContextData: &pb.ContextData{TimeNs: 1700000000123456789, ThreadId: 42},
		Sysno:       257, Fd: -100, FdPath: "/proc/self/fd", Pathname: "/etc/ld.so.cache", Flags: 0x80000, Mode: 0,
	}
	for b.Loop() {
		sink.Syscall(nil, seccheck.FieldSet{}, nil, pb.MessageType_MESSAGE_SYSCALL_OPEN, open)
	}
}
