package syscallsgolden

// points.txt drives real syscalls with seccheck points enabled: the
// schematized and raw syscall points of pkg/sentry/syscalls/linux
// (points.go) and the kernel points sentry/clone, sentry/execve,
// sentry/exit_notify_parent, sentry/task_exit, and sentry/mmap. A recording
// sink prints each call ("P <method> <message type> <hex of the
// deterministic proto encoding>"). The scripts run in a synctest bubble, as
// strace.txt does. tests/Gvx.Tests/SeccheckPointsGoldenTests.cs replays them.

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"
	_ "unsafe" // for go:linkname
	"z.gfire.dev/gvx/pkg/context"

	"google.golang.org/protobuf/proto"
	"z.gfire.dev/gvx/pkg/cpuid"
	"z.gfire.dev/gvx/pkg/log"
	"z.gfire.dev/gvx/pkg/sentry/seccheck"
	pb "z.gfire.dev/gvx/pkg/sentry/seccheck/points/points_go_proto"
)

// seccheckClearSink removes every sink and point (unexported in Go).
//
//go:linkname seccheckClearSink z.gfire.dev/gvx/pkg/sentry/seccheck.(*State).clearSink
func seccheckClearSink(s *seccheck.State)

// pointsSink records every sink call.
type pointsSink struct {
	seccheck.SinkDefaults
}

func (pointsSink) Name() string { return "golden" }

func pointsRecord(method string, typ int, msg proto.Message) error {
	b, err := proto.MarshalOptions{Deterministic: true}.Marshal(msg)
	if err != nil {
		return err
	}
	straceCap.add(fmt.Sprintf("P %s %d %s", method, typ, hex.EncodeToString(b)))
	return nil
}

func (pointsSink) Clone(_ context.Context, _ seccheck.FieldSet, info *pb.CloneInfo) error {
	return pointsRecord("clone", 0, info)
}

func (pointsSink) Execve(_ context.Context, _ seccheck.FieldSet, info *pb.ExecveInfo) error {
	return pointsRecord("execve", 0, info)
}

func (pointsSink) ExitNotifyParent(_ context.Context, _ seccheck.FieldSet, info *pb.ExitNotifyParentInfo) error {
	return pointsRecord("exit_notify_parent", 0, info)
}

func (pointsSink) TaskExit(_ context.Context, _ seccheck.FieldSet, info *pb.TaskExit) error {
	return pointsRecord("task_exit", 0, info)
}

func (pointsSink) Mmap(_ context.Context, _ seccheck.FieldSet, info *pb.MmapInfo) error {
	return pointsRecord("mmap", 0, info)
}

func (pointsSink) Syscall(_ context.Context, _ seccheck.FieldSet, ctxData *pb.ContextData, typ pb.MessageType, msg proto.Message) error {
	return pointsRecord("syscall", int(typ), msg)
}

func (pointsSink) RawSyscall(_ context.Context, _ seccheck.FieldSet, info *pb.Syscall) error {
	return pointsRecord("raw", 0, info)
}

// pointsOp runs one seccheck-specific script line, or returns false:
//
//	seccheck off                      remove the sink and every point
//	seccheck <spec>...                register the sink at the points; a
//	                                  spec is name[:field,...][@ctxfield,...]
func pointsOp(f *sysFixture, line string) bool {
	fs := strings.Fields(line)
	if fs[0] != "seccheck" {
		return false
	}
	if fs[1] == "off" {
		seccheckClearSink(&seccheck.Global)
		return true
	}
	var reqs []seccheck.PointReq
	for _, spec := range fs[1:] {
		var local, ctx []string
		if i := strings.IndexByte(spec, '@'); i >= 0 {
			ctx = strings.Split(spec[i+1:], ",")
			spec = spec[:i]
		}
		if i := strings.IndexByte(spec, ':'); i >= 0 {
			local = strings.Split(spec[i+1:], ",")
			spec = spec[:i]
		}
		desc, ok := seccheck.Points[spec]
		if !ok {
			f.t.Fatalf("unknown point %q", spec)
		}
		req := seccheck.PointReq{Pt: desc.ID}
		for _, name := range local {
			found := false
			for _, fd := range desc.OptionalFields {
				if fd.Name == name {
					req.Fields.Local.Add(fd.ID)
					found = true
				}
			}
			if !found {
				f.t.Fatalf("unknown field %q of %q", name, spec)
			}
		}
		for _, name := range ctx {
			found := false
			for _, fd := range desc.ContextFields {
				if fd.Name == name {
					req.Fields.Context.Add(fd.ID)
					found = true
				}
			}
			if !found {
				f.t.Fatalf("unknown context field %q of %q", name, spec)
			}
		}
		reqs = append(reqs, req)
	}
	seccheck.Global.SetupExecveHashCache(512, reqs)
	seccheck.Global.AppendSink(pointsSink{}, reqs)
	return true
}

func pointsScript(t *testing.T, w *bufio.Writer, s sysScript) {
	done := false
	defer func() {
		if r := recover(); r != nil {
			// The kernel's CPU clock ticker goroutine never exits, so
			// synctest.Test panics once the script returns.
			if !done || !strings.Contains(fmt.Sprint(r), "main bubble goroutine has exited but blocked goroutines remain") {
				panic(r)
			}
		}
	}()
	synctest.Test(t, func(t *testing.T) {
		f := newSysFixtureOpts(t, w, true)
		straceCap.take()
		for _, line := range s.lines {
			fmt.Fprintf(w, "> %s\n", line)
			if !pointsOp(f, line) {
				f.exec(line)
			}
			for _, l := range straceCap.take() {
				if strings.HasPrefix(l, "P ") {
					fmt.Fprintln(w, l)
				}
			}
		}
		seccheckClearSink(&seccheck.Global)
		f.close()
		done = true
	})
}

func TestGoldenSeccheckPoints(t *testing.T) {
	dir := os.Getenv("GVX_GOLDEN_SECCHECKPOINTS")
	if dir == "" {
		t.Skip("GVX_GOLDEN_SECCHECKPOINTS is not set")
	}
	cpuid.Initialize()
	seccheck.Initialize()
	time.Local = time.UTC
	straceCapOnce.Do(func() {
		log.SetTarget(straceCap)
	})
	if err := writeFile(filepath.Join(dir, "points.txt"), func(w *bufio.Writer) error {
		for _, s := range pointsScripts {
			fmt.Fprintf(w, "# %s\n", s.name)
			pointsScript(t, w, s)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

const pointsCtx = "@time,thread_id,task_start_time,group_id,thread_group_start_time,container_id,credentials,cwd,process_name,parent_thread_group_id,is_exec_session"

// pointsScripts lists the scenarios. Append new scenarios at the end.
var pointsScripts = []sysScript{
	{"syscalls", []string{
		"seccheck syscall/openat/enter:fd_path" + pointsCtx + " syscall/openat/exit:fd_path syscall/read/enter:fd_path syscall/read/exit syscall/write/exit:fd_path syscall/close/enter:fd_path syscall/pipe2/exit syscall/socket/exit syscall/connect/enter syscall/bind/exit:fd_path syscall/listen/exit syscall/accept4/exit syscall/dup3/exit:fd_path syscall/fcntl/exit:fd_path syscall/chdir/exit syscall/fchdir/exit:fd_path syscall/setresuid/exit syscall/setuid/exit syscall/setsid/exit syscall/prlimit64/exit syscall/eventfd2/exit syscall/signalfd4/exit:fd_path syscall/timerfd_create/exit syscall/timerfd_settime/exit:fd_path syscall/timerfd_gettime/exit syscall/inotify_init1/exit syscall/inotify_add_watch/exit:fd_path syscall/inotify_rm_watch/exit syscall/socketpair/exit syscall/chroot/exit syscall/readv/exit:fd_path syscall/pwrite64/exit syscall/writev/exit syscall/execve/enter:envv syscall/ptrace/exit syscall/sysno/39/enter" + pointsCtx + " syscall/sysno/39/exit",
		"sys 1 39",
		"str 1 0x10000000 /init",
		"sys 1 257 -100 0x10000000 0 0",
		"sys 1 0 3 0x10001000 16",
		"sys 1 1 99 0x10001000 4",
		"sys 1 293 0x10004000 0x80000",
		"sys 1 1 5 0x10000000 5",
		"u64 1 0x10003000 0x10001000 4 0x10001100 2",
		"sys 1 19 4 0x10003000 2",
		"sys 1 20 5 0x10003000 2",
		"sys 1 18 99 0x10001000 4 8",
		"sys 1 41 1 0x801 0",
		"poke 1 0x10007000 01002f736f636b00",
		"sys 1 49 6 0x10007000 8",
		"sys 1 50 6 5",
		"u32 1 0x10007100 110",
		"sys 1 288 6 0x10007200 0x10007100 0x80000",
		"poke 1 0x10007300 02000050010203040000000000000000",
		"sys 1 42 99 0x10007300 16",
		"sys 1 292 3 20 0x80000",
		"sys 1 72 20 1 0",
		"str 1 0x10000100 /",
		"sys 1 80 0x10000100",
		"sys 1 81 0",
		"sys 1 117 0 0 0",
		"sys 1 105 0",
		"sys 1 112",
		"u64 1 0x1000a000 64 128",
		"sys 1 302 0 7 0x1000a000 0x1000a100",
		"sys 1 290 5 0x80000",
		"u64 1 0x10006000 0x10001",
		"sys 1 289 -1 0x10006000 8 0",
		"sys 1 283 1 0",
		"u64 1 0x1000a200 0 0 0 0",
		"sys 1 286 25 0 0x1000a200 0x1000a300",
		"sys 1 287 25 0x1000a300",
		"sys 1 294 0",
		"sys 1 254 27 0x10000100 0x100",
		"sys 1 255 27 1",
		"sys 1 53 1 1 0 0x10004100",
		"sys 1 161 0x10000100",
		"sys 1 101 2 999 0 0",
		"str 1 0x1000b000 /nonexist",
		"u64 1 0x1000b100 0x1000b000 0x10000000 0",
		"sys 1 59 0x1000b000 0x1000b100 0x1000b100",
		"sys 1 3 3",
		"seccheck off",
		"sys 1 39",
	}},
	{"process", []string{
		"seccheck sentry/clone" + pointsCtx + " sentry/task_exit" + pointsCtx + " sentry/exit_notify_parent@time,thread_id,process_name,group_id,parent_thread_group_id sentry/execve:binary_info,binary_sha256,binary_sha1,fd_info,pipe_proc_info" + pointsCtx + " sentry/mmap" + pointsCtx + " syscall/fork/exit syscall/mmap/enter:fd_path",
		"sys 1 57",
		"sys 2 39",
		"sys 2 60 3",
		"sys 1 61 2 0x10002000 0 0",
		"sys 1 9 0x20000000 4096 7 0x22 -1 0",
		"str 1 0x10000000 /init",
		"sys 1 257 -100 0x10000000 0 0",
		"sys 1 9 0x20100000 4096 5 2 3 0",
		"sys 1 9 0x20200000 4096 3 2 3 0",
		"u64 1 0x1000b100 0x10000000 0x10000100 0",
		"str 1 0x10000100 arg1",
		"sys 1 59 0x10000000 0x1000b100 0x1000b100",
		"seccheck off",
	}},
}
