//go:build ignore

// This file is not part of the oracle build. oracle/golden_controlckpt.go
// copies it, with the kernel fixture of kernelgolden, into a temporary
// package beside shadow copies of pkg/sentry/control, nvproxy, and the
// tpuproxy packages. The shadow control package imports the shadow device
// packages, so its type checks see the device files the scripted host
// opens.
//
// ckpt.txt drives the checkpoint hooks of pkg/sentry/control on the kernel
// fixture: the external networking toggles of Lifecycle, the save/restore
// exec binary, cuda-checkpoint (state_cuda.go) with its thread-name and
// --get-state filters, parallel and sequential toggles and the undo of a
// failed toggle, and the TPU hooks of tpu_control.go over pipes. Each
// process the hooks exec runs /init on the fake platform; the driver reads
// its argv and environment, writes its output, and makes it exit. The hooks
// exec processes in Go map order, so lines about exec'd processes are
// sorted. tests/Gvx.Tests/ControlCkptGoldenTests.cs replays it.
package kernelgolden

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/proto"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/abi/nvgpu"
	"z.gfire.dev/gvx/pkg/atomicbitops"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/control/controlapi"
	tpu_pb "z.gfire.dev/gvx/pkg/sentry/control/tpu_control_proto_go_proto"
	"z.gfire.dev/gvx/pkg/sentry/devices/nvproxy/nvconf"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/pipefs"
	"z.gfire.dev/gvx/pkg/sentry/inet"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/socket/netstack"
	"z.gfire.dev/gvx/pkg/sentry/state"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/usermem"

	"gvx.oracle/CKPTTMP/control"
	"gvx.oracle/CKPTTMP/nvproxy"
	"gvx.oracle/CKPTTMP/tpuproxy/vfio"
)

//go:linkname ckptAllSyscallTables z.gfire.dev/gvx/pkg/sentry/kernel.allSyscallTables
var ckptAllSyscallTables []*kernel.SyscallTable

// init drops the real syscall table that the shadow control package's
// imports register, so the fixture can register its own.
func init() { ckptAllSyscallTables = nil }

// ckptState drives the hooks.
type ckptState struct {
	f     *kernelFixture
	known map[*kernel.ThreadGroup]bool
	// The host files the device packages opened, by fd.
	hostNames map[int]string
	hostLog   []string
}

func (s *ckptState) openat(dirfd int, path string, flags int, mode uint32) (int, error) {
	fd, err := unix.Eventfd(0, unix.EFD_CLOEXEC|unix.EFD_NONBLOCK)
	if err != nil {
		panic(err)
	}
	s.hostNames[fd] = filepath.Base(path)
	s.hostLog = append(s.hostLog, fmt.Sprintf("open %s flags=%#x", path, flags))
	return fd, nil
}

func (s *ckptState) close(fd int) error {
	s.hostLog = append(s.hostLog, "close "+s.hostNames[fd])
	delete(s.hostNames, fd)
	return unix.Close(fd)
}

func (s *ckptState) noSyscall(trap, a1, a2, a3 uintptr) (uintptr, uintptr, unix.Errno) {
	panic(fmt.Sprintf("unexpected host syscall %d", trap))
}

func (s *ckptState) noSyscall6(trap, a1, a2, a3, a4, a5, a6 uintptr) (uintptr, uintptr, unix.Errno) {
	panic(fmt.Sprintf("unexpected host syscall %d", trap))
}

func (s *ckptState) hostLines() {
	for _, l := range s.hostLog {
		fmt.Fprintf(s.f.w, "  h %s\n", l)
	}
	s.hostLog = nil
}

func ckptErr(err error) string {
	if err == nil {
		return "ok"
	}
	return fmt.Sprintf("%q", err.Error())
}

// mknod creates a character device node in the root.
func (s *ckptState) mknod(path string, major, minor uint32) {
	f := s.f
	sctx := f.k.SupervisorContext()
	root := f.task(1).FSContext().RootDirectory()
	defer root.DecRef(sctx)
	if err := f.k.VFS().MknodAt(sctx, f.creds, &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(path)},
		&vfs.MknodOptions{Mode: linux.ModeCharacterDevice | 0o666, DevMajor: major, DevMinor: minor}); err != nil {
		f.t.Fatalf("MknodAt(%s): %v", path, err)
	}
}

// open opens path on the task goroutine of tid and installs it at fd.
func (s *ckptState) open(tid int, path string, fd int32) {
	f := s.f
	f.run(tid, func(t *kernel.Task) {
		root := t.FSContext().RootDirectory()
		defer root.DecRef(t)
		file, err := t.Kernel().VFS().OpenAt(t, t.Credentials(), &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(path)}, &vfs.OpenOptions{Flags: linux.O_RDWR})
		if err != nil {
			f.t.Fatalf("OpenAt(%s): %v", path, err)
		}
		defer file.DecRef(t)
		f.names[file] = path[1:]
		if _, err := t.FDTable().NewFDAt(t, fd, file, kernel.FDFlags{}); err != nil {
			f.t.Fatalf("NewFDAt: %v", err)
		}
	})
	fmt.Fprintf(f.w, "= open %d %s fd=%d\n", tid, path, fd)
	s.hostLines()
}

// pipe installs a pipe in tid at fds r and w.
func (s *ckptState) pipe(tid int, r, w int32) {
	f := s.f
	f.run(tid, func(t *kernel.Task) {
		rfd, wfd, err := pipefs.NewConnectedPipeFDs(t, t.Kernel().PipeMount(), 0)
		if err != nil {
			f.t.Fatalf("NewConnectedPipeFDs: %v", err)
		}
		defer rfd.DecRef(t)
		defer wfd.DecRef(t)
		f.names[rfd] = fmt.Sprintf("pipe%d.r", r)
		f.names[wfd] = fmt.Sprintf("pipe%d.w", r)
		if _, err := t.FDTable().NewFDAt(t, r, rfd, kernel.FDFlags{}); err != nil {
			f.t.Fatalf("NewFDAt: %v", err)
		}
		if _, err := t.FDTable().NewFDAt(t, w, wfd, kernel.FDFlags{}); err != nil {
			f.t.Fatalf("NewFDAt: %v", err)
		}
	})
	fmt.Fprintf(f.w, "= pipe %d %d %d\n", tid, r, w)
}

func (s *ckptState) setName(tid int, name string) {
	s.f.run(tid, func(t *kernel.Task) { t.SetName(name) })
	fmt.Fprintf(s.f.w, "= name %d %s\n", tid, name)
}

// locks prints the SIGSEGV lock count of each thread group, by leader.
func (s *ckptState) locks() {
	f := s.f
	var l []string
	root := f.k.RootPIDNamespace()
	for _, tg := range root.ThreadGroups() {
		if tg.Leader() == nil {
			continue
		}
		if n := ckptSigsegvLockCount(tg); n != 0 {
			l = append(l, fmt.Sprintf("%d:%d", root.IDOfThreadGroup(tg), n))
		}
	}
	sort.Strings(l)
	fmt.Fprintf(f.w, "= locks [%s]\n", strings.Join(l, " "))
}

// snapshot records every live thread group as known.
func (s *ckptState) snapshot() {
	for _, tg := range s.f.k.RootPIDNamespace().ThreadGroups() {
		s.known[tg] = true
	}
}

// next waits for a thread group the hooks exec'd and returns it once its
// task is idle on the fake platform.
func (s *ckptState) next() *kernel.ThreadGroup {
	f := s.f
	deadline := time.Now().Add(20 * time.Second)
	for {
		for _, tg := range f.k.RootPIDNamespace().ThreadGroups() {
			if s.known[tg] {
				continue
			}
			l := tg.Leader()
			if l == nil || f.plat.ctx(l) == nil {
				continue
			}
			f.quiesce()
			s.known[tg] = true
			return tg
		}
		if time.Now().After(deadline) {
			f.w.Flush()
			f.t.Fatalf("no exec'd process appeared")
		}
		time.Sleep(time.Millisecond)
	}
}

// mmString reads [start, end) of t's address space.
func (s *ckptState) mmString(t *kernel.Task, start, end hostarch.Addr) string {
	b := make([]byte, end-start)
	if _, err := t.MemoryManager().CopyIn(s.f.k.SupervisorContext(), start, b, usermem.IOOpts{IgnorePermissions: true}); err != nil {
		s.f.t.Fatalf("CopyIn: %v", err)
	}
	return string(b)
}

// answer makes an exec'd process write out to its stdout and exit with
// status, and returns a line that describes it.
func (s *ckptState) answer(tg *kernel.ThreadGroup, out string, status int) string {
	f := s.f
	t := tg.Leader()
	tid := int(f.k.RootPIDNamespace().IDOfTask(t))
	mm := t.MemoryManager()
	argv := strings.Split(strings.TrimSuffix(s.mmString(t, mm.ArgvStart(), mm.ArgvEnd()), "\x00"), "\x00")
	envv := s.mmString(t, mm.EnvvStart(), mm.EnvvEnd())
	var fds []string
	t.FDTable().ForEach(f.k.SupervisorContext(), func(fd int32, file *vfs.FileDescription, _ kernel.FDFlags) bool {
		mode := ""
		if file.IsReadable() {
			mode += "r"
		}
		if file.IsWritable() {
			mode += "w"
		}
		fds = append(fds, fmt.Sprintf("%d%s", fd, mode))
		return true
	})
	if out != "" {
		file := t.GetFile(1)
		if _, err := file.Write(f.k.SupervisorContext(), usermem.BytesIOSequence([]byte(out)), vfs.WriteOptions{}); err != nil {
			f.t.Fatalf("Write: %v", err)
		}
		file.DecRef(f.k.SupervisorContext())
		// Wait until the collector has read the output.
		addr := f.mmap(tid)
		for {
			var n uint32
			f.run(tid, func(t *kernel.Task) {
				file := t.GetFile(1)
				defer file.DecRef(t)
				if _, err := file.Ioctl(t, t.MemoryManager(), 16, arch.SyscallArguments{{Value: 1}, {Value: linux.FIONREAD}, {Value: uintptr(addr)}}); err != nil {
					f.t.Fatalf("FIONREAD: %v", err)
				}
				var b [4]byte
				if _, err := t.CopyInBytes(addr, b[:]); err != nil {
					f.t.Fatalf("CopyInBytes: %v", err)
				}
				n = binary.LittleEndian.Uint32(b[:])
			})
			if n == 0 {
				break
			}
			time.Sleep(time.Millisecond)
		}
		time.Sleep(20 * time.Millisecond)
	}
	f.syscall(tid, 231, uint64(status))
	return fmt.Sprintf("exec argv=%q envv=%q fds=[%s] out=%q status=%d", argv, envv, strings.Join(fds, " "), out, status)
}

// ckptAnswer is the output and exit status of an exec'd process, by its
// argv joined with spaces.
type ckptAnswer struct {
	out    string
	status int
}

// call runs fn on its own goroutine, serves n exec'd processes from
// answers, and prints the sorted exec lines and fn's error.
func (s *ckptState) call(name string, n int, answers map[string]ckptAnswer, fn func() error) {
	f := s.f
	fmt.Fprintf(f.w, "> %s\n", name)
	s.snapshot()
	done := make(chan error, 1)
	go func() { done <- fn() }()
	var lines []string
	for range n {
		tg := s.next()
		mm := tg.Leader().MemoryManager()
		argv := strings.ReplaceAll(strings.TrimSuffix(s.mmString(tg.Leader(), mm.ArgvStart(), mm.ArgvEnd()), "\x00"), "\x00", " ")
		a, ok := answers[argv]
		if !ok {
			f.w.Flush()
			f.t.Fatalf("no answer for %q", argv)
		}
		lines = append(lines, s.answer(tg, a.out, a.status))
	}
	var err error
	select {
	case err = <-done:
	case <-time.After(60 * time.Second):
		f.w.Flush()
		f.t.Fatalf("%s did not return", name)
	}
	f.quiesce()
	sort.Strings(lines)
	for _, l := range lines {
		fmt.Fprintf(f.w, "  %s\n", l)
	}
	fmt.Fprintf(f.w, "= %s\n", ckptErr(err))
	s.hostLines()
}

// readPipe reads n bytes from fd of tid, waiting for them.
func (s *ckptState) readPipe(tid int, fd int32, n int) []byte {
	f := s.f
	sctx := f.k.SupervisorContext()
	file := f.task(tid).GetFile(fd)
	defer file.DecRef(sctx)
	buf := make([]byte, n)
	got := 0
	deadline := time.Now().Add(20 * time.Second)
	for got < n {
		r, err := file.Read(sctx, usermem.BytesIOSequence(buf[got:]), vfs.ReadOptions{})
		got += int(r)
		if err != nil && !linuxerr.Equals(linuxerr.ErrWouldBlock, err) {
			f.t.Fatalf("Read: %v", err)
		}
		if got < n {
			if time.Now().After(deadline) {
				f.w.Flush()
				f.t.Fatalf("no request on fd %d", fd)
			}
			time.Sleep(time.Millisecond)
		}
	}
	return buf
}

// tpuCall runs fn on its own goroutine, answers one TPU request on the
// pipes of tid with resp (nil answers nothing), and prints the request and
// fn's error.
func (s *ckptState) tpuCall(name string, tid int, resp *tpu_pb.ControlResponse, fn func() error) {
	f := s.f
	fmt.Fprintf(f.w, "> %s\n", name)
	done := make(chan error, 1)
	go func() { done <- fn() }()
	if resp != nil {
		size := s.readPipe(tid, 10, 4)
		req := s.readPipe(tid, 10, int(binary.BigEndian.Uint32(size)))
		fmt.Fprintf(f.w, "  req %s%s\n", hex.EncodeToString(size), hex.EncodeToString(req))
		b, err := proto.Marshal(resp)
		if err != nil {
			f.t.Fatal(err)
		}
		msg := binary.BigEndian.AppendUint32(nil, uint32(len(b)))
		msg = append(msg, b...)
		fmt.Fprintf(f.w, "  rsp %s\n", hex.EncodeToString(msg))
		sctx := f.k.SupervisorContext()
		file := f.task(tid).GetFile(13)
		if _, err := file.Write(sctx, usermem.BytesIOSequence(msg), vfs.WriteOptions{}); err != nil {
			f.t.Fatalf("Write: %v", err)
		}
		file.DecRef(sctx)
	}
	var err error
	select {
	case err = <-done:
	case <-time.After(60 * time.Second):
		f.w.Flush()
		f.t.Fatalf("%s did not return", name)
	}
	fmt.Fprintf(f.w, "= %s\n", ckptErr(err))
	s.hostLines()
}

// nics prints the state of each NIC of the root network stack.
func (s *ckptState) nics() {
	f := s.f
	st := f.k.RootNetworkNamespace().Stack().(*netstack.Stack).Stack
	info := st.NICInfo()
	var ids []int
	for id := range info {
		ids = append(ids, int(id))
	}
	sort.Ints(ids)
	for _, id := range ids {
		fl := info[tcpip.NICID(id)].Flags
		fmt.Fprintf(f.w, "  nic %d %s up=%t running=%t\n", id, info[tcpip.NICID(id)].Name, fl.Up, fl.Running)
	}
}

func TestGoldenControlCkpt(t *testing.T) {
	dir := os.Getenv("GVX_GOLDEN_CONTROLCKPT")
	if dir == "" {
		t.Skip("GVX_GOLDEN_CONTROLCKPT is not set")
	}
	s := &ckptState{known: make(map[*kernel.ThreadGroup]bool), hostNames: make(map[int]string)}
	nvproxy.HostOpenat, nvproxy.HostClose = s.openat, s.close
	nvproxy.HostSyscall, nvproxy.HostSyscall6 = s.noSyscall, s.noSyscall6
	vfio.HostOpenat, vfio.HostClose = s.openat, s.close
	vfio.HostSyscall, vfio.HostSyscall6 = s.noSyscall, s.noSyscall6
	file, err := os.Create(filepath.Join(dir, "ckpt.txt"))
	if err != nil {
		t.Fatal(err)
	}
	w := bufio.NewWriter(file)
	f := newKernelFixtureOpts(t, w, kernelFixtureOpts{netns: func(userNS *auth.UserNamespace) *inet.Namespace {
		ns, _ := sockNetNS(t, userNS)
		return ns
	}})
	s.f = f
	k := f.k
	life := &control.Lifecycle{Kernel: k}

	// External networking.
	fmt.Fprintf(w, "> nics\n")
	s.nics()
	st := k.RootNetworkNamespace().Stack().(*netstack.Stack).Stack
	for _, step := range []struct {
		name string
		fn   func() error
	}{
		{"pause", func() error { return life.PauseExternalNetworking(nil, nil) }},
		{"enable 2", func() error { return ckptTcpipErr(st.EnableNIC(2)) }},
		{"disable 2", func() error { return ckptTcpipErr(st.DisableNIC(2)) }},
		{"resume", func() error { return life.ResumeExternalNetworking(nil, nil) }},
		{"enable 2", func() error { return ckptTcpipErr(st.EnableNIC(2)) }},
		{"pause", func() error { return life.PauseExternalNetworking(nil, nil) }},
		{"disable 1", func() error { return ckptTcpipErr(st.DisableNIC(1)) }},
		{"enable 1", func() error { return ckptTcpipErr(st.EnableNIC(1)) }},
		{"resume", func() error { return life.ResumeExternalNetworking(nil, nil) }},
		{"enable 9", func() error { return ckptTcpipErr(st.EnableNIC(9)) }},
	} {
		fmt.Fprintf(w, "> %s %s\n", step.name, ckptErr(step.fn()))
		s.nics()
	}

	// Processes: 2 with a CUDA thread (3), 4 NVML-only, 5 without devices,
	// 6 with VFIO and the libtpu pipes, threads 7 and 8.
	nvproxy.Init()
	if _, err := nvproxy.Register(k.VFS(), &nvproxy.Options{
		DriverVersion: nvproxy.LatestDriver(),
		DriverCaps:    nvconf.CapCompute | nvconf.CapUtility,
		HostSettings:  &nvconf.HostSettings{},
	}); err != nil {
		t.Fatalf("nvproxy.Register: %v", err)
	}
	if err := vfio.Register(k.VFS(), false); err != nil {
		t.Fatal(err)
	}
	s.mknod("/nvidiactl", nvgpu.NV_MAJOR_DEVICE_NUMBER, nvgpu.NV_MINOR_DEVICE_NUMBER_CONTROL_DEVICE)
	s.mknod("/vfio", linux.MISC_MAJOR, vfio.VFIO_MINOR)
	for _, op := range []string{"fork 1", "clone 2 0x50f00 1", "fork 1", "fork 1", "fork 1", "clone 6 0x50f00 1", "clone 6 0x50f00 1"} {
		f.op(op)
	}
	s.open(2, "/nvidiactl", 5)
	s.open(4, "/nvidiactl", 5)
	s.open(6, "/vfio", 5)
	s.pipe(6, 10, 11)
	s.pipe(6, 12, 13)
	s.setName(3, "cuda0123456789a")
	s.locks()

	// The save/restore binary.
	{
		err := control.ConfigureSaveRestoreExec(k, []string{"/init", "x"}, 10*time.Second, "nope")
		fmt.Fprintf(w, "> configure nope %s\n", ckptErr(err))
		err = control.ConfigureSaveRestoreExec(k, []string{"/init", "x"}, 10*time.Second, "")
		fmt.Fprintf(w, "> configure %s\n", ckptErr(err))
		s.call("saverestore save", 1, map[string]ckptAnswer{"/init x": {"saved\n", 0}}, func() error {
			return control.SaveRestoreExec(k, control.SaveRestoreExecSave)
		})
		s.call("saverestore resume", 1, map[string]ckptAnswer{"/init x": {"", 3}}, func() error {
			return control.SaveRestoreExec(k, control.SaveRestoreExecResume)
		})
		s.call("presave exec", 1, map[string]ckptAnswer{"/init y z": {"", 1}}, func() error {
			return control.PreSaveForTest(k, &state.SaveOpts{}, &controlapi.SaveRestoreExecOpts{Argv: "/init y z", Timeout: 10 * time.Second})
		})
		s.call("postrestore exec", 1, map[string]ckptAnswer{"/init y z": {"", 0}}, func() error {
			return control.PostRestore(k, nil)
		})
		k.SaveRestoreExecConfig = nil
	}

	// cuda-checkpoint.
	const ck = "cuda-checkpoint"
	ans := func(m map[string]ckptAnswer) map[string]ckptAnswer { return m }
	presave := func(seq bool) func() error {
		return func() error {
			return control.PreSaveForTest(k, &state.SaveOpts{CudaCheckpointPath: "/init", CudaCheckpointSequential: seq}, &controlapi.SaveRestoreExecOpts{})
		}
	}
	postResume := func() error { return control.PostResume(k, nil) }

	// R550 through R554 select processes by thread name.
	k.NvidiaDriverVersion = nvconf.NewDriverVersion(550, 54, 14)
	s.call("cuda presave 550", 1, ans(map[string]ckptAnswer{ck + " --toggle --pid 2": {"", 0}}), presave(false))
	s.locks()
	s.call("cuda postresume", 1, ans(map[string]ckptAnswer{ck + " --toggle --pid 2": {"toggled\n", 0}}), postResume)
	s.locks()
	s.call("cuda postresume again", 0, nil, postResume)

	// R555 and later ask cuda-checkpoint --get-state.
	k.NvidiaDriverVersion = nvconf.NewDriverVersion(570, 86, 15)
	s.call("cuda presave 570 fail", 3, ans(map[string]ckptAnswer{
		ck + " --get-state --pid 2": {"running\n", 0},
		ck + " --get-state --pid 4": {"no cuda\n", 1},
		ck + " --toggle --pid 2":    {"toggle failed\n", 1},
	}), presave(false))
	s.locks()
	s.call("cuda postresume none", 0, nil, postResume)

	// Older drivers run every candidate.
	k.NvidiaDriverVersion = nvconf.NewDriverVersion(535, 104, 5)
	s.call("cuda presave 535 undo", 3, ans(map[string]ckptAnswer{
		ck + " --toggle --pid 2": {"", 0},
		ck + " --toggle --pid 4": {"", 2},
	}), presave(false))
	s.locks()
	s.call("cuda presave 535 sequential", 2, ans(map[string]ckptAnswer{
		ck + " --toggle --pid 2": {"", 0},
		ck + " --toggle --pid 4": {"", 0},
	}), presave(true))
	s.locks()
	s.call("cuda postresume sequential", 3, ans(map[string]ckptAnswer{
		ck + " --toggle --pid 2": {"", 0},
		ck + " --toggle --pid 4": {"x\n", 5},
	}), postResume)
	s.locks()

	// Paused kernels are unpaused for cuda-checkpoint and paused again.
	k.Pause()
	s.call("cuda presave paused", 2, ans(map[string]ckptAnswer{
		ck + " --toggle --pid 2": {"", 0},
		ck + " --toggle --pid 4": {"", 0},
	}), presave(false))
	fmt.Fprintf(w, "= paused %t\n", k.IsPaused())
	s.call("cuda postresume paused", 0, nil, postResume)
	k.Unpause()
	s.call("cuda postrestore", 2, ans(map[string]ckptAnswer{
		ck + " --toggle --pid 2": {"", 0},
		ck + " --toggle --pid 4": {"", 0},
	}), func() error { return control.PostRestore(k, nil) })
	s.locks()
	k.NvidiaDriverVersion = nvconf.DriverVersion{}

	// TPU tasks.
	s.setName(7, "libtpu000b000c")
	s.setName(8, "libtpuzz")
	ok := tpu_pb.ControlResponse_builder{Success: proto.Bool(true)}.Build()
	bad := tpu_pb.ControlResponse_builder{Success: proto.Bool(false), ErrorMessage: proto.String("bad state")}.Build()
	presaveTPU := func() error {
		return control.PreSaveForTest(k, &state.SaveOpts{}, &controlapi.SaveRestoreExecOpts{})
	}
	s.tpuCall("tpu presave", 6, ok, presaveTPU)
	s.tpuCall("tpu postresume", 6, bad, postResume)
	s.tpuCall("tpu postrestore", 6, ok, func() error { return control.PostRestore(k, nil) })
	f.op("close 6 12")
	s.tpuCall("tpu presave closed", 6, nil, presaveTPU)
	s.tpuCall("tpu postresume closed", 6, nil, postResume)
	s.setName(7, "libtpu000b0zzz")
	s.tpuCall("tpu presave badname", 6, nil, presaveTPU)

	f.op("killall 0")
	s.hostLines()
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
}

func ckptTcpipErr(err tcpip.Error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%s", err)
}

// ckptSigsegvLockCount reads tg.sigsegvLockCount.
func ckptSigsegvLockCount(tg *kernel.ThreadGroup) int32 {
	v := reflect.ValueOf(tg).Elem().FieldByName("sigsegvLockCount")
	return (*atomicbitops.Int32)(unsafe.Pointer(v.UnsafeAddr())).Load()
}
