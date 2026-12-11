package main

// Golden data for the runsc containerd shim binary (tests/golden/shimv1):
// shim/main.go with pkg/shim/v1 (service.go, manager.go, plugin) and the
// containerd pkg/shim framework. The step builds the real Go shim and runs
// a script against it: command lines with their exit codes and output, the
// files start writes, ttRPC calls on the served socket, the runsc calls
// that fake-runsc.sh records, and the events the shim forwards to a
// recording ttRPC events server (TTRPC_ADDRESS).
//
// script.txt holds each step as a "> " line followed by the lines it
// printed. tests/Gvx.Tests/ShimV1GoldenTests.cs replays the steps against
// the C# shim (tools/Gvx.ShimRunsc.Cli). Paths, the socket hash, the shim
// pid, times, and the Go version are normalized.
//
// The serving shim creates its socket under /run/containerd/s, as
// containerd's shims do; runsc is the fake script, so nothing is mounted.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	sandboxapi "github.com/containerd/containerd/api/runtime/sandbox/v1"
	task "github.com/containerd/containerd/api/runtime/task/v3"
	eventsapi "github.com/containerd/containerd/api/services/ttrpc/events/v1"
	ctypes "github.com/containerd/containerd/api/types"
	"github.com/containerd/containerd/v2/pkg/namespaces"
	"github.com/containerd/ttrpc"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/prototext"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func init() { registerGolden("shimv1", goldenShimV1) }

// shimV1Script is the step list. $START, $DELETE expand to the identity
// flags plus the action.
var shimV1Script = []string{
	"run -v",
	"run -h",
	"run -bogus",
	"run start",
	"run -info",
	"run $IDENT start",
	"files",
	"run $IDENT start",
	"files",
	"rpc Connect c1",
	"rpc State nope",
	"rpc Pids nope",
	"rpc CreateSandbox c1",
	"rpc PingSandbox c1",
	"rpc Create c1",
	"rpc State c1",
	"rpc Start c1 events=1",
	"rpc Pause c1 events=1",
	"rpc Resume c1 events=1",
	"rpc Shutdown c1",
	"exit events=1",
	"rpc Delete c1",
	"rpc Shutdown c1",
	"wait",
	"files",
	"run $IDENT delete",
}

// shimV1Spec is the bundle's config.json.
const shimV1Spec = `{"ociVersion":"1.0.0","process":{"user":{"uid":0,"gid":0},"args":["sh"],"cwd":"/"},"root":{"path":"rootfs"}}`

// shimV1StateCreated is runsc state's reply.
const shimV1StateCreated = `{"id":"c1","pid":0,"status":"created","bundle":"","rootfs":"","created":"0001-01-01T00:00:00Z","annotations":null}`

// shimV1FakeRunsc is the fake runsc of the shimrunsc golden: it records
// each call and replies from r/<command>.*; runsc wait blocks until the
// file "exit" exists.
const shimV1FakeRunsc = `#!/bin/sh
# Fake runsc for the shimrunsc and shimv1 goldens: records the call and replies from the
# response files r/<command>.<n>.* or r/<command>.*. SELF in a reply becomes
# the pid of the shim.
d=$(dirname "$0")
sub=
for a in "$@"; do
	case "$a" in
	--*) ;;
	*) sub=$a; break ;;
	esac
done
n=$(cat "$d/n.$sub" 2>/dev/null || echo 0)
n=$((n + 1))
echo "$n" > "$d/n.$sub"
log=calls
if [ "$sub" = wait ]; then log=waitcalls; fi
{ printf '%s\n' "$#"; for a in "$@"; do printf '%s\n' "$a"; done; } >> "$d/$log"
r="$d/r/$sub.$n"
[ -e "$r.code" ] || r="$d/r/$sub"
prev=
for a in "$@"; do
	case "$prev" in
	--pid-file) if [ -e "$r.pid" ]; then sed "s/SELF/$PPID/" "$r.pid" > "$a"; fi ;;
	--internal-pid-file) if [ -e "$r.ipid" ]; then cat "$r.ipid" > "$a"; fi ;;
	esac
	prev=$a
done
if [ -e "$r.stdin" ]; then cat > "$d/got.stdin"; fi
if [ "$sub" = wait ] && [ ! -e "$d/r/wait.$n.code" ]; then
	while [ ! -e "$d/exit" ]; do sleep 0.01; done
	r="$d/r/wait"
fi
if [ -e "$r.out" ]; then sed "s/SELF/$PPID/g" "$r.out"; fi
if [ -e "$r.err" ]; then cat "$r.err" >&2; fi
if [ -e "$r.code" ]; then exit "$(cat "$r.code")"; fi
exit 0
`

type shimV1Event struct {
	md string
	ev *ctypes.Envelope
}

type shimV1Recorder struct {
	mu     sync.Mutex
	events []shimV1Event
}

func (r *shimV1Recorder) Forward(ctx context.Context, req *eventsapi.ForwardRequest) (*emptypb.Empty, error) {
	md, _ := ttrpc.GetMetadataValue(ctx, namespaces.TTRPCHeader)
	r.mu.Lock()
	r.events = append(r.events, shimV1Event{md: md, ev: req.Envelope})
	r.mu.Unlock()
	return &emptypb.Empty{}, nil
}

type shimV1 struct {
	binary string
	base   string
	bundle string
	out    bytes.Buffer
	pid    string
	rec    *shimV1Recorder
	seen   int
	calls  int
}

func goldenShimV1(dir string) error {
	tmp, err := os.MkdirTemp("", "shimv1-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	binary := filepath.Join(tmp, "containerd-shim-runsc-v1")
	build := exec.Command("go", "build", "-o", binary, "z.gfire.dev/gvx/shim")
	build.WaitDelay = time.Minute
	var stderr bytes.Buffer
	build.Stderr = &stderr
	if err := runNested(build); err != nil {
		return fmt.Errorf("build shim: %v: %s", err, stderr.String())
	}
	base, err := os.MkdirTemp("/tmp", "gvxsv1-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(base)
	p := &shimV1{binary: binary, base: base, bundle: filepath.Join(base, "b"), rec: &shimV1Recorder{}}
	if err := p.setup(); err != nil {
		return err
	}
	l, err := net.Listen("unix", filepath.Join(base, "events.sock"))
	if err != nil {
		return err
	}
	srv, err := ttrpc.NewServer()
	if err != nil {
		return err
	}
	eventsapi.RegisterEventsService(srv, p.rec)
	go srv.Serve(context.Background(), l)
	defer srv.Close()
	defer p.kill()
	for _, step := range shimV1Script {
		fmt.Fprintf(&p.out, "> %s\n", step)
		if err := p.step(step); err != nil {
			return fmt.Errorf("step %q: %w\n%s", step, err, p.out.String())
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "fake-runsc.sh"), []byte(shimV1FakeRunsc), 0o644); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "script.txt"), p.out.Bytes(), 0o644)
}

// setup writes the fake runsc, its replies, the bundle, and the log FIFO,
// whose reader is held open in read-write mode for the run.
func (p *shimV1) setup() error {
	for _, d := range []string{filepath.Join(p.base, "r"), filepath.Join(p.base, "root"), filepath.Join(p.base, "xdg"), p.bundle} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
	}
	files := map[string]string{
		filepath.Join(p.base, "r", "create.code"): "0",
		filepath.Join(p.base, "r", "create.pid"):  "0",
		filepath.Join(p.base, "r", "state.out"):   shimV1StateCreated,
		filepath.Join(p.bundle, "config.json"):    shimV1Spec,
		filepath.Join(p.bundle, "runsc.toml"):     fmt.Sprintf("binary_name = %q\nroot = %q\n", filepath.Join(p.base, "runsc"), filepath.Join(p.base, "root")),
	}
	for name, data := range files {
		if err := os.WriteFile(name, []byte(data), 0o644); err != nil {
			return err
		}
	}
	if err := os.WriteFile(filepath.Join(p.base, "runsc"), []byte(shimV1FakeRunsc), 0o755); err != nil {
		return err
	}
	logPath := filepath.Join(p.bundle, "log")
	if err := syscall.Mkfifo(logPath, 0o600); err != nil {
		return err
	}
	fd, err := syscall.Open(logPath, syscall.O_RDWR|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	// Drain the shim's log so its writes never block; the content is not compared.
	go func() {
		buf := make([]byte, 4096)
		for {
			if _, err := syscall.Read(fd, buf); err != nil && err != syscall.EAGAIN && err != syscall.EINTR {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
	}()
	return nil
}

func (p *shimV1) printf(format string, args ...any) {
	fmt.Fprintf(&p.out, format, args...)
}

var shimV1Caps = regexp.MustCompile(`"capabilities":\[[^\]]*\]`)

// shimV1SortCaps sorts the capability list of the features JSON, which
// runsc builds in map order.
func shimV1SortCaps(s string) string {
	return shimV1Caps.ReplaceAllStringFunc(s, func(m string) string {
		inner := strings.TrimSuffix(strings.TrimPrefix(m, `"capabilities":[`), "]")
		caps := strings.Split(inner, ",")
		sort.Strings(caps)
		return `"capabilities":[` + strings.Join(caps, ",") + "]"
	})
}

var shimV1GoVersion = regexp.MustCompile(`(?m)^  Go version: .*$`)

func (p *shimV1) address() string {
	return filepath.Join(p.base, "containerd.sock")
}

// socketAddress is the address the shim must pick (Go: shim.SocketAddress).
func (p *shimV1) socketAddress() string {
	d := sha256.Sum256([]byte(filepath.Join(p.address(), "gvx-golden", "c1")))
	return fmt.Sprintf("unix:///run/containerd/s/%x", d)
}

func (p *shimV1) normalize(s string) string {
	s = strings.ReplaceAll(s, p.socketAddress(), "unix:///run/containerd/s/$HASH")
	s = strings.ReplaceAll(s, p.binary, "$BIN")
	s = strings.ReplaceAll(s, p.base, "$BASE")
	s = shimV1GoVersion.ReplaceAllString(s, "  Go version: $$GO")
	return s
}

func (p *shimV1) step(step string) error {
	f := strings.Fields(step)
	switch f[0] {
	case "run":
		return p.run(f[1:])
	case "files":
		p.files()
		return nil
	case "rpc":
		return p.rpc(f[1:])
	case "wait":
		return p.wait()
	case "exit":
		// Ends the fake runsc wait with exit status 3.
		if err := os.WriteFile(filepath.Join(p.base, "r", "wait.out"), []byte(`{"exitStatus":3}`), 0o644); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(p.base, "exit"), nil, 0o644); err != nil {
			return err
		}
		return p.printEvents(1)
	}
	return fmt.Errorf("unknown step")
}

func (p *shimV1) run(f []string) error {
	var args []string
	for _, a := range f {
		if a == "$IDENT" {
			args = append(args, "-namespace", "gvx-golden", "-id", "c1", "-address", p.address())
			continue
		}
		args = append(args, a)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	// A user namespace makes the shim's OOM score write fail and be ignored on
	// every host, as containerd's sys.SetOOMScore ignores it there. The
	// private mount namespace lets the rootfs unmount of Delete fail with
	// EINVAL (not mounted) rather than EPERM, and keeps it out of the
	// session's namespace.
	cmd := exec.CommandContext(ctx, "unshare", append([]string{"--user", "--map-root-user", "--mount", p.binary}, args...)...)
	cmd.Dir = p.bundle
	cmd.Env = append(os.Environ(), "TTRPC_ADDRESS="+filepath.Join(p.base, "events.sock"), "XDG_RUNTIME_DIR="+filepath.Join(p.base, "xdg"))
	cmd.Stdin = bytes.NewReader(nil)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	cmd.WaitDelay = 30 * time.Second
	err := cmd.Run()
	code := 0
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		code = exitErr.ExitCode()
	} else if err != nil {
		return err
	}
	p.printf("exit=%d\n", code)
	last := args[len(args)-1]
	switch {
	case code == 0 && last == "delete":
		var r task.DeleteResponse
		if err := proto.Unmarshal(stdout.Bytes(), &r); err != nil {
			return err
		}
		p.printf("delete %s\n", shimV1Text(&r))
	case code == 0 && last == "-info":
		var r ctypes.RuntimeInfo
		if err := proto.Unmarshal(stdout.Bytes(), &r); err != nil {
			return err
		}
		feat := r.Features
		r.Features = nil
		p.printf("info %s\n", shimV1Text(&r))
		if feat != nil {
			p.printf("features %s\n%s\n", feat.TypeUrl, shimV1SortCaps(string(feat.Value)))
		}
	default:
		p.printf("stdout=%q\n", p.normalize(stdout.String()))
	}
	p.printf("stderr=%q\n", p.normalize(stderr.String()))
	p.printCalls()
	if code == 0 && last == "start" && p.pid == "" {
		b, err := os.ReadFile(filepath.Join(p.bundle, "shim.pid"))
		if err != nil {
			return err
		}
		p.pid = string(b)
	}
	return nil
}

// files prints what start leaves behind: the address files, the pid file,
// and whether the shim's socket exists.
func (p *shimV1) files() {
	for _, name := range []string{"address", "shim.pid"} {
		b, err := os.ReadFile(filepath.Join(p.bundle, name))
		if err != nil {
			p.printf("%s absent\n", name)
			continue
		}
		s := p.normalize(string(b))
		if name == "shim.pid" && string(b) == p.pid {
			s = "$PID"
		}
		p.printf("%s %q\n", name, s)
	}
	_, err := os.Stat(strings.TrimPrefix(p.socketAddress(), "unix://"))
	p.printf("socket %v\n", err == nil)
}

// shimV1Exited reports whether pid is gone or a zombie.
func shimV1Exited(pid string) bool {
	b, err := os.ReadFile("/proc/" + pid + "/stat")
	if err != nil {
		return true
	}
	s := string(b)
	i := strings.LastIndexByte(s, ')')
	return i < 0 || i+2 >= len(s) || s[i+2] == 'Z'
}

func (p *shimV1) wait() error {
	deadline := time.Now().Add(20 * time.Second)
	for !shimV1Exited(p.pid) {
		if time.Now().After(deadline) {
			return errors.New("shim did not exit")
		}
		time.Sleep(10 * time.Millisecond)
	}
	p.printf("exited\n")
	return nil
}

func (p *shimV1) kill() {
	if n, err := strconv.Atoi(p.pid); err == nil && !shimV1Exited(p.pid) {
		syscall.Kill(n, syscall.SIGKILL)
	}
	os.Remove(strings.TrimPrefix(p.socketAddress(), "unix://"))
}

func (p *shimV1) printCalls() {
	b, _ := os.ReadFile(filepath.Join(p.base, "calls"))
	lines := strings.Split(string(b), "\n")
	var calls []string
	for i := 0; i < len(lines) && lines[i] != ""; {
		n, _ := strconv.Atoi(lines[i])
		calls = append(calls, strings.Join(lines[i+1:i+1+n], " "))
		i += 1 + n
	}
	for _, c := range calls[p.calls:] {
		p.printf("call %s\n", p.normalize(c))
	}
	p.calls = len(calls)
}

const shimV1ZeroSeconds = -62135596800

// shimV1Text prints m in prototext with set times other than the zero
// time replaced by one second.
func shimV1Text(m proto.Message) string {
	m = proto.Clone(m)
	shimV1FixTimes(m.ProtoReflect())
	b, err := prototext.MarshalOptions{Resolver: new(protoregistry.Types)}.Marshal(m)
	if err != nil {
		panic(err)
	}
	return string(b)
}

func shimV1FixTimes(r protoreflect.Message) {
	fields := r.Descriptor().Fields()
	for i := 0; i < fields.Len(); i++ {
		fd := fields.Get(i)
		if fd.Kind() != protoreflect.MessageKind || fd.IsList() || fd.IsMap() || !r.Has(fd) {
			continue
		}
		if fd.Message().FullName() == "google.protobuf.Timestamp" {
			ts := r.Get(fd).Message().Interface().(*timestamppb.Timestamp)
			if ts.Seconds != shimV1ZeroSeconds || ts.Nanos != 0 {
				r.Set(fd, protoreflect.ValueOfMessage((&timestamppb.Timestamp{Seconds: 1}).ProtoReflect()))
			}
			continue
		}
		shimV1FixTimes(r.Mutable(fd).Message())
	}
}

func (p *shimV1) rpc(f []string) error {
	method, id := f[0], f[1]
	want := 0
	for _, a := range f[2:] {
		if v, ok := strings.CutPrefix(a, "events="); ok {
			want, _ = strconv.Atoi(v)
		}
	}
	conn, err := net.Dial("unix", strings.TrimPrefix(p.socketAddress(), "unix://"))
	if err != nil {
		return err
	}
	client := ttrpc.NewClient(conn)
	defer client.Close()
	ctx, cancel := context.WithTimeout(namespaces.WithNamespace(context.Background(), "gvx-golden"), 30*time.Second)
	defer cancel()
	tc := task.NewTTRPCTaskClient(client)
	sc := sandboxapi.NewTTRPCSandboxClient(client)
	var resp proto.Message
	switch method {
	case "Connect":
		resp, err = tc.Connect(ctx, &task.ConnectRequest{ID: id})
	case "State":
		resp, err = tc.State(ctx, &task.StateRequest{ID: id})
	case "Pids":
		resp, err = tc.Pids(ctx, &task.PidsRequest{ID: id})
	case "Create":
		cfg := filepath.Join(p.bundle, "runsc.toml")
		resp, err = tc.Create(ctx, &task.CreateTaskRequest{
			ID:      id,
			Bundle:  p.bundle,
			Options: &anypb.Any{TypeUrl: "runtimeoptions.v1.Options", Value: append([]byte{0x12, byte(len(cfg))}, cfg...)},
		})
	case "Start":
		resp, err = tc.Start(ctx, &task.StartRequest{ID: id})
	case "Pause":
		resp, err = tc.Pause(ctx, &task.PauseRequest{ID: id})
	case "Resume":
		resp, err = tc.Resume(ctx, &task.ResumeRequest{ID: id})
	case "Delete":
		resp, err = tc.Delete(ctx, &task.DeleteRequest{ID: id})
	case "Shutdown":
		resp, err = tc.Shutdown(ctx, &task.ShutdownRequest{ID: id})
	case "CreateSandbox":
		resp, err = sc.CreateSandbox(ctx, &sandboxapi.CreateSandboxRequest{SandboxID: id})
	case "PingSandbox":
		resp, err = sc.PingSandbox(ctx, &sandboxapi.PingRequest{SandboxID: id})
	default:
		return fmt.Errorf("unknown method %s", method)
	}
	if err != nil {
		st, _ := status.FromError(err)
		p.printf("error %d %q\n", st.Code(), p.normalize(st.Message()))
	} else {
		s := shimV1Text(resp)
		if p.pid != "" {
			s = regexp.MustCompile(`\b`+p.pid+`\b`).ReplaceAllString(s, "$$PID")
		}
		p.printf("ok %q\n", p.normalize(s))
	}
	p.printCalls()
	return p.printEvents(want)
}

func (p *shimV1) printEvents(want int) error {
	deadline := time.Now().Add(20 * time.Second)
	for {
		p.rec.mu.Lock()
		n := len(p.rec.events)
		p.rec.mu.Unlock()
		if n >= p.seen+want {
			break
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%d events, want %d", n-p.seen, want)
		}
		time.Sleep(10 * time.Millisecond)
	}
	p.rec.mu.Lock()
	evs := p.rec.events[p.seen:]
	p.seen = len(p.rec.events)
	p.rec.mu.Unlock()
	for _, e := range evs {
		msg, err := e.ev.Event.UnmarshalNew()
		if err != nil {
			return err
		}
		p.printf("event md=%s ns=%s topic=%s type=%s ts=%v %s\n", e.md, e.ev.Namespace, e.ev.Topic, e.ev.Event.TypeUrl,
			e.ev.Timestamp.AsTime().After(time.Unix(0, 0)), p.normalize(shimV1Text(msg)))
	}
	return nil
}
