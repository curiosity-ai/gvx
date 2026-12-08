package main

// Golden data for the process lifecycle of internal/gvxshim
// (tests/golden/gvxshimproc). The step builds the real Go shim
// (cmd/containerd-shim-gvx-v2) and runs a script against it: command lines
// with their exit codes and output, the state record, the owned files,
// ttRPC calls on the task endpoint, and tokens on the stop endpoint.
//
// script.txt holds each step as a "> " line followed by the lines it
// printed. The C# test replays the steps against the C# shim and compares
// every line. Paths, the endpoint key, the shim pid, the generation, and
// file identities are normalized, so the text does not depend on the run.

import (
	"bytes"
	"context"
	"encoding/json"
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
	"syscall"
	"time"

	sandboxapi "github.com/containerd/containerd/api/runtime/sandbox/v1"
	taskv2 "github.com/containerd/containerd/api/runtime/task/v2"
	task "github.com/containerd/containerd/api/runtime/task/v3"
	"github.com/containerd/ttrpc"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/emptypb"
)

func init() { registerGolden("gvxshimproc", goldenGvxshimProc) }

// gvxshimProcScript is the step list. $ID expands to the identity flags of
// the current bundle; $BASE to the scratch directory.
var gvxshimProcScript = []string{
	"bundle cli",
	"run -v",
	"run -h",
	"run",
	"run -bogus start",
	"run $ID -timeout 0 start",
	"run $ID -timeout x start",
	"run $ID start start",
	"run $ID frob",
	"run -namespace gvx-golden -id cli -address unix://$BASE/containerd.sock -timeout 10s delete",
	"run stdin=x $ID start",
	"run $ID -namespace= start",
	"run $ID -id=a/b start",
	"run $ID -address=relative.sock start",
	"run $ID -address=unix://$BASE/a://b start",
	"bundle missing nocreate",
	"run $ID start",
	"run $ID delete",
	"ls",
	"bundle live",
	"run $ID start",
	"state",
	"ls",
	"run $ID start",
	"rpc task Connect - live",
	"rpc task Connect other live",
	"rpc task Connect gvx-golden other",
	"rpc task Connect gvx-golden a/b",
	"rpc task Connect gvx-golden live probe=bad",
	"rpc task Shutdown gvx-golden live probe=good",
	"rpc task Create gvx-golden live",
	"rpc nosuch Connect gvx-golden live",
	"rpc sandbox CreateSandbox gvx-golden live",
	"rpc task Connect gvx-golden live",
	"rpc task Connect gvx-golden live probe=good",
	"stop bad",
	"run $ID delete",
	"wait",
	"state",
	"ls",
	"bundle shut",
	"run $ID start",
	"rpc task Connect gvx-golden shut",
	"rpc task Shutdown gvx-golden shut",
	"wait",
	"state",
	"ls",
	"run $ID delete",
	"ls",
	"bundle sbx",
	"run $ID start",
	"rpc sandbox ShutdownSandbox gvx-golden sbx",
	"wait",
	"rpc task Connect gvx-golden sbx",
	"run $ID delete",
	"ls",
	"bundle token",
	"run $ID start",
	"stop good",
	"wait",
	"run $ID delete",
	"ls",
	"bundle unsafe",
	"mkstate 755",
	"run $ID start",
	"ls",
	"run $ID delete",
	"bundle symlink",
	"linkstate",
	"run $ID start",
	"ls",
	"bundle diag",
	"mkstate 700",
	"mkdiag",
	"run $ID start",
	"ls",
	"bundle fifo",
	"mkfifo",
	"run $ID start",
	"rpc task Connect gvx-golden fifo",
	"rpc task Shutdown gvx-golden fifo",
	"wait",
	"run $ID delete",
	"ls",
}

type gvxshimProc struct {
	binary string
	base   string
	bundle string
	id     string
	out    bytes.Buffer
	record map[string]any
	pid    string
	gen    string
}

func goldenGvxshimProc(dir string) error {
	tmp, err := os.MkdirTemp("", "gvxshimproc-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	binary := filepath.Join(tmp, "containerd-shim-gvx-v2")
	build := exec.Command("go", "build", "-o", binary, "z.gfire.dev/gvx/cmd/containerd-shim-gvx-v2")
	build.WaitDelay = time.Minute
	var stderr bytes.Buffer
	build.Stderr = &stderr
	if err := runNested(build); err != nil {
		return fmt.Errorf("build shim: %v: %s", err, stderr.String())
	}
	base, err := os.MkdirTemp("/tmp", "gvxg-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(base)
	p := &gvxshimProc{binary: binary, base: base}
	for _, step := range gvxshimProcScript {
		fmt.Fprintf(&p.out, "> %s\n", step)
		if err := p.step(step); err != nil {
			return fmt.Errorf("step %q: %w", step, err)
		}
	}
	return os.WriteFile(filepath.Join(dir, "script.txt"), p.out.Bytes(), 0o644)
}

func (p *gvxshimProc) printf(format string, args ...any) {
	fmt.Fprintf(&p.out, format, args...)
}

func (p *gvxshimProc) identityArgs() []string {
	return []string{"-namespace", "gvx-golden", "-id", p.id, "-address", "unix://" + p.base + "/containerd.sock", "-bundle", p.bundle, "-timeout", "10s"}
}

func (p *gvxshimProc) endpointDir() string {
	return filepath.Join("/tmp", "gvx-shim-"+strconv.Itoa(os.Geteuid()))
}

// normalize replaces run-dependent text.
func (p *gvxshimProc) normalize(s string) string {
	s = strings.ReplaceAll(s, p.endpointDir(), "$ENDPOINTS")
	s = strings.ReplaceAll(s, p.base, "$BASE")
	s = regexp.MustCompile(`\$ENDPOINTS/[0-9a-f]{64}`).ReplaceAllString(s, "$$ENDPOINTS/$$KEY")
	if p.gen != "" {
		s = strings.ReplaceAll(s, p.gen, "$GEN")
	}
	return s
}

func (p *gvxshimProc) step(step string) error {
	f := strings.Fields(step)
	switch f[0] {
	case "bundle":
		p.id = f[1]
		p.bundle = filepath.Join(p.base, f[1])
		p.record, p.pid, p.gen = nil, "", ""
		if len(f) > 2 && f[2] == "nocreate" {
			return nil
		}
		return os.Mkdir(p.bundle, 0o700)
	case "run":
		return p.run(f[1:])
	case "state":
		return p.state()
	case "ls":
		p.ls()
		return nil
	case "rpc":
		return p.rpc(f[1:])
	case "stop":
		return p.stop(f[1] == "good")
	case "wait":
		return p.wait()
	case "mkstate":
		mode, err := strconv.ParseUint(f[1], 8, 32)
		if err != nil {
			return err
		}
		state := filepath.Join(p.bundle, ".gvx-shim")
		if err := os.Mkdir(state, 0o700); err != nil {
			return err
		}
		return os.Chmod(state, os.FileMode(mode))
	case "linkstate":
		target := filepath.Join(p.base, p.id+"-target")
		if err := os.Mkdir(target, 0o700); err != nil {
			return err
		}
		return os.Symlink(target, filepath.Join(p.bundle, ".gvx-shim"))
	case "mkdiag":
		return os.WriteFile(filepath.Join(p.bundle, ".gvx-shim", "diagnostics.log"), nil, 0o600)
	case "mkfifo":
		return syscall.Mkfifo(filepath.Join(p.bundle, "log"), 0o600)
	}
	return fmt.Errorf("unknown step")
}

func (p *gvxshimProc) run(f []string) error {
	var stdin []byte
	if len(f) > 0 && strings.HasPrefix(f[0], "stdin=") {
		stdin = []byte(strings.TrimPrefix(f[0], "stdin="))
		f = f[1:]
	}
	var args []string
	for _, a := range f {
		if a == "$ID" {
			args = append(args, p.identityArgs()...)
			continue
		}
		args = append(args, strings.ReplaceAll(a, "$BASE", p.base))
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, p.binary, args...)
	cmd.Stdin = bytes.NewReader(stdin)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	// The serve child keeps no copy of these pipes, but bound the wait anyway.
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
	out := stdout.String()
	if code == 0 && len(args) > 0 && args[len(args)-1] == "delete" {
		var response taskv2.DeleteResponse
		if err := proto.Unmarshal(stdout.Bytes(), &response); err != nil {
			return err
		}
		p.printf("delete pid=%d exit_status=%d exited_at=%v\n", response.Pid, response.ExitStatus, response.ExitedAt != nil)
	} else {
		p.printf("stdout=%q\n", p.normalize(out))
	}
	p.printf("stderr=%q\n", p.normalize(stderr.String()))
	if code == 0 && len(args) > 0 && args[len(args)-1] == "start" {
		return p.loadRecord()
	}
	return nil
}

func (p *gvxshimProc) loadRecord() error {
	data, err := os.ReadFile(filepath.Join(p.bundle, ".gvx-shim", "state.json"))
	if err != nil {
		return err
	}
	p.record = map[string]any{}
	if err := json.Unmarshal(data, &p.record); err != nil {
		return err
	}
	p.pid = fmt.Sprint(p.record["shim_pid"])
	p.gen = p.record["generation"].(string)
	return nil
}

var gvxshimIdentityRe = regexp.MustCompile(`\{"volume":[0-9]+,"object":\[[0-9,]+\]\}`)

func (p *gvxshimProc) state() error {
	data, err := os.ReadFile(filepath.Join(p.bundle, ".gvx-shim", "state.json"))
	if errors.Is(err, os.ErrNotExist) {
		p.printf("absent\n")
		return nil
	}
	if err != nil {
		return err
	}
	ids := map[string]int{}
	s := gvxshimIdentityRe.ReplaceAllStringFunc(string(data), func(m string) string {
		if _, ok := ids[m]; !ok {
			ids[m] = len(ids) + 1
		}
		return fmt.Sprintf("#%d", ids[m])
	})
	s = strings.ReplaceAll(s, `"shim_pid":`+p.pid+",", `"shim_pid":$PID,`)
	s = strings.ReplaceAll(s, `"owner":"`+strconv.Itoa(os.Geteuid())+`"`, `"owner":"$UID"`)
	p.printf("%s\n", p.normalize(s))
	return nil
}

func gvxshimListing(dir string) string {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return "absent"
	}
	if err != nil {
		return "error " + err.Error()
	}
	var parts []string
	for _, e := range entries {
		info, err := os.Lstat(filepath.Join(dir, e.Name()))
		if err != nil {
			parts = append(parts, e.Name()+" gone")
			continue
		}
		kind := "file"
		switch {
		case info.IsDir():
			kind = "dir"
		case info.Mode()&os.ModeSocket != 0:
			kind = "socket"
		case info.Mode()&os.ModeNamedPipe != 0:
			kind = "fifo"
		}
		parts = append(parts, fmt.Sprintf("%s:%s:%o", e.Name(), kind, info.Mode().Perm()))
	}
	sort.Strings(parts)
	return strings.Join(parts, " ")
}

func (p *gvxshimProc) ls() {
	p.printf("bundle %s\n", gvxshimListing(p.bundle))
	p.printf("state %s\n", gvxshimListing(filepath.Join(p.bundle, ".gvx-shim")))
	key := ""
	if p.record != nil {
		task := p.record["task"].(map[string]any)["address"].(string)
		key = filepath.Base(filepath.Dir(task))
	}
	if key == "" {
		p.printf("endpoints unknown\n")
		return
	}
	p.printf("endpoints %s\n", gvxshimListing(filepath.Join(p.endpointDir(), key)))
}

func (p *gvxshimProc) taskAddress() string {
	return strings.TrimPrefix(p.record["task"].(map[string]any)["address"].(string), "unix://")
}

func (p *gvxshimProc) rpc(f []string) error {
	service := map[string]string{"task": "containerd.task.v3.Task", "sandbox": "containerd.runtime.sandbox.v1.Sandbox", "nosuch": "containerd.nosuch.v1.Nosuch"}[f[0]]
	method, ns, id := f[1], f[2], f[3]
	conn, err := net.Dial("unix", p.taskAddress())
	if err != nil {
		p.printf("dial error\n")
		return nil
	}
	client := ttrpc.NewClient(conn)
	defer client.Close()
	md := ttrpc.MD{}
	if ns != "-" {
		md["containerd-namespace-ttrpc"] = []string{ns}
	}
	if len(f) > 4 {
		value := "0000000000000000000000000000000000000000000000000000000000000000"
		if f[4] == "probe=good" {
			value = p.gen
		}
		md["gvx-startup-probe"] = []string{value}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	ctx = ttrpc.WithMetadata(ctx, md)
	var req, resp proto.Message
	switch method {
	case "Connect":
		req, resp = &task.ConnectRequest{ID: id}, &task.ConnectResponse{}
	case "Shutdown":
		req, resp = &task.ShutdownRequest{ID: id}, &emptypb.Empty{}
	case "Create":
		req, resp = &task.CreateTaskRequest{ID: id}, &task.CreateTaskResponse{}
	case "CreateSandbox":
		req, resp = &sandboxapi.CreateSandboxRequest{SandboxID: id}, &sandboxapi.CreateSandboxResponse{}
	case "ShutdownSandbox":
		req, resp = &sandboxapi.ShutdownSandboxRequest{SandboxID: id}, &sandboxapi.ShutdownSandboxResponse{}
	}
	err = client.Call(ctx, service, method, req, resp)
	if err != nil {
		st, _ := status.FromError(err)
		p.printf("code=%s desc=%q\n", st.Code(), p.normalize(st.Message()))
		return nil
	}
	if c, ok := resp.(*task.ConnectResponse); ok {
		pid := fmt.Sprint(c.ShimPid)
		if pid == p.pid {
			pid = "$PID"
		}
		p.printf("ok shim_pid=%s task_pid=%d version=%s\n", pid, c.TaskPid, c.Version)
		return nil
	}
	p.printf("ok\n")
	return nil
}

func (p *gvxshimProc) stop(good bool) error {
	token := make([]byte, 32)
	if good {
		var err error
		token, err = hexDecode32(p.gen)
		if err != nil {
			return err
		}
	}
	address := strings.TrimPrefix(p.record["stop"].(map[string]any)["address"].(string), "unix://")
	conn, err := net.Dial("unix", address)
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
		return err
	}
	if _, err := conn.Write(token); err != nil {
		return err
	}
	var ack [1]byte
	if _, err := conn.Read(ack[:]); err != nil {
		return err
	}
	p.printf("ack=%d\n", ack[0])
	return nil
}

func hexDecode32(s string) ([]byte, error) {
	b := make([]byte, 32)
	for i := range b {
		v, err := strconv.ParseUint(s[2*i:2*i+2], 16, 8)
		if err != nil {
			return nil, err
		}
		b[i] = byte(v)
	}
	return b, nil
}

// wait takes the lifetime lease, which the serving child holds until it exits.
func (p *gvxshimProc) wait() error {
	f, err := os.OpenFile(filepath.Join(p.bundle, ".gvx-shim", "lease"), os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	deadline := time.Now().Add(time.Minute)
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			break
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EINTR) {
			return err
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("shim kept its lease")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_UN); err != nil {
		return err
	}
	// The child removes its endpoints before it releases the lease at exit.
	p.printf("exited\n")
	return nil
}
