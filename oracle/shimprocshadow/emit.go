//go:build ignore

// This file is not part of the oracle build. oracle/golden_shimproc.go
// copies it next to the sources of .references/pkg/shim/v1/proc into a
// temporary main package, which can import the internal packages proc uses.
//
// Each scenario runs in its own directory ($DIR), which is the bundle, the
// working directory of runsc, and the home of fake-runsc.sh. A step either
// sets up the fake (resp, touch, mkfifo, writefifo) or calls the process
// under test and records its result, its error, the runsc calls it made, and
// the platform calls. scenarios.jsonl holds one scenario per line, inputs and
// results together; tests/Gvx.Tests/ShimProcGoldenTests.cs replays the
// inputs and compares every result.

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/containerd/console"
	google_protobuf "github.com/containerd/containerd/v2/pkg/protobuf/types"
	"github.com/containerd/containerd/v2/pkg/stdio"
	runc "github.com/containerd/go-runc"
	"z.gfire.dev/gvx/pkg/shim/v1/extension"
	"z.gfire.dev/gvx/pkg/shim/v1/runsccmd"
)

const fakeRunsc = `#!/bin/sh
# Fake runsc for the shimproc golden: records the call and replies from the
# response files r/<command>.<n>.* or r/<command>.*.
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
	--console-socket) python3 "$d/sendpty.py" "$a" ;;
	esac
	prev=$a
done
if [ -e "$r.stdin" ]; then cat > "$d/got.stdin"; fi
if [ -e "$r.log" ]; then cat "$r.log" >> "$d/log.json"; fi
if [ "$sub" = wait ]; then
	while [ ! -e "$d/exit" ]; do sleep 0.01; done
	r="$d/r/wait"
fi
if [ -e "$r.out" ]; then cat "$r.out"; fi
if [ -e "$r.err" ]; then cat "$r.err" >&2; fi
if [ -e "$r.code" ]; then exit "$(cat "$r.code")"; fi
exit 0
`

const sendPty = `import os, socket, sys
# Sends a new pty master over the console socket, as runsc does.
m, s = os.openpty()
c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
c.connect(sys.argv[1])
socket.send_fds(c, [b"/dev/ptmx"], [m])
c.close()
os.close(m)
os.close(s)
`

// step is one scenario step: inputs, then results.
type step struct {
	Op       string `json:"op"`
	ID       string `json:"id,omitempty"`
	Sub      string `json:"sub,omitempty"`
	N        int    `json:"n,omitempty"`
	Out      string `json:"out,omitempty"`
	Err      string `json:"err,omitempty"`
	Code     int    `json:"code,omitempty"`
	Pid      string `json:"pid,omitempty"`
	Ipid     string `json:"ipid,omitempty"`
	Log      string `json:"log,omitempty"`
	ReadIn   bool   `json:"readIn,omitempty"`
	Sandbox  bool   `json:"sandbox,omitempty"`
	Fuse     bool   `json:"fuse,omitempty"`
	Terminal bool   `json:"terminal,omitempty"`
	Stdin    string `json:"stdin,omitempty"`
	Stdout   string `json:"stdout,omitempty"`
	Stderr   string `json:"stderr,omitempty"`
	Spec     string `json:"spec,omitempty"`
	Sig      int    `json:"sig,omitempty"`
	All      bool   `json:"all,omitempty"`
	Status   int    `json:"status,omitempty"`
	W        int    `json:"w,omitempty"`
	H        int    `json:"h,omitempty"`
	Name     string `json:"name,omitempty"`
	Data     string `json:"data,omitempty"`
	Null     bool   `json:"null,omitempty"`

	Res   string     `json:"res"`
	E     string     `json:"e"`
	Calls [][]string `json:"calls"`
	Plat  []string   `json:"plat"`
}

type scenario struct {
	Name  string `json:"name"`
	Steps []step `json:"steps"`
}

// fakePlatform records console calls and hands the console back.
type fakePlatform struct {
	mu      sync.Mutex
	log     []string
	console console.Console
}

func (f *fakePlatform) add(s string) {
	f.mu.Lock()
	f.log = append(f.log, s)
	f.mu.Unlock()
}

func (f *fakePlatform) take() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	l := f.log
	f.log = nil
	return l
}

func (f *fakePlatform) CopyConsole(ctx context.Context, c console.Console, id, stdin, stdout, stderr string, wg *sync.WaitGroup) (console.Console, error) {
	f.add(fmt.Sprintf("copy %s %q %q %q %s", id, stdin, stdout, stderr, c.Name()))
	f.mu.Lock()
	f.console = c
	f.mu.Unlock()
	return c, nil
}

func (f *fakePlatform) ShutdownConsole(ctx context.Context, c console.Console) error {
	if c == nil {
		f.add("shutdown nil")
	} else {
		f.add("shutdown " + c.Name())
	}
	return nil
}

func (f *fakePlatform) Close() error { return nil }

var _ stdio.Platform = (*fakePlatform)(nil)

// fakeMonitor hands out exit channels; monexit feeds them.
type fakeMonitor struct {
	mu   sync.Mutex
	subs map[chan runc.Exit]struct{}
}

func (m *fakeMonitor) Subscribe() chan runc.Exit {
	c := make(chan runc.Exit, 8)
	m.mu.Lock()
	m.subs[c] = struct{}{}
	m.mu.Unlock()
	return c
}

func (m *fakeMonitor) Unsubscribe(c chan runc.Exit) {
	m.mu.Lock()
	if _, ok := m.subs[c]; ok {
		delete(m.subs, c)
		close(c)
	}
	m.mu.Unlock()
}

func (m *fakeMonitor) send(e runc.Exit) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for c := range m.subs {
		c <- e
	}
}

var (
	tempName = regexp.MustCompile(`runsc-process[0-9]+`)
	ptyName  = regexp.MustCompile(`/pty[0-9]+/`)
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func parseCalls(b []byte) [][]string {
	lines := strings.Split(string(b), "\n")
	var out [][]string
	for i := 0; i < len(lines) && lines[i] != ""; {
		var n int
		fmt.Sscan(lines[i], &n)
		out = append(out, lines[i+1:i+1+n])
		i += 1 + n
	}
	return out
}

func readCalls(d, name string) [][]string {
	b, _ := os.ReadFile(filepath.Join(d, name))
	return parseCalls(b)
}

const procSpec = `{"user":{"uid":0,"gid":0},"args":["sh","-c","echo hi"],"env":["A=1"],"cwd":"/"}`

func scenarios() []scenario {
	s := func(name string, steps ...step) scenario { return scenario{Name: name, Steps: steps} }
	created := `{"id":"c1","pid":4242,"status":"created","bundle":"","rootfs":"","created":"0001-01-01T00:00:00Z","annotations":null}`
	running := strings.Replace(created, "created", "running", 1)
	stopped := strings.Replace(created, "created", "stopped", 1)
	stats := `{"type":"stats","id":"c1","data":{"cpu":{"usage":{"total":10,"percpu":[4,6],"kernel":1,"user":2},"throttling":{"periods":3}},"memory":{"cache":5,"usage":{"limit":100,"usage":50,"max":60,"failcnt":0}},"pids":{"current":3,"limit":10}}}`
	newInit := step{Op: "new"}
	createOK := []step{{Op: "resp", Sub: "create", Pid: "4242"}, {Op: "create"}}
	startRunning := []step{{Op: "start"}, {Op: "resp", Sub: "state", Out: running}}
	cat := func(parts ...[]step) []step {
		var out []step
		for _, p := range parts {
			out = append(out, p...)
		}
		return out
	}
	return []scenario{
		s("lifecycle", cat([]step{newInit}, createOK, []step{
			{Op: "pid"}, {Op: "resp", Sub: "state", N: 1, Out: created}, {Op: "status"},
		}, startRunning, []step{
			{Op: "status"}, {Op: "start"}, {Op: "exitedat"},
			{Op: "exit", Out: `{"exitStatus":3}`},
			{Op: "status"}, {Op: "exitstatus"}, {Op: "exitedat"},
			{Op: "kill", Sig: 15}, {Op: "kill", Sig: 2}, {Op: "exec", ID: "e1", Spec: procSpec},
			{Op: "stats"}, {Op: "checkpoint"},
			{Op: "delete"}, {Op: "status"}, {Op: "delete"}, {Op: "kill", Sig: 9}, {Op: "kill", Sig: 1},
			{Op: "start"}, {Op: "exec", ID: "e1", Spec: procSpec}, {Op: "stats"},
		})...),
		s("create-fail-log", newInit,
			step{Op: "resp", Sub: "create", Code: 1, Err: "boom\n", Log: `{"level":"info","msg":"starting","time":"2024-01-01T00:00:00Z"}` + "\n" +
				`{"level":"error","msg":"  bad bundle \n","time":"2024-01-01T00:00:01Z"}` + "\n" + `{"msg":"later"}` + "\n"},
			step{Op: "create"}),
		s("create-fail-nolog", newInit, step{Op: "resp", Sub: "create", Code: 2, Out: "x"}, step{Op: "create"}),
		s("create-fail-infolog", newInit, step{Op: "resp", Sub: "create", Code: 1, Log: `{"level":"info","msg":"m"}`}, step{Op: "create"}),
		s("create-fail-badlog", newInit, step{Op: "resp", Sub: "create", Code: 1, Log: `{"level":"error","msg":"m"} {"level":`}, step{Op: "create"}),
		s("create-fail-typelog", newInit, step{Op: "resp", Sub: "create", Code: 1, Log: `{"level":7}`}, step{Op: "create"}),
		s("create-fail-timelog", newInit, step{Op: "resp", Sub: "create", Code: 1, Log: `{"level":"error","msg":"m","time":"yesterday"}`}, step{Op: "create"}),
		s("create-badpid", newInit, step{Op: "resp", Sub: "create", Pid: "abc"}, step{Op: "create"}),
		s("create-nopid", newInit, step{Op: "resp", Sub: "create"}, step{Op: "create"}),
		s("start-fail", cat([]step{newInit}, createOK, []step{
			{Op: "resp", Sub: "start", Code: 1, Err: "nope"}, {Op: "start"}, {Op: "status"}, {Op: "exitstatus"}, {Op: "exitedat"},
			{Op: "kill", Sig: 15}, {Op: "delete"},
		})...),
		s("start-fail-sandbox", cat([]step{{Op: "new", Sandbox: true}}, createOK, []step{
			{Op: "resp", Sub: "start", Code: 1, Err: "nope"}, {Op: "start"}, {Op: "resp", Sub: "state", Out: created}, {Op: "status"},
			{Op: "resp", Sub: "kill", Code: 1, Err: "dead"}, {Op: "delete"},
		})...),
		s("status-errors", cat([]step{newInit}, createOK, []step{
			{Op: "resp", Sub: "state", N: 1, Code: 1, Err: "container \"c1\" does not exist"}, {Op: "status"},
			{Op: "resp", Sub: "state", N: 2, Code: 1, Err: "other"}, {Op: "status"},
			{Op: "resp", Sub: "state", N: 3, Out: "{"}, {Op: "status"},
			{Op: "status", Name: "canceled"},
		})...),
		s("kill-running", cat([]step{newInit}, createOK, startRunning, []step{
			{Op: "kill", Sig: 15}, {Op: "kill", Sig: 9, All: true},
			{Op: "resp", Sub: "kill", N: 3, Code: 1, Err: "busy"}, {Op: "kill", Sig: 10},
			{Op: "resp", Sub: "state", N: 5, Out: stopped}, {Op: "kill", Sig: 15},
			{Op: "resp", Sub: "state", N: 6, Code: 1, Err: "broken"}, {Op: "kill", Sig: 15},
			{Op: "resp", Sub: "state", N: 7, Code: 1, Err: "c1 does not exist"}, {Op: "kill", Sig: 15},
			{Op: "killall"},
			{Op: "resp", Sub: "wait", Code: 1, Err: "wait failed"}, {Op: "exit"},
			{Op: "delete"},
		})...),
		s("exec", cat([]step{newInit}, createOK, startRunning, []step{
			{Op: "exec", ID: "e1", Spec: procSpec},
			{Op: "execstatus", ID: "e1"}, {Op: "execpid", ID: "e1"},
			{Op: "resp", Sub: "exec", Pid: "SELF", Ipid: "77"},
			{Op: "execstart", ID: "e1"}, {Op: "execstatus", ID: "e1"}, {Op: "execpid", ID: "e1"}, {Op: "execstart", ID: "e1"},
			{Op: "execkill", ID: "e1", Sig: 15}, {Op: "resp", Sub: "kill", N: 2, Code: 1, Err: "gone"}, {Op: "execkill", ID: "e1", Sig: 9},
			{Op: "execdelete", ID: "e1"}, {Op: "execresize", ID: "e1", W: 80, H: 24},
			{Op: "monexit", ID: "e1", Status: 5},
			{Op: "execexitstatus", ID: "e1"}, {Op: "execkill", ID: "e1", Sig: 2}, {Op: "execkill", ID: "e1", Sig: 9},
			{Op: "execresize", ID: "e1", W: 80, H: 24}, {Op: "execstart", ID: "e1"},
			{Op: "execdelete", ID: "e1"}, {Op: "execdelete", ID: "e1"}, {Op: "execkill", ID: "e1", Sig: 2},
			{Op: "exec", ID: "e2", Spec: procSpec},
			{Op: "resp", Sub: "exec", N: 2, Code: 1, Err: "exec failed"}, {Op: "execstart", ID: "e2"}, {Op: "execstatus", ID: "e2"},
			{Op: "execkill", ID: "e2", Sig: 9}, {Op: "execdelete", ID: "e2"},
			{Op: "exec", ID: "e3", Spec: procSpec},
			{Op: "resp", Sub: "exec", N: 3, Pid: "4194305"}, {Op: "execstart", ID: "e3"}, {Op: "execstatus", ID: "e3"},
			{Op: "exec", ID: "e4", Spec: `{"cwd":7}`},
			{Op: "exit", Out: `{"exitStatus":0}`}, {Op: "delete"},
		})...),
		s("io-files", cat([]step{{Op: "touch", Name: "out.txt"}, {Op: "touch", Name: "err.txt"}, {Op: "new", Stdout: "out.txt", Stderr: "err.txt"}}, createOK, []step{
			{Op: "resp", Sub: "start", Out: "hello", Err: "oops"}, {Op: "start"},
			{Op: "exit", Out: `{"exitStatus":0}`}, {Op: "delete"}, {Op: "readfile", Name: "out.txt"}, {Op: "readfile", Name: "err.txt"},
		})...),
		s("io-samefile", cat([]step{{Op: "touch", Name: "all.txt"}, {Op: "new", Stdout: "all.txt", Stderr: "all.txt"}}, createOK, []step{
			{Op: "resp", Sub: "start", Out: "x1"}, {Op: "start"},
			{Op: "exit", Out: `{"exitStatus":0}`}, {Op: "delete"}, {Op: "readfile", Name: "all.txt"},
		})...),
		s("io-missing", cat([]step{{Op: "new", Stdout: "nope/out.txt"}}, createOK, []step{{Op: "delete"}})...),
		// The stdout copy that started before the failure never ends, so a
		// delete would wait for the 30 second timeout; stop at the error.
		s("io-nostderr", cat([]step{{Op: "touch", Name: "out.txt"}, {Op: "new", Stdout: "out.txt"}}, createOK)...),
		s("io-fifo", cat([]step{{Op: "mkfifo", Name: "in"}, {Op: "mkfifo", Name: "out"}, {Op: "touch", Name: "err.txt"}, {Op: "new", Stdin: "in", Stdout: "out", Stderr: "err.txt"}}, createOK, []step{
			{Op: "writefifo", Name: "in", Data: "typed"}, {Op: "closestdin"},
			{Op: "resp", Sub: "start", Out: "printed", ReadIn: true}, {Op: "start"}, {Op: "readfile", Name: "got.stdin"},
			{Op: "exit", Out: `{"exitStatus":0}`}, {Op: "delete"}, {Op: "readfifo", Name: "out"},
		})...),
		s("io-sandbox", cat([]step{{Op: "touch", Name: "out.txt"}, {Op: "new", Sandbox: true, Stdout: "out.txt"}}, []step{
			{Op: "resp", Sub: "create", Pid: "4242", Out: "from-create"}, {Op: "create"},
			{Op: "start"}, {Op: "exit", Out: `{"exitStatus":0}`}, {Op: "delete"}, {Op: "readfile", Name: "out.txt"},
		})...),
		s("terminal", cat([]step{{Op: "new", Terminal: true, Stdout: "tty"}}, createOK, []step{
			{Op: "resize", W: 100, H: 30}, {Op: "start"}, {Op: "exit", Out: `{"exitStatus":0}`}, {Op: "resize", W: 1, H: 2}, {Op: "delete"},
		})...),
		s("update", cat([]step{newInit}, createOK, []step{
			{Op: "update", Null: true}, {Op: "update", Data: `{"memory":`}, {Op: "update", Data: `{"cpu":{"shares":"x"}}`},
			{Op: "update", Data: `{"memory":{"limit":1048576},"pids":{"limit":5}}`},
			{Op: "resp", Sub: "update", Code: 1, Err: "denied"}, {Op: "update", Data: `{}`},
		})...),
		s("stats", cat([]step{newInit}, createOK, startRunning, []step{
			{Op: "resp", Sub: "events", Out: stats}, {Op: "stats"},
			{Op: "resp", Sub: "events", N: 2, Code: 1, Err: "e"}, {Op: "stats"},
			{Op: "runtimecall"}, {Op: "resp", Sub: "pause", N: 2, Code: 1, Err: "p"}, {Op: "runtimecall"},
			{Op: "checkpoint"}, {Op: "resp", Sub: "checkpoint", N: 2, Code: 1, Err: "c"}, {Op: "checkpoint"},
			{Op: "exit", Out: `{"exitStatus":137}`}, {Op: "delete"},
		})...),
		s("restore", cat([]step{newInit}, createOK, []step{
			{Op: "restore", Name: "/img"}, {Op: "restore", Name: "/img2"}, {Op: "exit", Out: `{"exitStatus":1}`}, {Op: "delete"},
		})...),
		s("restore-fail", cat([]step{newInit}, createOK, []step{
			{Op: "resp", Sub: "restore", Code: 3, Err: "r"}, {Op: "restore", Name: "/img"}, {Op: "status"}, {Op: "delete"},
		})...),
		s("fuse", cat([]step{{Op: "new", Fuse: true}}, createOK, startRunning, []step{
			{Op: "status"}, {Op: "kill", Sig: 15}, {Op: "exit", Out: `{"exitStatus":0}`}, {Op: "status"}, {Op: "delete"},
		})...),
		s("delete-errors", cat([]step{newInit}, createOK, []step{
			{Op: "resp", Sub: "delete", N: 1, Code: 1, Err: "container c1 does not exist"},
			{Op: "setexited", Status: 9}, {Op: "setexited", Status: 10}, {Op: "exitstatus"}, {Op: "delete"},
		})...),
		s("delete-fail", cat([]step{newInit}, createOK, []step{
			{Op: "resp", Sub: "delete", Code: 1, Err: "locked"}, {Op: "setexited", Status: 0}, {Op: "delete"}, {Op: "status"},
		})...),
		s("created-delete", cat([]step{newInit}, createOK, []step{{Op: "delete"}, {Op: "status"}, {Op: "exec", ID: "e1", Spec: procSpec}})...),
		s("create-fail-timelog2", newInit, step{Op: "resp", Sub: "create", Code: 1, Log: `{"level":"error","msg":"m","time":5}`}, step{Op: "create"}),
		s("create-fail-timelog3", newInit, step{Op: "resp", Sub: "create", Code: 1, Log: `{"level":"error","msg":"m","time":null}`}, step{Op: "create"}),
		s("create-fail-timelog4", newInit, step{Op: "resp", Sub: "create", Code: 1, Log: `{"level":"error","msg":"m","time":"2024-13-01T00:00:00Z"}`}, step{Op: "create"}),
		s("create-fail-timelog5", newInit, step{Op: "resp", Sub: "create", Code: 1, Log: `{"level":"error","msg":"m","time":"2024-02-30T00:00:00Z"}`}, step{Op: "create"}),
		s("create-fail-timelog6", newInit, step{Op: "resp", Sub: "create", Code: 1, Log: `{"level":"error","msg":"m","time":"2024-01-01T25:00:00Z"}`}, step{Op: "create"}),
		s("create-fail-timelog7", newInit, step{Op: "resp", Sub: "create", Code: 1, Log: `{"level":"error","msg":"m","time":"2024-01-01T00:00:00+0100"}`}, step{Op: "create"}),
		s("create-fail-timelog8", newInit, step{Op: "resp", Sub: "create", Code: 1, Log: `{"level":"error","msg":"m","time":"2024-01-01T00:00:00Zx"}`}, step{Op: "create"}),
		s("create-fail-timelog9", newInit, step{Op: "resp", Sub: "create", Code: 1, Log: `{"level":"error","msg":"m","time":"2024-01-01 00:00:00Z"}`}, step{Op: "create"}),
	}
}

type runner struct {
	d     string
	p     *Init
	execs map[string]extension.Process
	plat  *fakePlatform
	mon   *fakeMonitor
	calls int
	fifos map[string]*os.File
}

func (r *runner) path(name string) string {
	if name == "" {
		return ""
	}
	return filepath.Join(r.d, name)
}

func (r *runner) resp(st *step) {
	base := filepath.Join(r.d, "r", st.Sub)
	if st.N != 0 {
		base = fmt.Sprintf("%s.%d", base, st.N)
	}
	must(os.WriteFile(base+".code", []byte(fmt.Sprint(st.Code)), 0o644))
	for ext, v := range map[string]string{".out": st.Out, ".err": st.Err, ".pid": st.Pid, ".ipid": st.Ipid, ".log": st.Log} {
		if v != "" {
			must(os.WriteFile(base+ext, []byte(v), 0o644))
		}
	}
	if st.ReadIn {
		must(os.WriteFile(base+".stdin", nil, 0o644))
	}
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func (r *runner) exit(st *step) string {
	if st.Out != "" {
		must(os.WriteFile(filepath.Join(r.d, "r", "wait.out"), []byte(st.Out), 0o644))
	}
	must(os.WriteFile(filepath.Join(r.d, "exit"), nil, 0o644))
	return r.receive(func(e Exit) { r.p.SetExited(e.Status) })
}

func (r *runner) receive(set func(Exit)) string {
	select {
	case e := <-ExitCh:
		set(e)
		return fmt.Sprintf("%s %d %v", e.ID, e.Status, e.Timestamp.IsZero())
	case <-time.After(20 * time.Second):
		return "timeout"
	}
}

func (r *runner) do(st *step) {
	ctx := context.Background()
	var res string
	var err error
	ep := r.execs[st.ID]
	switch st.Op {
	case "new":
		runtime := NewRunsc(filepath.Join(r.d, "root"), r.d, "ns", filepath.Join(r.d, "runsc"), nil, nil)
		r.p = New("c1", runtime, stdio.Stdio{Stdin: r.path(st.Stdin), Stdout: r.path(st.Stdout), Stderr: r.path(st.Stderr), Terminal: st.Terminal})
		r.p.Bundle = r.d
		r.p.Platform = r.plat
		r.p.Monitor = r.mon
		r.p.Rootfs = filepath.Join(r.d, "rootfs-missing")
		r.p.WorkDir = filepath.Join(r.d, "work")
		r.p.Sandbox = st.Sandbox
		r.p.FuseAbort = st.Fuse
		r.p.IoUID, r.p.IoGID = -1, -1
	case "resp":
		r.resp(st)
	case "touch":
		must(os.WriteFile(r.path(st.Name), nil, 0o644))
	case "mkfifo":
		must(syscall.Mkfifo(r.path(st.Name), 0o600))
		if st.Name != "in" {
			f, err := os.OpenFile(r.path(st.Name), os.O_RDONLY|syscall.O_NONBLOCK, 0)
			must(err)
			r.fifos[st.Name] = f
		}
	case "writefifo":
		// The shim opens the reader in the background; wait for it without
		// blocking in open, which fails with ENXIO until a reader exists.
		fd := -1
		for i := 0; i < 1000 && fd < 0; i++ {
			if fd, err = syscall.Open(r.path(st.Name), syscall.O_WRONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0); err != nil {
				fd = -1
				time.Sleep(10 * time.Millisecond)
			}
		}
		if fd < 0 {
			res = "no reader"
			break
		}
		_, err = syscall.Write(fd, []byte(st.Data))
		must(err)
		must(syscall.Close(fd))
	case "readfifo":
		b, err := io.ReadAll(r.fifos[st.Name])
		res = string(b)
		if err != nil {
			res += " err"
		}
	case "readfile":
		b, err := os.ReadFile(r.path(st.Name))
		if err != nil {
			res = "missing"
		} else {
			res = string(b)
		}
	case "create":
		sp := r.p.Stdio()
		err = r.p.Create(ctx, &CreateConfig{ID: "c1", Bundle: r.d, Terminal: sp.Terminal, Stdin: sp.Stdin, Stdout: sp.Stdout, Stderr: sp.Stderr})
	case "pid":
		res = fmt.Sprint(r.p.Pid())
	case "status":
		if st.Name == "canceled" {
			c, cancel := context.WithCancel(ctx)
			cancel()
			ctx = c
		}
		res, err = r.p.Status(ctx)
	case "start":
		err = r.p.Start(ctx)
	case "restore":
		err = r.p.Restore(ctx, &extension.RestoreConfig{ImagePath: st.Name, Direct: true, Background: st.Name == "/img2"})
	case "exit":
		res = r.exit(st)
	case "setexited":
		r.p.SetExited(st.Status)
	case "exitstatus":
		res = fmt.Sprint(r.p.ExitStatus())
	case "exitedat":
		res = fmt.Sprint(r.p.ExitedAt().IsZero())
	case "kill":
		err = r.p.Kill(ctx, uint32(st.Sig), st.All)
	case "killall":
		r.p.KillAll(ctx)
	case "delete":
		err = r.p.Delete(ctx)
	case "stats":
		var s *runc.Stats
		if s, err = r.p.Stats(ctx, "c1"); err == nil {
			b, _ := json.Marshal(s)
			res = string(b)
		}
	case "checkpoint":
		err = r.p.CheckpointSandbox(ctx, &runsccmd.CheckpointOpts{ImagePath: "/ckpt"})
	case "runtimecall":
		err = r.p.RuntimeCall(ctx, func(ctx context.Context, rt *runsccmd.Runsc) error { return rt.Pause(ctx, "c1") })
	case "update":
		var a *google_protobuf.Any
		if !st.Null {
			a = &google_protobuf.Any{Value: []byte(st.Data)}
		}
		err = r.p.Update(ctx, a)
	case "resize":
		err = r.p.Resize(console.WinSize{Width: uint16(st.W), Height: uint16(st.H)})
		r.plat.mu.Lock()
		c := r.plat.console
		r.plat.mu.Unlock()
		if c == nil {
			res = "no console"
		} else if ws, err := c.Size(); err == nil {
			res = fmt.Sprintf("%dx%d", ws.Width, ws.Height)
		}
	case "closestdin":
		err = r.p.Stdin().Close()
	case "exec":
		var e extension.Process
		e, err = r.p.Exec(ctx, r.d, &ExecConfig{ID: st.ID, Stdin: r.path(st.Stdin), Stdout: r.path(st.Stdout), Stderr: r.path(st.Stderr),
			Terminal: st.Terminal, Spec: &google_protobuf.Any{Value: []byte(st.Spec)}})
		if e != nil {
			r.execs[st.ID] = e
			res = e.ID()
		}
	case "execstart":
		err = ep.Start(ctx)
	case "execstatus":
		res, err = ep.Status(ctx)
	case "execpid":
		pid := ep.Pid()
		if pid == os.Getpid() {
			res = "self"
		} else {
			res = fmt.Sprint(pid)
		}
	case "execkill":
		err = ep.Kill(ctx, uint32(st.Sig), true)
	case "execdelete":
		err = ep.Delete(ctx)
	case "execresize":
		err = ep.Resize(console.WinSize{Width: uint16(st.W), Height: uint16(st.H)})
	case "execexitstatus":
		res = fmt.Sprint(ep.ExitStatus())
	case "monexit":
		r.mon.send(runc.Exit{Timestamp: time.Unix(5, 0), Pid: ep.Pid(), Status: st.Status})
		res = r.receive(func(e Exit) { ep.SetExited(e.Status) })
	default:
		panic("unknown op " + st.Op)
	}
	st.Res = res
	st.E = errText(err)
	all := readCalls(r.d, "calls")
	st.Calls = all[r.calls:]
	r.calls = len(all)
	st.Plat = r.plat.take()
}

func runScenario(work string, i int, sc *scenario) {
	d := filepath.Join(work, fmt.Sprintf("s%d", i))
	must(os.MkdirAll(filepath.Join(d, "r"), 0o755))
	must(os.MkdirAll(filepath.Join(d, "xdg"), 0o700))
	must(os.WriteFile(filepath.Join(d, "runsc"), []byte(fakeRunsc), 0o755))
	must(os.WriteFile(filepath.Join(d, "sendpty.py"), []byte(sendPty), 0o644))
	os.Setenv("XDG_RUNTIME_DIR", filepath.Join(d, "xdg"))
	r := &runner{d: d, execs: map[string]extension.Process{}, plat: &fakePlatform{}, mon: &fakeMonitor{subs: map[chan runc.Exit]struct{}{}}, fifos: map[string]*os.File{}}
	for j := range sc.Steps {
		r.do(&sc.Steps[j])
	}
	// Release a wait that no step ended.
	os.WriteFile(filepath.Join(d, "exit"), nil, 0o644)
	for _, f := range r.fifos {
		f.Close()
	}
	norm := func(s string) string {
		s = strings.ReplaceAll(s, d, "$DIR")
		s = tempName.ReplaceAllString(s, "runsc-process*")
		return ptyName.ReplaceAllString(s, "/pty*/")
	}
	for j := range sc.Steps {
		st := &sc.Steps[j]
		st.Res, st.E = norm(st.Res), norm(st.E)
		for _, c := range st.Calls {
			for k := range c {
				c[k] = norm(c[k])
			}
		}
		for k := range st.Plat {
			st.Plat[k] = norm(st.Plat[k])
		}
	}
}

func main() {
	out := os.Args[1]
	dir := filepath.Dir(out)
	must(os.WriteFile(filepath.Join(dir, "fake-runsc.sh"), []byte(fakeRunsc), 0o644))
	must(os.WriteFile(filepath.Join(dir, "sendpty.py"), []byte(sendPty), 0o644))
	work, err := os.MkdirTemp("", "gvx-shimproc-")
	must(err)
	defer os.RemoveAll(work)
	f, err := os.Create(out)
	must(err)
	w := bufio.NewWriter(f)
	for i, sc := range scenarios() {
		runScenario(work, i, &sc)
		b, err := json.Marshal(sc)
		must(err)
		w.Write(b)
		w.WriteByte('\n')
	}
	must(w.Flush())
	must(f.Close())
}
