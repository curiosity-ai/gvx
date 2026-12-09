//go:build ignore

// This file is not part of the oracle build. oracle/golden_shimrunsc.go
// copies it next to the sources of .references/pkg/shim/v1/runsc into a
// temporary main package.
//
// Each scenario runs in its own directory ($DIR): the bundle, the home of
// fake-runsc.sh, and the place of the shim's config.toml. Requests are
// prototext with $DIR placeholders; responses and events are prototext with
// $DIR, this process's pid (SELF), and non-zero exit times normalized. The
// process reaps its children on SIGCHLD, as the shim does, because
// NewTaskService routes every runsc command through reaper.Default.

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	_ "unsafe" // for go:linkname

	cgroupsv2 "github.com/containerd/cgroups/v3/cgroup2"
	"github.com/containerd/containerd/api/events"
	coreevents "github.com/containerd/containerd/v2/core/events"
	task "github.com/containerd/containerd/api/runtime/task/v3"
	"github.com/containerd/containerd/v2/pkg/namespaces"
	"github.com/containerd/containerd/v2/pkg/shutdown"
	"github.com/containerd/containerd/v2/pkg/sys/reaper"
	"google.golang.org/protobuf/encoding/prototext"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/timestamppb"
	"z.gfire.dev/gvx/pkg/shim/v1/proc"
	pb "z.gfire.dev/gvx/pkg/shim/v1/taskserver/task_server_go_proto"
)

//go:linkname detrandSeed google.golang.org/protobuf/internal/detrand.randSeed
var detrandSeed uint64

const fakeRunsc = `#!/bin/sh
# Fake runsc for the shimrunsc golden: records the call and replies from the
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

type step struct {
	Op     string `json:"op"`
	Method string `json:"method,omitempty"`
	Req    string `json:"req,omitempty"`
	Opts   bool   `json:"opts,omitempty"`
	NoNS   bool   `json:"nons,omitempty"`
	Sub    string `json:"sub,omitempty"`
	N      int    `json:"n,omitempty"`
	Out    string `json:"out,omitempty"`
	Err    string `json:"err,omitempty"`
	Code   int    `json:"code,omitempty"`
	Pid    string `json:"pid,omitempty"`
	Ipid   string `json:"ipid,omitempty"`
	Name   string `json:"name,omitempty"`
	Data   string `json:"data,omitempty"`
	ID     string `json:"id,omitempty"`
	Pod    bool   `json:"pod,omitempty"`
	Kill   uint64 `json:"kill,omitempty"`

	Res    string     `json:"res"`
	E      string     `json:"e"`
	Calls  [][]string `json:"calls"`
	Events []string   `json:"events"`
}

type scenario struct {
	Name  string `json:"name"`
	Steps []step `json:"steps"`
}

// recPub records published events; a TaskCheckpointed for "sentinel" marks
// the end of a step's events.
type recPub struct {
	mu       sync.Mutex
	events   []string
	sentinel chan struct{}
	closed   bool
}

func (p *recPub) Publish(ctx context.Context, topic string, event coreevents.Event) error {
	m := event.(proto.Message)
	if c, ok := m.(*events.TaskCheckpointed); ok && c.ContainerID == "sentinel" {
		p.sentinel <- struct{}{}
		return nil
	}
	ns, _ := namespaces.Namespace(ctx)
	p.mu.Lock()
	p.events = append(p.events, topic+" "+ns+" "+text(m))
	p.mu.Unlock()
	return nil
}

func (p *recPub) Close() error {
	p.mu.Lock()
	p.closed = true
	p.mu.Unlock()
	return nil
}

func (p *recPub) take() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	e := p.events
	p.events = nil
	return e
}

func (p *recPub) has(prefix string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, e := range p.events {
		if strings.HasPrefix(e, prefix) {
			return true
		}
	}
	return false
}

const zeroSeconds = -62135596800

// text prints m in prototext with non-zero exit times set to one second and
// Any values unexpanded.
func text(m proto.Message) string {
	m = proto.Clone(m)
	r := m.ProtoReflect()
	if fd := r.Descriptor().Fields().ByName("exited_at"); fd != nil && r.Has(fd) {
		ts := r.Get(fd).Message().Interface().(*timestamppb.Timestamp)
		if ts.Seconds != zeroSeconds || ts.Nanos != 0 {
			r.Set(fd, protoreflect.ValueOfMessage((&timestamppb.Timestamp{Seconds: 1}).ProtoReflect()))
		}
	}
	b, err := prototext.MarshalOptions{Resolver: new(protoregistry.Types)}.Marshal(m)
	if err != nil {
		panic(err)
	}
	return string(b)
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func parseCalls(b []byte) [][]string {
	lines := strings.Split(string(b), "\n")
	var out [][]string
	for i := 0; i < len(lines) && lines[i] != ""; {
		n, _ := strconv.Atoi(lines[i])
		out = append(out, lines[i+1:i+1+n])
		i += 1 + n
	}
	return out
}

const ctrSpec = `{"ociVersion":"1.0.0","process":{"user":{"uid":0,"gid":0},"args":["sh"],"cwd":"/"},"root":{"path":"rootfs"}}`
const sandboxSpec = `{"ociVersion":"1.0.0","process":{"user":{"uid":0,"gid":0},"args":["pause"],"cwd":"/"},"root":{"path":"rootfs"},"annotations":{"io.kubernetes.cri.container-type":"sandbox","io.kubernetes.cri.sandbox-id":"c1"},"linux":{"cgroupsPath":"/kubepods/burstable/pod123/c1"}}`

func scenarios() []scenario {
	s := func(name string, steps ...step) scenario { return scenario{Name: name, Steps: steps} }
	created := `{"id":"c1","pid":0,"status":"created","bundle":"","rootfs":"","created":"0001-01-01T00:00:00Z","annotations":null}`
	running := strings.Replace(created, "created", "running", 1)
	stats := `{"type":"stats","id":"c1","data":{"cpu":{"usage":{"total":10000,"percpu":[4,6],"kernel":3000,"user":2000},"throttling":{"periods":3,"throttledPeriods":1,"throttledTime":5000}},"memory":{"cache":5,"usage":{"limit":100,"usage":50,"max":60,"failcnt":1},"swap":{"limit":7,"usage":6},"kernel":{"usage":9},"kernelTCP":{"usage":2}},"pids":{"current":3,"limit":10}}}`
	toml := "binary_name = \"$DIR/runsc\"\nroot = \"$DIR/root\"\n"
	create := `id:"c1" bundle:"$DIR" stdin:"" stdout:"" stderr:""`
	base := []step{
		{Op: "new"}, {Op: "spec", Data: ctrSpec}, {Op: "toml", Data: toml},
		{Op: "resp", Sub: "create", Pid: "0"}, {Op: "rpc", Method: "Create", Req: create, Opts: true},
	}
	cat := func(parts ...[]step) []step {
		var out []step
		for _, p := range parts {
			out = append(out, p...)
		}
		return out
	}
	procSpec := `{"user":{"uid":0,"gid":0},"args":["sh"],"cwd":"/"}`
	execReq := fmt.Sprintf(`id:"c1" exec_id:"e1" spec:{type_url:"types.containerd.io/opencontainers/runtime-spec/1/Process" value:%q}`, procSpec)
	return []scenario{
		s("lifecycle", cat(base, []step{
			{Op: "readfile", Name: "state.json"},
			{Op: "resp", Sub: "state", N: 1, Out: created}, {Op: "rpc", Method: "State", Req: `id:"c1"`},
			{Op: "rpc", Method: "Start", Req: `id:"c1"`},
			{Op: "resp", Sub: "state", Out: running},
			{Op: "rpc", Method: "State", Req: `id:"c1"`},
			{Op: "rpc", Method: "Connect", Req: `id:"c1"`}, {Op: "rpc", Method: "Connect", Req: `id:"nope"`},
			{Op: "resp", Sub: "ps", Out: "[0,5]"}, {Op: "rpc", Method: "Pids", Req: `id:"c1"`},
			{Op: "resp", Sub: "events", Out: stats}, {Op: "rpc", Method: "Stats", Req: `id:"c1"`},
			{Op: "rpc", Method: "Pause", Req: `id:"c1"`}, {Op: "rpc", Method: "Resume", Req: `id:"c1"`},
			{Op: "rpc", Method: "Update", Req: `id:"c1" resources:{value:"{\"pids\":{\"limit\":5}}"}`},
			{Op: "rpc", Method: "Update", Req: `id:"c1"`},
			{Op: "rpc", Method: "Kill", Req: `id:"c1" signal:15`},
			{Op: "rpc", Method: "Exec", Req: execReq},
			{Op: "rpc", Method: "Exec", Req: execReq},
			{Op: "resp", Sub: "exec", Pid: "SELF", Ipid: "7"},
			{Op: "rpc", Method: "Start", Req: `id:"c1" exec_id:"e1"`},
			{Op: "rpc", Method: "State", Req: `id:"c1" exec_id:"e1"`},
			{Op: "resp", Sub: "ps", N: 2, Out: "[0,SELF]"}, {Op: "rpc", Method: "Pids", Req: `id:"c1"`},
			{Op: "rpc", Method: "ResizePty", Req: `id:"c1" exec_id:"e1" width:80 height:24`},
			{Op: "rpc", Method: "CloseIO", Req: `id:"c1" exec_id:"e1" stdin:true`},
			{Op: "rpc", Method: "Kill", Req: `id:"c1" exec_id:"e1" signal:9`},
			{Op: "rpc", Method: "Delete", Req: `id:"c1" exec_id:"e1"`},
			{Op: "rpc", Method: "Wait", Req: `id:"c1" exec_id:"e9"`},
			{Op: "rpc", Method: "Checkpoint", Req: `id:"c1"`},
			{Op: "rpc", Method: "Shutdown", Req: ``},
			{Op: "exit", Out: `{"exitStatus":3}`},
			{Op: "rpc", Method: "Wait", Req: `id:"c1"`},
			{Op: "rpc", Method: "State", Req: `id:"c1"`},
			{Op: "rpc", Method: "Delete", Req: `id:"c1"`},
			{Op: "rpc", Method: "State", Req: `id:"c1"`},
			{Op: "rpc", Method: "ResizePty", Req: `id:"c1"`},
			{Op: "rpc", Method: "Shutdown", Req: ``},
			{Op: "shutdown"},
		})...),
		s("sandbox", cat([]step{
			{Op: "new"}, {Op: "spec", Data: sandboxSpec}, {Op: "toml", Data: toml + "[runsc_config]\n\"systemd-cgroup\" = \"true\"\n"},
			{Op: "resp", Sub: "create", Pid: "0", Out: "from-create"}, {Op: "rpc", Method: "Create", Req: create, Opts: true},
			{Op: "readfile", Name: "config.json"}, {Op: "readfile", Name: "state.json"},
			{Op: "rpc", Method: "Start", Req: `id:"c1"`},
			{Op: "resp", Sub: "events", Out: stats}, {Op: "rpc", Method: "Stats", Req: `id:"c1"`},
			{Op: "resp", Sub: "state", Out: running},
			{Op: "gvisor", Method: "State", Req: `id:"c1" debug:{debug_log:"/tmp/dbg/" debug_log_fd:5}`},
			{Op: "gvisor", Method: "State", Req: `id:"c1"`},
			{Op: "gvisor", Method: "Checkpoint", Req: `id:"c1" image_path:"/img" leave_running:true compression:"none" work_path:"/w"`},
			{Op: "gvisor", Method: "Checkpoint", Req: `id:"c1" image_path:"/img" fs_checkpoint:true fs_path:"/fs" debug:{debug_log:"/d"}`},
			{Op: "resp", Sub: "wait", N: 2, Out: `{"exitStatus":4}`},
			{Op: "gvisor", Method: "Wait", Req: `id:"c1" wait_type:CHECKPOINT pid:3 root_pid:2`},
			{Op: "gvisor", Method: "State", Req: `id:"nope"`},
			{Op: "rpc", Method: "Kill", Req: `id:"c1" signal:9 all:true`},
			{Op: "exit", Out: `{"exitStatus":0}`},
			{Op: "rpc", Method: "Delete", Req: `id:"c1"`},
			{Op: "shutdown"},
		})...),
		s("errors", cat([]step{
			{Op: "new"}, {Op: "spec", Data: ctrSpec}, {Op: "toml", Data: toml},
			{Op: "rpc", Method: "Create", Req: create, NoNS: true},
			{Op: "rpc", Method: "Create", Req: create + ` options:{type_url:"other.Type" value:""}`},
			{Op: "rpc", Method: "Create", Req: create + ` options:{type_url:"runtimeoptions.v1.Options" value:"\x12\x08/nowhere"}`},
			{Op: "toml", Data: "log_level = \"loud\"\n"},
			{Op: "rpc", Method: "Create", Req: create, Opts: true},
			{Op: "toml", Data: "io_uid = \"x\"\n"},
			{Op: "rpc", Method: "Create", Req: create, Opts: true},
			{Op: "toml", Data: toml},
			{Op: "resp", Sub: "create", Code: 1, Err: "create failed"},
			{Op: "rpc", Method: "Create", Req: create, Opts: true},
			{Op: "rpc", Method: "State", Req: `id:"c1"`},
			{Op: "rpc", Method: "Start", Req: `id:"c1"`},
			{Op: "rpc", Method: "Kill", Req: `id:"c1"`},
			{Op: "rpc", Method: "Pids", Req: `id:"c1"`},
			{Op: "rpc", Method: "Stats", Req: `id:"c1"`},
			{Op: "rpc", Method: "Update", Req: `id:"c1"`},
			{Op: "rpc", Method: "Wait", Req: `id:"c1"`},
			{Op: "rpc", Method: "Exec", Req: `id:"c1"`},
			{Op: "rpc", Method: "CloseIO", Req: `id:"c1"`},
			{Op: "rpc", Method: "Pause", Req: `id:"c1"`},
			{Op: "rpc", Method: "Resume", Req: `id:"c1"`},
			{Op: "rpc", Method: "Delete", Req: `id:"c1"`},
			{Op: "gvisor", Method: "Wait", Req: `id:"c1"`},
			{Op: "gvisor", Method: "Checkpoint", Req: `id:"c1"`},
			{Op: "gvisor", Method: "Version", Req: ``},
			{Op: "shutdown"},
		})...),
		s("oomv2", cat([]step{
			{Op: "oomnew"},
			{Op: "parseoom", Data: "low 0\nhigh 0\nmax 1\noom 2\noom_kill 3\n"},
			{Op: "parseoom", Data: "oom 2\n"},
			{Op: "parseoom", Data: "oom_kill x\n"},
			{Op: "parseoom", Data: "oom_kill  7 extra\noom_kill\t8\n"},
			{Op: "oomstat", Name: "/k/pod1/a", Data: "2"}, {Op: "oomstat", Name: "/k/pod1", Data: "10"},
			{Op: "oomadd", ID: "a", Name: "/k/pod1/a", Pod: true},
			{Op: "oomevent", ID: "a", Kill: 2}, {Op: "oomevent", ID: "a", Kill: 3}, {Op: "oomevent", ID: "a", Kill: 3},
			{Op: "oomevent", ID: "zz", Kill: 9}, {Op: "oomevent", ID: "a", Data: "boom"},
			{Op: "oomstat", Name: "/k/pod1/a", Data: "4"}, {Op: "oomcheck", ID: "a"}, {Op: "oomcheck", ID: "a"},
			{Op: "oomstat", Name: "/k/pod1/b", Data: "0"}, {Op: "oomadd", ID: "b", Name: "/k/pod1/b", Pod: true},
			{Op: "oomevent", ID: "b", Kill: 1}, {Op: "oomstat", Name: "/k/pod1/b", Data: "1"}, {Op: "oomcheck", ID: "b"},
			{Op: "oomstat", Name: "/k/pod1/c", Data: "5"}, {Op: "oomadd", ID: "c", Name: "/k/pod1/c", Pod: true},
			{Op: "oomstat", Name: "/k/pod1/c", Data: "gone"}, {Op: "oomstat", Name: "/k/pod1", Data: "12"}, {Op: "oomcheck", ID: "c"},
			{Op: "oomstat", Name: "/k/pod1/d", Data: "1"}, {Op: "oomadd", ID: "d", Name: "/k/pod1/d"},
			{Op: "oomstat", Name: "/k/pod1/d", Data: "nodev"}, {Op: "oomcheck", ID: "d"},
			{Op: "oomstat", Name: "/k/pod1/e", Data: "bad"}, {Op: "oomstat", Name: "/k/pod1", Data: "bad"},
			{Op: "oomadd", ID: "e", Name: "/k/pod1/e", Pod: true}, {Op: "oomcheck", ID: "e"},
			{Op: "oomstat", Name: "/k/pod1/f", Data: "0"}, {Op: "oomstat", Name: "/k/pod1", Data: "20"},
			{Op: "oomadd", ID: "f", Name: "/k/pod1/f", Pod: true}, {Op: "oomstat", Name: "/k/pod1/f", Data: "gone"},
			{Op: "oomstat", Name: "/k/pod1", Data: "bad"}, {Op: "oomcheck", ID: "f"},
			{Op: "oomcheck", ID: "never"},
		})...),
	}
}

type runner struct {
	d       string
	s       *runscService
	gts     *GvisorTaskServer
	pub     *recPub
	sd      shutdown.Service
	ctx     context.Context
	calls   int
	w       *watcherV2
	stats   map[string]string
	mount   string
	running bool
}

func (r *runner) sub(s string) string { return strings.ReplaceAll(s, "$DIR", r.d) }

func (r *runner) sync() {
	if r.s == nil {
		return
	}
	r.s.events <- &events.TaskCheckpointed{ContainerID: "sentinel"}
	select {
	case <-r.pub.sentinel:
	case <-time.After(20 * time.Second):
		panic("no sentinel")
	}
}

func (r *runner) optionsAny() *anypb.Any {
	p := filepath.Join(r.d, "runsc.toml")
	return &anypb.Any{TypeUrl: "runtimeoptions.v1.Options", Value: append([]byte{0x12, byte(len(p))}, p...)}
}

func newReq(method string, gvisor bool) proto.Message {
	if gvisor {
		switch method {
		case "State":
			return &pb.StateRequest{}
		case "Checkpoint":
			return &pb.CheckpointRequest{}
		case "Wait":
			return &pb.WaitRequest{}
		case "Version":
			return &pb.VersionRequest{}
		}
	}
	switch method {
	case "Create":
		return &task.CreateTaskRequest{}
	case "State":
		return &task.StateRequest{}
	case "Start":
		return &task.StartRequest{}
	case "Delete":
		return &task.DeleteRequest{}
	case "Pids":
		return &task.PidsRequest{}
	case "Pause":
		return &task.PauseRequest{}
	case "Resume":
		return &task.ResumeRequest{}
	case "Checkpoint":
		return &task.CheckpointTaskRequest{}
	case "Kill":
		return &task.KillRequest{}
	case "Exec":
		return &task.ExecProcessRequest{}
	case "ResizePty":
		return &task.ResizePtyRequest{}
	case "CloseIO":
		return &task.CloseIORequest{}
	case "Update":
		return &task.UpdateTaskRequest{}
	case "Wait":
		return &task.WaitRequest{}
	case "Stats":
		return &task.StatsRequest{}
	case "Connect":
		return &task.ConnectRequest{}
	case "Shutdown":
		return &task.ShutdownRequest{}
	}
	panic("unknown method " + method)
}

func (r *runner) call(st *step) (proto.Message, error) {
	ctx := r.ctx
	if st.NoNS {
		ctx = context.Background()
	}
	req := newReq(st.Method, st.Op == "gvisor")
	must(prototext.Unmarshal([]byte(r.sub(st.Req)), req))
	if st.Opts {
		req.(*task.CreateTaskRequest).Options = r.optionsAny()
	}
	if st.Op == "gvisor" {
		switch q := req.(type) {
		case *pb.StateRequest:
			return r.gts.State(ctx, q)
		case *pb.CheckpointRequest:
			return r.gts.Checkpoint(ctx, q)
		case *pb.WaitRequest:
			return r.gts.Wait(ctx, q)
		case *pb.VersionRequest:
			return r.gts.Version(ctx, q)
		}
	}
	s := r.s
	switch q := req.(type) {
	case *task.CreateTaskRequest:
		return s.Create(ctx, q)
	case *task.StateRequest:
		return s.State(ctx, q)
	case *task.StartRequest:
		return s.Start(ctx, q)
	case *task.DeleteRequest:
		return s.Delete(ctx, q)
	case *task.PidsRequest:
		return s.Pids(ctx, q)
	case *task.PauseRequest:
		return s.Pause(ctx, q)
	case *task.ResumeRequest:
		return s.Resume(ctx, q)
	case *task.CheckpointTaskRequest:
		return s.Checkpoint(ctx, q)
	case *task.KillRequest:
		return s.Kill(ctx, q)
	case *task.ExecProcessRequest:
		return s.Exec(ctx, q)
	case *task.ResizePtyRequest:
		return s.ResizePty(ctx, q)
	case *task.CloseIORequest:
		return s.CloseIO(ctx, q)
	case *task.UpdateTaskRequest:
		return s.Update(ctx, q)
	case *task.WaitRequest:
		return s.Wait(ctx, q)
	case *task.StatsRequest:
		return s.Stats(ctx, q)
	case *task.ConnectRequest:
		return s.Connect(ctx, q)
	case *task.ShutdownRequest:
		return s.Shutdown(ctx, q)
	}
	panic("unreachable")
}

func (r *runner) statPath(p string) (uint64, error) {
	v, ok := r.stats[p]
	if !ok {
		return 0, &fs.PathError{Op: "open", Path: p, Err: syscall.ENOENT}
	}
	switch v {
	case "gone":
		return 0, &fs.PathError{Op: "open", Path: p, Err: syscall.ENOENT}
	case "nodev":
		return 0, &fs.PathError{Op: "read", Path: p, Err: syscall.ENODEV}
	case "bad":
		return 0, errors.New("bad count")
	}
	n, err := strconv.ParseUint(v, 10, 64)
	must(err)
	return n, nil
}

func (r *runner) do(st *step) {
	var res string
	var err error
	nsync := true
	switch st.Op {
	case "new":
		r.pub = &recPub{sentinel: make(chan struct{})}
		ctx, sd := shutdown.WithShutdown(context.Background())
		r.sd = sd
		r.ctx = namespaces.WithNamespace(ctx, "default")
		// Each service reads ExitCh forever; give each scenario its own.
		proc.ExitCh = make(chan proc.Exit, 32)
		svc, err := NewTaskService(r.ctx, r.pub, sd)
		must(err)
		r.s = svc.(*runscService)
		r.gts = NewGvisorTaskServer(svc)
	case "spec":
		must(os.WriteFile(filepath.Join(r.d, "config.json"), []byte(r.sub(st.Data)), 0o644))
		nsync = false
	case "toml":
		must(os.WriteFile(filepath.Join(r.d, "runsc.toml"), []byte(r.sub(st.Data)), 0o644))
		nsync = false
	case "resp":
		base := filepath.Join(r.d, "r", st.Sub)
		if st.N != 0 {
			base = fmt.Sprintf("%s.%d", base, st.N)
		}
		must(os.WriteFile(base+".code", []byte(fmt.Sprint(st.Code)), 0o644))
		for ext, v := range map[string]string{".out": st.Out, ".err": st.Err, ".pid": st.Pid, ".ipid": st.Ipid} {
			if v != "" {
				must(os.WriteFile(base+ext, []byte(v), 0o644))
			}
		}
		nsync = false
	case "readfile":
		b, err := os.ReadFile(filepath.Join(r.d, st.Name))
		if err != nil {
			res = "missing"
		} else {
			res = string(b)
		}
		nsync = false
	case "rpc", "gvisor":
		var m proto.Message
		m, err = r.call(st)
		if err == nil && m != nil {
			res = text(m)
		}
	case "exit":
		if st.Out != "" {
			must(os.WriteFile(filepath.Join(r.d, "r", "wait.out"), []byte(st.Out), 0o644))
		}
		must(os.WriteFile(filepath.Join(r.d, "exit"), nil, 0o644))
		deadline := time.Now().Add(20 * time.Second)
		for !r.pub.has("/tasks/exit ") && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
	case "shutdown":
		r.sd.Shutdown()
		<-r.sd.Done()
		deadline := time.Now().Add(20 * time.Second)
		for time.Now().Before(deadline) {
			r.pub.mu.Lock()
			c := r.pub.closed
			r.pub.mu.Unlock()
			if c {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		r.pub.mu.Lock()
		res = fmt.Sprint(r.pub.closed)
		r.pub.mu.Unlock()
		r.s = nil
		nsync = false
	case "oomnew":
		r.pub = &recPub{sentinel: make(chan struct{})}
		p, err := newOOMv2Poller(r.pub)
		must(err)
		r.w = p.(*watcherV2)
		r.w.statPath = r.statPath
		r.stats = map[string]string{}
		r.mount, err = os.MkdirTemp("", "gvx-shimrunsc-cg-")
		must(err)
		go r.w.run(context.Background())
		nsync = false
	case "parseoom":
		var n uint64
		if n, err = parseOOMKill(strings.NewReader(st.Data), "memory.events"); err == nil {
			res = fmt.Sprint(n)
		}
		nsync = false
	case "oomstat":
		r.stats[st.Name] = st.Data
		nsync = false
	case "oomadd":
		dir := filepath.Join(r.mount, st.Name)
		must(os.MkdirAll(dir, 0o755))
		must(os.WriteFile(filepath.Join(dir, "memory.events"), []byte("oom_kill 0\n"), 0o644))
		must(os.WriteFile(filepath.Join(dir, "cgroup.events"), []byte("populated 1\n"), 0o644))
		mgr, err := cgroupsv2.Load(st.Name, cgroupsv2.WithMountpoint(r.mount))
		must(err)
		err = r.w.add(st.ID, &cgroupV2{mgr: mgr, path: st.Name, podParent: st.Pod})
		nsync = false
	case "oomevent":
		it := itemV2{id: st.ID, ev: cgroupsv2.Event{OOMKill: st.Kill}}
		if st.Data != "" {
			it.err = errors.New(st.Data)
		}
		r.w.itemCh <- it
		r.w.itemCh <- itemV2{id: "sentinel", err: errors.New("sync")}
		nsync = false
	case "oomcheck":
		res = r.w.isOOM(st.ID).String()
		nsync = false
	default:
		panic("unknown op " + st.Op)
	}
	if nsync {
		r.sync()
	}
	st.Res = res
	if err != nil {
		st.E = err.Error()
	}
	b, _ := os.ReadFile(filepath.Join(r.d, "calls"))
	all := parseCalls(b)
	st.Calls = all[r.calls:]
	r.calls = len(all)
	st.Events = r.pub.take()
	sortStrings(st.Events)
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

var tempName = regexp.MustCompile(`runsc-process[0-9]+`)

func main() {
	detrandSeed = 0
	out := os.Args[1]
	dir := filepath.Dir(out)
	must(os.WriteFile(filepath.Join(dir, "fake-runsc.sh"), []byte(fakeRunsc), 0o644))
	// The shim reaps its children on SIGCHLD.
	sigs := make(chan os.Signal, 32)
	signal.Notify(sigs, syscall.SIGCHLD)
	go func() {
		for range sigs {
			reaper.Reap()
		}
	}()
	work, err := os.MkdirTemp("", "gvx-shimrunsc-")
	must(err)
	if os.Getenv("GVX_SHIMRUNSC_KEEP") == "" {
		defer os.RemoveAll(work)
	}
	f, err := os.Create(out)
	must(err)
	w := bufio.NewWriter(f)
	self := regexp.MustCompile(`\b` + strconv.Itoa(os.Getpid()) + `\b`)
	for i, sc := range scenarios() {
		d := filepath.Join(work, fmt.Sprintf("s%d", i))
		must(os.MkdirAll(filepath.Join(d, "r"), 0o755))
		must(os.MkdirAll(filepath.Join(d, "xdg"), 0o700))
		must(os.WriteFile(filepath.Join(d, "runsc"), []byte(fakeRunsc), 0o755))
		os.Setenv("XDG_RUNTIME_DIR", filepath.Join(d, "xdg"))
		r := &runner{d: d}
		for j := range sc.Steps {
			r.do(&sc.Steps[j])
		}
		os.WriteFile(filepath.Join(d, "exit"), nil, 0o644)
		if r.mount != "" {
			os.RemoveAll(r.mount)
		}
		norm := func(s string) string {
			s = strings.ReplaceAll(s, d, "$DIR")
			s = tempName.ReplaceAllString(s, "runsc-process*")
			return self.ReplaceAllString(s, "SELF")
		}
		for j := range sc.Steps {
			st := &sc.Steps[j]
			st.Res, st.E = norm(st.Res), norm(st.E)
			for _, c := range st.Calls {
				for k := range c {
					c[k] = norm(c[k])
				}
			}
			for k := range st.Events {
				st.Events[k] = norm(st.Events[k])
			}
		}
		b, err := json.Marshal(sc)
		must(err)
		w.Write(b)
		w.WriteByte('\n')
	}
	must(w.Flush())
	must(f.Close())
}
