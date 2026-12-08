//go:build ignore

// This file is not part of the oracle build. oracle/golden_runschostcontainer.go
// copies it next to the sources of .references/runsc/sandbox in a nested
// module. It runs the control calls of runsc/sandbox against a recording
// urpc server bound to the sandbox's control socket: the server records the
// method, the argument JSON, and the files of every request, and answers
// with scripted replies. Each case line holds the replies, the recorded
// connections (sorted, since a call may open several), and the call's
// result and error.

package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"z.gfire.dev/gvx/internal/xsys/unix"
	"z.gfire.dev/gvx/pkg/log"
	"z.gfire.dev/gvx/pkg/sentry/control/controlapi"
	"z.gfire.dev/gvx/pkg/sentry/seccheck"
	"z.gfire.dev/gvx/pkg/state/statefile"
	"z.gfire.dev/gvx/pkg/urpc"
	"z.gfire.dev/gvx/runsc/boot/sentryapi"
	"z.gfire.dev/gvx/runsc/config"
	"z.gfire.dev/gvx/runsc/gvisorbinaries"
	"z.gfire.dev/gvx/runsc/specutils"
)

var rpcTmp string

var (
	rpcSocketRe = regexp.MustCompile(`^(socket|pipe):\[[0-9]+\]$`)
	rpcAnonRe   = regexp.MustCompile(`^anon_inode:`)
	rpcFDRe     = regexp.MustCompile(`\(FD [0-9]+\)`)
)

func rpcRel(s string) string { return strings.ReplaceAll(s, rpcTmp, "$T") }

// rpcDescribe describes a received descriptor: its type, its /proc link
// target, and its open flags without O_CLOEXEC and O_LARGEFILE.
func rpcDescribe(fd int) string {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return "fstat error"
	}
	kind := map[uint32]string{unix.S_IFREG: "reg", unix.S_IFDIR: "dir", unix.S_IFSOCK: "sock", unix.S_IFCHR: "chr", unix.S_IFIFO: "fifo", unix.S_IFBLK: "blk", unix.S_IFLNK: "lnk"}[st.Mode&unix.S_IFMT]
	link, _ := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", fd))
	if m := rpcSocketRe.FindStringSubmatch(link); m != nil {
		link = m[1]
	} else if rpcAnonRe.MatchString(link) {
		link = "anon_inode"
	}
	flags := uint64(0)
	if b, err := os.ReadFile(fmt.Sprintf("/proc/self/fdinfo/%d", fd)); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if v, ok := strings.CutPrefix(l, "flags:"); ok {
				flags, _ = strconv.ParseUint(strings.TrimSpace(v), 8, 64)
			}
		}
	}
	flags &^= unix.O_CLOEXEC | 0o100000
	return fmt.Sprintf("%s %s %o", kind, rpcRel(link), flags)
}

// rpcGofer records the checkpoint gofer starts of a case.
var rpcGofer []string

// rpcForkExec replaces gvisorbinaries.CheckpointGofer.ForkExec: it records
// the command line, with the config flags sorted (ToFlags returns them in
// map order), and the descriptors.
func rpcForkExec(opts gvisorbinaries.Options) (int, error) {
	argv := opts.Argv
	end := len(argv)
	for i, a := range argv {
		if a == "checkpointgofer" {
			end = i
			break
		}
	}
	var flags []string
	var extra []string
	for _, a := range argv[1:end] {
		if strings.HasPrefix(a, "--log-fd=") || strings.HasPrefix(a, "--debug-log-fd=") {
			extra = append(extra, a)
			continue
		}
		flags = append(flags, rpcRel(a))
	}
	sort.Strings(flags)
	var files []string
	for _, fd := range opts.Files {
		files = append(files, rpcDescribe(int(fd)))
	}
	rec := map[string]any{"argv0": argv[0], "flags": flags, "extra": extra, "args": argv[end:], "files": files, "setsid": opts.SysProcAttr.Setsid, "cgroupfd": opts.SysProcAttr.UseCgroupFD}
	b, _ := json.Marshal(rec)
	rpcGofer = append(rpcGofer, string(b))
	return 0, nil
}

type rpcCall struct {
	Method string          `json:"method"`
	Arg    json.RawMessage `json:"arg"`
	Files  []string        `json:"files,omitempty"`
}

type rpcReply struct {
	JSON  string `json:"json"`
	Files int    `json:"files,omitempty"`
}

type rpcServer struct {
	l       *net.UnixListener
	mu      sync.Mutex
	conns   [][]rpcCall
	replies map[string][]rpcReply
	wg      sync.WaitGroup
}

func newRPCServer(path string, replies map[string][]rpcReply) *rpcServer {
	os.Remove(path)
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		panic(err)
	}
	s := &rpcServer{l: l, replies: map[string][]rpcReply{}}
	for k, v := range replies {
		s.replies[k] = append([]rpcReply(nil), v...)
	}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			c, err := l.AcceptUnix()
			if err != nil {
				return
			}
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				s.serve(c)
			}()
		}
	}()
	return s
}

func (s *rpcServer) serve(c *net.UnixConn) {
	defer c.Close()
	var calls []rpcCall
	// A connection without calls may close before it is accepted, so it is
	// not recorded.
	defer func() {
		if len(calls) == 0 {
			return
		}
		s.mu.Lock()
		s.conns = append(s.conns, calls)
		s.mu.Unlock()
	}()
	for {
		var msg []byte
		var fds []int
		buf := make([]byte, 1<<16)
		oob := make([]byte, unix.CmsgSpace(64*4))
		for {
			n, oobn, _, _, err := c.ReadMsgUnix(buf, oob)
			if n == 0 || err != nil {
				return
			}
			if oobn > 0 {
				cms, _ := unix.ParseSocketControlMessage(oob[:oobn])
				for _, cm := range cms {
					got, _ := unix.ParseUnixRights(&cm)
					fds = append(fds, got...)
				}
			}
			msg = append(msg, buf[:n]...)
			if json.Valid(msg) {
				break
			}
		}
		var req struct {
			Method string          `json:"method"`
			Arg    json.RawMessage `json:"arg"`
		}
		if err := json.Unmarshal(msg, &req); err != nil {
			panic(err)
		}
		call := rpcCall{Method: req.Method, Arg: req.Arg}
		for _, fd := range fds {
			call.Files = append(call.Files, rpcDescribe(fd))
			unix.Close(fd)
		}
		calls = append(calls, call)
		s.mu.Lock()
		reply := rpcReply{JSON: `{"success":true,"err":"","result":null}`}
		if q := s.replies[req.Method]; len(q) > 0 {
			reply = q[0]
			s.replies[req.Method] = q[1:]
		}
		s.mu.Unlock()
		var rights []byte
		var files []*os.File
		for i := 0; i < reply.Files; i++ {
			f, err := os.CreateTemp(rpcTmp, "reply")
			if err != nil {
				panic(err)
			}
			f.Truncate(4096)
			files = append(files, f)
		}
		if len(files) > 0 {
			var rfds []int
			for _, f := range files {
				rfds = append(rfds, int(f.Fd()))
			}
			rights = unix.UnixRights(rfds...)
		}
		if _, _, err := c.WriteMsgUnix([]byte(reply.JSON), rights, nil); err != nil {
			panic(err)
		}
		for _, f := range files {
			os.Remove(f.Name())
			f.Close()
		}
	}
}

// done stops the server and returns the recorded connections, sorted.
func (s *rpcServer) done() []string {
	s.l.Close()
	s.wg.Wait()
	var out []string
	for _, c := range s.conns {
		b, err := json.Marshal(c)
		if err != nil {
			panic(err)
		}
		out = append(out, rpcRel(string(b)))
	}
	sort.Strings(out)
	return out
}

type rpcCase struct {
	name    string
	replies map[string][]rpcReply
	run     func(s *Sandbox) (string, error)
}

func ok(r string) rpcReply { return rpcReply{JSON: `{"success":true,"err":"","result":` + r + `}`} }

func fail(msg string) rpcReply {
	b, _ := json.Marshal(msg)
	return rpcReply{JSON: `{"success":false,"err":` + string(b) + `,"result":null}`}
}

func mustSpec(js string) *specs.Spec {
	var spec specs.Spec
	if err := json.Unmarshal([]byte(js), &spec); err != nil {
		panic(err)
	}
	return &spec
}

func baseConf() *config.Config {
	return &config.Config{RootDir: rpcTmp, Platform: "systrap", HostSettings: config.HostSettingsIgnore, Network: config.NetworkNone}
}

func tmpFile(name string) *os.File {
	f, err := os.OpenFile(filepath.Join(rpcTmp, name), os.O_RDWR|os.O_CREATE, 0o644)
	if err != nil {
		panic(err)
	}
	return f
}

func mkdirs(paths ...string) {
	for _, p := range paths {
		if err := os.MkdirAll(filepath.Join(rpcTmp, p), 0o755); err != nil {
			panic(err)
		}
	}
}

func writeFiles(files map[string]string) {
	for p, c := range files {
		full := filepath.Join(rpcTmp, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			panic(err)
		}
		if err := os.WriteFile(full, []byte(c), 0o644); err != nil {
			panic(err)
		}
	}
}

// listDir lists the files under dir with their sizes, sorted.
func listDir(dir string) string {
	var out []string
	filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err != nil || p == dir {
			return nil
		}
		rel, _ := filepath.Rel(dir, p)
		if info.IsDir() {
			rel += "/"
		}
		out = append(out, rel)
		return nil
	})
	return strings.Join(out, " ")
}

func jsonOut(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}

func main() {
	log.SetTarget(log.GoogleEmitter{Writer: &log.Writer{Next: io.Discard}})
	f, err := os.Create(os.Args[1])
	if err != nil {
		panic(err)
	}
	w := bufio.NewWriter(f)
	rpcTmp, err = os.MkdirTemp("", "gvx-sbrpc-")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(rpcTmp)
	rpcTmp, _ = filepath.EvalSymlinks(rpcTmp)
	uid, gid := os.Getuid(), os.Getgid()

	subSpec := `{"process":{"args":["sh","-c","x"],"user":{"uid":0,"gid":0},"cwd":"/"},"root":{"path":"/r"},"annotations":{"dev.gvisor.tar.rootfs.upper":"` + rpcTmp + `/upper.tar"},"linux":{"namespaces":[{"type":"pid","path":"/proc/4242/ns/pid"},{"type":"mount"}]}}`
	writeFiles(map[string]string{"upper.tar": "tar", "image.erofs": "erofs"})
	mkdirs("adir")

	cases := []rpcCase{
		{name: "CreateSubcontainer", run: func(s *Sandbox) (string, error) {
			return "", s.CreateSubcontainer(baseConf(), "c1", nil)
		}},
		{name: "CreateSubcontainer.tty", run: func(s *Sandbox) (string, error) {
			tty := tmpFile("tty")
			defer tty.Close()
			return "", s.CreateSubcontainer(baseConf(), "c1", tty)
		}},
		{name: "CreateSubcontainer.dir", run: func(s *Sandbox) (string, error) {
			d, _ := os.Open(filepath.Join(rpcTmp, "adir"))
			defer d.Close()
			err := s.CreateSubcontainer(baseConf(), "c1", d)
			return "", fmt.Errorf("%s", rpcFDRe.ReplaceAllString(rpcRel(fmt.Sprint(err)), "(FD N)"))
		}},
		{name: "CreateSubcontainer.fail", replies: map[string][]rpcReply{sentryapi.ContMgrCreateSubcontainer: {fail("no way")}}, run: func(s *Sandbox) (string, error) {
			return "", s.CreateSubcontainer(baseConf(), "c1", nil)
		}},
		{name: "StartRoot.none", run: func(s *Sandbox) (string, error) {
			conf := baseConf()
			conf.GVisorGRO = true
			conf.LogPackets = true
			err := s.StartRoot(conf, mustSpec(`{}`))
			return fmt.Sprint(s.RegisteredMetrics == nil), err
		}},
		{name: "StartRoot.host", run: func(s *Sandbox) (string, error) {
			conf := baseConf()
			conf.Network = config.NetworkHost
			return "", s.StartRoot(conf, mustSpec(`{}`))
		}},
		{name: "StartRoot.plugin", run: func(s *Sandbox) (string, error) {
			conf := baseConf()
			conf.Network = config.NetworkPlugin
			return "", s.StartRoot(conf, mustSpec(`{}`))
		}},
		{name: "StartRoot.badsysctl", run: func(s *Sandbox) (string, error) {
			return "", s.StartRoot(baseConf(), mustSpec(`{"linux":{"sysctl":{"net.ipv6.conf.all.disable_ipv6":"x"}}}`))
		}},
		{name: "StartRoot.fail", replies: map[string][]rpcReply{sentryapi.ContMgrRootContainerStart: {fail("boom")}}, run: func(s *Sandbox) (string, error) {
			return "", s.StartRoot(baseConf(), mustSpec(`{}`))
		}},
		{name: "StartRoot.netfail", replies: map[string][]rpcReply{sentryapi.ContMgrSetNetworkArgs: {fail("net down")}}, run: func(s *Sandbox) (string, error) {
			return "", s.StartRoot(baseConf(), mustSpec(`{}`))
		}},
		{name: "StartRoot.creating", run: func(s *Sandbox) (string, error) {
			s.Creating = true
			return "", s.StartRoot(baseConf(), mustSpec(`{}`))
		}},
		{name: "StartSubcontainer", replies: map[string][]rpcReply{sentryapi.ContMgrStartSubcontainer: {ok(`{"KernelStarted":true}`)}}, run: func(s *Sandbox) (string, error) {
			spec := mustSpec(subSpec)
			stdios := []*os.File{tmpFile("in"), tmpFile("out"), tmpFile("err")}
			fds, _ := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
			gofer := []*os.File{os.NewFile(uintptr(fds[0]), "g0"), os.NewFile(uintptr(fds[1]), "g1")}
			fs := []*os.File{tmpFile("filestore")}
			dev := tmpFile("devio")
			conf := baseConf()
			conf.Rootless = true
			started, err := s.StartSubcontainer(spec, conf, "c2", stdios, gofer, fs, dev, gmc("lisafs:self,erofs:none"))
			return fmt.Sprintf("%v %s", started, jsonOut(spec.Linux.Namespaces)), err
		}},
		{name: "StartSubcontainer.fail", replies: map[string][]rpcReply{sentryapi.ContMgrStartSubcontainer: {fail("bad")}}, run: func(s *Sandbox) (string, error) {
			spec := mustSpec(`{"process":{"args":["sh","-c","x"]},"linux":{"namespaces":[{"type":"pid","path":"/proc/1/ns/pid"}]}}`)
			started, err := s.StartSubcontainer(spec, baseConf(), "c2", nil, nil, nil, nil, nil)
			return fmt.Sprintf("%v %s", started, jsonOut(spec.Linux.Namespaces)), err
		}},
		{name: "StartSubcontainer.notar", run: func(s *Sandbox) (string, error) {
			spec := mustSpec(`{"annotations":{"dev.gvisor.tar.rootfs.upper":"` + rpcTmp + `/missing.tar"}}`)
			_, err := s.StartSubcontainer(spec, baseConf(), "c2", nil, nil, nil, nil, nil)
			return "", err
		}},
		{name: "RestoreSubcontainer", replies: map[string][]rpcReply{sentryapi.ContMgrRestoreSubcontainer: {ok(`{"KernelStarted":false}`)}}, run: func(s *Sandbox) (string, error) {
			spec := mustSpec(subSpec)
			conf := baseConf()
			conf.Rootless = true
			started, err := s.RestoreSubcontainer(spec, conf, "c3", []*os.File{tmpFile("in")}, []*os.File{tmpFile("gofer")}, nil, tmpFile("devio"), gmc("lisafs:none"))
			return fmt.Sprintf("%v %s", started, jsonOut(spec.Linux.Namespaces)), err
		}},
		{name: "Execute", replies: map[string][]rpcReply{sentryapi.ContMgrExecuteAsync: {ok(`42`)}}, run: func(s *Sandbox) (string, error) {
			d, _ := os.Open(filepath.Join(rpcTmp, "adir"))
			defer d.Close()
			args := &controlapi.ExecArgs{
				Filename:         "/bin/ls",
				Argv:             []string{"ls", "-l"},
				Envv:             []string{"A=B"},
				WorkingDirectory: "/w",
				ContainerID:      "c1",
				FilePayload: controlapi.FilePayload{
					FilePayload: urpc.FilePayload{Files: []*os.File{tmpFile("stdin"), d}},
					GuestFDs:    []int{0, 5},
				},
			}
			pid, err := s.Execute(baseConf(), args)
			return fmt.Sprint(pid), err
		}},
		{name: "Execute.fail", replies: map[string][]rpcReply{sentryapi.ContMgrExecuteAsync: {fail("nope")}}, run: func(s *Sandbox) (string, error) {
			pid, err := s.Execute(baseConf(), &controlapi.ExecArgs{Argv: []string{"ls", "-l"}})
			return fmt.Sprint(pid), err
		}},
		{name: "PortForward", run: func(s *Sandbox) (string, error) {
			fds, _ := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
			defer unix.Close(fds[1])
			f := os.NewFile(uintptr(fds[0]), "pf")
			defer f.Close()
			return "", s.PortForward(&sentryapi.PortForwardOpts{ContainerID: "c1", Port: 8080, FilePayload: urpc.FilePayload{Files: []*os.File{f}}})
		}},
		{name: "PortForward.fail", replies: map[string][]rpcReply{sentryapi.ContMgrPortForward: {fail("refused")}}, run: func(s *Sandbox) (string, error) {
			return "", s.PortForward(&sentryapi.PortForwardOpts{ContainerID: "c1", Port: 1})
		}},
		{name: "CreateTraceSession", run: func(s *Sandbox) (string, error) {
			return "", s.CreateTraceSession(&seccheck.SessionConfig{Name: "Default", Points: []seccheck.PointConfig{{Name: "syscall/openat/enter", ContextFields: []string{"time"}}}, IgnoreMissing: true}, true)
		}},
		{name: "DeleteTraceSession", replies: map[string][]rpcReply{sentryapi.ContMgrDeleteTraceSession: {fail("session \"x\" not found")}}, run: func(s *Sandbox) (string, error) {
			return "", s.DeleteTraceSession("x")
		}},
		{name: "ListTraceSessions", replies: map[string][]rpcReply{sentryapi.ContMgrListTraceSessions: {ok(`[{"name":"Default","points":[{"name":"p","context_fields":["time"]}],"sinks":[{"name":"remote","config":{"endpoint":"/x"},"status":{"DroppedCount":3}}]}]`)}}, run: func(s *Sandbox) (string, error) {
			sessions, err := s.ListTraceSessions()
			return jsonOut(sessions), err
		}},
		{name: "ProcfsDump", replies: map[string][]rpcReply{sentryapi.ContMgrProcfsDump: {ok(`[{"exe":"/bin/sh","args":["sh"],"env":["A=B"],"cwd":"/","fdlist":[{"number":0,"path":"/dev/null","mode":8592}],"clone_ts":5,"root":"/","limits":{"RLIMIT_NOFILE":{"cur":10,"max":20}},"cgroup":[{"hierarchy_id":1,"controllers":"cpu","path":"/"}],"status":{"comm":"sh","pid":1,"ppid":0,"uid":{"real":1,"effective":2,"saved":3,"filesystem":4},"gid":{"real":0,"effective":0,"saved":0,"filesystem":0},"vm_size":4096},"stat":{"pgid":1,"sid":1},"maps":[{"address":{"Start":4096,"End":8192},"permissions":{"Read":true,"Write":false,"Execute":true},"private":"p","offset":0,"pathname":"/bin/sh"}]}]`)}}, run: func(s *Sandbox) (string, error) {
			dump, err := s.ProcfsDump()
			var out []string
			for _, d := range dump {
				out = append(out, jsonOut(d))
			}
			return strings.Join(out, "\n"), err
		}},
		{name: "Usage", replies: map[string][]rpcReply{sentryapi.UsageCollect: {ok(`{"Unknown":1,"System":2,"Anonymous":3,"PageCache":4,"Mapped":5,"Tmpfs":6,"Ramdiskfs":7,"Total":28}`)}}, run: func(s *Sandbox) (string, error) {
			m, err := s.Usage(true)
			return jsonOut(m), err
		}},
		{name: "UsageFD", replies: map[string][]rpcReply{sentryapi.UsageUsageFD: {{JSON: `{"success":true,"err":"","result":{}}`, Files: 2}}}, run: func(s *Sandbox) (string, error) {
			r, err := s.UsageFD()
			if err != nil {
				return "", err
			}
			a, b, c, err := r.Fetch()
			return fmt.Sprint(a, b, c), err
		}},
		{name: "UsageFD.one", replies: map[string][]rpcReply{sentryapi.UsageUsageFD: {{JSON: `{"success":true,"err":"","result":{}}`, Files: 1}}}, run: func(s *Sandbox) (string, error) {
			_, err := s.UsageFD()
			return "", err
		}},
		{name: "ExportMetrics", replies: map[string][]rpcReply{sentryapi.ContMgrGetSavings: {ok(`{"CPUTimeSaved":5,"WallTimeSaved":7}`)}, sentryapi.MetricsExport: {ok(`{"snapshot":null}`)}}, run: func(s *Sandbox) (string, error) {
			s.Restored = true
			snap, err := s.ExportMetrics(controlapi.MetricsExportOpts{OnlyMetrics: "^a"})
			cpu, wall := s.TimeSaved()
			return fmt.Sprint(snap == nil, int64(cpu), int64(wall)), err
		}},
		{name: "ExportMetrics.fail", replies: map[string][]rpcReply{sentryapi.MetricsExport: {fail("no metrics")}}, run: func(s *Sandbox) (string, error) {
			_, err := s.ExportMetrics(controlapi.MetricsExportOpts{})
			return "", err
		}},
		{name: "Profiles", run: func(s *Sandbox) (string, error) {
			pf := tmpFile("prof")
			defer pf.Close()
			var errs []string
			for _, err := range []error{
				s.HeapProfile(pf, 2*time.Second),
				s.GoroutineProfile(pf),
				s.CPUProfile(pf, time.Second),
				s.BlockProfile(pf, time.Millisecond),
				s.MutexProfile(pf, 3),
				s.Trace(pf, time.Minute),
			} {
				errs = append(errs, fmt.Sprint(err))
			}
			return strings.Join(errs, ","), nil
		}},
		{name: "Mount", run: func(s *Sandbox) (string, error) {
			return "", s.Mount("c1", "erofs", filepath.Join(rpcTmp, "image.erofs"), "/mnt")
		}},
		{name: "Mount.missing", run: func(s *Sandbox) (string, error) {
			return "", s.Mount("c1", "erofs", filepath.Join(rpcTmp, "none.erofs"), "/mnt")
		}},
		{name: "Mount.badtype", run: func(s *Sandbox) (string, error) {
			return "", s.Mount("c1", "ext4", "/x", "/mnt")
		}},
		{name: "TarRootfsUpperLayer", replies: map[string][]rpcReply{sentryapi.FsTarRootfsUpperLayer: {fail("not overlay")}}, run: func(s *Sandbox) (string, error) {
			out := tmpFile("tarout")
			defer out.Close()
			return "", s.TarRootfsUpperLayer("c1", out)
		}},
		{name: "ReadFile", run: func(s *Sandbox) (string, error) {
			out := tmpFile("readout")
			defer out.Close()
			return "", s.ReadFile("c1", "/etc/hosts", 3, 100, out)
		}},
		{name: "GetNetworkConfig", replies: map[string][]rpcReply{sentryapi.ContMgrGetNetworkConfig: {ok(`{"LoopbackLinks":[{"Name":"lo","Multicast":false,"Addresses":[{"Address":"127.0.0.1","PrefixLen":8}],"Routes":[{"Destination":{"IP":"127.0.0.0","Mask":"/wAAAA=="},"Gateway":"","MTU":0}],"GVisorGRO":false}],"FDBasedLinks":null,"XDPLinks":null,"Defaultv4Gateway":{"Route":{"Destination":{"IP":"","Mask":null},"Gateway":"","MTU":0},"Name":""},"Defaultv6Gateway":{"Route":{"Destination":{"IP":"","Mask":null},"Gateway":"","MTU":0},"Name":""},"PCAP":false,"LogPackets":true,"NATBlob":false,"PauseExternalNetworking":false,"AllowConnectedOnSave":false,"AllowExternalLoopbackTraffic":false,"IsRestore":false}`)}}, run: func(s *Sandbox) (string, error) {
			a, err := s.GetNetworkConfig()
			return jsonOut(a), err
		}},
		{name: "Checkpoint.none", run: func(s *Sandbox) (string, error) {
			mkdirs("ck1")
			err := s.Checkpoint(baseConf(), "c1", filepath.Join(rpcTmp, "ck1"), CheckpointOpts{
				Compression:                statefile.CompressionLevelNone,
				Resume:                     true,
				ExcludeCommittedZeroPages:  true,
				CudaCheckpointPath:         "/cuda",
				SaveRestoreExecArgv:        "/bin/save x",
				SaveRestoreExecTimeout:     time.Minute,
				SaveRestoreExecContainerID: "c9",
			})
			return listDir(filepath.Join(rpcTmp, "ck1")) + " " + fmt.Sprint(s.Checkpointed), err
		}},
		{name: "Checkpoint.split", run: func(s *Sandbox) (string, error) {
			mkdirs("ck2")
			graph := config.StateEngineGraph
			err := s.Checkpoint(baseConf(), "c1", filepath.Join(rpcTmp, "ck2"), CheckpointOpts{
				Compression:            statefile.CompressionLevelFlateBestSpeed,
				SkipWaitForExit:        true,
				SplitFSCheckpointPaths: []string{"/data", "x/=c1:/y"},
				StateEngine:            &graph,
			})
			return listDir(filepath.Join(rpcTmp, "ck2")), err
		}},
		{name: "Checkpoint.exists", run: func(s *Sandbox) (string, error) {
			writeFiles(map[string]string{"ck3/checkpoint.img": ""})
			err := s.Checkpoint(baseConf(), "c1", filepath.Join(rpcTmp, "ck3"), CheckpointOpts{Compression: statefile.CompressionLevelNone, Resume: true})
			return listDir(filepath.Join(rpcTmp, "ck3")), err
		}},
		{name: "Checkpoint.fail", replies: map[string][]rpcReply{sentryapi.ContMgrCheckpoint: {fail("save failed")}}, run: func(s *Sandbox) (string, error) {
			mkdirs("ck4")
			err := s.Checkpoint(baseConf(), "c1", filepath.Join(rpcTmp, "ck4"), CheckpointOpts{Compression: statefile.CompressionLevelFlateBestSpeed, Resume: true})
			return listDir(filepath.Join(rpcTmp, "ck4")) + " " + fmt.Sprint(s.Checkpointed), err
		}},
		{name: "Checkpoint.gcssplit", run: func(s *Sandbox) (string, error) {
			writeFiles(map[string]string{"ck5/gcs_opts.json": `{"bucket":"b"}`})
			return "", s.Checkpoint(baseConf(), "c1", filepath.Join(rpcTmp, "ck5"), CheckpointOpts{SplitFSCheckpointPaths: []string{"/"}})
		}},
		{name: "Checkpoint.badpath", run: func(s *Sandbox) (string, error) {
			return "", s.Checkpoint(baseConf(), "c1", filepath.Join(rpcTmp, "ck6"), CheckpointOpts{SplitFSCheckpointPaths: []string{"a=b=c"}})
		}},
		{name: "FSSave.gcs", run: func(s *Sandbox) (string, error) {
			writeFiles(map[string]string{"fs3/gcs_opts.json": `{"bucket":"b"}`})
			conf := baseConf()
			conf.LogFilename = filepath.Join(rpcTmp, "gofer.log")
			return "", s.FSSave(conf, "c1", filepath.Join(rpcTmp, "fs3"), FSSaveOpts{})
		}},
		{name: "FSSave.gcsprefix", run: func(s *Sandbox) (string, error) {
			return "", s.FSSave(baseConf(), "c1", filepath.Join(rpcTmp, "fs3"), FSSaveOpts{Paths: []string{"p=/a"}})
		}},
		{name: "Checkpoint.gcs", replies: map[string][]rpcReply{sentryapi.ContMgrCheckpoint: {fail("upload failed")}}, run: func(s *Sandbox) (string, error) {
			writeFiles(map[string]string{"ck7/gcs_opts.json": `{"bucket":"bb"}`})
			return "", s.Checkpoint(baseConf(), "c1", filepath.Join(rpcTmp, "ck7"), CheckpointOpts{Compression: statefile.CompressionLevelNone, Resume: true})
		}},
		{name: "FSSave", run: func(s *Sandbox) (string, error) {
			mkdirs("fs1")
			err := s.FSSave(baseConf(), "c1", filepath.Join(rpcTmp, "fs1"), FSSaveOpts{Paths: []string{"fs=/", "p/=c2:/d"}, ExitAfterSaving: true})
			return listDir(filepath.Join(rpcTmp, "fs1")), err
		}},
		{name: "FSSave.default", replies: map[string][]rpcReply{sentryapi.ContMgrFSSave: {fail("fs failed")}}, run: func(s *Sandbox) (string, error) {
			mkdirs("fs2")
			err := s.FSSave(baseConf(), "c1", filepath.Join(rpcTmp, "fs2"), FSSaveOpts{})
			return listDir(filepath.Join(rpcTmp, "fs2")), err
		}},
		{name: "Restore.pages", replies: map[string][]rpcReply{sentryapi.ContMgrRestore: {ok(`{"KernelStarted":true}`)}}, run: func(s *Sandbox) (string, error) {
			writeFiles(map[string]string{"rs1/checkpoint.img": "s", "rs1/pages_meta.img": "m", "rs1/pages.img": "p"})
			err := s.Restore(baseConf(), mustSpec(`{}`), "c1", filepath.Join(rpcTmp, "rs1"), DirectIOOff, true, nil)
			return fmt.Sprint(s.Restored), err
		}},
		{name: "Restore.single", run: func(s *Sandbox) (string, error) {
			writeFiles(map[string]string{"rs2/checkpoint.img": "s"})
			conf := baseConf()
			conf.Network = config.NetworkHost
			err := s.Restore(conf, mustSpec(`{}`), "c1", filepath.Join(rpcTmp, "rs2"), DirectIOAuto, false, &sentryapi.CreateLinksAndRoutesArgs{LogPackets: true, IsRestore: true})
			return fmt.Sprint(s.Restored), err
		}},
		{name: "Restore.missing", run: func(s *Sandbox) (string, error) {
			mkdirs("rs3")
			return "", s.Restore(baseConf(), mustSpec(`{}`), "c1", filepath.Join(rpcTmp, "rs3"), DirectIOOff, false, nil)
		}},
		{name: "Restore.fsmanifest", run: func(s *Sandbox) (string, error) {
			writeFiles(map[string]string{"rs4/checkpoint.img": "s", "rs4/sub/x_fscheckpoint.pb": ""})
			return "", s.Restore(baseConf(), mustSpec(`{}`), "c1", filepath.Join(rpcTmp, "rs4"), DirectIOOff, false, nil)
		}},
		{name: "Restore.fail", replies: map[string][]rpcReply{sentryapi.ContMgrRestore: {fail("bad image")}}, run: func(s *Sandbox) (string, error) {
			writeFiles(map[string]string{"rs5/gcs_opts.json": `{"bucket":"b","object_prefix":"/o"}`})
			err := s.Restore(baseConf(), mustSpec(`{}`), "c1", filepath.Join(rpcTmp, "rs5"), DirectIOOff, false, nil)
			return fmt.Sprint(s.Restored), err
		}},
	}
	line := func(v any) {
		b, err := json.Marshal(v)
		if err != nil {
			panic(err)
		}
		w.Write(b)
		w.WriteByte('\n')
	}
	for _, c := range cases {
		sock := filepath.Join(rpcTmp, "ctl.sock")
		srv := newRPCServer(sock, c.replies)
		s := &Sandbox{ID: "sb", ControlSocketPath: sock, UID: uid, GID: gid}
		s.Pid.Store(4242)
		rpcGofer = nil
		out, err := c.run(s)
		conns := srv.done()
		line(map[string]any{"op": "rpc", "case": c.name, "replies": c.replies, "conns": conns, "gofer": rpcGofer, "out": rpcRel(out), "err": rpcRel(fmt.Sprint(err))})
	}
	rpcHelpers(line)
	rpcNetwork(line)
	if err := w.Flush(); err != nil {
		panic(err)
	}
	if err := f.Close(); err != nil {
		panic(err)
	}
}

// rpcHelpers records the pure checkpoint path helpers.
func rpcHelpers(line func(v any)) {
	writeFiles(map[string]string{
		"d1/fscheckpoint.pb":         "",
		"d1/a_fscheckpoint.pb":       "",
		"d1/b/fscheckpoint.pb":       "",
		"d1/b/c/z_fscheckpoint.pb":   "",
		"d1/_fscheckpoint.pb":        "",
		"d1/other.pb":                "",
		"d2/x.img":                   "",
		"g1/gcs_opts.json":           `{"bucket":"bk","object_prefix":"/pre/fix"}`,
		"g2/gcs_opts.json":           `{"Bucket":"bk"}`,
		"g3/gcs_opts.json":           `{"bucket":""}`,
		"g4/gcs_opts.json":           `not json`,
		"f1/fscheckpoint.pb":         "m",
		"f1/multitar.img":            "t",
		"f1/pages_meta.img":          "pm",
		"f1/pages.img":               "p",
		"f1/q_fscheckpoint.pb":       "m",
		"f1/q_multitar.img":          "t",
		"f1/q_pages_meta.img":        "pm",
		"f1/q_pages.img":             "p",
		"f2/r/fscheckpoint.pb":       "m",
		"f2/r/multitar.img":          "t",
		"f2/r/pages_meta.img":        "pm",
		"f2/r/pages.img":             "p",
		"f3/fscheckpoint.pb":         "m",
	})
	for _, d := range []string{"d1", "d2", "nope", ""} {
		p := d
		if d != "" {
			p = filepath.Join(rpcTmp, d)
		}
		prefixes, err := discoverFSCheckpointPrefixes(p)
		line(map[string]any{"op": "discover", "case": d, "out": jsonOut(prefixes), "has": HasFSCheckpointManifest(p), "err": rpcRel(fmt.Sprint(err))})
	}
	for _, d := range []string{"g1", "g2", "g3", "g4", "nope"} {
		line(map[string]any{"op": "gcsuri", "case": d, "out": getGCSURIFromImagePath(filepath.Join(rpcTmp, d))})
	}
	for _, p := range []string{"g1", "g1/pfx", "g1/a/b/c", "d1", "d1/pfx", "nope/x", "g1/gcs_opts.json/x"} {
		isGCS, isPrefixed := isGCSRestorePath(filepath.Join(rpcTmp, p))
		line(map[string]any{"op": "isgcs", "case": p, "out": fmt.Sprint(isGCS, isPrefixed)})
	}
	for _, paths := range [][]string{{"f1"}, {"f1/q"}, {"f2/"}, {"f2/r"}, {"f3", "f1/q"}, {"f1", "f1/"}, {"f1/missing"}, {"nope/"}, {"f1/pages.img"}, {""}, {"f3/"}} {
		var full []string
		for _, p := range paths {
			if p == "" {
				full = append(full, "")
				continue
			}
			full = append(full, filepath.Join(rpcTmp, p)+map[bool]string{true: "/", false: ""}[strings.HasSuffix(p, "/")])
		}
		files, err := openFSRestoreFilesForLocalCheckpoint(full, false)
		var names []string
		for _, f := range files {
			names = append(names, rpcDescribe(int(f.Fd())))
			f.Close()
		}
		line(map[string]any{"op": "fsrestore", "case": strings.Join(paths, ","), "out": names, "err": rpcRel(fmt.Sprint(err))})
	}
	prim := []*sentryapi.CreateLinksAndRoutesArgs{
		nil,
		{FDBasedLinks: []sentryapi.FDBasedLink{{Name: "eth1"}}},
		{FDBasedLinks: []sentryapi.FDBasedLink{{Name: "a"}, {Name: "eth0"}}},
		{FDBasedLinks: []sentryapi.FDBasedLink{{Name: "a"}, {Name: "b"}}},
		{FDBasedLinks: []sentryapi.FDBasedLink{{Name: "a"}, {Name: "b"}}, Defaultv4Gateway: sentryapi.DefaultRoute{Name: "b"}},
		{FDBasedLinks: []sentryapi.FDBasedLink{{Name: "a"}}, Defaultv6Gateway: sentryapi.DefaultRoute{Name: "a"}},
		{FDBasedLinks: []sentryapi.FDBasedLink{{Name: "a"}}, Defaultv4Gateway: sentryapi.DefaultRoute{Name: "x"}},
		{FDBasedLinks: []sentryapi.FDBasedLink{{Name: "a"}}, Defaultv6Gateway: sentryapi.DefaultRoute{Name: "x"}},
		{FDBasedLinks: []sentryapi.FDBasedLink{{Name: "a"}, {Name: "b"}}, Defaultv4Gateway: sentryapi.DefaultRoute{Name: "a"}, Defaultv6Gateway: sentryapi.DefaultRoute{Name: "b"}},
	}
	for i, a := range prim {
		name, err := primaryInterface(a)
		line(map[string]any{"op": "primary", "case": strconv.Itoa(i), "out": name, "err": fmt.Sprint(err)})
	}
}

// rpcNetwork runs StartRoot with sandbox networking against a network
// namespace of a child process, set up with a dummy link.
func rpcNetwork(line func(v any)) {
	if os.Getuid() != 0 {
		panic("the network golden needs root")
	}
	child := exec.Command("unshare", "-n", "sleep", "600")
	if err := child.Start(); err != nil {
		panic(err)
	}
	defer func() {
		child.Process.Kill()
		child.Wait()
	}()
	nsPath := fmt.Sprintf("/proc/%d/ns/net", child.Process.Pid)
	for i := 0; ; i++ {
		if a, err := os.Readlink(nsPath); err == nil {
			if b, _ := os.Readlink("/proc/self/ns/net"); a != b {
				break
			}
		}
		if i > 1000 {
			panic("unshare did not start")
		}
		time.Sleep(10 * time.Millisecond)
	}
	runtime.LockOSThread()
	ns, err := netns.GetFromPath(nsPath)
	if err != nil {
		panic(err)
	}
	h, err := netlink.NewHandleAt(ns)
	if err != nil {
		panic(err)
	}
	must := func(err error) {
		if err != nil {
			panic(err)
		}
	}
	// Keep IPv6 out where the kernel has it, so the data does not depend
	// on the host kernel.
	orig, err := netns.Get()
	must(err)
	must(netns.Set(ns))
	for _, p := range []string{"/proc/sys/net/ipv6/conf/default/disable_ipv6", "/proc/sys/net/ipv6/conf/lo/disable_ipv6"} {
		if err := os.WriteFile(p, []byte("1"), 0); err != nil && !os.IsNotExist(err) {
			panic(err)
		}
	}
	must(netns.Set(orig))
	orig.Close()
	lo, err := h.LinkByName("lo")
	must(err)
	must(h.LinkSetUp(lo))
	d := &netlink.Ifb{LinkAttrs: netlink.LinkAttrs{Name: "d0", MTU: 1400, HardwareAddr: net.HardwareAddr{2, 0, 0, 0, 0, 1}}}
	must(h.LinkAdd(d))
	d1, err := h.LinkByName("d0")
	must(err)
	must(h.LinkSetUp(d1))
	addr := func(s string) {
		a, err := netlink.ParseAddr(s)
		must(err)
		a.Flags = unix.IFA_F_NODAD
		must(h.AddrAdd(d1, a))
	}
	addr("10.1.2.3/24")
	addr("10.9.0.1/16")
	_, dst, _ := net.ParseCIDR("192.168.7.0/24")
	must(h.RouteAdd(&netlink.Route{LinkIndex: d1.Attrs().Index, Dst: dst, Gw: net.ParseIP("10.1.2.254"), MTU: 1300}))
	must(h.RouteAdd(&netlink.Route{LinkIndex: d1.Attrs().Index, Gw: net.ParseIP("10.1.2.1")}))
	must(h.NeighAdd(&netlink.Neigh{LinkIndex: d1.Attrs().Index, State: netlink.NUD_PERMANENT, IP: net.ParseIP("10.1.2.9"), HardwareAddr: net.HardwareAddr{2, 0, 0, 0, 0, 9}}))
	must(h.NeighAdd(&netlink.Neigh{LinkIndex: d1.Attrs().Index, State: netlink.NUD_STALE, IP: net.ParseIP("10.1.2.10"), HardwareAddr: net.HardwareAddr{2, 0, 0, 0, 0, 10}}))
	h.Close()
	ns.Close()
	runtime.UnlockOSThread()

	for _, c := range []struct {
		name string
		conf func(c *config.Config)
		spec string
	}{
		{name: "sandbox", conf: func(c *config.Config) {
			c.HostGSO = true
			c.NumNetworkChannels = 2
			c.TXChecksumOffload = true
			c.PCAP = filepath.Join(rpcTmp, "pcap")
		}, spec: `{}`},
		{name: "sandbox-noipv6", conf: func(c *config.Config) {
			c.NumNetworkChannels = 1
			c.GVisorGSO = true
		}, spec: `{"linux":{"sysctl":{"net.ipv6.conf.all.disable_ipv6":"1"}}}`},
	} {
		sock := filepath.Join(rpcTmp, "ctl.sock")
		srv := newRPCServer(sock, nil)
		s := &Sandbox{ID: "sb", ControlSocketPath: sock, UID: os.Getuid(), GID: os.Getgid()}
		s.Pid.Store(child.Process.Pid)
		conf := baseConf()
		conf.Network = config.NetworkSandbox
		c.conf(conf)
		err := s.StartRoot(conf, mustSpec(c.spec))
		conns := srv.done()
		// The addresses left on the host link.
		left := rpcNSAddrs(nsPath)
		line(map[string]any{"op": "net", "case": c.name, "conns": conns, "out": left, "err": rpcRel(fmt.Sprint(err))})
		// Put the addresses back for the next case.
		rpcRestoreAddrs(nsPath)
	}
}

func rpcInNS(nsPath string, fn func(h *netlink.Handle)) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	ns, err := netns.GetFromPath(nsPath)
	if err != nil {
		panic(err)
	}
	defer ns.Close()
	h, err := netlink.NewHandleAt(ns)
	if err != nil {
		panic(err)
	}
	defer h.Close()
	fn(h)
}

func rpcNSAddrs(nsPath string) string {
	var out []string
	rpcInNS(nsPath, func(h *netlink.Handle) {
		l, err := h.LinkByName("d0")
		if err != nil {
			panic(err)
		}
		as, err := h.AddrList(l, netlink.FAMILY_ALL)
		if err != nil {
			panic(err)
		}
		for _, a := range as {
			out = append(out, a.IPNet.String())
		}
	})
	return strings.Join(out, " ")
}

func rpcRestoreAddrs(nsPath string) {
	rpcInNS(nsPath, func(h *netlink.Handle) {
		l, err := h.LinkByName("d0")
		if err != nil {
			panic(err)
		}
		for _, s := range []string{"10.1.2.3/24", "10.9.0.1/16"} {
			a, _ := netlink.ParseAddr(s)
			a.Flags = unix.IFA_F_NODAD
			h.AddrAdd(l, a)
		}
		_, dst, _ := net.ParseCIDR("192.168.7.0/24")
		h.RouteAdd(&netlink.Route{LinkIndex: l.Attrs().Index, Dst: dst, Gw: net.ParseIP("10.1.2.254"), MTU: 1300})
		h.RouteAdd(&netlink.Route{LinkIndex: l.Attrs().Index, Gw: net.ParseIP("10.1.2.1")})
	})
}

func gmc(s string) []specutils.GoferMountConf {
	var g specutils.GoferMountConfFlags
	if err := g.Set(s); err != nil {
		panic(err)
	}
	return g
}
