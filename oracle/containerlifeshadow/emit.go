//go:build ignore

// This file is not part of the oracle build. oracle/golden_runschostcontainer.go
// copies it next to the sources of .references/runsc/container in a nested
// module, with two calls replaced: specutils.StartInNS in createGoferProcess
// becomes ctrStartGofer, which records the gofer command and starts a
// stand-in process, and sandbox.New in createRoot becomes ctrSandboxNew,
// which records the sandbox arguments and returns a sandbox whose control
// socket is a recording urpc server. Each step of a scenario (New, Start,
// Execute, Destroy, and so on) records what the container did.

package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"z.gfire.dev/gvx/internal/xsys/unix"
	"z.gfire.dev/gvx/pkg/log"
	"z.gfire.dev/gvx/pkg/sentry/control/controlapi"
	"z.gfire.dev/gvx/runsc/boot/sentryapi"
	"z.gfire.dev/gvx/runsc/config"
	"z.gfire.dev/gvx/runsc/sandbox"
	"z.gfire.dev/gvx/runsc/specutils"
)

var ctrTmp string

var (
	ctrSocketRe = regexp.MustCompile(`^(socket|pipe):\[[0-9]+\]$`)
	ctrStateRe  = regexp.MustCompile(`"(createdAt|goferPid|goferPidIdentity)":("[^"]*"|[0-9]+)`)
)

func ctrRel(s string) string { return strings.ReplaceAll(s, ctrTmp, "$T") }

func ctrDescribe(fd int) string {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return "fstat error"
	}
	kind := map[uint32]string{unix.S_IFREG: "reg", unix.S_IFDIR: "dir", unix.S_IFSOCK: "sock", unix.S_IFCHR: "chr", unix.S_IFIFO: "fifo", unix.S_IFBLK: "blk", unix.S_IFLNK: "lnk"}[st.Mode&unix.S_IFMT]
	link, _ := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", fd))
	if m := ctrSocketRe.FindStringSubmatch(link); m != nil {
		link = m[1]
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
	return fmt.Sprintf("%s %s %o", kind, ctrRel(link), flags)
}

func ctrDescribeFile(f *os.File) string {
	if f == nil {
		return "<nil>"
	}
	return ctrDescribe(int(f.Fd()))
}

func ctrDescribeFiles(fs []*os.File) []string {
	var out []string
	for _, f := range fs {
		out = append(out, ctrDescribeFile(f))
	}
	return out
}

// ctrGofer and ctrSandbox hold the records of the current step.
var (
	ctrGofer    []string
	ctrSandbox  []string
	ctrSock     string
	ctrFailNew  bool
	ctrChildren []*exec.Cmd
)

func ctrFlagFD(args []string, flag string) int {
	for _, a := range args {
		if v, ok := strings.CutPrefix(a, "--"+flag+"="); ok {
			n, _ := strconv.Atoi(v)
			return n
		}
	}
	return -1
}

// ctrStartGofer records the gofer command, writes the resolved mounts the
// gofer would send, and starts a sleeping stand-in that holds the chroot
// sync socket.
func ctrStartGofer(cmd *exec.Cmd, nss []specs.LinuxNamespace) error {
	goferIdx := len(cmd.Args)
	for i, a := range cmd.Args {
		if a == "gofer" {
			goferIdx = i
			break
		}
	}
	var flags []string
	for _, a := range cmd.Args[1:goferIdx] {
		flags = append(flags, ctrRel(a))
	}
	sort.Strings(flags)
	var args []string
	for _, a := range cmd.Args[goferIdx:] {
		args = append(args, ctrRel(a))
	}
	var env []string
	for _, e := range cmd.Env {
		if strings.HasPrefix(e, "GOMAXPROCS=") {
			env = append(env, "GOMAXPROCS=N")
		} else if strings.HasPrefix(e, "GODEBUG=") {
			env = append(env, e)
		}
	}
	s := cmd.SysProcAttr
	sys := fmt.Sprintf("setsid=%v pdeathsig=%d cgroupfd=%v cred=%v uidmap=%v gidmap=%v setgroups=%v", s.Setsid, int(s.Pdeathsig), s.UseCgroupFD, s.Credential, s.UidMappings, s.GidMappings, s.GidMappingsEnableSetgroups)
	var nsStrs []string
	for _, ns := range nss {
		nsStrs = append(nsStrs, string(ns.Type)+":"+ns.Path)
	}
	rec := map[string]any{"path": cmd.Path, "argv0": cmd.Args[0], "flags": flags, "args": args, "env": env, "files": ctrDescribeFiles(cmd.ExtraFiles), "sys": sys, "nss": nsStrs}
	b, _ := json.Marshal(rec)
	ctrGofer = append(ctrGofer, string(b))

	// The gofer sends the resolved mounts: the spec's, unchanged.
	specFile := cmd.ExtraFiles[ctrFlagFD(cmd.Args, "spec-fd")-3]
	data, err := io.ReadAll(io.NewSectionReader(specFile, 0, 1<<30))
	if err != nil {
		return err
	}
	var spec specs.Spec
	if err := json.Unmarshal(data, &spec); err != nil {
		return err
	}
	resolved := []specutils.ResolvedMount{}
	for _, m := range spec.Mounts {
		resolved = append(resolved, specutils.ResolvedMount{Spec: m})
	}
	mb, _ := json.Marshal(resolved)
	if _, err := cmd.ExtraFiles[ctrFlagFD(cmd.Args, "mounts-fd")-3].Write(mb); err != nil {
		return err
	}
	sync := cmd.ExtraFiles[ctrFlagFD(cmd.Args, "sync-chroot-fd")-3]
	sleep, err := exec.LookPath("sleep")
	if err != nil {
		return err
	}
	cmd.Path = sleep
	cmd.Args = []string{"sleep", "600"}
	cmd.ExtraFiles = []*os.File{sync}
	cmd.Env = nil
	cmd.SysProcAttr = &unix.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	ctrChildren = append(ctrChildren, cmd)
	return nil
}

// ctrSandboxNew records the sandbox arguments and returns a sandbox whose
// control socket is the recording server.
func ctrSandboxNew(conf *config.Config, a *sandbox.Args) (*sandbox.Sandbox, error) {
	specData := ""
	if a.SpecFile != nil {
		b, _ := io.ReadAll(io.NewSectionReader(a.SpecFile, 0, 1<<30))
		specData = string(b)
	}
	hints, _ := json.Marshal(a.MountHints)
	limits, _ := json.Marshal(a.CPULimits)
	rec := map[string]any{
		"id": a.ID, "bundle": a.BundleDir, "console": a.ConsoleSocket, "userLog": ctrRel(a.UserLog),
		"io": ctrDescribeFiles(a.IOFiles), "devio": ctrDescribeFile(a.DevIOFile), "spec": ctrRel(specData),
		"mounts": ctrDescribeFile(a.MountsFile), "cgroup": a.Cgroup != nil, "cpuLimits": string(limits),
		"attached": a.Attached, "filestores": ctrDescribeFiles(a.GoferFilestoreFiles),
		"confs": a.GoferMountConfs.String(), "hints": string(hints), "passFiles": len(a.PassFiles),
		"exec": ctrDescribeFile(a.ExecFile), "fsRestore": a.FSRestoreImagePaths, "fsRestoreDirect": a.FSRestoreDirect,
		"noRoot": a.NoRootContainer, "nvidia": a.NvidiaDriverVersion,
	}
	b, _ := json.Marshal(rec)
	ctrSandbox = append(ctrSandbox, string(b))
	if ctrFailNew {
		return nil, errors.New("stub sandbox")
	}
	return &sandbox.Sandbox{ID: a.ID, ControlSocketPath: ctrSock, UID: os.Getuid(), GID: os.Getgid(), MountHints: a.MountHints, NoRootContainer: a.NoRootContainer}, nil
}

type ctrCall struct {
	Method string          `json:"method"`
	Arg    json.RawMessage `json:"arg"`
	Files  []string        `json:"files,omitempty"`
}

type ctrServer struct {
	l     *net.UnixListener
	mu    sync.Mutex
	conns []string
	wg    sync.WaitGroup
}

func newCtrServer(path string) *ctrServer {
	os.Remove(path)
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		panic(err)
	}
	s := &ctrServer{l: l}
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

func (s *ctrServer) serve(c *net.UnixConn) {
	defer c.Close()
	var calls []ctrCall
	defer func() {
		// A connection without calls may close before it is accepted.
		if len(calls) == 0 {
			return
		}
		b, _ := json.Marshal(calls)
		s.mu.Lock()
		s.conns = append(s.conns, ctrRel(string(b)))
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
		call := ctrCall{Method: req.Method, Arg: req.Arg}
		for _, fd := range fds {
			call.Files = append(call.Files, ctrDescribe(fd))
			unix.Close(fd)
		}
		calls = append(calls, call)
		reply := `{"success":true,"err":"","result":null}`
		switch req.Method {
		case sentryapi.ContMgrExecuteAsync:
			reply = `{"success":true,"err":"","result":7}`
		case sentryapi.ContMgrStartSubcontainer:
			reply = `{"success":true,"err":"","result":{"KernelStarted":false}}`
		}
		if _, _, err := c.WriteMsgUnix([]byte(reply), nil, nil); err != nil {
			panic(err)
		}
	}
}

func (s *ctrServer) done() []string {
	s.l.Close()
	s.wg.Wait()
	sort.Strings(s.conns)
	return s.conns
}

func ctrMustSpec(js string) *specs.Spec {
	var spec specs.Spec
	if err := json.Unmarshal([]byte(strings.ReplaceAll(js, "$T", ctrTmp)), &spec); err != nil {
		panic(err)
	}
	return &spec
}

func ctrConf() *config.Config {
	return &config.Config{
		RootDir:               filepath.Join(ctrTmp, "root"),
		Platform:              "systrap",
		HostSettings:          config.HostSettingsIgnore,
		Network:               config.NetworkNone,
		IgnoreCgroups:         true,
		GoferNetworkNamespace: config.GoferNetworkNamespaceHost,
	}
}

// ctrList lists the files under dir, sorted, with directories marked.
func ctrList(dir string) string {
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

func ctrState(c *Container) string {
	if c == nil {
		return ""
	}
	b, err := json.Marshal(c)
	if err != nil {
		return err.Error()
	}
	return ctrStateRe.ReplaceAllString(ctrRel(string(b)), `"$1":"X"`)
}

type ctrStep struct {
	name string
	run  func() (string, error)
}

func main() {
	log.SetTarget(log.GoogleEmitter{Writer: &log.Writer{Next: io.Discard}})
	f, err := os.Create(os.Args[1])
	if err != nil {
		panic(err)
	}
	w := bufio.NewWriter(f)
	ctrTmp, err = os.MkdirTemp("", "gvx-ctrlife-")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(ctrTmp)
	ctrTmp, _ = filepath.EvalSymlinks(ctrTmp)
	os.Setenv("USER", "tester")
	defer func() {
		for _, c := range ctrChildren {
			c.Process.Kill()
			c.Wait()
		}
	}()
	for _, d := range []string{"rootfs", "data", "rootfs2", "rootfs3"} {
		if err := os.MkdirAll(filepath.Join(ctrTmp, d), 0o755); err != nil {
			panic(err)
		}
	}
	if err := os.WriteFile(filepath.Join(ctrTmp, "img.erofs"), []byte("erofs"), 0o644); err != nil {
		panic(err)
	}
	ctrSock = filepath.Join(ctrTmp, "ctl.sock")
	line := func(v any) {
		b, err := json.Marshal(v)
		if err != nil {
			panic(err)
		}
		w.Write(b)
		w.WriteByte('\n')
	}

	rootSpec := `{"ociVersion":"1.0.0","process":{"user":{"uid":0,"gid":0},"args":["sh"],"cwd":"/"},"root":{"path":"$T/rootfs"},"mounts":[{"destination":"/data","type":"bind","source":"$T/data","options":["rbind","ro"]},{"destination":"/tmp","type":"tmpfs","source":"tmpfs"},{"destination":"/img","type":"erofs","source":"$T/img.erofs"}],"annotations":{"io.kubernetes.cri.container-type":"sandbox"},"linux":{}}`
	subSpec := `{"ociVersion":"1.0.0","process":{"terminal":true,"user":{"uid":0,"gid":0},"args":["sleep","1"],"cwd":"/"},"root":{"path":"$T/rootfs2"},"mounts":[{"destination":"/data","type":"bind","source":"$T/data"}],"annotations":{"io.kubernetes.cri.container-type":"container","io.kubernetes.cri.sandbox-id":"sb1"},"linux":{}}`
	var root, sub *Container
	var subErr error
	steps := []ctrStep{
		{name: "root.New", run: func() (string, error) {
			c, err := New(ctrConf(), Args{ID: "sb1", Spec: ctrMustSpec(rootSpec), BundleDir: "/bundle", UserLog: filepath.Join(ctrTmp, "user.log"), PIDFile: filepath.Join(ctrTmp, "pid")})
			root = c
			pid, _ := os.ReadFile(filepath.Join(ctrTmp, "pid"))
			return ctrState(c) + " pid=" + string(pid), err
		}},
		{name: "root.New.exists", run: func() (string, error) {
			_, err := New(ctrConf(), Args{ID: "sb1", Spec: ctrMustSpec(rootSpec)})
			return "", err
		}},
		{name: "root.Start", run: func() (string, error) {
			err := root.Start(ctrConf())
			return ctrState(root), err
		}},
		{name: "root.Start.again", run: func() (string, error) {
			return "", root.Start(ctrConf())
		}},
		{name: "sub.New", run: func() (string, error) {
			sub, subErr = New(ctrConf(), Args{ID: "c2", Spec: ctrMustSpec(subSpec), BundleDir: "/bundle2"})
			return ctrState(sub), subErr
		}},
		{name: "sub.Start", run: func() (string, error) {
			conf := ctrConf()
			conf.TestOnlyAllowRunAsCurrentUserWithoutChroot = true
			err := sub.Start(conf)
			return ctrState(sub), err
		}},
		{name: "sub.Execute", run: func() (string, error) {
			pid, err := sub.Execute(ctrConf(), &controlapi.ExecArgs{Argv: []string{"ls"}})
			return fmt.Sprint(pid), err
		}},
		{name: "sub.PortForward", run: func() (string, error) {
			return "", sub.PortForward(&sentryapi.PortForwardOpts{Port: 80})
		}},
		{name: "sub.Update", run: func() (string, error) {
			return "", sub.Update(ctrConf(), &specs.LinuxResources{})
		}},
		{name: "root.Update", run: func() (string, error) {
			return "", root.Update(ctrConf(), &specs.LinuxResources{})
		}},
		{name: "sub.Checkpoint", run: func() (string, error) {
			return "", sub.Checkpoint(ctrConf(), filepath.Join(ctrTmp, "nock"), sandbox.CheckpointOpts{})
		}},
		{name: "sub.TarRootfsUpperLayer", run: func() (string, error) {
			return "", sub.TarRootfsUpperLayer(os.Stdout)
		}},
		{name: "sub.Destroy", run: func() (string, error) {
			err := sub.Destroy()
			return ctrList(filepath.Join(ctrTmp, "root")), err
		}},
		{name: "root.Destroy", run: func() (string, error) {
			err := root.Destroy()
			return ctrList(filepath.Join(ctrTmp, "root")), err
		}},
		{name: "self.New", run: func() (string, error) {
			conf := ctrConf()
			conf.Overlay2.Set("all:self")
			ctrFailNew = true
			defer func() { ctrFailNew = false }()
			_, err := New(conf, Args{ID: "sb3", Spec: ctrMustSpec(`{"process":{"args":["sh"],"cwd":"/"},"root":{"path":"$T/rootfs3"},"mounts":[{"destination":"/data","type":"bind","source":"$T/data"}],"linux":{}}`), Attached: true})
			return ctrList(filepath.Join(ctrTmp, "rootfs3")) + "|" + ctrList(filepath.Join(ctrTmp, "data")) + "|" + ctrList(filepath.Join(ctrTmp, "root")), err
		}},
		{name: "erofs.New", run: func() (string, error) {
			ctrFailNew = true
			defer func() { ctrFailNew = false }()
			_, err := New(ctrConf(), Args{ID: "sb4", Spec: ctrMustSpec(`{"process":{"args":["sh"],"cwd":"/"},"root":{"path":"$T/rootfs3"},"annotations":{"dev.gvisor.spec.rootfs.source":"$T/img.erofs","dev.gvisor.spec.rootfs.type":"erofs","dev.gvisor.spec.rootfs.overlay":"memory"},"linux":{}}`)})
			return "", err
		}},
		{name: "noroot.New", run: func() (string, error) {
			c, err := New(ctrConf(), Args{ID: "sb6", Spec: ctrMustSpec(`{"linux":{}}`), NoRootContainer: true})
			if err == nil {
				err = c.Destroy()
			}
			return ctrList(filepath.Join(ctrTmp, "root")), err
		}},
		{name: "bad.ID", run: func() (string, error) {
			_, err := New(ctrConf(), Args{ID: "a/b", Spec: ctrMustSpec(`{}`)})
			return "", err
		}},
		{name: "bad.PassFiles", run: func() (string, error) {
			_, err := New(ctrConf(), Args{ID: "c9", Spec: ctrMustSpec(subSpec), PassFiles: map[int]*os.File{3: os.Stdin}})
			return "", err
		}},
		{name: "bad.NoRootConsole", run: func() (string, error) {
			_, err := New(ctrConf(), Args{ID: "c9", Spec: ctrMustSpec(`{}`), NoRootContainer: true, ConsoleSocket: "/x"})
			return "", err
		}},
		{name: "bad.SubFSRestore", run: func() (string, error) {
			_, err := New(ctrConf(), Args{ID: "c9", Spec: ctrMustSpec(subSpec), FSRestoreImagePaths: []string{"/x"}})
			return "", err
		}},
		{name: "bad.SubNoSandbox", run: func() (string, error) {
			_, err := New(ctrConf(), Args{ID: "c9", Spec: ctrMustSpec(subSpec)})
			return "", err
		}},
	}
	for _, s := range steps {
		ctrGofer, ctrSandbox = nil, nil
		srv := newCtrServer(ctrSock)
		out, err := s.run()
		conns := srv.done()
		line(map[string]any{"step": s.name, "gofer": ctrGofer, "sandbox": ctrSandbox, "conns": conns, "out": ctrRel(out), "err": ctrRel(fmt.Sprint(err))})
	}
	if err := w.Flush(); err != nil {
		panic(err)
	}
	if err := f.Close(); err != nil {
		panic(err)
	}
}
