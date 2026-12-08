package main

// Golden data for pkg/control/api, pkg/control/client, and the ported parts
// of pkg/sentry/control/controlapi.
//
// rpc.txt records control RPCs made with the real client (client.ConnectTo
// over a listening unet socket) through a recording relay to a real urpc
// server. The receivers are deterministic stand-ins with the real receiver
// and method names (runsc/boot/sentryapi); pkg/sentry/control itself needs
// the whole kernel. funcs.txt replays the package's helper functions.

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"strings"

	"z.gfire.dev/gvx/pkg/control/api"
	"z.gfire.dev/gvx/pkg/control/client"
	"z.gfire.dev/gvx/pkg/log"
	"z.gfire.dev/gvx/pkg/sentry/control/controlapi"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/unet"
	"z.gfire.dev/gvx/pkg/urpc"
)

func init() {
	registerGolden("control", goldenControl)
}

// Method names from runsc/boot/sentryapi. Importing that package would pull
// runsc/config and runsc/specutils, with their modules, into the oracle.
var sentryapi = struct {
	ProfileCPU, ProfileHeap, ProfileGoroutine, ProfileBlock, ProfileMutex, ProfileTrace string
	CgroupsReadControlFiles, CgroupsWriteControlFiles                                   string
	LoggingChange, FsTarRootfsUpperLayer, FsRead                                        string
	ContMgrProcesses, ContMgrExecuteAsync                                               string
}{
	"Profile.CPU", "Profile.Heap", "Profile.Goroutine", "Profile.Block", "Profile.Mutex", "Profile.Trace",
	"Cgroups.ReadControlFiles", "Cgroups.WriteControlFiles",
	"Logging.Change", "Fs.TarRootfsUpperLayer", "Fs.Read",
	"containerManager.Processes", "containerManager.ExecuteAsync",
}

// Profile stands in for control.Profile.
type Profile struct{}

func controlProfile(files int, d int64) error {
	if files != 1 {
		return fmt.Errorf("profile: got %d files, want 1", files)
	}
	if d < 0 {
		return fmt.Errorf("profile: negative duration %d", d)
	}
	return nil
}

func (*Profile) CPU(o *controlapi.CPUProfileOpts, _ *struct{}) error {
	return controlProfile(len(o.Files), int64(o.Duration))
}

func (*Profile) Heap(o *controlapi.HeapProfileOpts, _ *struct{}) error {
	return controlProfile(len(o.Files), int64(o.Delay))
}

func (*Profile) Goroutine(o *controlapi.GoroutineProfileOpts, _ *struct{}) error {
	return controlProfile(len(o.Files), 0)
}

func (*Profile) Block(o *controlapi.BlockProfileOpts, _ *struct{}) error {
	return controlProfile(len(o.Files), int64(o.Duration)*int64(o.Rate))
}

func (*Profile) Mutex(o *controlapi.MutexProfileOpts, _ *struct{}) error {
	return controlProfile(len(o.Files), int64(o.Duration)*int64(o.Fraction))
}

func (*Profile) Trace(o *controlapi.TraceProfileOpts, _ *struct{}) error {
	return controlProfile(len(o.Files), int64(o.Duration))
}

// Cgroups stands in for control.Cgroups.
type Cgroups struct{}

func (*Cgroups) ReadControlFiles(args *controlapi.CgroupsReadArgs, out *controlapi.CgroupsResults) error {
	for _, a := range args.Args {
		f := a.File
		if f.Name == "bad" {
			out.Results = append(out.Results, controlapi.CgroupsResult{Data: "no such control file", IsError: true})
			continue
		}
		out.Results = append(out.Results, controlapi.CgroupsResult{Data: f.Controller + ":" + f.Path + "/" + f.Name})
	}
	return nil
}

func (*Cgroups) WriteControlFiles(args *controlapi.CgroupsWriteArgs, out *controlapi.CgroupsResults) error {
	if len(args.Args) == 0 {
		return errors.New("no control files")
	}
	for _, a := range args.Args {
		out.Results = append(out.Results, controlapi.CgroupsResult{Data: "wrote " + a.Value + " to " + a.File.Name, IsError: a.Value == ""})
	}
	return nil
}

// Logging stands in for control.Logging.
type Logging struct{}

func (*Logging) Change(args *controlapi.LoggingArgs, code *int) error {
	if args.SetLevel && args.Level > log.Debug {
		return fmt.Errorf("invalid level %d", args.Level)
	}
	*code = len(args.StraceAllowlist) + 10*len(args.StraceEventAllowlist) + 100*int(args.Level)
	return nil
}

// Fs stands in for control.Fs.
type Fs struct{}

func (*Fs) TarRootfsUpperLayer(o *controlapi.TarRootfsUpperLayerOpts, _ *struct{}) error {
	if o.ContainerID == "" {
		return errors.New("container ID must be set")
	}
	return controlProfile(len(o.Files), 0)
}

func (*Fs) Read(o *api.ReadOpts, _ *struct{}) error {
	if o.Offset < 0 || o.Size < 0 {
		return fmt.Errorf("invalid range %d+%d", o.Offset, o.Size)
	}
	return controlProfile(len(o.Files), 0)
}

// containerManager stands in for boot.containerManager.
type containerManager struct{}

func (*containerManager) Processes(cid *string, out *[]*controlapi.Process) error {
	switch *cid {
	case "none":
		return nil
	case "empty":
		*out = []*controlapi.Process{}
		return nil
	case "missing":
		return fmt.Errorf("container %q not found", *cid)
	}
	*out = controlProcs(*cid)
	return nil
}

func (*containerManager) ExecuteAsync(args *controlapi.ExecArgs, pid *int32) error {
	if args.ContainerID == "missing" {
		return fmt.Errorf("container %q not found", args.ContainerID)
	}
	*pid = int32(len(args.Argv)*100 + len(args.GuestFDs)*10 + len(args.Files))
	return nil
}

func controlProcs(cid string) []*controlapi.Process {
	return []*controlapi.Process{
		{UID: 0, PID: 1, PPID: 0, PGID: 1, Threads: []int32{1}, C: 0, TTY: "?", STime: "14:04", Time: "505262ns", Cmd: "sleep"},
		{UID: 1000, PID: 22, PPID: 1, PGID: 22, Threads: []int32{22, 23, 24}, C: 7, TTY: "pts/4", STime: "Dec08", Time: "1.5s", Cmd: cid + "-<sh>"},
		{UID: auth.KUID(4294967295), PID: -3, Threads: nil, TTY: "caf\u00e9", Cmd: "tab\tcmd"},
	}
}

func controlFiles(n int) []*os.File {
	var fs []*os.File
	for i := 0; i < n; i++ {
		f, err := os.Open(os.DevNull)
		if err != nil {
			panic(err)
		}
		fs = append(fs, f)
	}
	return fs
}

// controlNamedFile opens a file whose Name() is name, for tracking order.
func controlNamedFile(name string) *os.File {
	f, err := os.Open(os.DevNull)
	if err != nil {
		panic(err)
	}
	// Dup the descriptor and close f: f's finalizer would otherwise close the
	// shared number later, after another step reused it.
	fd, err := unix.Dup(int(f.Fd()))
	f.Close()
	if err != nil {
		panic(err)
	}
	return os.NewFile(uintptr(fd), name)
}

func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

func goldenControl(dir string) error {
	if err := controlRPCs(filepath.Join(dir, "rpc.txt")); err != nil {
		return err
	}
	return controlFuncs(filepath.Join(dir, "funcs.txt"))
}

// controlRPCs writes one line per call:
//
//	call <method> <request> <request fds> <reply> <reply fds> <client error>
//
// Client errors are formatted by urpcErr.
func controlRPCs(path string) error {
	tmp, err := os.MkdirTemp("", "gvx-control")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	srv := urpc.NewServer()
	srv.Register(&Profile{})
	srv.Register(&Cgroups{})
	srv.Register(&Logging{})
	srv.Register(&Fs{})
	srv.Register(&containerManager{})
	l, err := unet.BindAndListen(filepath.Join(tmp, "control.sock"), false)
	if err != nil {
		return err
	}
	defer l.Close()
	rB, sB, err := unet.SocketPair(false)
	if err != nil {
		return err
	}
	srv.StartHandling(sB)
	up, down := &urpcRelay{}, &urpcRelay{}
	accepted := make(chan struct{})
	go func() {
		rA, err := l.Accept()
		if err != nil {
			panic(err)
		}
		close(accepted)
		go up.run(rA, rB)
		down.run(rB, rA)
	}()
	c, err := client.ConnectTo(filepath.Join(tmp, "control.sock"))
	if err != nil {
		return err
	}
	<-accepted
	defer c.Close()

	return createText(path, func(w *bufio.Writer) {
		call := func(method string, arg, res any) {
			err := c.Call(method, arg, res)
			req, reqFds := up.take()
			rep, repFds := down.take()
			fmt.Fprintf(w, "call %s %s %d %s %d %s\n", method, urpcHex(req), reqFds, urpcHex(rep), repFds, urpcErr(err))
		}
		var empty struct{}
		fp := func(n int) urpc.FilePayload { return urpc.FilePayload{Files: controlFiles(n)} }
		call(sentryapi.ProfileCPU, &controlapi.CPUProfileOpts{FilePayload: fp(1), Duration: 5000000000}, &empty)
		call(sentryapi.ProfileCPU, &controlapi.CPUProfileOpts{FilePayload: fp(1), Duration: -1}, &empty)
		call(sentryapi.ProfileCPU, &controlapi.CPUProfileOpts{Duration: 1}, &empty)
		call(sentryapi.ProfileHeap, &controlapi.HeapProfileOpts{FilePayload: fp(1), Delay: 250000000}, &empty)
		call(sentryapi.ProfileGoroutine, &controlapi.GoroutineProfileOpts{FilePayload: fp(2)}, &empty)
		call(sentryapi.ProfileBlock, &controlapi.BlockProfileOpts{FilePayload: fp(1), Duration: 1000, Rate: controlapi.DefaultBlockProfileRate}, &empty)
		call(sentryapi.ProfileMutex, &controlapi.MutexProfileOpts{FilePayload: fp(1), Duration: 1000, Fraction: controlapi.DefaultMutexProfileRate}, &empty)
		call(sentryapi.ProfileTrace, &controlapi.TraceProfileOpts{FilePayload: fp(1), Duration: 9223372036854775807}, &empty)

		var rs controlapi.CgroupsResults
		call(sentryapi.CgroupsReadControlFiles, &controlapi.CgroupsReadArgs{Args: []controlapi.CgroupsReadArg{
			{File: controlapi.CgroupControlFile{Controller: "memory", Path: "/", Name: "memory.max"}},
			{File: controlapi.CgroupControlFile{Controller: "cpu", Path: "/sub<1>", Name: "bad"}},
		}}, &rs)
		rs = controlapi.CgroupsResults{}
		call(sentryapi.CgroupsReadControlFiles, &controlapi.CgroupsReadArgs{}, &rs)
		rs = controlapi.CgroupsResults{}
		call(sentryapi.CgroupsWriteControlFiles, &controlapi.CgroupsWriteArgs{Args: []controlapi.CgroupsWriteArg{
			{File: controlapi.CgroupControlFile{Controller: "pids", Path: "/a", Name: "pids.max"}, Value: "64"},
			{File: controlapi.CgroupControlFile{Controller: "pids", Path: "/a", Name: "pids.max"}, Value: ""},
		}}, &rs)
		rs = controlapi.CgroupsResults{}
		call(sentryapi.CgroupsWriteControlFiles, &controlapi.CgroupsWriteArgs{Args: []controlapi.CgroupsWriteArg{}}, &rs)

		var code int
		call(sentryapi.LoggingChange, &controlapi.LoggingArgs{SetLevel: true, Level: log.Debug, SetStrace: true, EnableStrace: true,
			StraceAllowlist: []string{"read", "write"}, SetEventStrace: true, StraceEventAllowlist: []string{"openat"}}, &code)
		call(sentryapi.LoggingChange, &controlapi.LoggingArgs{SetLogPackets: true, LogPackets: true}, &code)
		call(sentryapi.LoggingChange, &controlapi.LoggingArgs{SetLevel: true, Level: 3}, &code)

		call(sentryapi.FsTarRootfsUpperLayer, &controlapi.TarRootfsUpperLayerOpts{ContainerID: "c1", FilePayload: fp(1)}, &empty)
		call(sentryapi.FsTarRootfsUpperLayer, &controlapi.TarRootfsUpperLayerOpts{FilePayload: fp(1)}, &empty)
		call(sentryapi.FsRead, &api.ReadOpts{ContainerID: "c1", Path: "/etc/hostname", Offset: 4096, Size: 0, FilePayload: fp(1)}, &empty)
		call(sentryapi.FsRead, &api.ReadOpts{ContainerID: "c1", Path: "/x", Offset: -1, Size: 10, FilePayload: fp(1)}, &empty)

		for _, cid := range []string{"c1", "none", "empty", "missing", ""} {
			var ps []*controlapi.Process
			id := cid
			call(sentryapi.ContMgrProcesses, &id, &ps)
		}

		var pid int32
		caps := &auth.TaskCapabilities{PermittedCaps: 1, InheritableCaps: 2, EffectiveCaps: 1<<63 | 5, BoundingCaps: auth.AllCapabilities, AmbientCaps: 0}
		ef := controlFiles(1)[0]
		fdmap := map[int]*os.File{2: controlFiles(1)[0], 0: controlFiles(1)[0], 1: controlFiles(1)[0]}
		call(sentryapi.ContMgrExecuteAsync, &controlapi.ExecArgs{
			Filename: "/bin/sh", Argv: []string{"sh", "-c", "echo <hi> & exit"}, Envv: []string{"PATH=/bin", "A=\u2028"},
			WorkingDirectory: "/root", KUID: 1000, KGID: 1000, ExtraKGIDs: []auth.KGID{4, 27}, NoNewPrivileges: true,
			Capabilities: caps, StdioIsPty: true, SupportTTYs: true, FilePayload: controlapi.NewFilePayload(fdmap, ef),
			ContainerID: "c1", NewPIDNamespace: true,
		}, &pid)
		call(sentryapi.ContMgrExecuteAsync, &controlapi.ExecArgs{Argv: []string{"true"}}, &pid)
		call(sentryapi.ContMgrExecuteAsync, &controlapi.ExecArgs{ContainerID: "missing"}, &pid)
	})
}

// controlFuncs writes:
//
//	table <procs index> <ProcessListToTable>
//	json <procs index> <ProcessListToJSON>
//	pids <procs index> <PrintPIDsJSON>
//	string <ExecArgs JSON> <ExecArgs.String>
//	payload <guest fds sorted, joined by ","> <file order> <GuestFDs>
//	cgresult <Data> <IsError> <AsError> <Unpack value> <Unpack error>
//
// Text fields are hex ("-" when empty). Process lists are listed by index
// in procs lines: procs <index> <JSON of the list>.
func controlFuncs(path string) error {
	lists := [][]*controlapi.Process{
		nil,
		{},
		controlProcs("c1"),
		{{PID: 5, Cmd: "a\nb", TTY: "\t"}, nil},
		{{PID: 1, Cmd: strings.Repeat("x", 40), STime: "\u4e16\u754c"}},
	}
	return createText(path, func(w *bufio.Writer) {
		for i, pl := range lists {
			if i == 3 {
				// ProcessListToTable dereferences every entry; skip the nil one.
				fmt.Fprintf(w, "procs %d %s\n", i, urpcHex(mustJSON(pl)))
				j, _ := controlapi.ProcessListToJSON(pl)
				fmt.Fprintf(w, "json %d %s\n", i, urpcHex([]byte(j)))
				continue
			}
			fmt.Fprintf(w, "procs %d %s\n", i, urpcHex(mustJSON(pl)))
			fmt.Fprintf(w, "table %d %s\n", i, urpcHex([]byte(controlapi.ProcessListToTable(pl))))
			j, _ := controlapi.ProcessListToJSON(pl)
			fmt.Fprintf(w, "json %d %s\n", i, urpcHex([]byte(j)))
			p, _ := controlapi.PrintPIDsJSON(pl)
			fmt.Fprintf(w, "pids %d %s\n", i, urpcHex([]byte(p)))
		}
		for _, a := range []controlapi.ExecArgs{
			{}, {Filename: "/bin/sh"}, {Argv: []string{"sh", "-c", "x y"}}, {Filename: "/bin/bash", Argv: []string{"sh", "-l"}},
			{Filename: "", Argv: []string{"", "a"}},
		} {
			fmt.Fprintf(w, "string %s %s\n", urpcHex(mustJSON(a)), urpcHex([]byte(a.String())))
		}
		for _, keys := range [][]int{{}, {0}, {2, 0, 1}, {10, -1, 3, 7}} {
			for _, withExec := range []bool{false, true} {
				m := map[int]*os.File{}
				for _, k := range keys {
					m[k] = controlNamedFile(fmt.Sprintf("guest%d", k))
				}
				var ef *os.File
				if withExec {
					ef = controlNamedFile("exec")
				}
				p := controlapi.NewFilePayload(m, ef)
				var names []string
				for _, f := range p.Files {
					names = append(names, f.Name())
				}
				var ks []string
				for _, k := range keys {
					ks = append(ks, fmt.Sprint(k))
				}
				for _, f := range p.Files {
					f.Close()
				}
				fmt.Fprintf(w, "payload %s %t %s %s\n", urpcHex([]byte(strings.Join(ks, ","))), withExec,
					urpcHex([]byte(strings.Join(names, ","))), urpcHex(mustJSON(p.GuestFDs)))
			}
		}
		for _, r := range []controlapi.CgroupsResult{{Data: "42"}, {Data: "boom %d", IsError: true}, {}, {IsError: true}} {
			ae := "-"
			if err := r.AsError(); err != nil {
				ae = urpcHex([]byte("E" + err.Error()))
			}
			v, err := r.Unpack()
			ue := "-"
			if err != nil {
				ue = urpcHex([]byte("E" + err.Error()))
			}
			fmt.Fprintf(w, "cgresult %s %t %s %s %s\n", urpcHex([]byte(r.Data)), r.IsError, ae, urpcHex([]byte(v)), ue)
		}
		fmt.Fprintf(w, "const %d %d\n", controlapi.DefaultBlockProfileRate, controlapi.DefaultMutexProfileRate)
	})
}
