//go:build ignore

// This file is not part of the oracle build. oracle/hostgolden/gvxshimwin.go
// copies it next to the sources of internal/gvxshim (renamed to package
// main, build constraints kept) and runs it on a Windows host, so it calls
// platform_windows.go, lifecycle_io_windows.go, and go-winio for real: the
// DACL checks on files created with fixed SDDL, file identities, opens
// relative to a pinned directory, LockFileEx locks, the protected pipe
// listener and dialer, the WaitNamedPipeW absence check, and bounded I/O.
// winProcEmit then runs this program again as the shim (Main) through a
// script of start, ttRPC, stop, and delete steps over real bundles, so the
// Windows start and delete paths (os.Root pinning, the detached serving
// child, named pipe endpoints) run end to end.
// tests/Gvx.Tests/GvxshimWinHostGoldenTests.cs replays every line through
// Gvx's WinShimPlatform on the same host. The owner SID prints as <me>.

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	taskv2 "github.com/containerd/containerd/api/runtime/task/v2"
	task "github.com/containerd/containerd/api/runtime/task/v3"
	"github.com/containerd/ttrpc"
	"golang.org/x/sys/windows"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/emptypb"
)

func winClass(err error) string {
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, errUnsafeEntry):
		return "unsafe"
	case errors.Is(err, errPathChanged):
		return "changed"
	case errors.Is(err, errLockBusy):
		return "busy"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, os.ErrNotExist):
		return "notexist"
	case errors.Is(err, os.ErrExist):
		return "exist"
	}
	return "err"
}

// winCreateWithSDDL creates path with the security descriptor of sddl.
func winCreateWithSDDL(path, sddl string, dir bool) error {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(24)
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	if dir {
		return windows.CreateDirectory(name, sa)
	}
	h, err := windows.CreateFile(name, windows.GENERIC_WRITE, 0, sa, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return err
	}
	return windows.CloseHandle(h)
}

var winSecurityCases = []struct {
	name string
	dacl string
	dir  bool
}{
	{"protected", "D:P(A;;GA;;;<me>)(A;;GA;;;SY)", false},
	{"unprotected", "D:(A;;GA;;;<me>)(A;;GA;;;SY)", false},
	{"adminsread", "D:P(A;;GA;;;<me>)(A;;GA;;;SY)(A;;GR;;;BA)", false},
	{"everyonewrite", "D:P(A;;GA;;;<me>)(A;;GA;;;SY)(A;;GW;;;WD)", false},
	{"everyoneread", "D:P(A;;GA;;;<me>)(A;;GA;;;SY)(A;;GR;;;WD)", false},
	{"denied", "D:P(D;;GW;;;WD)(A;;GA;;;<me>)(A;;GA;;;SY)", false},
	{"fileall", "D:P(A;;FA;;;<me>)(A;;FA;;;SY)", false},
	{"nosystem", "D:P(A;;GA;;;<me>)", false},
	{"twice", "D:P(A;;GA;;;<me>)(A;;GA;;;<me>)", false},
	{"readonly", "D:P(A;;GR;;;<me>)(A;;GA;;;SY)", false},
	{"dirprotected", "D:P(A;OICI;GA;;;<me>)(A;OICI;GA;;;SY)", true},
	{"dirplain", "D:P(A;;GA;;;<me>)(A;;GA;;;SY)", true},
	{"dirinheritonly", "D:P(A;OICIIO;GA;;;<me>)(A;;GA;;;SY)", true},
}

func main() {
	// The start flows run this program again as the shim: its flags start with a dash.
	if len(os.Args) > 1 && strings.HasPrefix(os.Args[1], "-") {
		Main()
		return
	}
	out, err := os.Create(os.Args[1])
	if err != nil {
		panic(err)
	}
	w := bufio.NewWriter(out)
	if err := winEmit(w); err != nil {
		fmt.Fprintf(w, "fatal %v\n", err)
	}
	if err := winProcEmit(w); err != nil {
		fmt.Fprintf(w, "fatal %v\n", err)
	}
	w.Flush()
	out.Close()
}

func winEmit(w *bufio.Writer) error {
	me, err := currentOwner()
	if err != nil {
		return err
	}
	dacl, err := protectedDACL()
	if err != nil {
		return err
	}
	fmt.Fprintf(w, "dacl %s\n", strings.ReplaceAll(dacl, me, "<me>"))
	base, err := os.MkdirTemp("", "gvxshimwin")
	if err != nil {
		return err
	}
	defer os.RemoveAll(base)

	// Security checks over fixed descriptors.
	for _, c := range winSecurityCases {
		path := filepath.Join(base, c.name)
		if err := winCreateWithSDDL(path, "O:"+me+strings.ReplaceAll(c.dacl, "<me>", me), c.dir); err != nil {
			fmt.Fprintf(w, "security %s create %s\n", c.name, winClass(err))
			continue
		}
		f, err := platformOpenInitial(path)
		if err != nil {
			fmt.Fprintf(w, "security %s open %s\n", c.name, winClass(err))
			continue
		}
		kind := regularEntry
		if c.dir {
			kind = directoryEntry
		}
		_, privErr := validateFile(f, kind, true)
		_, plainErr := validateFile(f, kind, false)
		_, wrongErr := validateFile(f, kind^3, false)
		fmt.Fprintf(w, "security %s private=%s shared=%s bundle=%s wrongkind=%s\n", c.name, winClass(privErr), winClass(plainErr), winClass(validateBundle(f)), winClass(wrongErr))
		f.Close()
	}

	// A second hard link makes a regular file unsafe.
	linked := filepath.Join(base, "protected-link")
	if err := os.Link(filepath.Join(base, "protected"), linked); err == nil {
		f, err := platformOpenInitial(linked)
		if err == nil {
			_, err = validateFile(f, regularEntry, false)
			f.Close()
		}
		fmt.Fprintf(w, "hardlink %s\n", winClass(err))
	} else {
		fmt.Fprintf(w, "hardlink link %s\n", winClass(err))
	}

	// Opens relative to a pinned directory.
	pinned := filepath.Join(base, "pinned")
	if err := winCreateWithSDDL(pinned, "O:"+me+dacl, true); err != nil {
		return err
	}
	handle, err := platformOpenInitial(pinned)
	if err != nil {
		return err
	}
	defer handle.Close()
	dir := &pinnedDir{Handle: handle}
	create, err := platformOpenRelative(dir, "file", os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600, false)
	fmt.Fprintf(w, "relative create %s\n", winClass(err))
	var createdID fileIdentity
	if err == nil {
		createdID, err = windowsFileIdentity(create)
		fmt.Fprintf(w, "relative identity %s nonzero=%t\n", winClass(err), createdID != fileIdentity{})
		_, err = create.Write([]byte("data"))
		fmt.Fprintf(w, "relative write %s\n", winClass(err))
		create.Close()
	}
	_, err = platformOpenRelative(dir, "file", os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600, false)
	fmt.Fprintf(w, "relative again %s\n", winClass(err))
	_, err = platformOpenRelative(dir, "missing", os.O_RDONLY, 0, false)
	fmt.Fprintf(w, "relative missing %s\n", winClass(err))
	_, err = platformOpenRelative(dir, "..", os.O_RDONLY, 0, true)
	fmt.Fprintf(w, "relative dotdot %s\n", winClass(err))
	_, err = platformOpenRelative(dir, "file", os.O_RDONLY, 0, true)
	fmt.Fprintf(w, "relative filedir %s\n", winClass(err))
	opened, err := platformOpenRelative(dir, "file", os.O_RDONLY, 0, false)
	if err == nil {
		id, idErr := windowsFileIdentity(opened)
		fmt.Fprintf(w, "relative reopen %s same=%t\n", winClass(idErr), id == createdID)
		opened.Close()
	} else {
		fmt.Fprintf(w, "relative reopen %s\n", winClass(err))
	}
	appendFile, err := platformOpenRelative(dir, "file", os.O_WRONLY|os.O_APPEND, 0, false)
	if err == nil {
		_, err = appendFile.Write([]byte("more"))
		appendFile.Close()
	}
	fmt.Fprintf(w, "relative append %s\n", winClass(err))
	b, err := os.ReadFile(filepath.Join(pinned, "file"))
	fmt.Fprintf(w, "relative content %s %q\n", winClass(err), b)
	fmt.Fprintf(w, "mkdir %s\n", winClass(platformMkdir(dir, "sub")))
	fmt.Fprintf(w, "mkdir again %s\n", winClass(platformMkdir(dir, "sub")))
	subID, err := platformEntryIdentity(dir, "sub", nil, directoryEntry)
	fmt.Fprintf(w, "entry sub %s\n", winClass(err))
	fileID, err := platformEntryIdentity(dir, "file", nil, regularEntry)
	fmt.Fprintf(w, "entry file %s same=%t\n", winClass(err), fileID == createdID)
	_, err = platformEntryIdentity(dir, "sub", nil, regularEntry)
	fmt.Fprintf(w, "entry wrongkind %s\n", winClass(err))
	fmt.Fprintf(w, "remove changed %s\n", winClass(platformRemove(dir, ownedEntry{Name: "file", Kind: regularEntry, Identity: subID})))
	fmt.Fprintf(w, "remove file %s\n", winClass(platformRemove(dir, ownedEntry{Name: "file", Kind: regularEntry, Identity: fileID})))
	_, err = os.Stat(filepath.Join(pinned, "file"))
	fmt.Fprintf(w, "remove gone %s\n", winClass(err))
	fmt.Fprintf(w, "remove missing %s\n", winClass(platformRemove(dir, ownedEntry{Name: "file", Kind: regularEntry, Identity: fileID})))
	fmt.Fprintf(w, "remove dir %s\n", winClass(platformRemove(dir, ownedEntry{Name: "sub", Kind: directoryEntry, Identity: subID})))

	// LockFileEx locks.
	lockPath := filepath.Join(base, "lock")
	if err := os.WriteFile(lockPath, nil, 0o600); err != nil {
		return err
	}
	la, err := os.OpenFile(lockPath, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer la.Close()
	lb, err := os.OpenFile(lockPath, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer lb.Close()
	a, bl := &ownedLock{File: la}, &ownedLock{File: lb}
	fmt.Fprintf(w, "lock a %s\n", winClass(tryLock(a)))
	fmt.Fprintf(w, "lock b %s\n", winClass(tryLock(bl)))
	fmt.Fprintf(w, "lock a again %s\n", winClass(tryLock(a)))
	fmt.Fprintf(w, "unlock a %s\n", winClass(unlock(a)))
	fmt.Fprintf(w, "lock b after %s\n", winClass(tryLock(bl)))
	fmt.Fprintf(w, "unlock b %s\n", winClass(unlock(bl)))
	fmt.Fprintf(w, "unlock b again %s\n", winClass(unlock(bl)))

	// Protected pipes.
	key := fmt.Sprintf("gvxhostgolden-%d", os.Getpid())
	task, stop := `\\.\pipe\`+key+"-task", `\\.\pipe\`+key+"-stop"
	paths := &instancePaths{TaskAddress: task, StopAddress: stop}
	fmt.Fprintf(w, "absent before %s\n", winClass(absentEndpoints(paths)))
	_, err = listenProtectedPipe("npipe://" + strings.ReplaceAll(task, `\`, "/"))
	fmt.Fprintf(w, "listen unnormalized %s\n", winClass(err))
	_, err = listenProtectedPipe(`\\.\pipe\a\b`)
	fmt.Fprintf(w, "listen nested %s\n", winClass(err))
	ln, err := listenProtectedPipe(task)
	fmt.Fprintf(w, "listen %s\n", winClass(err))
	if err != nil {
		return nil
	}
	_, err = listenProtectedPipe(task)
	fmt.Fprintf(w, "listen twice %s\n", winClass(err))
	fmt.Fprintf(w, "absent listening %s\n", winClass(absentEndpoints(paths)))
	accepted := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			accepted <- err
			return
		}
		defer conn.Close()
		buf := make([]byte, 4)
		if _, err := io.ReadFull(conn, buf); err != nil {
			accepted <- err
			return
		}
		_, err = conn.Write(append([]byte("echo:"), buf...))
		accepted <- err
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err = dialLocal(ctx, "npipe://"+task)
	fmt.Fprintf(w, "dial unnormalized %s\n", winClass(err))
	conn, err := dialLocal(ctx, task)
	fmt.Fprintf(w, "dial %s\n", winClass(err))
	if err == nil {
		_, err = conn.Write([]byte("ping"))
		reply := make([]byte, 9)
		if err == nil {
			_, err = io.ReadFull(conn, reply)
		}
		fmt.Fprintf(w, "echo %s %q\n", winClass(err), reply)
		fmt.Fprintf(w, "served %s\n", winClass(<-accepted))
		var one [1]byte
		_, err = conn.Read(one[:])
		fmt.Fprintf(w, "eof %t\n", err == io.EOF)
		conn.Close()
	}
	fmt.Fprintf(w, "close %s\n", winClass(ln.Close()))
	_, err = ln.Accept()
	fmt.Fprintf(w, "accept closed %t\n", err != nil)
	fmt.Fprintf(w, "absent after %s\n", winClass(absentEndpoints(paths)))
	short, shortCancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	_, err = dialLocal(short, task)
	shortCancel()
	fmt.Fprintf(w, "dial closed %s\n", winClass(err))

	// Bounded I/O over a pipe and a disk file.
	reader, writer, err := os.Pipe()
	if err != nil {
		return err
	}
	writer.Write([]byte("pipe-complete"))
	var got []byte
	err = boundedFileIO(context.Background(), reader, func(stream io.ReadWriter) error {
		buf := make([]byte, 13)
		_, err := io.ReadFull(stream, buf)
		got = buf
		return err
	})
	fmt.Fprintf(w, "bounded pipe %s %q\n", winClass(err), got)
	writer.Close()
	err = boundedFileIO(context.Background(), reader, func(stream io.ReadWriter) error {
		var one [1]byte
		n, err := stream.Read(one[:])
		fmt.Fprintf(w, "bounded pipeeof %d %t\n", n, err == io.EOF)
		return nil
	})
	fmt.Fprintf(w, "bounded pipeeofresult %s\n", winClass(err))
	reader.Close()
	disk, err := os.Create(filepath.Join(base, "disk"))
	if err != nil {
		return err
	}
	err = boundedFileIO(context.Background(), disk, func(stream io.ReadWriter) error { return writeAll(stream, []byte("disk-payload")) })
	fmt.Fprintf(w, "bounded disk %s\n", winClass(err))
	pos, _ := disk.Seek(0, io.SeekCurrent)
	fmt.Fprintf(w, "bounded offset %d\n", pos)
	disk.Seek(4, io.SeekStart)
	err = boundedFileIO(context.Background(), disk, func(stream io.ReadWriter) error {
		buf := make([]byte, 32)
		n, err := stream.Read(buf)
		fmt.Fprintf(w, "bounded diskread %d %q\n", n, buf[:n])
		n, err = stream.Read(buf)
		fmt.Fprintf(w, "bounded diskeof %d %t\n", n, err == io.EOF)
		return nil
	})
	fmt.Fprintf(w, "bounded diskreadresult %s\n", winClass(err))
	cancelled, cancelNow := context.WithCancel(context.Background())
	err = boundedFileIO(cancelled, disk, func(stream io.ReadWriter) error {
		cancelNow()
		var one [1]byte
		_, err := stream.Read(one[:])
		return err
	})
	fmt.Fprintf(w, "bounded cancelled %s\n", winClass(err))
	err = boundedFileIO(cancelled, disk, func(io.ReadWriter) error { return nil })
	fmt.Fprintf(w, "bounded done %s\n", winClass(err))
	disk.Close()
	fmt.Fprintf(w, "child flags %#x\n", childFlags())
	return nil
}

func childFlags() uint32 {
	cmd := &exec.Cmd{}
	configureChild(cmd)
	return cmd.SysProcAttr.CreationFlags
}

// winProcScript is the step list of the process flows. $ID expands to the
// identity flags of the current bundle. Bundles live under a canonical
// scratch directory; tests/Gvx.Tests/GvxshimWinHostGoldenTests.cs replays
// the steps against the C# shim and compares every line.
var winProcScript = []string{
	"bundle cli",
	"run $ID frob",
	"run $ID -address=relative start",
	"bundle missing nocreate",
	"run $ID start",
	"run $ID delete",
	"bundle live",
	"run $ID start",
	"state",
	"ls",
	"run $ID start",
	"rpc Connect gvx-golden live",
	"rpc Connect gvx-golden other",
	"rpc Connect gvx-golden live probe",
	"run $ID delete",
	"wait",
	"state",
	"ls",
	"bundle shut",
	"run $ID start",
	"rpc Shutdown gvx-golden shut",
	"wait",
	"state",
	"ls",
	"run $ID delete",
	"ls",
	"bundle token",
	"run $ID start",
	"stop bad",
	"stop good",
	"wait",
	"run $ID delete",
	"ls",
}

type winProc struct {
	binary string
	base   string
	bundle string
	id     string
	owner  string
	w      *bufio.Writer
	record map[string]any
	pid    string
	gen    string
}

const winProcAddress = `\\.\pipe\gvxg-containerd`

var winKeyRe = regexp.MustCompile(`gvx-shim-[0-9a-f]{64}-`)
var winIdentityRe = regexp.MustCompile(`\{"volume":[0-9]+,"object":\[[0-9,]+\]\}`)

func winProcEmit(w *bufio.Writer) error {
	binary, err := os.Executable()
	if err != nil {
		return err
	}
	owner, err := currentOwner()
	if err != nil {
		return err
	}
	tmp, err := os.MkdirTemp("", "gvxg-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	base, err := canonicalBundle(tmp)
	if err != nil {
		return err
	}
	fmt.Fprintf(w, "proc canonical abs=%t clean=%t\n", filepath.IsAbs(base), filepath.Clean(base) == base)
	p := &winProc{binary: binary, base: base, owner: owner, w: w}
	defer p.cleanup()
	for _, step := range winProcScript {
		fmt.Fprintf(w, "> %s\n", step)
		if err := p.step(step); err != nil {
			return fmt.Errorf("step %q: %w", step, err)
		}
	}
	return nil
}

// normalize replaces run-dependent text: the scratch directory (raw and
// JSON-escaped), the owner SID, the endpoint key, and the generation.
func (p *winProc) normalize(s string) string {
	jsonBase, _ := json.Marshal(p.base)
	s = strings.ReplaceAll(s, string(jsonBase[1:len(jsonBase)-1]), "$BASE")
	s = strings.ReplaceAll(s, p.base, "$BASE")
	s = strings.ReplaceAll(s, p.owner, "$OWNER")
	s = winKeyRe.ReplaceAllString(s, "gvx-shim-$$KEY-")
	if p.gen != "" {
		s = strings.ReplaceAll(s, p.gen, "$GEN")
	}
	return s
}

func (p *winProc) identityArgs() []string {
	return []string{"-namespace", "gvx-golden", "-id", p.id, "-address", winProcAddress, "-bundle", p.bundle, "-timeout", "10s"}
}

func (p *winProc) step(step string) error {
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
	}
	return fmt.Errorf("unknown step")
}

func (p *winProc) run(f []string) error {
	var args []string
	for _, a := range f {
		if a == "$ID" {
			args = append(args, p.identityArgs()...)
			continue
		}
		args = append(args, a)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, p.binary, args...)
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
	fmt.Fprintf(p.w, "exit=%d\n", code)
	action := args[len(args)-1]
	if code == 0 && action == "delete" {
		var response taskv2.DeleteResponse
		if err := proto.Unmarshal(stdout.Bytes(), &response); err != nil {
			return err
		}
		fmt.Fprintf(p.w, "delete pid=%d exit_status=%d exited_at=%v\n", response.Pid, response.ExitStatus, response.ExitedAt != nil)
	} else {
		fmt.Fprintf(p.w, "stdout=%q\n", p.normalize(stdout.String()))
	}
	fmt.Fprintf(p.w, "stderr=%q\n", p.normalize(stderr.String()))
	if code == 0 && action == "start" {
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
	}
	return nil
}

func (p *winProc) state() error {
	data, err := os.ReadFile(filepath.Join(p.bundle, ".gvx-shim", "state.json"))
	if errors.Is(err, os.ErrNotExist) {
		fmt.Fprintf(p.w, "absent\n")
		return nil
	}
	if err != nil {
		return err
	}
	ids := map[string]int{}
	s := winIdentityRe.ReplaceAllStringFunc(string(data), func(m string) string {
		if _, ok := ids[m]; !ok {
			ids[m] = len(ids) + 1
		}
		return fmt.Sprintf("#%d", ids[m])
	})
	s = strings.ReplaceAll(s, `"shim_pid":`+p.pid+",", `"shim_pid":$PID,`)
	fmt.Fprintf(p.w, "%s\n", p.normalize(s))
	return nil
}

func winListing(dir string) string {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return "absent"
	}
	if err != nil {
		return "error"
	}
	var parts []string
	for _, e := range entries {
		kind := "file"
		if e.IsDir() {
			kind = "dir"
		}
		parts = append(parts, e.Name()+":"+kind)
	}
	sort.Strings(parts)
	return strings.Join(parts, " ")
}

func (p *winProc) ls() {
	fmt.Fprintf(p.w, "bundle %s\n", winListing(p.bundle))
	fmt.Fprintf(p.w, "state %s\n", winListing(filepath.Join(p.bundle, ".gvx-shim")))
	if p.record == nil {
		fmt.Fprintf(p.w, "endpoints unknown\n")
		return
	}
	paths := &instancePaths{TaskAddress: p.address("task"), StopAddress: p.address("stop")}
	fmt.Fprintf(p.w, "endpoints absent=%s\n", winClass(absentEndpoints(paths)))
}

func (p *winProc) address(kind string) string {
	return p.record[kind].(map[string]any)["address"].(string)
}

func (p *winProc) rpc(f []string) error {
	method, ns, id := f[0], f[1], f[2]
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	conn, err := dialLocal(ctx, p.address("task"))
	if err != nil {
		fmt.Fprintf(p.w, "dial error\n")
		return nil
	}
	client := ttrpc.NewClient(conn)
	defer client.Close()
	md := ttrpc.MD{"containerd-namespace-ttrpc": []string{ns}}
	if len(f) > 3 {
		md["gvx-startup-probe"] = []string{p.gen}
	}
	ctx = ttrpc.WithMetadata(ctx, md)
	var req, resp proto.Message
	switch method {
	case "Connect":
		req, resp = &task.ConnectRequest{ID: id}, &task.ConnectResponse{}
	case "Shutdown":
		req, resp = &task.ShutdownRequest{ID: id}, &emptypb.Empty{}
	}
	if err := client.Call(ctx, "containerd.task.v3.Task", method, req, resp); err != nil {
		st, _ := status.FromError(err)
		fmt.Fprintf(p.w, "code=%s desc=%q\n", st.Code(), p.normalize(st.Message()))
		return nil
	}
	if c, ok := resp.(*task.ConnectResponse); ok {
		pid := fmt.Sprint(c.ShimPid)
		if pid == p.pid {
			pid = "$PID"
		}
		fmt.Fprintf(p.w, "ok shim_pid=%s task_pid=%d version=%s\n", pid, c.TaskPid, c.Version)
		return nil
	}
	fmt.Fprintf(p.w, "ok\n")
	return nil
}

func (p *winProc) stop(good bool) error {
	token := make([]byte, 32)
	if good {
		var err error
		if token, err = hex.DecodeString(p.gen); err != nil {
			return err
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	conn, err := dialLocal(ctx, p.address("stop"))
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
	n, err := conn.Read(ack[:])
	if n == 0 {
		fmt.Fprintf(p.w, "ack none eof=%t\n", err == io.EOF)
		return nil
	}
	fmt.Fprintf(p.w, "ack=%d\n", ack[0])
	return nil
}

// wait takes the lifetime lease, which the serving child holds until it exits.
func (p *winProc) wait() error {
	f, err := os.OpenFile(filepath.Join(p.bundle, ".gvx-shim", "lease"), os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	deadline := time.Now().Add(time.Minute)
	for {
		var ov windows.Overlapped
		err := windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &ov)
		if err == nil {
			break
		}
		if !errors.Is(err, windows.ERROR_LOCK_VIOLATION) && !errors.Is(err, windows.ERROR_IO_PENDING) {
			return err
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("shim kept its lease")
		}
		time.Sleep(10 * time.Millisecond)
	}
	var ov windows.Overlapped
	if err := windows.UnlockFileEx(windows.Handle(f.Fd()), 0, 1, 0, &ov); err != nil {
		return err
	}
	fmt.Fprintf(p.w, "exited\n")
	return nil
}

// cleanup deletes instances a failed script left behind.
func (p *winProc) cleanup() {
	entries, _ := os.ReadDir(p.base)
	for _, e := range entries {
		bundle := filepath.Join(p.base, e.Name())
		if _, err := os.Stat(filepath.Join(bundle, ".gvx-shim", "state.json")); err != nil {
			continue
		}
		cmd := exec.Command(p.binary, "-namespace", "gvx-golden", "-id", e.Name(), "-address", winProcAddress, "-bundle", bundle, "-timeout", "10s", "delete")
		cmd.WaitDelay = 30 * time.Second
		_ = cmd.Run()
	}
}
