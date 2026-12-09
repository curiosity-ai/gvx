//go:build ignore

// This file is not part of the oracle build. oracle/hostgolden/gvxshimwin.go
// copies it next to the sources of internal/gvxshim (renamed to package
// main, build constraints kept) and runs it on a Windows host, so it calls
// platform_windows.go, lifecycle_io_windows.go, and go-winio for real: the
// DACL checks on files created with fixed SDDL, file identities, opens
// relative to a pinned directory, LockFileEx locks, the protected pipe
// listener and dialer, the WaitNamedPipeW absence check, and bounded I/O.
// tests/Gvx.Tests/GvxshimWinHostGoldenTests.cs replays every line through
// Gvx's WinShimPlatform on the same host. The owner SID prints as <me>.

package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"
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
	out, err := os.Create(os.Args[1])
	if err != nil {
		panic(err)
	}
	w := bufio.NewWriter(out)
	if err := winEmit(w); err != nil {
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
