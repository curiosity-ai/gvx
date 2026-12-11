package main

// The checkpoint probe: `sandboxprobe ckp [tcp|ipc] [fs]` builds state that a
// checkpoint must keep (a heap pattern, a tmpfs file, an open descriptor
// with an offset, and with "tcp" a loopback TCP connection with data in
// flight), prints "before", and waits for a restore. It detects the restore
// from the gap it leaves between CLOCK_REALTIME and CLOCK_MONOTONIC: the
// monotonic clock stops while the sandbox is saved, and the realtime clock
// does not. It then checks the state, prints the verdicts, and exits.

import (
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

func ckpClockGap() int64 {
	var rt, mono unix.Timespec
	unix.ClockGettime(unix.CLOCK_REALTIME, &rt)
	unix.ClockGettime(unix.CLOCK_MONOTONIC, &mono)
	return rt.Nano() - mono.Nano()
}

func ckpProbe(args []string) {
	withTCP := len(args) > 0 && args[0] == "tcp"
	// With "fs" last, the probe also changes the root file system, which
	// a split filesystem checkpoint saves.
	withFS := len(args) > 0 && args[len(args)-1] == "fs"
	// "ipc" adds IPC state (ckpipc.go): descriptors passed over Unix
	// sockets, credentials, a named pipe, pending connections, and a child
	// asleep in nanosleep.
	withIPC := len(args) > 0 && args[0] == "ipc"
	// "bind:DIR" adds files of a host bind mount: a file open with an
	// offset, and an unlinked file held open, which the save stages.
	var bindDir string
	if len(args) > 0 && strings.HasPrefix(args[0], "bind:") {
		bindDir = strings.TrimPrefix(args[0], "bind:")
	}
	var bindF, goneF *os.File
	bindHead := make([]byte, 5)
	if bindDir != "" {
		bindF, goneF = ckpBindBefore(bindDir, bindHead)
	}
	if withFS {
		fsckpWrite()
	}
	heap := make([]byte, 1<<20)
	for i := range heap {
		heap[i] = byte(i*7 + 3)
	}
	if err := os.WriteFile("/tmp/ckp.txt", []byte("tmpfs-before-checkpoint"), 0o644); err != nil {
		fmt.Println("FAIL write:", err)
		os.Exit(1)
	}
	f, err := os.Open("/tmp/ckp.txt")
	if err != nil {
		fmt.Println("FAIL open:", err)
		os.Exit(1)
	}
	head := make([]byte, 6)
	if _, err := io.ReadFull(f, head); err != nil {
		fmt.Println("FAIL read:", err)
		os.Exit(1)
	}
	var conn, peer net.Conn
	if withTCP {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			fmt.Println("FAIL listen:", err)
			os.Exit(1)
		}
		accepted := make(chan net.Conn, 1)
		go func() {
			c, err := ln.Accept()
			if err != nil {
				accepted <- nil
				return
			}
			accepted <- c
		}()
		if conn, err = net.Dial("tcp", ln.Addr().String()); err != nil {
			fmt.Println("FAIL dial:", err)
			os.Exit(1)
		}
		if peer = <-accepted; peer == nil {
			fmt.Println("FAIL accept")
			os.Exit(1)
		}
		ln.Close()
		// Data in flight across the checkpoint.
		if _, err := conn.Write([]byte("sent-before-checkpoint")); err != nil {
			fmt.Println("FAIL send:", err)
			os.Exit(1)
		}
	}
	var ipc *ckpIPC
	if withIPC {
		ipc = ckpIPCBefore()
	}
	fmt.Println("before")
	os.Stdout.Sync()

	ckpWait()
	ok := true
	for i := range heap {
		if heap[i] != byte(i*7+3) {
			ok = false
			break
		}
	}
	fmt.Println("heap", ok)
	rest, err := io.ReadAll(f)
	fmt.Printf("fd %q %q %v\n", head, rest, err)
	b, err := os.ReadFile("/tmp/ckp.txt")
	fmt.Printf("tmpfs %q %v\n", b, err)
	if withFS {
		fsckpCheck()
	}
	if bindDir != "" {
		ckpBindAfter(bindDir, bindF, goneF, bindHead)
	}
	if withIPC {
		ckpIPCAfter(ipc)
	}
	if withTCP {
		buf := make([]byte, len("sent-before-checkpoint"))
		_, err := io.ReadFull(peer, buf)
		fmt.Printf("tcp in-flight %q %v\n", buf, err)
		if _, err := peer.Write([]byte("sent-after-restore")); err != nil {
			fmt.Println("tcp reply:", err)
		}
		buf = make([]byte, len("sent-after-restore"))
		_, err = io.ReadFull(conn, buf)
		fmt.Printf("tcp reply %q %v\n", buf, err)
		conn.Close()
		n, err := peer.Read(buf)
		fmt.Printf("tcp eof %d %v\n", n, err)
	}
}

// ckpBindBefore writes DIR/ckp.txt and opens it with an offset, and opens
// DIR/ckp-gone.txt and unlinks it.
func ckpBindBefore(dir string, head []byte) (*os.File, *os.File) {
	fail := func(what string, err error) {
		fmt.Println("FAIL bind", what+":", err)
		os.Exit(1)
	}
	p := filepath.Join(dir, "ckp.txt")
	if err := os.WriteFile(p, []byte("bind-before-checkpoint"), 0o644); err != nil {
		fail("write", err)
	}
	f, err := os.Open(p)
	if err != nil {
		fail("open", err)
	}
	if _, err := io.ReadFull(f, head); err != nil {
		fail("read", err)
	}
	g := filepath.Join(dir, "ckp-gone.txt")
	if err := os.WriteFile(g, []byte("unlinked-data"), 0o644); err != nil {
		fail("write gone", err)
	}
	gf, err := os.Open(g)
	if err != nil {
		fail("open gone", err)
	}
	if err := os.Remove(g); err != nil {
		fail("unlink", err)
	}
	return f, gf
}

// ckpBindAfter reads the rest of both files after the restore, and writes
// and reads the bound file again.
func ckpBindAfter(dir string, f, gf *os.File, head []byte) {
	rest, err := io.ReadAll(f)
	fmt.Printf("bind fd %q %q %v\n", head, rest, err)
	gone, err := io.ReadAll(gf)
	fmt.Printf("bind unlinked %q %v\n", gone, err)
	_, err = os.Stat(filepath.Join(dir, "ckp-gone.txt"))
	fmt.Printf("bind gone %v\n", os.IsNotExist(err))
	p := filepath.Join(dir, "ckp.txt")
	err = os.WriteFile(p, []byte("bind-after-restore"), 0o644)
	b, rerr := os.ReadFile(p)
	fmt.Printf("bind write %v %q %v\n", err, b, rerr)
}

// ckpWait waits until the sandbox has been restored, prints "restored", and
// returns. `sandboxprobe ckp-wait` runs it alone for the container harness,
// whose shell workloads wait for their restore with it.
func ckpWait() {
	gap := ckpClockGap()
	deadline := time.Now().Add(2 * time.Minute)
	for {
		time.Sleep(50 * time.Millisecond)
		if g := ckpClockGap(); g-gap > int64(time.Second) {
			break
		}
		if time.Now().After(deadline) {
			fmt.Println("FAIL no restore")
			os.Exit(1)
		}
	}
	fmt.Println("restored")
}
