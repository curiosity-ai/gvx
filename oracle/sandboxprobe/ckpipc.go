package main

// The IPC part of the checkpoint probe: `sandboxprobe ckp ipc` builds IPC
// state that a checkpoint must keep, and `sandboxprobe ckp-child` is its
// child. Before the checkpoint:
//
//   - the child receives a tmpfs file over SCM_RIGHTS, reads part of it,
//     and sleeps in one nanosleep(2) call across the checkpoint and restore;
//   - a second SCM_RIGHTS message, carrying the read end of a pipe with
//     data, waits in the child's socket;
//   - an SCM_CREDENTIALS message waits in a datagram socket with
//     SO_PASSCRED;
//   - a named pipe in /tmp holds data, with a reader and a writer open;
//   - an abstract and a path-bound listener each hold a pending connection
//     with data.
//
// After the restore the parent checks its state, then prints what the
// child reports once its sleep ends.

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"time"

	"golang.org/x/sys/unix"
)

// ckpChildSleep is the child's sleep. It must outlast the time from the
// probe's start to the checkpoint.
const ckpChildSleep = 8 * time.Second

// ckpIPC holds the parent's state across the checkpoint.
type ckpIPC struct {
	child      *exec.Cmd
	childOut   *bufio.Reader
	sock       int
	credRecv   int
	fifoR      int
	fifoW      int
	absLn      int
	pathLn     int
	absClient  int
	pathClient int
}

func ckpFail(what string, err error) {
	fmt.Println("FAIL ipc", what+":", err)
	os.Exit(1)
}

func ckpIPCBefore() *ckpIPC {
	s := &ckpIPC{}
	sp, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		ckpFail("socketpair", err)
	}
	s.sock = sp[0]
	if err := os.WriteFile("/tmp/ckp-held.txt", []byte("held-file-data"), 0o644); err != nil {
		ckpFail("write held", err)
	}
	held, err := unix.Open("/tmp/ckp-held.txt", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		ckpFail("open held", err)
	}
	if err := unix.Sendmsg(s.sock, []byte("R1"), unix.UnixRights(held), nil, 0); err != nil {
		ckpFail("send held", err)
	}
	unix.Close(held)

	childSock := os.NewFile(uintptr(sp[1]), "ckp-child-sock")
	s.child = exec.Command("/sandboxprobe", "ckp-child")
	s.child.ExtraFiles = []*os.File{childSock}
	s.child.Stderr = os.Stderr
	out, err := s.child.StdoutPipe()
	if err != nil {
		ckpFail("stdout pipe", err)
	}
	if err := s.child.Start(); err != nil {
		ckpFail("start child", err)
	}
	childSock.Close()
	s.childOut = bufio.NewReader(out)
	// The child prints "sleeping" just before its nanosleep call.
	line, err := s.childOut.ReadString('\n')
	if err != nil || line != "sleeping\n" {
		ckpFail("child start "+line, err)
	}

	// The read end of a pipe with data, in flight to the sleeping child.
	var p [2]int
	if err := unix.Pipe2(p[:], unix.O_CLOEXEC); err != nil {
		ckpFail("pipe", err)
	}
	if _, err := unix.Write(p[1], []byte("pipe-data")); err != nil {
		ckpFail("pipe write", err)
	}
	unix.Close(p[1])
	if err := unix.Sendmsg(s.sock, []byte("R2"), unix.UnixRights(p[0]), nil, 0); err != nil {
		ckpFail("send pipe", err)
	}
	unix.Close(p[0])

	// SCM_CREDENTIALS in flight.
	dp, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		ckpFail("dgram socketpair", err)
	}
	s.credRecv = dp[1]
	if err := unix.SetsockoptInt(s.credRecv, unix.SOL_SOCKET, unix.SO_PASSCRED, 1); err != nil {
		ckpFail("passcred", err)
	}
	cred := unix.UnixCredentials(&unix.Ucred{Pid: int32(os.Getpid()), Uid: 0, Gid: 0})
	if err := unix.Sendmsg(dp[0], []byte("C"), cred, nil, 0); err != nil {
		ckpFail("send creds", err)
	}
	unix.Close(dp[0])

	// A named pipe with data and both ends open.
	if err := unix.Mkfifo("/tmp/ckp.fifo", 0o600); err != nil {
		ckpFail("mkfifo", err)
	}
	if s.fifoR, err = unix.Open("/tmp/ckp.fifo", unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0); err != nil {
		ckpFail("open fifo reader", err)
	}
	if s.fifoW, err = unix.Open("/tmp/ckp.fifo", unix.O_WRONLY|unix.O_CLOEXEC, 0); err != nil {
		ckpFail("open fifo writer", err)
	}
	if _, err := unix.Write(s.fifoW, []byte("fifo-data")); err != nil {
		ckpFail("fifo write", err)
	}

	// Listeners with pending connections.
	s.absLn, s.absClient = ckpListen(&unix.SockaddrUnix{Name: "@ckp-abs"}, "abstract-pending")
	s.pathLn, s.pathClient = ckpListen(&unix.SockaddrUnix{Name: "/tmp/ckp.sock"}, "path-pending")
	return s
}

// ckpListen binds a stream listener to addr and connects a client that
// writes data, without accepting the connection.
func ckpListen(addr *unix.SockaddrUnix, data string) (int, int) {
	ln, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		ckpFail("socket", err)
	}
	if err := unix.Bind(ln, addr); err != nil {
		ckpFail("bind "+addr.Name, err)
	}
	if err := unix.Listen(ln, 4); err != nil {
		ckpFail("listen", err)
	}
	c, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		ckpFail("socket", err)
	}
	if err := unix.Connect(c, addr); err != nil {
		ckpFail("connect "+addr.Name, err)
	}
	if _, err := unix.Write(c, []byte(data)); err != nil {
		ckpFail("client write", err)
	}
	return ln, c
}

func ckpIPCAfter(s *ckpIPC) {
	// The credentials message.
	buf := make([]byte, 16)
	oob := make([]byte, 64)
	n, oobn, _, _, err := unix.Recvmsg(s.credRecv, buf, oob, unix.MSG_DONTWAIT)
	if err != nil {
		fmt.Println("ipc creds:", err)
	} else {
		msgs, _ := unix.ParseSocketControlMessage(oob[:oobn])
		var desc string
		for _, m := range msgs {
			if c, err := unix.ParseUnixCredentials(&m); err == nil {
				desc = fmt.Sprintf("self=%v uid=%d gid=%d", c.Pid == int32(os.Getpid()), c.Uid, c.Gid)
			}
		}
		fmt.Printf("ipc creds %q %s\n", buf[:n], desc)
	}

	// The named pipe: its data, then EOF once the writer closes.
	n, err = unix.Read(s.fifoR, buf)
	fmt.Printf("ipc fifo %q %v\n", buf[:max(n, 0)], err)
	_, err = unix.Write(s.fifoW, []byte("again"))
	fmt.Printf("ipc fifo write %v\n", err)
	unix.Close(s.fifoW)
	n, err = unix.Read(s.fifoR, buf)
	fmt.Printf("ipc fifo after %q %v\n", buf[:max(n, 0)], err)
	n, err = unix.Read(s.fifoR, buf)
	fmt.Printf("ipc fifo eof %d %v\n", n, err)
	_, err = os.Stat("/tmp/ckp.fifo")
	fmt.Printf("ipc fifo stat %v\n", err)

	// The pending connections.
	for _, l := range []struct {
		name   string
		ln, cl int
	}{{"abstract", s.absLn, s.absClient}, {"path", s.pathLn, s.pathClient}} {
		a, _, err := unix.Accept(l.ln)
		if err != nil {
			fmt.Printf("ipc accept %s: %v\n", l.name, err)
			continue
		}
		n, err := unix.Read(a, buf)
		fmt.Printf("ipc accept %s %q %v\n", l.name, buf[:max(n, 0)], err)
		_, err = unix.Write(a, []byte("reply"))
		n, rerr := unix.Read(l.cl, buf)
		fmt.Printf("ipc reply %s %v %q %v\n", l.name, err, buf[:max(n, 0)], rerr)
		unix.Close(a)
	}

	// The child: its sleep, the file it held, and the message in flight.
	out, err := io.ReadAll(s.childOut)
	if err != nil {
		fmt.Println("ipc child output:", err)
	}
	os.Stdout.Write(out)
	fmt.Printf("ipc child exit %v\n", s.child.Wait())
}

// ckpChild is `sandboxprobe ckp-child`: fd 3 is its end of the parent's
// socket pair.
func ckpChild() {
	buf := make([]byte, 64)
	oob := make([]byte, 64)
	recvFD := func() ([]byte, int) {
		n, oobn, _, _, err := unix.Recvmsg(3, buf, oob, 0)
		if err != nil {
			fmt.Println("child recvmsg:", err)
			os.Exit(1)
		}
		msgs, err := unix.ParseSocketControlMessage(oob[:oobn])
		if err != nil || len(msgs) != 1 {
			fmt.Println("child cmsg:", err, len(msgs))
			os.Exit(1)
		}
		fds, err := unix.ParseUnixRights(&msgs[0])
		if err != nil || len(fds) != 1 {
			fmt.Println("child rights:", err, len(fds))
			os.Exit(1)
		}
		return append([]byte(nil), buf[:n]...), fds[0]
	}
	tag, held := recvFD()
	head := make([]byte, 5)
	n, err := unix.Read(held, head)
	report := fmt.Sprintf("child held %q %q %v\n", tag, head[:max(n, 0)], err)

	fmt.Println("sleeping")
	var start, end unix.Timespec
	unix.ClockGettime(unix.CLOCK_MONOTONIC, &start)
	req := unix.NsecToTimespec(int64(ckpChildSleep))
	var rem unix.Timespec
	err = unix.Nanosleep(&req, &rem)
	unix.ClockGettime(unix.CLOCK_MONOTONIC, &end)
	slept := time.Duration(end.Nano() - start.Nano())
	var out bytes.Buffer
	out.WriteString(report)
	fmt.Fprintf(&out, "child nanosleep %v full %v\n", err, slept >= ckpChildSleep)
	rest, err := io.ReadAll(os.NewFile(uintptr(held), "held"))
	fmt.Fprintf(&out, "child held rest %q %v\n", rest, err)
	tag, p := recvFD()
	data, err := io.ReadAll(os.NewFile(uintptr(p), "pipe"))
	fmt.Fprintf(&out, "child pipe %q %q %v\n", tag, data, err)
	os.Stdout.Write(out.Bytes())
}
