//go:build linux

// Command sandboxprobe is a static guest program for the whole-system
// sandbox harness (oracle/golden_sandboxe2e.go). It covers what the
// acceptprog probes leave out: files read and written through the gofer and
// tmpfs, pipes, Unix sockets with descriptor passing, loopback TCP and UDP,
// /proc reads, signals, threads, fork and exec, and the exit status.
//
// Every line it prints is deterministic inside a sandbox: it prints no time,
// address, or host identifier. Errors print as errno numbers.
//
// Usage:
//
//	sandboxprobe [all]          run every check, then print DONE
//	sandboxprobe CHECK...       run the named checks
//	sandboxprobe exit N MSG     print MSG to stderr and exit with status N
//	sandboxprobe child MODE     internal: the child of the exec checks
//	sandboxprobe lo-up          on the host: bring up the loopback interface of
//	                            the current network namespace, for the harness
//	sandboxprobe proxy-netns    on the host: a network namespace and echo
//	                            servers for the netgofer cases (proxy.go)
//	sandboxprobe proxy-client   in the sandbox: the netgofer client checks
//	sandboxprobe stat PATH...   print the owner and mode of each path
//	sandboxprobe fs OP...       file operations for volume cases (fsops.go)
//	sandboxprobe cgroup-cpu     a CPU burner under cgroup v2 cpu.max (cgroup.go)
//	sandboxprobe cgroup-memory  a memory hog under cgroup v2 memory.max
//	sandboxprobe sysbench [NAME...]  time system calls (sysbench.go)
//	sandboxprobe kernfeat       keyrings, seccomp, pidfd fdinfo, kcov (kernfeat.go)
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

type check struct {
	name string
	fn   func() error
}

var checks = []check{
	{"identity", checkIdentity},
	{"procfs", checkProcfs},
	{"rootfs-read", checkRootfsRead},
	{"rootfs-write", checkRootfsWrite},
	{"tmpfs", checkTmpfs},
	{"pipe", checkPipe},
	{"unix", checkUnix},
	{"tcp", checkTCP},
	{"udp", checkUDP},
	{"netif", checkNetif},
	{"signal", checkSignal},
	{"threads", checkThreads},
	{"exec", checkExec},
	{"mmap", checkMmap},
	{"time", checkTime},
}

func main() {
	args := os.Args[1:]
	if len(args) >= 1 && args[0] == "child" {
		child(args[1:])
		return
	}
	if len(args) == 1 && args[0] == "lo-up" {
		if err := loUp(); err != nil {
			fmt.Fprintln(os.Stderr, "lo-up:", err)
			os.Exit(1)
		}
		return
	}
	if len(args) == 1 && args[0] == "proxy-netns" {
		if err := proxyNetns(); err != nil {
			fmt.Fprintln(os.Stderr, "proxy-netns:", err)
			os.Exit(1)
		}
		return
	}
	if len(args) == 1 && args[0] == "ckp-wait" {
		ckpWait()
		return
	}
	if len(args) >= 1 && args[0] == "fsckp" {
		fsckpProbe(args[1:])
		return
	}
	if len(args) == 1 && args[0] == "fsckp-check" {
		fsckpCheck()
		return
	}
	if len(args) == 1 && args[0] == "ckp-child" {
		ckpChild()
		return
	}
	if len(args) >= 1 && args[0] == "ckp" {
		ckpProbe(args[1:])
		return
	}
	if len(args) == 1 && args[0] == "autosave" {
		autosaveProbe()
		return
	}
	if len(args) >= 1 && args[0] == "sysbench" {
		sysbench(args[1:])
		return
	}
	if len(args) >= 1 && args[0] == "fs" {
		fsOps(args[1:])
		return
	}
	if len(args) == 1 && args[0] == "kernfeat" {
		kernfeat()
		return
	}
	if len(args) >= 1 && args[0] == "wglink" {
		wglink(args[1:])
		return
	}
	if len(args) >= 1 && args[0] == "stat" {
		statPaths(args[1:])
		return
	}
	if len(args) == 1 && (args[0] == "cgroup-cpu" || args[0] == "cgroup-memory") {
		check := checkCgroupCPU
		if args[0] == "cgroup-memory" {
			check = checkCgroupMemory
		}
		if err := check(); err != nil {
			fmt.Printf("FAIL %s: %v\n", args[0], describe(err))
			os.Exit(1)
		}
		fmt.Println("DONE")
		return
	}
	if len(args) == 1 && args[0] == "proxy-client" {
		proxyClient()
		return
	}
	if len(args) >= 2 && args[0] == "exit" {
		n, _ := strconv.Atoi(args[1])
		fmt.Println("exiting", n)
		fmt.Fprintln(os.Stderr, strings.Join(args[2:], " "))
		os.Exit(n)
	}
	want := map[string]bool{}
	for _, a := range args {
		if a != "all" {
			want[a] = true
		}
	}
	failed := false
	for _, c := range checks {
		if len(want) != 0 && !want[c.name] {
			continue
		}
		fmt.Printf("RUN %s\n", c.name)
		if err := c.fn(); err != nil {
			fmt.Printf("FAIL %s: %v\n", c.name, describe(err))
			failed = true
			continue
		}
		fmt.Printf("PASS %s\n", c.name)
	}
	fmt.Println("DONE")
	if failed {
		os.Exit(1)
	}
}

// describe prints an error with errno numbers instead of host error text.
func describe(err error) string {
	var en syscall.Errno
	if errors.As(err, &en) {
		var pe *os.PathError
		if errors.As(err, &pe) {
			return fmt.Sprintf("%s %s: errno %d", pe.Op, pe.Path, int(en))
		}
		var se *os.SyscallError
		if errors.As(err, &se) {
			return fmt.Sprintf("%s: errno %d", se.Syscall, int(en))
		}
		return fmt.Sprintf("errno %d", int(en))
	}
	return err.Error()
}

func info(name, format string, args ...any) {
	fmt.Printf("  %s: %s\n", name, fmt.Sprintf(format, args...))
}

func checkIdentity() error {
	info("args", "%q", os.Args[1:])
	info("pid", "%d ppid %d", os.Getpid(), os.Getppid())
	info("ids", "uid %d euid %d gid %d egid %d", os.Getuid(), os.Geteuid(), os.Getgid(), os.Getegid())
	groups, err := os.Getgroups()
	if err != nil {
		return err
	}
	info("groups", "%v", groups)
	host, err := os.Hostname()
	if err != nil {
		return err
	}
	info("hostname", "%s", host)
	wd, err := os.Getwd()
	if err != nil {
		return err
	}
	info("cwd", "%s", wd)
	env := os.Environ()
	sort.Strings(env)
	info("env", "%q", env)
	var u syscall.Utsname
	if err := syscall.Uname(&u); err != nil {
		return err
	}
	info("uname", "%s %s %s", cstr(u.Sysname[:]), cstr(u.Release[:]), cstr(u.Machine[:]))
	var rl syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &rl); err != nil {
		return err
	}
	info("nofile", "%d %d", rl.Cur, rl.Max)
	info("umask", "%#o", syscall.Umask(0o22))
	return nil
}

func cstr(b []int8) string {
	var s []byte
	for _, c := range b {
		if c == 0 {
			break
		}
		s = append(s, byte(c))
	}
	return string(s)
}

func checkProcfs() error {
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return err
	}
	// The State of /proc/self is that of the thread group leader, which
	// may sleep while another thread runs this goroutine; the calling
	// thread's own State is always running.
	self, err := os.ReadFile("/proc/thread-self/status")
	if err != nil {
		return err
	}
	selfState := ""
	for _, line := range strings.Split(string(self), "\n") {
		if strings.HasPrefix(line, "State:") {
			selfState = line
		}
	}
	for _, line := range strings.Split(string(status), "\n") {
		k, _, _ := strings.Cut(line, ":")
		if k == "State" {
			line = selfState
		}
		switch k {
		case "Name", "State", "Tgid", "Pid", "PPid", "Uid", "Gid", "CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb", "NoNewPrivs", "Seccomp":
			info("status", "%s", strings.Join(strings.Fields(line), " "))
		}
	}
	cmdline, err := os.ReadFile("/proc/self/cmdline")
	if err != nil {
		return err
	}
	info("cmdline", "%q", cmdline)
	comm, err := os.ReadFile("/proc/1/comm")
	if err != nil {
		return err
	}
	info("comm", "%q", comm)
	exe, err := os.Readlink("/proc/self/exe")
	if err != nil {
		return err
	}
	info("exe", "%s", exe)
	mounts, err := os.ReadFile("/proc/self/mounts")
	if err != nil {
		return err
	}
	for _, line := range strings.Split(strings.TrimSpace(string(mounts)), "\n") {
		f := strings.Fields(line)
		if len(f) >= 3 {
			info("mount", "%s %s %s", f[0], f[1], f[2])
		}
	}
	for _, p := range []string{"/proc/sys/kernel/hostname", "/proc/sys/kernel/ostype", "/proc/sys/kernel/pid_max", "/proc/sys/net/ipv4/tcp_sack", "/proc/self/oom_score_adj"} {
		b, err := os.ReadFile(p)
		if err != nil {
			info("sysctl", "%s: %s", p, describe(err))
			continue
		}
		info("sysctl", "%s = %s", p, strings.TrimSpace(string(b)))
	}
	ents, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return err
	}
	var fds []string
	for _, e := range ents {
		fds = append(fds, e.Name())
	}
	info("fds", "%v", fds)
	return nil
}

// checkRootfsRead reads the files that the harness puts in the rootfs.
func checkRootfsRead() error {
	ents, err := os.ReadDir("/data")
	if err != nil {
		return err
	}
	for _, e := range ents {
		fi, err := e.Info()
		if err != nil {
			return err
		}
		var size int64
		if fi.Mode().IsRegular() {
			size = fi.Size()
		}
		info("entry", "%s %v %d", e.Name(), fi.Mode(), size)
	}
	b, err := os.ReadFile("/data/hello.txt")
	if err != nil {
		return err
	}
	info("hello", "%q", b)
	big, err := os.ReadFile("/data/big.bin")
	if err != nil {
		return err
	}
	sum := sha256.Sum256(big)
	info("big", "%d bytes sha256 %s", len(big), hex.EncodeToString(sum[:8]))
	// Read in odd-sized chunks with pread.
	f, err := os.Open("/data/big.bin")
	if err != nil {
		return err
	}
	defer f.Close()
	buf := make([]byte, 4099)
	h := sha256.New()
	var off int64
	for {
		n, err := f.ReadAt(buf, off)
		h.Write(buf[:n])
		off += int64(n)
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
	}
	info("pread", "%d bytes sha256 %s", off, hex.EncodeToString(h.Sum(nil)[:8]))
	target, err := os.Readlink("/data/link")
	if err != nil {
		return err
	}
	info("readlink", "%s", target)
	if _, err := os.Stat("/data/missing"); err != nil {
		info("missing", "%s", describe(err))
	}
	return nil
}

// fileOps writes, renames, truncates, and removes files in dir.
func fileOps(dir string) error {
	p := dir + "/probe.txt"
	data := bytes.Repeat([]byte("0123456789abcdef"), 4096)
	if err := os.WriteFile(p, data, 0o640); err != nil {
		return err
	}
	f, err := os.OpenFile(p, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	if _, err := f.WriteAt([]byte("HOLE"), 1<<20); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	st := fi.Sys().(*syscall.Stat_t)
	info("stat", "size %d mode %v nlink %d", fi.Size(), fi.Mode(), st.Nlink)
	if err := f.Truncate(100); err != nil {
		f.Close()
		return err
	}
	f.Close()
	b, err := os.ReadFile(p)
	if err != nil {
		return err
	}
	info("truncated", "%q", b[:20])
	if err := os.Link(p, p+".hard"); err != nil {
		info("link", "%s", describe(err))
	} else {
		fi, err := os.Stat(p)
		if err != nil {
			return err
		}
		info("link", "nlink %d", fi.Sys().(*syscall.Stat_t).Nlink)
		os.Remove(p + ".hard")
	}
	if err := os.Symlink("probe2.txt", dir+"/sym"); err != nil {
		return err
	}
	if err := os.Rename(p, dir+"/probe2.txt"); err != nil {
		return err
	}
	b, err = os.ReadFile(dir + "/sym")
	if err != nil {
		return err
	}
	info("via-symlink", "%d bytes", len(b))
	if err := os.Mkdir(dir+"/sub", 0o750); err != nil {
		return err
	}
	for i := 0; i < 5; i++ {
		if err := os.WriteFile(fmt.Sprintf("%s/sub/f%d", dir, i), []byte(strconv.Itoa(i)), 0o600); err != nil {
			return err
		}
	}
	ents, err := os.ReadDir(dir + "/sub")
	if err != nil {
		return err
	}
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	info("readdir", "%v", names)
	if err := os.Remove(dir + "/sub"); err != nil {
		info("rmdir-nonempty", "%s", describe(err))
	}
	if err := os.RemoveAll(dir + "/sub"); err != nil {
		return err
	}
	if err := os.Remove(dir + "/sym"); err != nil {
		return err
	}
	// An unlinked file stays readable through its descriptor.
	f, err = os.Open(dir + "/probe2.txt")
	if err != nil {
		return err
	}
	defer f.Close()
	if err := os.Remove(dir + "/probe2.txt"); err != nil {
		return err
	}
	b = make([]byte, 10)
	n, err := f.ReadAt(b, 0)
	if err != nil {
		return err
	}
	info("unlinked-read", "%q", b[:n])
	if _, err := os.Stat(dir + "/probe2.txt"); err != nil {
		info("after-unlink", "%s", describe(err))
	}
	if err := os.WriteFile(dir+"/excl", nil, 0o600); err != nil {
		return err
	}
	if _, err := os.OpenFile(dir+"/excl", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600); err != nil {
		info("o_excl", "%s", describe(err))
	}
	return os.Remove(dir + "/excl")
}

func checkRootfsWrite() error { return fileOps("/data") }

func checkTmpfs() error {
	if err := fileOps("/tmp"); err != nil {
		return err
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs("/tmp", &st); err != nil {
		return err
	}
	info("statfs", "type %#x", st.Type)
	return nil
}

func checkPipe() error {
	var p [2]int
	if err := syscall.Pipe2(p[:], syscall.O_CLOEXEC); err != nil {
		return err
	}
	r := os.NewFile(uintptr(p[0]), "r")
	w := os.NewFile(uintptr(p[1]), "w")
	data := bytes.Repeat([]byte("pipe"), 64<<10)
	go func() {
		w.Write(data)
		w.Close()
	}()
	got, err := io.ReadAll(r)
	r.Close()
	if err != nil {
		return err
	}
	info("transfer", "%d bytes equal %v", len(got), bytes.Equal(got, data))
	if err := syscall.Pipe2(p[:], syscall.O_NONBLOCK|syscall.O_CLOEXEC); err != nil {
		return err
	}
	defer syscall.Close(p[0])
	defer syscall.Close(p[1])
	_, err = syscall.Read(p[0], make([]byte, 1))
	info("empty-read", "%s", describe(err))
	size, _, e := syscall.Syscall(syscall.SYS_FCNTL, uintptr(p[1]), 1032 /* F_GETPIPE_SZ */, 0)
	if e != 0 {
		return e
	}
	info("capacity", "%d", size)
	n := 0
	for {
		k, err := syscall.Write(p[1], make([]byte, 4096))
		if err != nil {
			info("full-write", "%s after %d bytes", describe(err), n)
			break
		}
		n += k
	}
	return nil
}

func checkUnix() error {
	for _, typ := range []int{syscall.SOCK_STREAM, syscall.SOCK_SEQPACKET, syscall.SOCK_DGRAM} {
		fds, err := syscall.Socketpair(syscall.AF_UNIX, typ|syscall.SOCK_CLOEXEC, 0)
		if err != nil {
			return err
		}
		// Pass the read end of a pipe through the socket.
		var p [2]int
		if err := syscall.Pipe2(p[:], syscall.O_CLOEXEC); err != nil {
			return err
		}
		rights := syscall.UnixRights(p[0])
		if err := syscall.Sendmsg(fds[0], []byte("hello"), rights, nil, 0); err != nil {
			return err
		}
		syscall.Close(p[0])
		buf := make([]byte, 16)
		oob := make([]byte, 64)
		n, oobn, flags, _, err := syscall.Recvmsg(fds[1], buf, oob, 0)
		if err != nil {
			return err
		}
		msgs, err := syscall.ParseSocketControlMessage(oob[:oobn])
		if err != nil {
			return err
		}
		got, err := syscall.ParseUnixRights(&msgs[0])
		if err != nil {
			return err
		}
		syscall.Write(p[1], []byte("through-fd"))
		syscall.Close(p[1])
		rb := make([]byte, 32)
		k, err := syscall.Read(got[0], rb)
		if err != nil {
			return err
		}
		syscall.Close(got[0])
		info("socketpair", "type %d data %q flags %#x fds %d passed %q", typ, buf[:n], flags, len(got), rb[:k])
		syscall.Close(fds[0])
		syscall.Close(fds[1])
	}
	// A named listener and an abstract one.
	for _, addr := range []string{"/tmp/probe.sock", "@sandboxprobe"} {
		l, err := net.Listen("unix", addr)
		if err != nil {
			return err
		}
		done := make(chan string, 1)
		go func() {
			c, err := l.Accept()
			if err != nil {
				done <- describe(err)
				return
			}
			b, _ := io.ReadAll(c)
			c.Close()
			done <- string(b)
		}()
		c, err := net.Dial("unix", addr)
		if err != nil {
			return err
		}
		c.Write([]byte("over " + addr))
		c.Close()
		info("listener", "%q", <-done)
		l.Close()
	}
	return nil
}

func checkTCP() error {
	for _, network := range []string{"tcp4", "tcp6"} {
		addr := "127.0.0.1:0"
		if network == "tcp6" {
			addr = "[::1]:0"
		}
		l, err := net.Listen(network, addr)
		if err != nil {
			info(network, "listen: %s", describe(err))
			continue
		}
		go func() {
			c, err := l.Accept()
			if err != nil {
				return
			}
			io.Copy(c, c)
			c.Close()
		}()
		c, err := net.Dial(network, l.Addr().String())
		if err != nil {
			return err
		}
		data := bytes.Repeat([]byte("tcp-loopback"), 100000)
		go func() {
			c.Write(data)
			c.(*net.TCPConn).CloseWrite()
		}()
		got, err := io.ReadAll(c)
		if err != nil {
			return err
		}
		c.Close()
		l.Close()
		info(network, "echo %d bytes equal %v", len(got), bytes.Equal(got, data))
	}
	// A connection to a closed port is refused.
	_, err := net.Dial("tcp4", "127.0.0.1:1")
	info("refused", "%s", describe(err))
	return nil
}

func checkUDP() error {
	a, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer a.Close()
	b, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer b.Close()
	for i := 0; i < 3; i++ {
		if _, err := a.WriteTo([]byte(fmt.Sprintf("datagram %d", i)), b.LocalAddr()); err != nil {
			return err
		}
	}
	buf := make([]byte, 64)
	for i := 0; i < 3; i++ {
		n, from, err := b.ReadFrom(buf)
		if err != nil {
			return err
		}
		info("udp", "%q from-sender %v", buf[:n], from.String() == a.LocalAddr().String())
	}
	return nil
}

func checkNetif() error {
	ifs, err := net.Interfaces()
	if err != nil {
		return err
	}
	for _, ifc := range ifs {
		addrs, err := ifc.Addrs()
		if err != nil {
			return err
		}
		var as []string
		for _, a := range addrs {
			as = append(as, a.String())
		}
		sort.Strings(as)
		info("if", "%s mtu %d flags %v addrs %v", ifc.Name, ifc.MTU, ifc.Flags, as)
	}
	routes, err := os.ReadFile("/proc/net/route")
	if err == nil {
		info("routes", "%d lines", strings.Count(string(routes), "\n"))
	}
	return nil
}

func checkSignal() error {
	ch := make(chan os.Signal, 4)
	signal.Notify(ch, syscall.SIGUSR1, syscall.SIGUSR2)
	defer signal.Stop(ch)
	syscall.Kill(os.Getpid(), syscall.SIGUSR1)
	syscall.Kill(os.Getpid(), syscall.SIGUSR2)
	got := map[string]bool{}
	for i := 0; i < 2; i++ {
		select {
		case s := <-ch:
			got[s.String()] = true
		case <-time.After(10 * time.Second):
			return errors.New("signal not delivered")
		}
	}
	var names []string
	for n := range got {
		names = append(names, n)
	}
	sort.Strings(names)
	info("received", "%v", names)
	// A child killed by a signal and a child that exits with a status.
	for _, mode := range []string{"sigterm", "exit7", "segv"} {
		cmd := exec.Command("/proc/self/exe", "child", mode)
		out, err := cmd.Output()
		ws := cmd.ProcessState.Sys().(syscall.WaitStatus)
		info("child", "%s out %q exited %v status %d signaled %v signal %d err %v", mode, out, ws.Exited(), ws.ExitStatus(), ws.Signaled(), int(ws.Signal()), err != nil)
	}
	return nil
}

func checkThreads() error {
	const n = 8
	var wg sync.WaitGroup
	tids := make([]int, n)
	var mu sync.Mutex
	counter := 0
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			runtime.LockOSThread()
			tids[i] = syscall.Gettid()
			for j := 0; j < 1000; j++ {
				mu.Lock()
				counter++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	distinct := map[int]bool{}
	for _, t := range tids {
		distinct[t] = true
	}
	info("threads", "%d distinct tids, counter %d", len(distinct), counter)
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return err
	}
	ok := strings.Contains(string(b), "\nThreads:\t")
	info("status-threads", "%v", ok)
	return nil
}

func checkExec() error {
	cmd := exec.Command("/proc/self/exe", "child", "echo", "a b", "c")
	cmd.Env = []string{"PROBE=1"}
	cmd.Stdin = strings.NewReader("stdin data")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return err
	}
	info("child", "%q", out)
	// fork via syscall.ForkExec with a pipe for stdout.
	var p [2]int
	if err := syscall.Pipe2(p[:], syscall.O_CLOEXEC); err != nil {
		return err
	}
	pid, err := syscall.ForkExec("/proc/self/exe", []string{"sandboxprobe", "child", "ppid"}, &syscall.ProcAttr{Files: []uintptr{0, uintptr(p[1]), 2}})
	syscall.Close(p[1])
	if err != nil {
		return err
	}
	b, _ := io.ReadAll(os.NewFile(uintptr(p[0]), "pipe"))
	var ws syscall.WaitStatus
	if _, err := syscall.Wait4(pid, &ws, 0, nil); err != nil {
		return err
	}
	info("forkexec", "%q status %d", b, ws.ExitStatus())
	return nil
}

func checkMmap() error {
	b, err := syscall.Mmap(-1, 0, 1<<22, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_PRIVATE|syscall.MAP_ANON)
	if err != nil {
		return err
	}
	for i := 0; i < len(b); i += 4096 {
		b[i] = byte(i >> 12)
	}
	sum := 0
	for i := 0; i < len(b); i += 4096 {
		sum += int(b[i])
	}
	if err := syscall.Mprotect(b[:4096], syscall.PROT_READ); err != nil {
		return err
	}
	if err := syscall.Munmap(b); err != nil {
		return err
	}
	info("anon", "sum %d", sum)
	f, err := os.Open("/data/big.bin")
	if err != nil {
		return err
	}
	defer f.Close()
	m, err := syscall.Mmap(int(f.Fd()), 0, 65536, syscall.PROT_READ, syscall.MAP_SHARED)
	if err != nil {
		return err
	}
	h := sha256.Sum256(m)
	syscall.Munmap(m)
	info("file", "sha256 %s", hex.EncodeToString(h[:8]))
	return nil
}

func checkTime() error {
	var a, b unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &a); err != nil {
		return err
	}
	time.Sleep(20 * time.Millisecond)
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &b); err != nil {
		return err
	}
	d := time.Duration(b.Nano() - a.Nano())
	info("monotonic", "slept at least 20ms %v", d >= 20*time.Millisecond)
	now := time.Now()
	info("realtime", "after 2020 %v", now.Year() >= 2020)
	return nil
}

// loUp sets IFF_UP on the loopback interface.
func loUp() error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	ifr, err := unix.NewIfreq("lo")
	if err != nil {
		return err
	}
	if err := unix.IoctlIfreq(fd, unix.SIOCGIFFLAGS, ifr); err != nil {
		return err
	}
	ifr.SetUint16(ifr.Uint16() | unix.IFF_UP)
	return unix.IoctlIfreq(fd, unix.SIOCSIFFLAGS, ifr)
}

func child(args []string) {
	if len(args) == 0 {
		os.Exit(2)
	}
	switch args[0] {
	case "echo":
		in, _ := io.ReadAll(os.Stdin)
		fmt.Printf("args %q env %q stdin %q\n", args[1:], os.Environ(), in)
	case "ppid":
		fmt.Printf("ppid-is-parent %v", os.Getppid() > 0)
	case "sigterm":
		fmt.Print("before")
		syscall.Kill(os.Getpid(), syscall.SIGTERM)
		time.Sleep(10 * time.Second)
	case "exit7":
		fmt.Print("seven")
		os.Exit(7)
	case "sleep":
		n, _ := strconv.Atoi(args[1])
		time.Sleep(time.Duration(n) * time.Second)
	case "cpuburn":
		childCPUBurn()
	case "memhog":
		mib, _ := strconv.Atoi(args[1])
		childMemHog(mib)
	case "segv":
		signal.Reset()
		syscall.Kill(os.Getpid(), syscall.SIGSEGV)
		time.Sleep(10 * time.Second)
	}
}
