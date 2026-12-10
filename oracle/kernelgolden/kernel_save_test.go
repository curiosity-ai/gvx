package kernelgolden

// TestGoldenKernelSave writes the golden data of Kernel.SaveTo and LoadFrom
// to $GVX_GOLDEN_KERNELSAVE.
//
// Each scenario builds the fixture kernel of tasks.txt in a synctest bubble,
// with a fixed feature set and a random source that returns zeros (so the
// mmap layout, AT_RANDOM, and the boot ID do not depend on the run), runs
// a script, pauses the kernel, and saves it with the wire (object) engine,
// whose streams load by type name in any binary. <name>.state holds the
// SaveTo output: the feature set, the kernel, and the memory files.
// tests/Gvx.Tests/KernelSaveGoldenTests.cs decodes the streams of the Go
// and C# saves to a canonical form and compares them.
//
// Each scenario then restores <name>.state into a fresh kernel with
// LoadFrom. <name>.reload.state is the SaveTo output of the restored
// kernel before it starts; <name>.restore.txt is the task dump of the
// restored kernel after it starts and runs the scenario's restore script.

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
	"unsafe"

	"gvx.oracle/statecanon"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/memutil"
	"z.gfire.dev/gvx/pkg/rand"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/devpts"
	"z.gfire.dev/gvx/pkg/sentry/inet"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/pgalloc"
	"z.gfire.dev/gvx/pkg/sentry/socket/netstack"
	"z.gfire.dev/gvx/pkg/sentry/usage"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/link/loopback"
	"z.gfire.dev/gvx/pkg/tcpip/network/arp"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv6"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
	"z.gfire.dev/gvx/pkg/tcpip/transport/icmp"
	"z.gfire.dev/gvx/pkg/tcpip/transport/raw"
	"z.gfire.dev/gvx/pkg/tcpip/transport/tcp"
	"z.gfire.dev/gvx/pkg/tcpip/transport/udp"
)

// kernelZeroReader is a random source of zeros.
type kernelZeroReader struct{}

func (kernelZeroReader) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

// kernelOnesReader is a random source of 0x01 bytes.
type kernelOnesReader struct{}

func (kernelOnesReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 1
	}
	return len(p), nil
}

// kernelLoSecureRNG is the SecureRNG of the stacks kernelLoNetNS builds;
// nil is the global random source.
var kernelLoSecureRNG io.Reader

// kernelLoNetProtos, when set, replaces the network protocols of the stacks
// kernelLoNetNS builds; kernelSaveNetProtos sets it per scenario.
var kernelLoNetProtos []stack.NetworkProtocolFactory

// kernelSaveNetProtos names the scenarios whose stacks have other network
// protocol options.
var kernelSaveNetProtos = map[string][]stack.NetworkProtocolFactory{}

// kernelSaveOnesRNG names the scenarios whose saved stacks draw from a
// secure random source of 0x01 bytes, as neterrq's does: the IPv4 packets
// the stack makes need nonzero header IDs.
var kernelSaveOnesRNG = map[string]bool{}

type kernelNopWriteCloser struct{ io.Writer }

func (kernelNopWriteCloser) Close() error { return nil }

// kernelSaveCase is a script that runs before a save.
type kernelSaveCase struct {
	name   string
	script []string
	// restore runs on the restored kernel.
	restore []string
}

// kernelSaveScenarios lists the scripts that run before each save.
var kernelSaveScenarios = []kernelSaveCase{
	{"init", nil, []string{
		"fork 1",
		"sigaction 1 17 h 0x0 0x0",
		"exit 2 5",
		"sigreturn 1",
		"wait 1 -1 0x0",
		"clone 1 0x50f00 1",
		"exit 3 0",
	}},
	// Processes, a thread, sessions, process groups, and signal state.
	{"procs", []string{
		"fork 1",
		"fork 2",
		"clone 1 0x50f00 1",
		"setsid 2",
		"setpgid 1 3 0",
		"sigaction 1 10 h 0x0 0x200",
		"sigmask 1 0x200",
	}, []string{
		"kill 2 1 10",
		"sigmask 1 0x0",
		"fork 3",
		"exit 5 3",
		"wait 3 5 0x0",
		"exitgroup 2 9",
		"wait 1 2 0x0",
	}},
	// Queued signals, a group stop, and armed interval and POSIX timers.
	{"signals", []string{
		"sigaction 1 10 h 0x0 0x0",
		"sigaction 1 12 h 0x0 0x0",
		"sigaction 1 14 h 0x0 0x0",
		"sigaction 1 34 h 0x0 0x0",
		"sigmask 1 0x200000a00",
		"kill 1 1 10",
		"tkill 1 1 34",
		"tkill 1 1 34",
		"setitimer 1 0 50000 0",
		"tcreate 1 1 0 12 0 7",
		"tset 1 0 0 30000000 0",
		"fork 1",
		"kill 1 2 19",
	}, []string{
		"sigmask 1 0x0",
		"sigreturn 1",
		"sigreturn 1",
		"sigreturn 1",
		"sleep 40000000",
		"sigreturn 1",
		"sleep 20000000",
		"sigreturn 1",
		"kill 1 2 18",
		"exit 2 4",
		"wait 1 2 0x0",
	}},
	// Seccomp filters, one with fixed actions, shared by a thread.
	{"seccomp", []string{
		"sigaction 1 31 h 0x0 0x0",
		"fork 1",
		"seccomp 2 0 1",
		"seccomp 2 0 11",
		"clone 2 0x50f00 1",
	}, []string{
		"nosys 2",
		"sigreturn 2",
		"setsid 2",
		"kill 3 1 31",
		"fork 2",
		"nosys 4",
		"exitgroup 4 0",
		"wait 2 4 0x0",
	}},
	// Pipes shared by a forked child, a duplicate, and close-on-exec.
	{"pipes", []string{
		"pipe 1",
		"dup 1 1 10",
		"cloexec 1 10 1",
		"fork 1",
		"close 2 0",
		"pipe 2",
	}, []string{
		"close 1 1",
		"dup 2 1 5",
		"pipe 1",
		"close 1 10",
		"exit 2 0",
		"wait 1 2 0x0",
	}},
	// pidfds of a process and of a thread, sharing the task's pid struct.
	// Unix socket pairs of each type with queued data, a partly read
	// stream message, options, a shutdown, and an unbound datagram socket,
	// shared by a forked child.
	{"sockets", []string{
		"sock pair 1 1 0",
		"sock send 0 0 616263",
		"sock send 0 0 646566",
		"sock recv 1 0 2",
		"sock send 1 0 7879",
		"sock pair 1 5 0",
		"sock send 2 0 01020304",
		"sock send 2 0 05",
		"sock setopt 3 1 16 01000000",
		"sock shutdown 2 1",
		"sock pair 1 2 0",
		"sock send 4 0 aabb",
		"sock setopt 5 1 7 00400000",
		"sock socket 1 2 0",
		"fork 1",
	}, []string{
		"sock recv 1 0 16",
		"sock recv 1 0 16",
		"sock recv 0 0 16",
		"sock recv 3 0 16",
		"sock recv 3 0 16",
		"sock recv 3 0 16",
		"sock send 3 0 01",
		"sock recv 2 0 16",
		"sock send 2 0 99",
		"sock getopt 3 1 16 4",
		"sock recv 5 0 16",
		"sock getopt 5 1 7 4",
		"sock send 4 0 cc",
		"sock recv 5 0 16",
		"sock type 6",
		"sock name 6",
		"sock send 0 0 0102",
		"close 2 1",
		"sock recv 1 0 16",
		"sock close 1",
		"sock ready 0",
		"sock recv 0 0 16",
	}},
	// Armed CPU-time interval timers and POSIX timers on the process and
	// thread CPU clocks.
	{"cputimers", []string{
		"setitimer 1 1 50000 0",
		"setitimer 1 2 70000 10000",
		"tcreate 1 2 0 12 0 7",
		"tset 1 0 0 30000000 0",
		"tcreate 1 3 0 14 0 8",
		"tset 1 1 0 20000000 5000000",
		"tcreate 1 3 0 14 0 9",
		"tset 1 2 0 20000000 0",
	}, []string{
		"getitimer 1 1",
		"getitimer 1 2",
		"tget 1 0",
		"tget 1 1",
		"tget 1 2",
		"tdel 1 1",
		"setitimer 1 1 0 0",
		"tget 1 2",
	}},
	{"pidfd", []string{
		"fork 1",
		"clone 2 0x50f00 1",
		"pidfd 1 2 0",
		"pidfd 1 2 0",
		"pidfd 1 3 0x80",
	}, []string{
		"pidfd 1 3 0x80",
		"pidfdkill 1 2 19 0 0",
		"pidfdkill 1 0 18 0 0",
		"exit 3 0",
		"pidfdkill 1 1 15 0 0",
		"wait 1 2 0x0",
		"pidfdkill 1 0 15 0 0",
	}},
	// SCM_RIGHTS messages in flight: pipe ends whose descriptors are
	// closed, a socket sent over another socket, one file twice in a
	// message, and rights held by a stream receiver after a peek.
	{"rights", []string{
		"sock pair 1 1 0",
		"pipe 1",
		"sock fwrite 3 6869",
		"sock rights 0 0 2 3",
		"close 1 3",
		"sock pair 1 2 0",
		"sock rights 3 0 0",
		"sock rights 3 0 2 2",
		"close 1 2",
		"sock pair 1 1 0",
		"sock rights 2 0 4",
		"sock recv 5 2 1",
	}, []string{
		"sock recv 1 0 16 64",
		"sock fread 6 16",
		"sock fwrite 7 6a6b",
		"sock fread 6 16",
		"sock recv 4 0 16 64",
		"sock recv 4 0 16 20",
		"sock recv 5 0 16 64",
		"sock send 8 0 7a",
		"sock recv 1 0 16",
		"sock send 10 0 7b",
		"sock recv 3 0 16",
		"close 1 7",
		"sock ready 6",
	}},
	// Unix sockets bound to paths and abstract names: a listener with a
	// pending connection, datagram sockets with queued messages, a
	// seqpacket listener, and an autobound socket.
	{"bound", []string{
		"sock socket 1 1 0",
		"sock bind 0 un:/s1",
		"sock listen 0 4",
		"sock socket 1 1 0",
		"sock connect 1 un:/s1",
		"sock socket 1 2 0",
		"sock bind 2 un:@abs",
		"sock socket 1 2 0",
		"sock send 3 0 6162 un:@abs",
		"sock socket 1 5 0",
		"sock bind 4 un:@seq",
		"sock listen 4 1",
		"sock socket 1 2 0",
		"sock bind 5 un:/d1",
		"sock send 3 0 63 un:/d1",
		"sock socket 1 2 0",
		"sock bind 6 un:",
	}, []string{
		"sock accept 0 0",
		"sock send 1 0 7878",
		"sock recv 7 0 16",
		"sock recv 2 0 16",
		"sock socket 1 2 0",
		"sock send 8 0 6d un:@abs",
		"sock recv 2 0 16",
		"sock recv 5 0 16",
		"sock send 8 0 6e un:/d1",
		"sock recv 5 0 16",
		"sock bind 8 un:@abs",
		"sock name 6",
		"sock name 0",
		"sock socket 1 5 0",
		"sock connect 9 un:@seq",
		"sock accept 4 0",
		"sock close 2",
		"sock bind 8 un:@abs",
		"sock send 6 0 6f un:@abs",
		"sock recv 8 0 16",
	}},
	// A pending SO_ERROR: closing a listener resets its pending
	// connection.
	{"soerror", []string{
		"sock socket 1 1 0",
		"sock bind 0 un:/s2",
		"sock listen 0 1",
		"sock socket 1 1 0",
		"sock connect 1 un:/s2",
		"sock close 0",
	}, []string{
		"sock ready 1",
		"sock getopt 1 1 4 4",
		"sock getopt 1 1 4 4",
		"sock recv 1 0 16",
	}},
	// Session keyrings: an anonymous one shared with a forked child, and a
	// named one.
	{"keys", []string{
		"key join 1 -",
		"fork 1",
		"key join 2 work",
		"key lookup 2 -3",
	}, []string{
		"key lookup 1 -3",
		"key lookup 2 -3",
		"key join 1 work",
		"key lookup 1 -3",
		"key join 2 -",
		"key lookup 2 -3",
		"key lookup 1 256",
	}},
	// Pseudoterminals: the controlling terminal of task 1's session, with
	// unread input and output, and a second terminal whose replica is
	// closed.
	{"pty", []string{
		"pty open",
		"sock fwrite 0 68690a",
		"sock fwrite 1 6f7574",
		"pty open",
		"sock fwrite 2 78",
		"close 1 3",
		"fork 1",
	}, []string{
		"sock fread 1 16",
		"sock fread 0 16",
		"sock fread 1 16",
		"sock fread 2 16",
		"sock fwrite 1 7a0a",
		"sock fread 0 16",
		"sock ready 0",
		"sock ready 1",
		"close 1 0",
		"sock ready 1",
		"sock fread 1 16",
	}},
	// A devtmpfs mount: the dev filesystem's tmpfs with its symbolic
	// links and directories, device files, and directory fds.
	{"devtmpfs", []string{
		"fs mount devtmpfs",
		"fs mknod 0 null2 0o20666 1 3",
		"fs mknod 0 sda9 0o60640 8 9",
		"fs symlink 0 link2 null2",
		"fs open 0 / 0x10000",
		"fs open 0 pts 0x10000",
		"fs getdents 1",
	}, []string{
		"fs getdents 0",
		"fs getdents 1",
		"fs readlink 0 fd",
		"fs readlink 0 ptmx",
		"fs readlink 0 link2",
		"fs stat 0 null2",
		"fs stat 0 sda9",
		"fs stat 0 shm",
		"fs stat 0 stdin",
		"fs stat 0 link2/x",
		"fs stat 1 ..",
	}},
	// A sysfs mount: kernfs directories, the lazily populated CPU
	// directory, a partly read file, and directory fds.
	{"sysfs", []string{
		"fs mount sysfs",
		"fs open 0 / 0x10000",
		"fs open 0 devices/system/cpu 0x10000",
		"fs open 0 devices/system/cpu/online 0",
		"fs open 0 kernel 0x10000",
		"fs getdents 3",
		"sock fread 2 2",
		"fs open 0 fs/cgroup 0x10000",
	}, []string{
		"sock fread 2 16",
		"fs getdents 0",
		"fs getdents 1",
		"fs getdents 3",
		"fs stat 4 .",
		"fs stat 1 cpu0",
		"fs stat 0 class/net",
		"fs readlink 1 cpu0/subsystem",
	}},
	// A procfs mount: the static tree, a task directory, a partly read
	// file, and directory fds.
	{"procfs", []string{
		"fork 1",
		"fs mount proc",
		"fs open 0 / 0x10000",
		"fs open 0 2 0x10000",
		"fs open 0 sys/kernel 0x10000",
		"fs open 0 sys/kernel/hostname 0",
		"sock fread 3 2",
		"fs open 0 self/stat 0",
		"fs readlink 0 self",
	}, []string{
		"sock fread 3 16",
		"fs getdents 2",
		"fs stat 1 comm",
		"fs readlink 0 mounts",
		"fs stat 0 sys/net/core",
	}},
	// Imported host files: a pipe with unread data, which the save
	// buffers, and a partly read memfd.
	{"host", []string{
		"host setup",
		"host pipe 5 6869",
		"host file 6 616263",
		"sock fread 6 1",
		"fork 1",
	}, []string{
		"sock fread 5 16",
		"sock fread 5 16",
		"sock fread 6 16",
		"sock fwrite 6 78",
		"close 2 5",
	}},
	// A netstack root network namespace with only a loopback NIC and no
	// sockets, as runsc builds with --network=none.
	{"netlo", nil, []string{
		"fork 1",
		"exit 2 0",
		"wait 1 2 0x0",
	}},
	// Netstack UDP sockets on loopback: a bound socket with two queued
	// datagrams, a connected sender, an unbound socket with options, an
	// IPv6 socket, and raw and packet sockets with queued packets.
	{"netudp", []string{
		"sock socket 2 2 0",
		"sock bind 0 in:127.0.0.1:2000",
		"sock socket 2 2 0",
		"sock connect 1 in:127.0.0.1:2000",
		"sock socket 2 3 17",
		"sock socket 17 2 768",
		"sock send 1 0 616263",
		"sock send 1 0 6465",
		"sock socket 2 2 0",
		"sock setopt 4 1 7 00400000",
		"sock socket 10 2 0",
		"sock bind 5 in6:00000000000000000000000000000001:2001:0",
		"sock send 5 0 7a in6:00000000000000000000000000000001:2001:0",
	}, []string{
		"sock recv 0 0 16",
		"sock name 1",
		"sock peer 1",
		"sock recvraw 2 0 64",
		"sock recvraw 2 0 64",
		"sock recvx 3 0 64",
		"sock recvx 3 0 64",
		"sock recv 0 0 16",
		"sock recv 0 0 16",
		"sock getopt 4 1 7 4",
		"sock recv 5 0 16",
		"sock send 1 0 7778",
		"sock recv 0 0 16",
		"sock send 4 0 79 in:127.0.0.1:2000",
		"sock recv 0 0 16",
	}},
	// An ext4lite volume: a directory fd read to its end and one not read,
	// a written file, a file partly read through a second fd, a symbolic
	// link, and a device node. PrepareSave checkpoints the volume; the
	// restore rebinds the inodes on a copy of the image.
	{"ext4lite", []string{
		"ext4 mount",
		"fs open 0 / 0x10000",
		"fs open 0 a.txt 0x42",
		"sock fwrite 1 68656c6c6f20776f726c64",
		"fs symlink 0 link a.txt",
		"fs mknod 0 dev 0o20644 1 3",
		"fs open 0 b.txt 0x42",
		"sock fwrite 2 0102030405",
		"fs open 0 a.txt 0",
		"sock fread 3 5",
		"fs getdents 0",
		"fs open 0 / 0x10000",
	}, []string{
		"sock fread 3 16",
		"fs getdents 4",
		"fs getdents 0",
		"fs stat 0 a.txt",
		"fs stat 0 b.txt",
		"fs stat 0 dev",
		"fs readlink 0 link",
		"sock fwrite 1 21",
		"sock fread 3 16",
		"fs stat 4 a.txt",
	}},
	// Netstack TCP sockets on loopback: a listener with a pending
	// connection that sent data, an established pair with unread data both
	// ways, a half-closed pair (FIN-WAIT-2 and CLOSE-WAIT) with unread
	// data, an orphaned TIME-WAIT endpoint, a bound socket, and an unbound
	// socket with an option. Each "settle" waits until every goroutine of
	// the bubble is idle, so the TCP processors finish their work.
	{"nettcp", []string{
		"sock socket 2 1 0",
		"sock bind 0 in:127.0.0.1:3000",
		"sock listen 0 4",
		"sock socket 2 1 0",
		"sock connect 1 in:127.0.0.1:3000",
		"settle",
		"sock accept 0 0",
		"sock send 1 0 68656c6c6f",
		"settle",
		"sock send 2 0 776f726c64",
		"settle",
		"sock socket 2 1 0",
		"sock connect 3 in:127.0.0.1:3000",
		"settle",
		"sock accept 0 0",
		"sock shutdown 3 1",
		"settle",
		"sock send 4 0 6869",
		"settle",
		"sock socket 2 1 0",
		"sock connect 5 in:127.0.0.1:3000",
		"settle",
		"sock accept 0 0",
		"sock close 5",
		"settle",
		"sock close 6",
		"settle",
		"sock socket 2 1 0",
		"sock connect 5 in:127.0.0.1:3000",
		"settle",
		"sock send 5 0 64",
		"settle",
		"sock socket 2 1 0",
		"sock bind 6 in:127.0.0.1:3001",
		"sock socket 2 1 0",
		"sock setopt 7 6 1 01000000",
	}, []string{
		"sock type 0",
		"sock type 1",
		"sock type 2",
		"sock type 3",
		"sock type 4",
		"sock type 5",
		"sock type 6",
		"sock type 7",
		"sock recv 2 0 16",
		"sock recv 1 0 16",
		"sock send 1 0 6d6f7265",
		"settle",
		"sock recv 2 0 16",
		"sock send 2 0 6f6b",
		"settle",
		"sock recv 1 0 16",
		"sock recv 3 0 16",
		"sock recv 4 0 16",
		"sock send 4 0 6279",
		"settle",
		"sock recv 3 0 16",
		"sock close 4",
		"settle",
		"sock recv 3 0 16",
		"sock type 3",
		"sock accept 0 0",
		"sock recv 4 0 16",
		"sock send 4 0 65",
		"settle",
		"sock recv 5 0 16",
		"sock name 6",
		"sock getopt 7 6 1 4",
		"sock connect 7 in:127.0.0.1:3000",
		"settle",
		"sock accept 0 0",
		"sock send 7 0 6e6577",
		"settle",
		"sock recv 8 0 16",
		"sock close 1",
		"settle",
		"sock recv 2 0 16",
		"sock type 2",
		"sock close 2",
		"settle",
		"sock type 0",
	}},
	// A cgroup v1 hierarchy with every controller: a child cgroup that
	// holds a forked process, control values written in the child and the
	// root, a device rule, a partly read file, and directory fds.
	{"cgroupfs", []string{
		"fork 1",
		"fs mount cgroup cpu,cpuacct,cpuset,devices,job,memory,pids",
		"fs mkdir 0 c1 0o755",
		"fs open 0 / 0x10000",
		"fs open 0 c1 0x10000",
		"fs open 0 c1/cgroup.procs 0x1",
		"sock fwrite 2 32",
		"fs open 0 c1/cpu.shares 0x2",
		"sock fwrite 3 353132",
		"fs open 0 c1/devices.deny 0x1",
		"sock fwrite 4 6320313a33207277",
		"fs open 0 c1/tasks 0",
		"sock fread 5 1",
		"fs open 0 c1/pids.max 0x1",
		"sock fwrite 6 3130",
		"fs open 0 job.id 0x1",
		"sock fwrite 7 37",
		"fs getdents 1",
	}, []string{
		"sock fread 5 16",
		"fs getdents 1",
		"fs stat 1 cpu.shares",
		"fs stat 0 c1",
		"fs openat 1 cpu.shares 0",
		"sock fread 8 16",
		"fs openat 1 devices.list 0",
		"sock fread 9 64",
		"fs openat 1 pids.current 0",
		"sock fread 10 16",
		"fs openat 1 pids.max 0",
		"sock fread 11 16",
		"fs openat 0 job.id 0",
		"sock fread 12 16",
		"fs openat 1 job.id 0",
		"sock fread 13 16",
		"fs openat 1 cpuset.cpus 0",
		"sock fread 14 16",
		"fs mkdirat 0 c2 0o700",
		"fs stat 0 c2",
		"fs stat 0 c2/tasks",
		"fs openat 1 cgroup.procs 0",
		"sock fread 15 16",
		"exit 2 0",
		"wait 1 2 0x0",
		"fs openat 1 pids.current 0",
		"sock fread 16 16",
		"fs stat 1 tasks",
	}},
	// An epoll instance watching two pipes, an inotify instance with
	// queued events and watches on a directory and a file, and BSD and
	// POSIX locks on a file, shared by a forked child.
	{"vfs", []string{
		"fs mount devtmpfs",
		"fs open 0 / 0x10000",
		"fs open 0 f1 0x42",
		"pipe 1",
		"pipe 1",
		"vfs epoll",
		"vfs ctl 6 1 2 0x1 7",
		"vfs ctl 6 1 4 0x4 8",
		"vfs ctl 6 3 4 0x1 9",
		"sock fwrite 3 6869",
		"vfs wait 6 4",
		"vfs inotify",
		"vfs watch 7 0 . 0xfff",
		"vfs watch 7 0 f1 0x2",
		"fs mknod 0 n1 0o20666 1 3",
		"sock fwrite 1 61",
		"vfs flock 1 1 1",
		"vfs lock 1 1 1 0 10",
		"vfs lock 1 1 0 20 30",
		"fork 1",
	}, []string{
		"vfs wait 6 4",
		"sock fread 7 256",
		"fs openat 0 f2 0x42",
		"sock fread 7 256",
		"sock fwrite 5 78",
		"vfs wait 6 4",
		"sock fread 2 16",
		"vfs wait 6 4",
		"vfs lock 2 1 1 5 6",
		"vfs lock 2 1 0 25 26",
		"vfs flock 2 1 0",
		"vfs ctl 6 2 4 0 0",
		"vfs wait 6 4",
		"close 1 6",
		"close 1 7",
		"close 2 7",
		"sock fwrite 1 62",
	}},
	// procfs fd symlinks (one held by an O_PATH fd), fdinfo files, and
	// children files, and a tmpfs named pipe with unread data held open
	// for reading and writing.
	{"procfds", []string{
		"fork 1",
		"pipe 1",
		"fs mount proc",
		"fs open 0 1/fd 0x10000",
		"fs readlink 2 0",
		"fs open 0 1/fdinfo/1 0",
		"sock fread 3 4",
		"fs open 0 1/task/1/children 0",
		"fs mount devtmpfs",
		"fs mknod 1 fifo 0o10644 0 0",
		"fs open 1 fifo 0x802",
		"sock fwrite 5 6869",
		"fs readlink 2 5",
		"fs openat 2 0 0x220000",
	}, []string{
		"fs readlink 2 0",
		"fs readlink 2 5",
		"sock fread 3 64",
		"sock fread 4 16",
		"sock fread 5 1",
		"sock fwrite 5 6a",
		"sock fread 5 16",
		"fs stat 2 0",
		"fs openat 2 1 0x1",
		"close 1 6",
		"fs stat 2 0",
	}},
	// A gofer mount served by the memfs fixture over lisafs: a written
	// file whose dirty pages PrepareSave flushes, a directory fd read to
	// its end, a partly read file, a created file, a symbolic link, a
	// directory, and a deleted file held open by two fds, whose data the
	// save keeps. The restore walks every dentry on a new connection to
	// the same tree and recreates the deleted file for its fds.
	{"gofer", []string{
		"gofer mount",
		"fs open 0 file 0x2",
		"sock fwrite 0 414243",
		"fs open 0 dir 0x10000",
		"fs getdents 1",
		"fs open 0 dir/f2 0",
		"sock fread 2 4",
		"fs open 0 new.txt 0x42",
		"sock fwrite 3 6869",
		"fs symlink 0 sl file",
		"fs mkdir 0 newdir 0o755",
		"fs open 0 gone 0x42",
		"sock fwrite 4 64656164",
		"fs open 0 gone 0",
		"fs unlink 0 gone",
	}, []string{
		"sock fread 0 32",
		"sock fread 2 16",
		"sock fread 5 16",
		"fs getdents 1",
		"fs stat 1 f2",
		"fs readlink 1 ../sl",
		"sock fwrite 3 21",
		"fs openat 1 ../new.txt 0",
		"sock fread 6 16",
		"sock fwrite 4 21",
		"fs stat 1 ../newdir",
		"fs stat 1 ../gone",
	}},
	// A host directory served by the real gofer server and mounted in
	// directfs mode: the gofer scenario's files and fds, with no directory
	// listing (its order and offsets are the host file system's). The
	// restore reopens every file on a new connection to the same
	// directory.
	{"goferdirect", []string{
		"gofer dmount",
		"fs open 0 hfile 0x2",
		"sock fwrite 0 414243",
		"fs open 0 hdir 0x10000",
		"fs open 0 hdir/inner 0",
		"sock fread 2 1",
		"fs open 0 new.txt 0x42",
		"sock fwrite 3 6869",
		"fs symlink 0 sl hfile",
		"fs mkdir 0 newdir 0o755",
		"fs open 0 gone 0x42",
		"sock fwrite 4 64656164",
		"fs open 0 gone 0",
		"fs unlink 0 gone",
	}, []string{
		"sock fread 0 32",
		"sock fread 2 16",
		"sock fread 5 16",
		"fs stat 1 inner",
		"fs readlink 1 ../sl",
		"sock fwrite 3 21",
		"fs openat 1 ../new.txt 0",
		"sock fread 6 16",
		"sock fwrite 4 21",
		"fs stat 1 ../new.txt",
		"fs stat 1 ../gone",
	}},
	// Overlay whiteouts (character devices 0:0) on a devtmpfs mount share
	// the filesystem's whiteout inode; the restore links one more.
	{"whiteout", []string{
		"fs mount devtmpfs",
		"fs mknod 0 wh1 0o20000 0 0",
		"fs mknod 0 wh2 0o20000 0 0",
		"fs open 0 / 0x10000",
	}, []string{
		"fs stat 0 wh1",
		"fs mknodat 0 wh3 0o20000 0 0",
		"fs stat 0 wh2",
		"fs stat 0 wh3",
	}},
	// An overlay of a tmpfs upper layer on a tmpfs lower layer, as runsc
	// builds over a container's root: a directory fd read to its end, a
	// lower file partly read and not copied up, a lower file copied up by
	// a write, a new file, a new directory, and a whiteout over a lower
	// file. The restore copies a lower file up through a new fd.
	{"overlay", []string{
		"fs mount tmpfs",
		"fs mkdir 0 dir 0o755",
		"fs open 0 dir/low 0x42",
		"sock fwrite 0 6c6f776572",
		"fs open 0 ro 0x42",
		"sock fwrite 1 726561646f6e6c79",
		"fs open 0 gone 0x42",
		"fs symlink 0 lnk dir/low",
		"close 1 0",
		"close 1 1",
		"close 1 2",
		"fs mount tmpfs",
		"fs overlay 1 0",
		"fs open 2 / 0x10000",
		"fs getdents 0",
		"fs open 2 ro 0",
		"sock fread 1 2",
		"fs open 2 dir/low 0x2",
		"sock fwrite 2 4c",
		"fs open 2 new.txt 0x42",
		"sock fwrite 3 6e6577",
		"fs mkdir 2 newdir 0o755",
		"fs unlink 2 gone",
		"fs open 2 dir 0x10000",
		"fs getdents 4",
	}, []string{
		"sock fread 1 16",
		"sock fread 2 16",
		"fs getdents 0",
		"fs getdents 4",
		"fs stat 0 ro",
		"fs stat 0 dir/low",
		"fs stat 0 new.txt",
		"fs stat 0 gone",
		"fs stat 0 newdir",
		"fs readlink 0 lnk",
		"fs openat 0 ro 0x2",
		"sock fwrite 5 58",
		"fs openat 0 ro 0",
		"sock fread 6 16",
		"fs openat 0 . 0x10000",
		"fs getdents 7",
		"fs stat 4 low",
	}},
	// The overlay of runsc's root with a filestore: the upper tmpfs is on
	// a private MemoryFile, which SaveTo writes after the main one and
	// LoadFrom loads into the MemoryFile of the restore context. A copied
	// up file and a new file hold pages of the private MemoryFile.
	{"overlaymf", []string{
		"fs mount tmpfs",
		"fs open 0 low 0x42",
		"sock fwrite 0 6c6f776572",
		"close 1 0",
		"fs pmount /",
		"fs overlay 1 0",
		"fs open 2 low 0x2",
		"sock fwrite 0 4c",
		"fs open 2 new.txt 0x42",
		"sock fwrite 1 6e6577",
		"fs open 2 / 0x10000",
	}, []string{
		"sock fread 0 16",
		"fs stat 2 low",
		"fs stat 2 new.txt",
		"sock fwrite 1 2b",
		"fs openat 2 new.txt 0",
		"sock fread 3 16",
		"fs openat 2 big 0x42",
		"sock fwrite 4 626967",
		"fs getdents 2",
	}},
	// eventfds, one in semaphore mode, with a counter, watched by an epoll
	// instance with a Unix socket, whose queues hold the interests' waiters;
	// and a handler for the last signal, 64.
	{"eventfd", []string{
		"sigaction 1 64 h 0x0 0x0",
		"vfs eventfd 3 0",
		"vfs eventfd 2 1",
		"sock pair 1 1 0",
		"vfs epoll",
		"vfs ctl 4 1 0 0x1 7",
		"vfs ctl 4 1 2 0x1 8",
		"vfs ctl 4 1 3 0x4 9",
		"sock fwrite 0 0500000000000000",
	}, []string{
		"vfs wait 4 4",
		"sock fread 1 8",
		"sock fread 1 8",
		"sock fread 0 8",
		"sock send 3 0 6869",
		"vfs wait 4 4",
		"sock fwrite 1 0100000000000000",
		"sock fread 1 8",
		"kill 1 1 64",
		"sigreturn 1",
	}},
	// A host pty imported as the console of task 1, exposed as an external
	// replica in a devpts mount at /dev/pts, made the controlling terminal,
	// with TOSTOP set in its cached termios. The restore gives the console
	// a new host pty.
	{"hosttty", []string{
		"host setup",
		"host console",
		"host expose",
		"host ctty 1",
		"host tcsets 0 0005000005000000bf0000003b8b000000031c7f150400010011131a00120f1716000000",
		"sock fwrite 1 6f6b",
		"host ttyout 2",
		"fork 1",
	}, []string{
		"sock fwrite 1 6869",
		"host ttyout 2",
		"host ttyin 7a7a",
		"sock fread 0 16",
		"sock ioctl 2 0x540f",
		"sock ioctl 0 0x5401",
		"sock ready 0",
		"close 1 0",
		"close 1 1",
		"close 1 2",
		"exit 2 0",
		"wait 1 2 0x0",
	}},
	// procfs net directories of two tasks on a netstack with a loopback
	// NIC: a directory fd, a partly read file, and fds of every kind of
	// /proc/[pid]/net file.
	{"procnet", []string{
		"fork 1",
		"fs mount proc",
		"fs open 0 1/net 0x10000",
		"fs open 0 net/dev 0",
		"sock fread 1 80",
		"fs open 0 1/net/tcp6 0",
		"fs open 0 2/net/unix 0",
		"fs open 0 1/net/if_inet6 0",
		"fs open 0 1/net/snmp 0",
		"sock fread 5 40",
		"fs open 0 1/net/route 0",
		"fs open 0 1/net/netstat 0",
		"fs open 0 1/net/udp 0",
		"fs open 0 1/net/tcp 0",
		"fs open 0 1/net/psched 0",
	}, []string{
		"sock fread 1 4096",
		"fs getdents 0",
		"sock fread 2 4096",
		"sock fread 3 4096",
		"sock fread 4 4096",
		"sock fread 5 4096",
		"sock fread 6 4096",
		"sock fread 7 4096",
		"sock fread 8 4096",
		"sock fread 9 4096",
		"sock fread 10 4096",
		"fs stat 0 arp",
		"fs openat 0 ptype 0",
		"sock fread 11 4096",
		"exit 2 0",
		"wait 1 2 0x0",
		"fs stat 0 .",
	}},
	// Netstack UDP sockets with IP_RECVERR and IPV6_RECVERR whose
	// datagrams to closed loopback ports queued ICMP port unreachable
	// errors (socket error queues) and set the pending error.
	{"neterrq", []string{
		"sock socket 2 2 0",
		"sock setopt 0 0 11 01000000",
		"sock connect 0 in:127.0.0.1:2999",
		"sock send 0 0 616263",
		"settle",
		"sock send 0 0 64",
		"settle",
		"sock socket 10 2 0",
		"sock setopt 1 41 25 01000000",
		"sock connect 1 in6:00000000000000000000000000000001:2998:0",
		"sock send 1 0 78",
		"settle",
		"sock socket 2 2 0",
		"sock connect 2 in:127.0.0.1:2997",
		"sock send 2 0 79",
		"settle",
	}, []string{
		"sock ready 0",
		"sock recv 0 0x2000 64 128",
		"sock getopt 0 1 4 4",
		"sock recv 0 0x2000 64 128",
		"sock recv 0 0x2000 64 128",
		"sock recv 1 0x2000 64 128",
		"sock getopt 1 1 4 4",
		"sock getopt 2 1 4 4",
		"sock recv 2 0x2000 64 128",
		"sock recv 2 0 64",
	}},
	// Host network sockets: a TCP listener on a fixed loopback port with
	// SO_REUSEPORT, which the restore listens on again with a new host
	// socket, a UDP socket and an unconnected TCP socket, which restore
	// without host sockets, and an epoll instance watching two of them,
	// whose interests make the sockets register their persistent waiters.
	{"hostinet", []string{
		"sock socket 2 1 0",
		"sock setopt 0 1 15 01000000",
		"sock bind 0 in:127.0.0.1:47613",
		"sock listen 0 8",
		"sock socket 2 2 0",
		"sock socket 2 1 0",
		"vfs epoll",
		"vfs ctl 3 1 0 0x1 7",
		"vfs ctl 3 1 2 0x5 8",
	}, []string{
		"sock name 0",
		"sock accept 0 0",
		"sock getopt 0 1 15 4",
		"sock ready 1",
		"sock recv 1 0 16",
		"sock ready 2",
		"vfs wait 3 4",
		"sock close 1",
	}},
	// signalfds of task 1, whose entries sit in its signal queue, one
	// watched by an epoll instance, with a blocked signal pending, shared
	// by a forked child (postgres waits on one).
	{"signalfd", []string{
		"sigmask 1 0x200",
		"vfs signalfd 0x200",
		"vfs signalfd 0x4000",
		"vfs epoll",
		"vfs ctl 2 1 0 0x1 7",
		"kill 1 1 10",
		"fork 1",
	}, []string{
		"vfs wait 2 4",
		"sock fread 0 128",
		"sock fread 0 128",
		"sock ready 1",
		"kill 1 1 10",
		"vfs wait 2 4",
		"sock fread 0 128",
		"close 1 0",
		"kill 1 1 10",
		"sock fread 1 128",
	}},
	// The /proc/sys directories a container's programs read (redis reads
	// vm), populated, with files of every data source kind, a partly read
	// file, and written sysctls.
	{"procsys", []string{
		"fs mount proc",
		"fs open 0 sys/vm 0x10000",
		"fs open 0 sys/fs 0x10000",
		"fs open 0 sys/user 0x10000",
		"fs open 0 sys/kernel/random 0x10000",
		"fs open 0 sys/net/ipv4 0x10000",
		"fs open 0 sys/net/ipv6/conf/all 0x10000",
		"fs open 0 sys/vm/mmap_min_addr 0",
		"sock fread 6 2",
		"fs open 0 sys/fs/nr_open 0x2",
		"sock fwrite 7 32303438",
		"fs open 0 sys/net/ipv4/ip_forward 0x2",
		"sock fwrite 8 31",
		"fs open 0 sys/net/ipv6/conf/default/forwarding 0x2",
		"sock fwrite 9 31",
	}, []string{
		"sock fread 6 16",
		"fs getdents 0",
		"fs openat 1 nr_open 0",
		"sock fread 10 16",
		"fs openat 4 ip_forward 0",
		"sock fread 11 16",
		"fs openat 3 uuid 0",
		"sock fread 12 64",
		"fs openat 1 file-nr 0",
		"sock fread 13 64",
		"fs openat 2 max_user_namespaces 0",
		"sock fread 14 16",
		"fs openat 5 keep_addr_on_down 0",
		"sock fread 15 16",
		"fs openat 1 mount-max 0",
		"sock fread 16 16",
		"fs openat 4 tcp_rmem 0",
		"sock fread 17 64",
		"fs openat 4 ip_local_port_range 0",
		"sock fread 18 64",
		"fs openat 0 ../net/ipv6/conf/default/forwarding 0",
		"sock fread 19 16",
	}},
	// Memory devices open as files (redis keeps /dev/null open), registered
	// after the devtmpfs mount, whose /dev/char links would follow map order:
	// null, zero, full, and urandom, partly read.
	{"memdev", []string{
		"fs mount devtmpfs",
		"fs memdev",
		"fs mknod 0 n 0o20666 1 3",
		"fs mknod 0 z 0o20666 1 5",
		"fs mknod 0 f 0o20666 1 7",
		"fs mknod 0 u 0o20666 1 9",
		"fs open 0 n 0x2",
		"fs open 0 z 0",
		"fs open 0 f 0x2",
		"fs open 0 u 0",
		"sock fread 3 4",
		"fork 1",
	}, []string{
		"sock fwrite 0 6869",
		"sock fread 1 4",
		"sock fwrite 2 6869",
		"sock fread 3 4",
		"fs stat 0 u",
		"close 1 0",
	}},
	// SysV shared memory segments (postgres keeps one): a keyed segment
	// attached twice with data, and a private one attached once.
	{"sysvshm", []string{
		"ipc shmget 1234 8192 0x3b6",
		"ipc shmat",
		"ipc poke 0 68656c6c6f",
		"ipc shmget 0 4096 0x1b6",
		"ipc shmat",
		"fork 1",
	}, []string{
		"ipc peek 1 5",
		"ipc poke 1 4a",
		"ipc peek 0 5",
		"ipc shmget 1234 0 0",
		"ipc shmget 1234 8192 0x7b6",
		"ipc shmat",
		"ipc peek 2 2",
		"exit 2 0",
		"wait 1 2 0x0",
	}},
	// A cgroup2 mount with a child cgroup: its event file, partly read,
	// and the control files of a non-root cgroup.
	{"cgroup2", []string{
		"fs mount cgroup2",
		"fs mkdir 0 c1 0o755",
		"fs open 0 c1 0x10000",
		"fs open 0 c1/cgroup.events 0",
		"sock fread 1 5",
		"fs open 0 c1/cgroup.type 0",
		"fs open 0 c1/cgroup.freeze 0",
		"fs open 0 c1/cgroup.max.depth 0",
	}, []string{
		"sock fread 1 64",
		"sock fread 2 64",
		"sock fread 3 64",
		"sock fread 4 64",
		"fs getdents 0",
		"fs stat 0 cgroup.kill",
		"fs mkdirat 0 c2 0o755",
		"fs openat 0 c2/cgroup.events 0",
		"sock fread 5 64",
	}},
	// A cgroup2 child cgroup with every controller enabled: the control
	// files of the cpu, cpuset, io, memory, and pids controllers, written
	// before the save and read after the restore.
	{"cgroup2ctl", []string{
		"fs mount cgroup2",
		"fs open 0 . 0x10000",
		"fs open 0 cgroup.subtree_control 0x1",
		"sock fwrite 1 2b637075202b637075736574202b696f202b6d656d6f7279202b70696473",
		"fs mkdir 0 c1 0o755",
		"fs open 0 c1/memory.max 0x1",
		"sock fwrite 2 31303733373431383234",
		"fs open 0 c1/memory.high 0x1",
		"sock fwrite 3 353336383730393132",
		"fs open 0 c1/memory.oom.group 0x1",
		"sock fwrite 4 31",
		"fs open 0 c1/memory.min 0x1",
		"sock fwrite 5 34303936",
		"fs open 0 c1/memory.low 0x1",
		"sock fwrite 6 38313932",
		"fs open 0 c1/memory.swap.max 0x1",
		"sock fwrite 7 30",
		"fs open 0 c1/memory.swap.high 0x1",
		"sock fwrite 8 3635353336",
		"fs open 0 c1/pids.max 0x1",
		"sock fwrite 9 3530",
		"fs open 0 c1/cpu.max 0x1",
		"sock fwrite 10 353030303020313030303030",
		"fs open 0 c1/cpu.weight 0x1",
		"sock fwrite 11 323030",
		"fs open 0 c1/cpu.max.burst 0x1",
		"sock fwrite 12 31303030",
		"fs open 0 c1/cpu.idle 0x1",
		"sock fwrite 13 31",
		"fs open 0 c1/cpuset.cpus 0x1",
		"sock fwrite 14 30",
		"fs open 0 c1/cpuset.mems 0x1",
		"sock fwrite 15 30",
		"fs open 0 c1/io.weight 0x1",
		"sock fwrite 16 64656661756c7420333030",
		"fs open 0 c1/io.max 0x1",
		"sock fwrite 17 383a3020726270733d313034383537362077696f70733d313030",
		"fs open 0 c1/pids.events 0",
		"fs open 0 c1/memory.events.local 0",
		"sock fread 18 5",
	}, []string{
		"sock fread 18 64",
		"sock fread 19 64",
		"sock fwrite 9 313530",
		"sock fwrite 17 383a3020726270733d6d6178",
		"sock fwrite 2 6d6178",
		"fs openat 0 c1 0x10000",
		"fs getdents 20",
		"fs openat 0 c1/memory.max 0",
		"sock fread 21 128",
		"fs openat 0 c1/memory.high 0",
		"sock fread 22 128",
		"fs openat 0 c1/memory.oom.group 0",
		"sock fread 23 128",
		"fs openat 0 c1/memory.min 0",
		"sock fread 24 128",
		"fs openat 0 c1/memory.low 0",
		"sock fread 25 128",
		"fs openat 0 c1/memory.swap.max 0",
		"sock fread 26 128",
		"fs openat 0 c1/memory.swap.high 0",
		"sock fread 27 128",
		"fs openat 0 c1/memory.swap.current 0",
		"sock fread 28 128",
		"fs openat 0 c1/memory.swap.peak 0",
		"sock fread 29 128",
		"fs openat 0 c1/memory.swap.events 0",
		"sock fread 30 128",
		"fs openat 0 c1/memory.events 0",
		"sock fread 31 128",
		"fs openat 0 c1/memory.events.local 0",
		"sock fread 32 128",
		"fs openat 0 c1/memory.current 0",
		"sock fread 33 128",
		"fs openat 0 c1/pids.max 0",
		"sock fread 34 128",
		"fs openat 0 c1/pids.current 0",
		"sock fread 35 128",
		"fs openat 0 c1/pids.peak 0",
		"sock fread 36 128",
		"fs openat 0 c1/pids.events.local 0",
		"sock fread 37 128",
		"fs openat 0 c1/cpu.max 0",
		"sock fread 38 128",
		"fs openat 0 c1/cpu.weight 0",
		"sock fread 39 128",
		"fs openat 0 c1/cpu.max.burst 0",
		"sock fread 40 128",
		"fs openat 0 c1/cpu.idle 0",
		"sock fread 41 128",
		"fs openat 0 c1/cpuset.cpus 0",
		"sock fread 42 128",
		"fs openat 0 c1/cpuset.mems 0",
		"sock fread 43 128",
		"fs openat 0 c1/cpuset.cpus.effective 0",
		"sock fread 44 128",
		"fs openat 0 c1/cpuset.mems.effective 0",
		"sock fread 45 128",
		"fs openat 0 c1/io.weight 0",
		"sock fread 46 128",
		"fs openat 0 c1/io.max 0",
		"sock fread 47 128",
		"fs openat 0 c1/cgroup.controllers 0",
		"sock fread 48 128",
		"fs openat 0 cgroup.subtree_control 0",
		"sock fread 49 128",
	}},
	// The kernel log ring and the reported memory, which cgroup2fs saves
	// in the root state of its memory.stat source.
	{"cgroup2klog", []string{
		"fs mount cgroup2",
		"klog emit 6 68656c6c6f206b65726e656c",
		"klog emit 3 6c696e652074776f0a6c696e65207468726565",
		"klog mem 0x40000000",
	}, []string{
		"klog dump",
		"klog emit 4 616674657220726573746f7265",
		"klog dump",
	}},
	// SysV semaphore sets and message queues: values and PIDs, queued
	// messages, and the counters, before and after the restore.
	{"sysvsem", []string{
		"ipc semget 4321 3 0x3b6",
		"ipc semset 1 0 5",
		"ipc semop 1 1 2",
		"ipc semget 0 2 0x1b6",
		"ipc msgget 777 0x3b6",
		"ipc msgsnd 1 1 68656c6c6f",
		"ipc msgsnd 1 2 776f726c64",
		"ipc msgget 0 0x1b6",
		"ipc msgsnd 2 5 78",
		"ipc msgrcv 2 0 16",
		"ipc msgsnd 2 6 7a7a",
	}, []string{
		"ipc semget1 1 0",
		"ipc semget1 1 1",
		"ipc semget1 1 2",
		"ipc semop 1 0 -5",
		"ipc semop 1 0 -1",
		"ipc semget1 1 0",
		"ipc semget 4321 0 0",
		"ipc semget 4321 3 0x7b6",
		"ipc msgstat 1",
		"ipc msgrcv 1 2 16",
		"ipc msgrcv 1 0 16",
		"ipc msgrcv 1 0 16",
		"ipc msgstat 1",
		"ipc msgget 777 0",
		"ipc msgsnd 1 9 7a",
		"ipc msgstat 1",
		"ipc msgstat 2",
		"ipc msgrcv 2 0 16",
	}},
	// The per-link sysctls of /proc/sys/net: the IPv4 conf and neigh files of
	// lo, its IPv6 conf directory, and the bridge netfilter switches. The
	// values that the stack stores are not written: the port does not save
	// stack extension values yet.
	{"procconf", []string{
		"fs mount proc",
		"fs open 0 sys/net/ipv4/conf 0x10000",
		"fs open 0 sys/net/ipv4/conf/lo/route_localnet 0x2",
		"fs open 0 sys/net/ipv4/conf/lo/rp_filter 0x2",
		"fs open 0 sys/net/ipv4/conf/lo/forwarding 0x2",
		"fs open 0 sys/net/ipv4/conf/lo/accept_local 0x2",
		"fs open 0 sys/net/ipv4/neigh 0x10000",
		"fs open 0 sys/net/ipv6/conf/lo 0x10000",
		"fs open 0 sys/net/bridge 0x10000",
		"fs renumber 0 sys/net/bridge bridge-nf-call-arptables,bridge-nf-filter-pppoe-tagged,bridge-nf-filter-vlan-tagged,bridge-nf-pass-vlan-input-dev",
		"fs open 0 sys/net/bridge/bridge-nf-call-arptables 0x2",
		"sock fwrite 8 30",
		"fs open 0 sys/net/ipv4/conf/default/rp_filter 0",
	}, []string{
		"fs getdents 0",
		"fs openat 0 lo/route_localnet 0",
		"sock fread 10 16",
		"fs openat 0 lo/rp_filter 0",
		"sock fread 11 16",
		"fs openat 0 lo/forwarding 0",
		"sock fread 12 16",
		"fs openat 0 lo/accept_local 0",
		"sock fread 13 16",
		"fs openat 0 lo/arp_ignore 0",
		"sock fread 14 16",
		"fs getdents 5",
		"fs openat 5 lo 0x10000",
		"fs getdents 15",
		"fs getdents 6",
		"fs getdents 7",
		"fs openat 7 bridge-nf-call-arptables 0",
		"sock fread 16 16",
		"fs openat 0 lo/rp_filter 0",
		"sock fread 17 16",
		"sock fread 9 16",
	}},
	// sysfs link and disk directories (a disk in the block device registry)
	// and a bpffs mount with directories made before and after the restore.
	{"sysdev", []string{
		"fs disk 2048 1",
		"fs mount sysfs",
		"fs open 0 class/net/lo 0x10000",
		"fs open 0 class/net/lo/mtu 0",
		"sock fread 1 2",
		"fs open 0 block/vda 0x10000",
		"fs open 0 block/vda/size 0",
		"fs open 0 block/vda/ro 0",
		"fs mount bpf",
		"fs mkdir 1 maps 0o700",
		"fs open 1 maps 0x10000",
	}, []string{
		"sock fread 1 16",
		"fs getdents 0",
		"fs openat 0 operstate 0",
		"sock fread 6 16",
		"fs openat 0 statistics/rx_bytes 0",
		"sock fread 7 16",
		"fs openat 0 ifindex 0",
		"sock fread 8 16",
		"sock fread 3 32",
		"sock fread 4 8",
		"fs getdents 2",
		"fs openat 2 queue/scheduler 0",
		"sock fread 9 16",
		"fs getdents 5",
		"fs mkdirat 5 sub 0o755",
		"fs stat 5 sub",
		"fs getdents 5",
	}},
	// POSIX ACLs of tmpfs inodes (an access ACL, a default ACL, and files
	// that inherit it) and of an overlay dentry.
	{"acl", []string{
		"fs mount tmpfs",
		"fs open 0 . 0x10000",
		"fs mkdirat 0 d 0o755",
		"fs mknodat 0 d/f 0o100644 0 0",
		"fs setxattr 0 d/f system.posix_acl_access 0200000001000600ffffffff02000400e803000002000200e903000004000400ffffffff10000600ffffffff20000400ffffffff",
		"fs setxattr 0 d system.posix_acl_default 0200000001000600ffffffff02000400e803000004000400ffffffff10000600ffffffff20000400ffffffff",
		"fs mknodat 0 d/g 0o100640 0 0",
		"fs mount tmpfs",
		"fs mount tmpfs",
		"fs mknod 2 lf 0o100644 0 0",
		"fs overlay 1 2",
		"fs open 3 . 0x10000",
		"fs setxattr 1 lf system.posix_acl_access 0200000001000600ffffffff02000400e803000004000400ffffffff10000600ffffffff20000400ffffffff",
	}, []string{
		"fs getxattr 0 d/f system.posix_acl_access",
		"fs getxattr 0 d system.posix_acl_default",
		"fs getxattr 0 d/g system.posix_acl_access",
		"fs stat 0 d/g",
		"fs mknodat 0 d/h 0o100600 0 0",
		"fs getxattr 0 d/h system.posix_acl_access",
		"fs getxattr 1 lf system.posix_acl_access",
		"fs stat 1 lf",
	}},
	// A per-link sysctl that lives in the netstack's extension state:
	// conf/lo/route_localnet (ipv4 martian_xplat.go).
	{"procsysconf", []string{
		"fs mount proc",
		"fs open 0 sys/net/ipv4/conf/lo 0x10000",
		"fs open 0 sys/net/ipv4/conf/lo/route_localnet 0x2",
		"sock fwrite 1 31",
	}, []string{
		"fs openat 0 route_localnet 0",
		"sock fread 2 16",
	}},
	// A host pipe buffer that a save drained and the application then
	// partly read: the next save keeps the slice from the unread byte.
	{"hostpart", []string{
		"host setup",
		"host pipe 8 686921",
		"presave",
		"sock fread 8 1",
		"fork 1",
	}, []string{
		"sock fread 8 16",
		"sock fread 8 16",
	}},
	// A host directory bound through a hostfs workspace: the goferdirect
	// scenario's files and fds. PrepareSave stages the open unlinked file
	// in the workspace; the restore reopens every file in a workspace
	// opened in restore mode, and reattaches the staged file.
	{"hostfs", []string{
		"hostfs mount",
		"fs open 0 hfile 0x2",
		"sock fwrite 0 414243",
		"fs open 0 hdir 0x10000",
		"fs open 0 hdir/inner 0",
		"sock fread 2 1",
		"fs open 0 new.txt 0x42",
		"sock fwrite 3 6869",
		"fs symlink 0 sl hfile",
		"fs mkdir 0 newdir 0o755",
		"fs open 0 gone 0x42",
		"sock fwrite 4 64656164",
		"fs open 0 gone 0",
		"fs unlink 0 gone",
	}, []string{
		"sock fread 0 32",
		"sock fread 2 16",
		"sock fread 5 16",
		"fs readlink 1 ../sl",
		"sock fwrite 3 21",
		"fs openat 1 ../new.txt 0",
		"sock fread 6 16",
		"sock fwrite 4 21",
		"fs stat 1 ../gone",
		"fs openat 1 inner 0",
		"sock fread 7 16",
		"fs openat 1 ../newdir 0x10000",
	}},
	// Shared and private mappings of an imported host file. The write to
	// the private mapping breaks copy-on-write into the MemoryFile before
	// the save, so no pma of the host file remains (Go cannot save one);
	// the save keeps the vmas, the inode's mappings, and the page counts of
	// its fsutil.MmapCachedFile. The restore maps the new host file.
	{"hostmmap", []string{
		"host setup",
		"host file 6 6162636465",
		"host mmap 6 1 shared",
		"host mmap 6 1 private",
		"host mwrite 0x7ffbf7fda000 7a7a",
		"fork 1",
	}, []string{
		"host mread 0x7ffbf7fdb000 5",
		"host mread 0x7ffbf7fda000 5",
		"host mwrite 0x7ffbf7fdb000 5959",
		"host mread 0x7ffbf7fdb000 5",
		"sock fread 6 16",
	}},
	// A packet socket with a TPACKET_V2 receive ring (PACKET_RX_RING) that
	// task 1 maps. The fixture's loopback NIC hands no packets to packet
	// sockets, so task 1 writes the frames itself. The restore reads them
	// through the mapping and closes the socket, which releases the ring's
	// MemoryFile range.
	{"netring", []string{
		"sock socket 17 3 768",
		"sock setopt 0 263 10 01000000",
		"sock setopt 0 263 5 00100000010000000008000002000000",
		"host mmap 0 1 shared",
		"host mwrite 0x7ffbf7fcb000 0100000041424344",
		"host mwrite 0x7ffbf7fcb800 0000000058",
	}, []string{
		"host mread 0x7ffbf7fcb000 8",
		"host mread 0x7ffbf7fcb800 5",
		"host mwrite 0x7ffbf7fcb000 00000000",
		"host mread 0x7ffbf7fcb000 8",
		"sock getopt 0 263 6 8",
		"sock close 0",
	}},
	// SCM_CREDENTIALS messages in flight: explicit credentials on a
	// stream, a datagram, and a seqpacket pair, implicit ones that
	// SO_PASSCRED on the receiver adds, and a pending connection of a
	// listener with SO_PASSCRED, held by a forked child.
	{"creds", []string{
		"sock pair 1 1 0",
		"sock setopt 1 1 16 01000000",
		"sock creds 0 0 1 0 0",
		"sock send 0 0 6162",
		"sock pair 1 2 0",
		"sock creds 2 0 1 0 0",
		"sock setopt 3 1 16 01000000",
		"sock send 2 0 63",
		"sock pair 1 5 0",
		"sock creds 4 0 1 0 0",
		"sock send 4 0 64",
		"sock socket 1 1 0",
		"sock setopt 6 1 16 01000000",
		"sock bind 6 un:@cl",
		"sock listen 6 2",
		"sock socket 1 1 0",
		"sock connect 7 un:@cl",
		"sock send 7 0 65",
		"fork 1",
	}, []string{
		"sock recv 1 0 16 64",
		"sock recv 1 0 16 64",
		"sock recv 3 0 16 64",
		"sock recv 3 0 16 64",
		"sock recv 5 0 16 64",
		"sock setopt 5 1 16 01000000",
		"sock send 4 0 66",
		"sock recv 5 0 16 64",
		"sock accept 6 0",
		"sock recv 8 0 16 64",
		"sock getopt 8 1 16 4",
		"sock peercred 8",
		"sock peercred 7",
		"sock send 0 0 67",
		"sock recv 1 0 16 64",
		"exit 2 0",
		"wait 1 2 0x0",
	}},
	// Named pipes in tmpfs: one with a reader and a writer and unread
	// data, one whose writer closed after writing, and one with only a
	// reader, all shared by a forked child. The restore reads them, opens
	// new readers and writers by path, and closes the last writers.
	{"fifo", []string{
		"fs mount tmpfs",
		"fs open 0 / 0x10000",
		"fs mknod 0 f1 0o10644 0 0",
		"fs open 0 f1 0x800",
		"fs open 0 f1 0x801",
		"sock fwrite 2 616263",
		"sock fread 1 1",
		"sock fwrite 2 6465",
		"fs mknod 0 f2 0o10600 0 0",
		"fs open 0 f2 0x800",
		"fs open 0 f2 0x801",
		"sock fwrite 4 78",
		"close 1 4",
		"fs mknod 0 f3 0o10600 0 0",
		"fs open 0 f3 0x800",
		"fs mknod 0 f4 0o10600 0 0",
		"fs open 0 f4 0x801",
		"fork 1",
	}, []string{
		"sock ready 1",
		"sock ready 2",
		"sock fread 1 16",
		"sock fread 1 16",
		"sock ready 3",
		"sock fread 3 16",
		"sock ready 4",
		"fs openat 0 f3 0x801",
		"sock ready 4",
		"sock fwrite 5 7a",
		"sock fread 4 16",
		"fs openat 0 f1 0x800",
		"sock fwrite 2 7071",
		"sock fread 6 1",
		"sock fread 1 16",
		"close 1 2",
		"sock ready 1",
		"exit 2 0",
		"wait 1 2 0x0",
		"sock ready 1",
		"fs stat 0 f1",
		"fs stat 0 f3",
	}},
	// procfs file descriptions that are not kernfs ones: the checkpoint
	// files of /proc/gvisor (the checkpoint one waits for the next
	// checkpoint again after the restore), a partly read /proc/[pid]/mem
	// and /proc/[pid]/status, and a namespace file.
	{"procckptfds", []string{
		"fork 1",
		"fs mountprocckpt",
		"fs open 0 gvisor/checkpoint 0",
		"fs open 0 gvisor/fscheckpoint 0",
		"fs open 0 1/status 0",
		"sock fread 2 5",
		"fs open 0 1/mem 0",
		"fs open 0 1/ns/net 0",
	}, []string{
		"sock fread 0 16",
		"sock fread 1 16",
		"sock fread 2 8",
		"sock fread 3 8",
		"sock fread 4 8",
		"close 1 0",
	}},
}

// kernelSaveNet names the scenarios whose root network namespace holds a
// netstack (kernelLoNetNS); the others have none.
var kernelSaveNet = map[string]bool{"netlo": true, "netudp": true, "nettcp": true, "procnet": true, "neterrq": true, "procsys": true, "procconf": true, "sysdev": true, "procsysconf": true, "netring": true}

func TestGoldenKernelSave(t *testing.T) {
	dir := os.Getenv("GVX_GOLDEN_KERNELSAVE")
	if dir == "" {
		t.Skip("GVX_GOLDEN_KERNELSAVE is not set")
	}
	oldReader := rand.Reader
	rand.Reader = kernelZeroReader{}
	defer func() { rand.Reader = oldReader }()
	kernelStartFdnotifier(t)
	kernelStartGoferServer()
	// Netstack packets record their arrival time, whose saved form names
	// the zone.
	oldLocal := time.Local
	time.Local = time.UTC
	defer func() { time.Local = oldLocal }()
	// GVX_KERNELSAVE_ONLY names scenarios to run (comma-separated) during
	// development; gen.sh runs them all.
	only := os.Getenv("GVX_KERNELSAVE_ONLY")
	for _, sc := range kernelSaveScenarios {
		if only != "" && !slices.Contains(strings.Split(only, ","), sc.name) {
			continue
		}
		// IPv4 ICMP errors need a nonzero header ID (ipv4 getID), which a
		// random source of zeros never gives.
		kernelLoSecureRNG = nil
		kernelLoNetProtos = kernelSaveNetProtos[sc.name]
		if sc.name == "neterrq" || kernelSaveOnesRNG[sc.name] {
			kernelLoSecureRNG = kernelOnesReader{}
		}
		kernelUseHostinet = kernelSaveHostinet[sc.name]
		kernelShmAddrs = nil
		kernelShmLastID = 0
		kernelBubble(t, func(t *testing.T) {
			f, state := kernelSaveScenario(t, sc.script, kernelSaveNet[sc.name])
			if kernelSaveHook != nil {
				kernelSaveHook(f)
			}
			saved := state
			state = kernelWriteState(t, dir, sc.name+".state", state)
			kernelHostfsAfterSave(f, saved, state)
			kernelExt4WriteImages(f, dir, sc.name)
			// A restore runs in a fresh process, but tcpip keeps dangling
			// endpoints, which kernels save, in a process-wide set.
			kernelDropDangling()
			// Restore the committed stream, which the C# tests load too.
			r := kernelRestore(t, f, state)
			if kernelSaveHook != nil {
				kernelSaveHook(r)
			}
			kernelWriteState(t, dir, sc.name+".reload.state", kernelSave(t, r))
			var out bytes.Buffer
			r.w = bufio.NewWriter(&out)
			if err := r.k.Start(); err != nil {
				t.Fatalf("Start: %v", err)
			}
			r.dump()
			var sf *sockFixture
			for _, line := range sc.restore {
				kernelSaveOp(r, &sf, line)
			}
			r.w.Flush()
			if err := os.WriteFile(filepath.Join(dir, sc.name+".restore.txt"), out.Bytes(), 0o644); err != nil {
				t.Fatal(err)
			}
			kernelGoferShutdown()
			kernelHostfsShutdown()
			kernelDropDangling()
		})
	}
}

// kernelDropDangling empties tcpip's process-wide set of dangling
// endpoints (TCP endpoints that the application closed but that still
// hold a connection, such as one in TIME-WAIT).
func kernelDropDangling() {
	for _, ep := range tcpip.GetDanglingEndpoints() {
		tcpip.DeleteDanglingEndpoint(ep)
	}
}

// kernelSaveErrorScenarios lists scripts after which SaveTo fails. Their
// errors go to errors.txt, one "<name>: <error>" line each.
var kernelSaveErrorScenarios = []struct {
	name   string
	script []string
}{
	// Go cannot save Landlock rulesets and domains yet (vfs.PrepareSave).
	{"landlock", []string{"landlock ruleset 0x1", "landlock ruleset 0x3"}},
}

// TestGoldenKernelSaveErrors writes the errors of the save error scenarios
// to $GVX_GOLDEN_KERNELSAVE/errors.txt.
func TestGoldenKernelSaveErrors(t *testing.T) {
	dir := os.Getenv("GVX_GOLDEN_KERNELSAVE")
	if dir == "" {
		t.Skip("GVX_GOLDEN_KERNELSAVE is not set")
	}
	oldReader := rand.Reader
	rand.Reader = kernelZeroReader{}
	defer func() { rand.Reader = oldReader }()
	var out bytes.Buffer
	for _, sc := range kernelSaveErrorScenarios {
		kernelBubble(t, func(t *testing.T) {
			fs := procfsFeatureSet()
			f := newKernelFixtureOpts(t, bufio.NewWriter(io.Discard), kernelFixtureOpts{bubble: true, featureSet: &fs})
			var sf *sockFixture
			for _, line := range sc.script {
				kernelSaveOp(f, &sf, line)
			}
			f.quiesce()
			f.k.Pause()
			defer f.k.Unpause()
			f.k.ReceiveTaskStates()
			var b bytes.Buffer
			graph := false
			err := f.k.SaveTo(f.k.SupervisorContext(), kernelNopWriteCloser{&b}, nil, nil, false, true, nil, vfs.PrepareSaveOptions{}, &graph)
			if err == nil {
				t.Fatalf("%s: SaveTo succeeded", sc.name)
			}
			fmt.Fprintf(&out, "%s: %v\n", sc.name, err)
		})
	}
	if err := os.WriteFile(filepath.Join(dir, "errors.txt"), out.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
}

// kernelWriteState writes state to dir/name and returns what it wrote. It
// keeps the committed stream when state encodes the same graphs: only map
// order, object numbering, and process-global counters differ.
func kernelWriteState(t *testing.T, dir, name string, state []byte) []byte {
	old, err := os.ReadFile(filepath.Join("..", "..", "tests", "golden", "kernelsave", name))
	mask := statecanon.Mask(kernelProcessGlobalsMask)
	if strings.HasPrefix(name, "goferdirect.") {
		mask = func(typ, field string) bool {
			return kernelProcessGlobalsMask(typ, field) || kernelGoferHostMask(typ, field)
		}
	}
	if strings.HasPrefix(name, "hostfs.") {
		mask = func(typ, field string) bool {
			return kernelProcessGlobalsMask(typ, field) || kernelHostfsHostMask(typ, field)
		}
	}
	if err == nil && statecanon.SameGraphMasked(old, state, mask) {
		state = old
	}
	if err := os.WriteFile(filepath.Join(dir, name), state, 0o644); err != nil {
		t.Fatal(err)
	}
	return state
}

// kernelRestore loads state into a fresh kernel on f's platform and clocks,
// as runsc's restore does (Kernel.LoadFrom into a Kernel holding only its
// platform and main MemoryFile), and returns a fixture for it. The restored
// kernel's tasks are not started.
func kernelRestore(t *testing.T, f *kernelFixture, state []byte) *kernelFixture {
	fd, err := memutil.CreateMemFD("kernel-golden-restore", 0)
	if err != nil {
		t.Fatalf("CreateMemFD: %v", err)
	}
	mf, err := pgalloc.NewMemoryFile(os.NewFile(uintptr(fd), "kernel-golden-restore"), pgalloc.MemoryFileOpts{Accounting: usage.NewMemoryLocked()})
	if err != nil {
		t.Fatalf("NewMemoryFile: %v", err)
	}
	k := &kernel.Kernel{Platform: f.plat}
	k.SetMemoryFile(mf)
	r := &kernelFixture{
		t:      f.t,
		k:      k,
		plat:   f.plat,
		w:      bufio.NewWriter(io.Discard),
		creds:  f.creds,
		names:  make(map[*vfs.FileDescription]string),
		pipes:  f.pipes,
		alt:    f.alt,
		waits:  make(map[kernel.ThreadID]string),
		bubble: f.bubble,
		clocks: f.clocks,
	}
	kernelCur = r
	if err := k.LoadFrom(kernelRestoreContext(f, k.SupervisorContext()), bytes.NewReader(state), nil, nil, kernelLoNetworkArgs{}, f.clocks, &vfs.CompleteRestoreOptions{}, nil); err != nil {
		t.Fatalf("LoadFrom: %v", err)
	}
	return r
}

// kernelSaveScenario runs script on a fresh fixture kernel and returns the
// fixture and its SaveTo output.
func kernelSaveScenario(t *testing.T, script []string, net bool) (*kernelFixture, []byte) {
	kernelKeyNext = 0x100
	fs := procfsFeatureSet()
	opts := kernelFixtureOpts{bubble: true, featureSet: &fs}
	if net {
		opts.netns = kernelLoNetNS
	}
	if kernelUseHostinet {
		opts.netns = kernelHostinetNetNS
	}
	f := newKernelFixtureOpts(t, bufio.NewWriter(io.Discard), opts)
	var sf *sockFixture
	for _, line := range script {
		kernelSaveOp(f, &sf, line)
	}
	f.quiesce()
	return f, kernelSave(t, f)
}

// kernelSaveOp runs one script line. "sock <op>" lines run a socket
// operation of sock_golden_test.go on task 1; the first one maps the
// fixture's scratch buffer.
func kernelSaveOp(f *kernelFixture, sf **sockFixture, line string) {
	if kernelSaveExtraOp != nil && kernelSaveExtraOp(f, sf, line) {
		return
	}
	if rest, ok := strings.CutPrefix(line, "key "); ok {
		kernelKeyOp(f, rest)
		return
	}
	if line == "settle" {
		f.quiesce()
		return
	}
	if line == "presave" {
		// A save that the kernel resumes from; its output is dropped.
		f.quiesce()
		kernelSave(f.t, f)
		f.k.BeforeResume(f.k.SupervisorContext())
		return
	}
	if line == "pty open" {
		kernelPtyOpen(f)
		return
	}
	if rest, ok := strings.CutPrefix(line, "klog "); ok {
		kernelKlogOp(f, rest)
		return
	}
	if rest, ok := strings.CutPrefix(line, "fs "); ok {
		kernelFsOp(f, rest)
		return
	}
	if rest, ok := strings.CutPrefix(line, "host "); ok {
		kernelHostOp(f, rest)
		return
	}
	if rest, ok := strings.CutPrefix(line, "ext4 "); ok {
		kernelExt4Op(f, rest)
		return
	}
	if rest, ok := strings.CutPrefix(line, "gofer "); ok {
		kernelGoferOp(f, rest)
		return
	}
	if rest, ok := strings.CutPrefix(line, "hostfs "); ok {
		kernelHostfsOp(f, rest)
		return
	}
	if rest, ok := strings.CutPrefix(line, "ipc "); ok {
		kernelIpcOp(f, rest)
		return
	}
	if rest, ok := strings.CutPrefix(line, "vfs "); ok {
		kernelVfsOp(f, rest)
		return
	}
	if rest, ok := strings.CutPrefix(line, "landlock ruleset "); ok {
		// A live ruleset that nothing releases.
		handled, err := strconv.ParseUint(rest, 0, 64)
		if err != nil {
			f.t.Fatalf("bad line %q", line)
		}
		f.k.VFS().NewLandlockRuleset(handled)
		return
	}
	rest, ok := strings.CutPrefix(line, "sock ")
	if !ok {
		f.op(line)
		return
	}
	kernelSaveSockFixture(f, sf).sockOp(rest)
}

// kernelSaveExtraOp, if set, runs the script lines that sibling files of
// this test binary add (wgnetlink_golden_test.go: "wg" lines), and reports
// whether it ran line.
var kernelSaveExtraOp func(f *kernelFixture, sf **sockFixture, line string) bool

// kernelSaveHook, if set, runs on each scenario's kernel after its save and
// on the restored kernel before its save.
var kernelSaveHook func(f *kernelFixture)

// kernelSaveSockFixture returns the socket fixture of a kernelsave script,
// which the first socket line creates with the scratch buffer.
func kernelSaveSockFixture(f *kernelFixture, sf **sockFixture) *sockFixture {
	if *sf == nil {
		*sf = &sockFixture{kernelFixture: f, ports: make(map[uint16]int)}
		(*sf).scratch = f.mmap(1)
	}
	return *sf
}

// kernelKlogOp runs one kernel log or reported memory operation: "emit
// <level> <hex>" appends a kernel record, "mem <n>" sets the reported memory,
// and "dump" prints the ring and the reported memory.
func kernelKlogOp(f *kernelFixture, line string) {
	fmt.Fprintf(f.w, "> klog %s\n", line)
	fs := strings.Fields(line)
	var out string
	switch fs[0] {
	case "emit":
		level, _ := strconv.Atoi(fs[1])
		text, _ := hex.DecodeString(fs[2])
		l := f.k.KernelLog()
		l.Printk(level, string(text))
		out = strconv.FormatUint(l.NextSeq(), 10)
	case "mem":
		n, _ := strconv.ParseUint(fs[1], 0, 64)
		f.k.SetReportedMemory(n)
		out = "0"
	case "dump":
		mem, ok := f.k.ReportedMemory()
		out = fmt.Sprintf("mem=%d/%t buflen=%d", mem, ok, f.k.KernelLogBufLen())
		if l := f.k.LookupKernelLog(); l != nil {
			out += fmt.Sprintf(" first=%d next=%d clear=%d", l.FirstSeq(), l.NextSeq(), l.ClearSeq())
			for seq := l.FirstSeq(); seq < l.NextSeq(); seq++ {
				if r, ok := l.Lookup(seq); ok {
					out += fmt.Sprintf(" %d:%d:%d:%d:%s", r.Seq, r.Facility, r.Level, int64(r.Time), hex.EncodeToString([]byte(r.Text)))
				}
			}
		}
	default:
		f.t.Fatalf("unknown klog op %q", line)
	}
	fmt.Fprintf(f.w, "= %s\n", out)
}

// kernelPts holds the devpts mount of each fixture, and kernelPtys the
// number of terminals each has opened.
var (
	kernelPts  = map[*kernelFixture]*vfs.Mount{}
	kernelPtys = map[*kernelFixture]int{}
)

// kernelPtyOpen opens a new pseudoterminal on a disconnected devpts mount
// for task 1: the master (ptmx) and then the replica, which becomes the
// controlling terminal of task 1's session. It prints both descriptors.
func kernelPtyOpen(f *kernelFixture) {
	fmt.Fprintf(f.w, "> pty open\n")
	vfsObj := f.k.VFS()
	mnt := kernelPts[f]
	if mnt == nil {
		vfsObj.MustRegisterFilesystemType(devpts.Name, &devpts.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
		var err error
		mnt, err = vfsObj.MountDisconnected(f.k.SupervisorContext(), f.creds, "", devpts.Name, &vfs.MountOptions{})
		if err != nil {
			f.t.Fatalf("MountDisconnected: %v", err)
		}
		kernelPts[f] = mnt
	}
	idx := kernelPtys[f]
	kernelPtys[f]++
	var out string
	f.run(1, func(t *kernel.Task) {
		root := vfs.MakeVirtualDentry(mnt, mnt.Root())
		open := func(path string) int32 {
			pop := vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(path)}
			file, err := vfsObj.OpenAt(t, t.Credentials(), &pop, &vfs.OpenOptions{Flags: linux.O_RDWR | linux.O_NONBLOCK})
			if err != nil {
				f.t.Fatalf("OpenAt(%q): %v", path, err)
			}
			defer file.DecRef(t)
			fd, err := t.NewFDFrom(0, file, kernel.FDFlags{})
			if err != nil {
				f.t.Fatalf("NewFDFrom: %v", err)
			}
			return fd
		}
		m := open("ptmx")
		r := open(strconv.Itoa(idx))
		out = fmt.Sprintf("%d %d", m, r)
	})
	fmt.Fprintf(f.w, "= %s\n", out)
}

// kernelKeyNext is the next key ID that kernelKeyReader returns. Each
// scenario starts it at 0x100.
var kernelKeyNext uint32

// kernelKeyReader returns kernelKeyNext as a little-endian int32 for each
// 4 bytes read, then increments it, so key IDs do not depend on the run.
type kernelKeyReader struct{}

func (kernelKeyReader) Read(p []byte) (int, error) {
	for i := 0; i+4 <= len(p); i += 4 {
		binary.LittleEndian.PutUint32(p[i:], kernelKeyNext)
		kernelKeyNext++
	}
	return len(p), nil
}

// kernelKeyOp runs one key operation on a task and prints the key:
// "join <tid> <desc>" joins a session keyring ("-" for an anonymous one)
// and "lookup <tid> <id>" looks a key up (-3 is the session keyring).
func kernelKeyOp(f *kernelFixture, line string) {
	fmt.Fprintf(f.w, "> key %s\n", line)
	fs := strings.Fields(line)
	tid, _ := strconv.Atoi(fs[1])
	var out string
	f.run(tid, func(t *kernel.Task) {
		old := rand.Reader
		rand.Reader = kernelKeyReader{}
		defer func() { rand.Reader = old }()
		var key *auth.Key
		var err error
		switch fs[0] {
		case "join":
			var desc *string
			if fs[2] != "-" {
				desc = &fs[2]
			}
			key, err = t.JoinSessionKeyring(desc)
		case "lookup":
			id, _ := strconv.Atoi(fs[2])
			key, err = t.LookupKey(auth.KeySerial(id))
		default:
			f.t.Fatalf("unknown key op %q", line)
		}
		if err != nil {
			out = strconv.FormatInt(kernelErrno(err), 10)
			return
		}
		out = fmt.Sprintf("%d %#x %q %d %d", key.ID, uint64(key.Permissions()), key.Description, key.KUID(), key.KGID())
	})
	fmt.Fprintf(f.w, "= %s\n", out)
}

// kernelSave pauses the fixture's kernel and saves it with the wire engine.
func kernelSave(t *testing.T, f *kernelFixture) []byte {
	f.k.Pause()
	defer f.k.Unpause()
	f.k.ReceiveTaskStates()
	kernelSortCgroupSlots(f.k)
	var b bytes.Buffer
	graph := false
	if err := f.k.SaveTo(f.k.SupervisorContext(), kernelNopWriteCloser{&b}, nil, nil, false, true, nil, vfs.PrepareSaveOptions{ValidateMetadata: kernelGoferValidate[f]}, &graph); err != nil {
		t.Fatalf("SaveTo: %v", err)
	}
	return b.Bytes()
}

// kernelField returns the settable field name of the addressable struct v.
func kernelField(v reflect.Value, name string) reflect.Value {
	f := v.FieldByName(name)
	return reflect.NewAt(f.Type(), unsafe.Pointer(f.UnsafeAddr())).Elem()
}

// kernelSortCgroupSlots orders the children of the cgroup2fs root by inode
// number. kernfs.OrderedChildren.Populate inserts the children of a map in
// Go's random iteration order; the port inserts them in creation order,
// which is inode number order.
func kernelSortCgroupSlots(k *kernel.Kernel) {
	ns := kernelField(reflect.ValueOf(k).Elem(), "rootCgroupNamespace")
	if ns.IsNil() {
		return
	}
	root := kernelField(ns.Elem(), "root")
	if root.IsNil() {
		return
	}
	kernelSortSlots(kernelField(root.Elem().Elem(), "OrderedChildren"))
}

// kernelSortSlots relinks the slot list of a kernfs.OrderedChildren in
// inode number order.
func kernelSortSlots(oc reflect.Value) {
	order := kernelField(oc, "order")
	var slots []reflect.Value
	for s := kernelField(order, "head"); !s.IsNil(); s = kernelField(kernelField(s.Elem(), "slotEntry"), "next") {
		// Copy the pointer: s addresses the field that relinking rewrites.
		c := reflect.New(s.Type()).Elem()
		c.Set(s)
		slots = append(slots, c)
	}
	ino := func(s reflect.Value) uint64 {
		i := kernelField(s.Elem(), "inode").Interface()
		// procfs's taskOwnedInode wraps the inode that has the number.
		for {
			if n, ok := i.(interface{ Ino() uint64 }); ok {
				return n.Ino()
			}
			i = kernelField(reflect.ValueOf(i).Elem(), "Inode").Interface()
		}
	}
	sort.SliceStable(slots, func(i, j int) bool { return ino(slots[i]) < ino(slots[j]) })
	for i, s := range slots {
		e := kernelField(s.Elem(), "slotEntry")
		prev, next := reflect.Zero(s.Type()), reflect.Zero(s.Type())
		if i > 0 {
			prev = slots[i-1]
		}
		if i+1 < len(slots) {
			next = slots[i+1]
		}
		kernelField(e, "prev").Set(prev)
		kernelField(e, "next").Set(next)
	}
	if len(slots) > 0 {
		kernelField(order, "head").Set(slots[0])
		kernelField(order, "tail").Set(slots[len(slots)-1])
	}
}

// kernelLoNetNS builds a root network namespace whose netstack has the
// protocols and options of runsc's sandbox stack and only a loopback NIC:
// lo (NIC 1) with 127.0.0.1/8 and ::1/128.
func kernelLoNetNS(userNS *auth.UserNamespace) *inet.Namespace {
	protos := []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol, arp.NewProtocol}
	if kernelLoNetProtos != nil {
		protos = kernelLoNetProtos
	}
	s := stack.New(stack.Options{
		NetworkProtocols:   protos,
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol4, icmp.NewProtocol6},
		HandleLocal:        true,
		RawFactory:         raw.EndpointFactory{},
		SecureRNG:          kernelLoSecureRNG,
	})
	sack := tcpip.TCPSACKEnabled(true)
	if err := s.SetTransportProtocolOption(tcp.ProtocolNumber, &sack); err != nil {
		panic(fmt.Sprintf("SACK: %v", err))
	}
	ttl := tcpip.DefaultTTLOption(netstack.DefaultTTL)
	if err := s.SetNetworkProtocolOption(ipv4.ProtocolNumber, &ttl); err != nil {
		panic(fmt.Sprintf("TTL: %v", err))
	}
	if err := s.SetNetworkProtocolOption(ipv6.ProtocolNumber, &ttl); err != nil {
		panic(fmt.Sprintf("TTL: %v", err))
	}
	mrb := tcpip.TCPModerateReceiveBufferOption(true)
	if err := s.SetTransportProtocolOption(tcp.ProtocolNumber, &mrb); err != nil {
		panic(fmt.Sprintf("moderate receive buffer: %v", err))
	}
	kernelLoConfigure(s)
	return inet.NewRootNamespace(netstack.NewStack(s, 1), nil, userNS)
}

// kernelLoConfigure creates the loopback NIC of kernelLoNetNS on s, with its
// addresses and routes.
func kernelLoConfigure(s *stack.Stack) {
	if err := s.CreateNICWithOptions(1, loopback.New(), stack.NICOptions{Name: "lo"}); err != nil {
		panic(fmt.Sprintf("lo: %v", err))
	}
	lo6 := tcpip.AddrFrom16([16]byte{15: 1})
	for _, a := range []tcpip.ProtocolAddress{
		{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: tcpip.AddressWithPrefix{Address: tcpip.AddrFrom4([4]byte{127, 0, 0, 1}), PrefixLen: 8}},
		{Protocol: ipv6.ProtocolNumber, AddressWithPrefix: tcpip.AddressWithPrefix{Address: lo6, PrefixLen: 128}},
	} {
		if err := s.AddProtocolAddress(1, a, stack.AddressProperties{}); err != nil {
			panic(fmt.Sprintf("AddProtocolAddress: %v", err))
		}
	}
	lo4, _ := tcpip.NewSubnet(tcpip.AddrFrom4([4]byte{127, 0, 0, 0}), tcpip.MaskFromBytes([]byte{255, 0, 0, 0}))
	s.SetRouteTable([]tcpip.Route{
		{Destination: lo4, NIC: 1},
		{Destination: lo6.WithPrefix().Subnet(), NIC: 1},
	})
}

// kernelLoNetworkArgs configures a restored netstack as runsc's restore
// does after Stack.ResetConfig: it creates the loopback NIC again.
type kernelLoNetworkArgs struct{}

func (kernelLoNetworkArgs) ConfigureNetwork(st inet.Stack) error {
	// The host network stack has no configuration.
	if ns, ok := st.(*netstack.Stack); ok {
		kernelLoConfigure(ns.Stack)
	}
	return nil
}

// kernelProcessGlobalsMask names the saved fields whose values come from
// process-global counters that earlier scenarios advance: the ID of a PID
// namespace (kernel.lastPIDNSID), the tmpfs size limits derived from host
// memory, and the host FD of a gofer connection. Which scenarios run before
// a save, and in what order their kernels make PID namespaces, varies with
// the host and the run, so a golden stream is kept while only these change.
// tests/Gvx.Tests/KernelSaveGoldenTests.cs (ProcessGlobals) masks the same
// fields.
func kernelProcessGlobalsMask(typ, field string) bool {
	switch typ {
	case "pkg/sentry/kernel.PIDNamespace":
		return field == "id"
	case "pkg/sentry/fsimpl/tmpfs.filesystem":
		return field == "maxSizeInPages" || field == "maxInodes"
	case "pkg/sentry/fsimpl/gofer.filesystemOptions":
		return field == "fd"
	}
	return false
}
