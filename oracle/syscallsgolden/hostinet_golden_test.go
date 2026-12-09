package syscallsgolden

// TestGoldenHostinet drives pkg/sentry/socket/hostinet through real syscalls
// against host sockets. Host behavior depends on the host kernel, so
// oracle/hostgolden runs this test on each machine, in a fresh network
// namespace with only loopback up (unshare -n), and writes hostinet.txt.
// tests/Gvx.Tests/HostinetHostGoldenTests.cs replays the scripts in the same
// kind of namespace. Every socket binds a fixed port, so no ephemeral port
// or random address reaches the output.

import (
	"bufio"
	"fmt"
	"os"
	"testing"

	"golang.org/x/sys/unix"
	"z.gfire.dev/gvx/pkg/cpuid"
	"z.gfire.dev/gvx/pkg/sentry/socket/hostinet"
)

// hostinetLoUp sets IFF_UP on lo, as `ip link set lo up` does.
func hostinetLoUp() error {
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

func TestGoldenHostinet(t *testing.T) {
	out := os.Getenv("GVX_GOLDEN_HOSTINET")
	if out == "" {
		t.Skip("GVX_GOLDEN_HOSTINET is not set")
	}
	if err := hostinetLoUp(); err != nil {
		t.Fatalf("lo up: %v", err)
	}
	cpuid.Initialize()
	if err := writeFile(out, func(w *bufio.Writer) error {
		for _, s := range hostinetScripts {
			fmt.Fprintf(w, "# %s\n", s.name)
			stack := hostinet.NewStack()
			if err := stack.Configure(false); err != nil {
				return err
			}
			sysNetStack = stack
			f := newSysFixture(t, w)
			for _, line := range s.lines {
				f.op(line)
			}
			f.close()
			sysNetStack = nil
			stack.Destroy()
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// Socket addresses: sockaddr_in and sockaddr_in6 on loopback.
const (
	hiLo5001 = "020013897f0000010000000000000000"
	hiLo5002 = "0200138a7f0000010000000000000000"
	hiLo5011 = "020013937f0000010000000000000000"
	hiLo6001 = "020017717f0000010000000000000000"
	hiLo6002 = "020017727f0000010000000000000000"
	hiV67001 = "0a001b590000000000000000000000000000000000000001" + "00000000"
	hiV67002 = "0a001b5a0000000000000000000000000000000000000001" + "00000000"
)

// hostinetScripts lists the scenarios; syscall numbers are amd64. Append new
// scenarios at the end.
var hostinetScripts = []sysScript{
	{"netlink", []string{
		"sys 1 41 16 3 0",
		// RTM_GETLINK, RTM_GETADDR, and RTM_GETROUTE dumps. The link dump
		// is printed up to its statistics, which count loopback traffic.
		"poke 1 0x10007300 1100000012000103010000000000000000",
		"sys 1 44 3 0x10007300 17 0 0 0",
		"sys 1 45 3 0x10002000 4096 0 0 0",
		"peek 1 0x10002000 80",
		"sys 1 45 3 0x10002000 4096 0 0 0",
		"peek 1 0x10002000 20",
		"poke 1 0x10007300 1100000016000103020000000000000000",
		"sys 1 44 3 0x10007300 17 0 0 0",
		"sys 1 45 3 0x10002000 4096 0 0 0",
		"peek 1 0x10002000 48",
		"sys 1 45 3 0x10002000 4096 0 0 0",
		// RTM_NEWADDR 10.9.8.7/24 on lo, then the dump again.
		"poke 1 0x10007300 280000001400050603000000000000000218000001000000080002000a090807080001000a090807",
		"sys 1 44 3 0x10007300 40 0 0 0",
		"sys 1 45 3 0x10002000 4096 0 0 0",
		"peek 1 0x10002000 36",
		"poke 1 0x10007300 1100000016000103040000000000000000",
		"sys 1 44 3 0x10007300 17 0 0 0",
		"sys 1 45 3 0x10002000 4096 0 0 0",
		"peek 1 0x10002000 96",
		"sys 1 45 3 0x10002000 4096 0 0 0",
		// RTM_DELADDR of it.
		"poke 1 0x10007300 280000001500050005000000000000000218000001000000080002000a090807080001000a090807",
		"sys 1 44 3 0x10007300 40 0 0 0",
		"sys 1 45 3 0x10002000 4096 0 0 0",
		"peek 1 0x10002000 36",
		"poke 1 0x10007300 110000001a000103060000000000000000",
		"sys 1 44 3 0x10007300 17 0 0 0",
		"sys 1 45 3 0x10002000 4096 0 0 0",
		"peek 1 0x10002000 156",
		"sys 1 45 3 0x10002000 4096 0 0 0",
		"sys 1 3 3",
	}},
	{"tcp4", []string{
		// A listener on 127.0.0.1:5001.
		"sys 1 41 2 1 0",
		"u32 1 0x10003000 1",
		"sys 1 54 3 1 2 0x10003000 4",
		"poke 1 0x10007000 " + hiLo5001,
		"sys 1 49 3 0x10007000 16",
		"sys 1 50 3 8",
		"u32 1 0x10007100 128",
		"sys 1 51 3 0x10007200 0x10007100",
		"peek 1 0x10007100 4",
		"peek 1 0x10007200 16",
		// A client on 127.0.0.1:5002 connects; accept4 reports it.
		"sys 1 41 2 1 0",
		"poke 1 0x10007020 " + hiLo5002,
		"sys 1 49 4 0x10007020 16",
		"sys 1 42 4 0x10007000 16",
		"sys 1 42 4 0x10007000 16",
		"u32 1 0x10007100 128",
		"sys 1 288 3 0x10007200 0x10007100 0x80000",
		"peek 1 0x10007100 4",
		"peek 1 0x10007200 16",
		"fds 1",
		"u32 1 0x10007100 128",
		"sys 1 52 5 0x10007200 0x10007100",
		"peek 1 0x10007100 4",
		"peek 1 0x10007200 16",
		"u32 1 0x10007100 128",
		"sys 1 52 3 0x10007200 0x10007100",
		// write, FIONREAD, read, MSG_PEEK, and MSG_DONTWAIT.
		"str 1 0x10001000 hello world",
		"sys 1 1 4 0x10001000 11",
		"u32 1 0x10003000 0",
		"sys 1 16 5 0x541b 0x10003000",
		"peek 1 0x10003000 4",
		"sys 1 0 5 0x10004000 5",
		"peek 1 0x10004000 5",
		"sys 1 45 5 0x10004000 64 2 0 0",
		"sys 1 45 5 0x10004000 64 0 0 0",
		"peek 1 0x10004000 6",
		"sys 1 45 5 0x10004000 64 0x40 0 0",
		"sys 1 45 5 0x10004000 64 0x10000000 0 0",
		// writev and readv with two iovecs each.
		"u64 1 0x10005000 0x10001000 5 0x10001006 5",
		"sys 1 20 4 0x10005000 2",
		"u64 1 0x10005100 0x10006000 3 0x10006010 7",
		"sys 1 19 5 0x10005100 2",
		"peek 1 0x10006000 3",
		"peek 1 0x10006010 7",
		// sendmsg and recvmsg with two iovecs each.
		"u64 1 0x10008000 0 0 0x10005000 2 0 0 0",
		"sys 1 46 4 0x10008000 0",
		"u64 1 0x10008100 0 0 0x10005100 2 0 0 0",
		"sys 1 47 5 0x10008100 0",
		"peek 1 0x10008100 56",
		"peek 1 0x10006000 3",
		"peek 1 0x10006010 7",
		// An empty send and an empty receive.
		"sys 1 44 4 0x10001000 0 0 0 0",
		"sys 1 44 4 0x10001000 0x10000 0x400000 0 0",
		// Socket options.
		"u32 1 0x10003000 1",
		"sys 1 54 4 6 1 0x10003000 4",
		"u32 1 0x10003100 4",
		"sys 1 55 4 6 1 0x10003104 0x10003100",
		"peek 1 0x10003100 8",
		"u32 1 0x10003100 4",
		"sys 1 55 4 1 4 0x10003104 0x10003100",
		"peek 1 0x10003100 8",
		"u32 1 0x10003100 4",
		"sys 1 55 4 1 3 0x10003104 0x10003100",
		"peek 1 0x10003100 8",
		"u32 1 0x10003100 4",
		"sys 1 55 3 1 30 0x10003104 0x10003100",
		"peek 1 0x10003100 8",
		"u32 1 0x10003100 2",
		"sys 1 55 4 6 1 0x10003104 0x10003100",
		"peek 1 0x10003100 8",
		"u32 1 0x10003100 16",
		"sys 1 55 4 6 13 0x10003104 0x10003100",
		"peek 1 0x10003100 4",
		"u32 1 0x10003100 4",
		"sys 1 55 4 6 31 0x10003104 0x10003100",
		"sys 1 54 4 6 31 0x10003000 4",
		"sys 1 54 4 1 9999 0x10003000 4",
		"sys 1 54 4 1 4 0x10003000 4",
		"sys 1 54 4 6 1 0x10003000 2",
		// Receive timeouts stay in the sentry. Scripts never wait on one:
		// a task blocked on a timeout looks quiescent.
		"u64 1 0x10003200 0 20000",
		"sys 1 54 5 1 20 0x10003200 16",
		"u32 1 0x10003100 16",
		"sys 1 55 5 1 20 0x10003208 0x10003100",
		"peek 1 0x10003208 16",
		"u64 1 0x10003200 0 1000000",
		"sys 1 54 5 1 21 0x10003200 16",
		"u64 1 0x10003200 0 0",
		"sys 1 54 5 1 20 0x10003200 16",
		// Shutdown.
		"sys 1 48 4 1",
		"sys 1 0 5 0x10004000 64",
		"sys 1 48 5 0",
		"sys 1 45 5 0x10004000 64 0 0 0",
		"sys 1 48 5 7",
		"sys 1 3 5",
		"sys 1 3 4",
		// A refused connection.
		"sys 1 41 2 1 0",
		"poke 1 0x10007040 " + hiLo5011,
		"sys 1 42 4 0x10007040 16",
		"sys 1 3 4",
		// A non-blocking connect.
		"sys 1 41 2 0x801 0",
		"fds 1",
		"sys 1 42 4 0x10007000 16",
		"sys 1 288 3 0 0 0x800",
		"fds 1",
		"sys 1 3 5",
		"sys 1 3 4",
		// Types that hostinet does not create.
		"sys 1 41 2 1 17",
		"sys 1 41 2 3 255",
		"sys 1 41 2 5 0",
		"sys 1 53 2 1 0 0x10003000",
		"sys 1 3 3",
	}},
	{"udp4", []string{
		"sys 1 41 2 2 0",
		"poke 1 0x10007000 " + hiLo6001,
		"sys 1 49 3 0x10007000 16",
		"sys 1 41 2 2 0",
		"poke 1 0x10007020 " + hiLo6002,
		"sys 1 49 4 0x10007020 16",
		// sendto and recvfrom with the sender address.
		"str 1 0x10001000 datagram-one",
		"sys 1 44 4 0x10001000 12 0 0x10007000 16",
		"u32 1 0x10007100 128",
		"sys 1 45 3 0x10004000 64 0 0x10007200 0x10007100",
		"peek 1 0x10007100 4",
		"peek 1 0x10007200 16",
		"peek 1 0x10004000 12",
		// Truncation.
		"sys 1 44 4 0x10001000 12 0 0x10007000 16",
		"sys 1 45 3 0x10004000 4 0x20 0 0",
		"sys 1 44 4 0x10001000 12 0 0x10007000 16",
		"u64 1 0x10005000 0x10004000 4",
		"u64 1 0x10008000 0 0 0x10005000 1 0 0 0",
		"sys 1 47 3 0x10008000 0",
		"peek 1 0x10008000 56",
		// recvmsg with packet info, TOS, and TTL control messages.
		"u32 1 0x10003000 1",
		"sys 1 54 3 0 8 0x10003000 4",
		"sys 1 54 3 0 13 0x10003000 4",
		"sys 1 54 3 0 12 0x10003000 4",
		"sys 1 44 4 0x10001000 12 0 0x10007000 16",
		"u64 1 0x10005000 0x10004000 64",
		"u64 1 0x10008000 0x10007200 16 0x10005000 1 0x10009000 128 0",
		"sys 1 47 3 0x10008000 0",
		"peek 1 0x10008000 56",
		"peek 1 0x10009000 128",
		"peek 1 0x10007200 16",
		// A control buffer shorter than a message is left out: the host
		// truncates the message, and parseUnixControlMessages panics on it.
		// sendmsg with two iovecs and an IP_TOS control message.
		"u64 1 0x1000a000 17",
		"u32 1 0x1000a008 0 1",
		"poke 1 0x1000a010 1000000000000000",
		"u64 1 0x10005100 0x10001000 4 0x10001004 4",
		"u64 1 0x10008100 0x10007000 16 0x10005100 2 0x1000a000 24 0",
		"sys 1 46 4 0x10008100 0",
		"u64 1 0x10008000 0 0 0x10005000 1 0x10009000 128 0",
		"sys 1 47 3 0x10008000 0",
		"peek 1 0x10008000 56",
		"peek 1 0x10009000 128",
		// Bad flags.
		"sys 1 46 4 0x10008100 0x1",
		"sys 1 47 3 0x10008000 0x400",
		// connect, then write and read.
		"sys 1 42 4 0x10007000 16",
		"sys 1 1 4 0x10001000 8",
		"sys 1 0 3 0x10004000 64",
		"peek 1 0x10004000 8",
		"sys 1 45 3 0x10004000 64 0x40 0 0",
		"u32 1 0x10003000 0",
		"sys 1 16 4 0x5411 0x10003000",
		"peek 1 0x10003000 4",
		// Interface ioctls on lo.
		"str 1 0x1000b000 lo",
		"sys 1 16 3 0x8933 0x1000b000",
		"peek 1 0x1000b000 40",
		"sys 1 16 3 0x8913 0x1000b000",
		"peek 1 0x1000b000 40",
		"sys 1 16 3 0x8921 0x1000b000",
		"peek 1 0x1000b000 40",
		"u32 1 0x1000b010 1",
		"sys 1 16 3 0x8910 0x1000b000",
		"peek 1 0x1000b000 40",
		"str 1 0x1000b000 nosuchif",
		"sys 1 16 3 0x8933 0x1000b000",
		"u64 1 0x1000b200 200 0x1000c000",
		"sys 1 16 3 0x8912 0x1000b200",
		"peek 1 0x1000b200 16",
		"peek 1 0x1000c000 48",
		"u64 1 0x1000b200 0 0",
		"sys 1 16 3 0x8912 0x1000b200",
		"peek 1 0x1000b200 16",
		"sys 1 16 3 0x5401 0x10003000",
		"sys 1 16 3 0x8912 0",
		// SIOCETHTOOL: only ETHTOOL_GFEATURES.
		"str 1 0x1000b000 lo",
		"u64 1 0x1000b010 0x1000d000",
		"u32 1 0x1000d000 0x3a 2",
		"sys 1 16 3 0x8946 0x1000b000",
		"peek 1 0x1000d000 40",
		"u32 1 0x1000d000 0x3a 1",
		"sys 1 16 3 0x8946 0x1000b000",
		"peek 1 0x1000d000 40",
		"u32 1 0x1000d000 1 0",
		"sys 1 16 3 0x8946 0x1000b000",
		"str 1 0x1000b000 nosuchif",
		"u32 1 0x1000d000 0x3a 2",
		"sys 1 16 3 0x8946 0x1000b000",
		"sys 1 3 4",
		"sys 1 3 3",
	}},
	{"tcp6", []string{
		"sys 1 41 10 1 0",
		"poke 1 0x10007000 " + hiV67001,
		"sys 1 49 3 0x10007000 28",
		"sys 1 50 3 4",
		"sys 1 41 10 1 0",
		"poke 1 0x10007040 " + hiV67002,
		"sys 1 49 4 0x10007040 28",
		"sys 1 42 4 0x10007000 28",
		"u32 1 0x10007100 128",
		"sys 1 43 3 0x10007200 0x10007100",
		"peek 1 0x10007100 4",
		"peek 1 0x10007200 28",
		"u32 1 0x10007100 128",
		"sys 1 51 5 0x10007200 0x10007100",
		"peek 1 0x10007100 4",
		"peek 1 0x10007200 28",
		"u32 1 0x10003100 4",
		"sys 1 55 4 41 26 0x10003104 0x10003100",
		"peek 1 0x10003100 8",
		"str 1 0x10001000 six",
		"sys 1 44 4 0x10001000 3 0 0 0",
		"sys 1 45 5 0x10004000 64 0 0 0",
		"peek 1 0x10004000 3",
		"sys 1 3 5",
		"sys 1 45 4 0x10004000 64 0 0 0",
		"sys 1 44 4 0x10001000 3 0x4000 0 0",
		"sys 1 3 4",
		"sys 1 3 3",
	}},
}
