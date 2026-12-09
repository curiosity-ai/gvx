package kernelgolden

// The host console pty of the kernelsave scenarios ("host console" and the
// lines that follow it in kernel_savehost_test.go).

import (
	"golang.org/x/sys/unix"

	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/host"
)

// kernelHostTTY holds the console TTY file of each fixture.
var kernelHostTTY = map[*kernelFixture]*host.TTYFileDescription{}

// kernelHostScratch holds the region each fixture maps for ioctl arguments.
var kernelHostScratch = map[*kernelFixture]hostarch.Addr{}

// kernelHostTTYMasterFD is the host fd of the console's pty master; a
// restore's pty master sits 100 above it. kernelHostTTYMaster and
// kernelHostTTYReplica are the host fds of the newest console pty.
const kernelHostTTYMasterFD = 4090

var kernelHostTTYMaster, kernelHostTTYReplica int

// kernelHostPoll waits until fd is readable, retrying EINTR.
func kernelHostPoll(f *kernelFixture, fd int) {
	pfd := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	for {
		n, err := unix.Poll(pfd, 20000)
		if err == unix.EINTR {
			continue
		}
		if err != nil || n == 0 {
			f.t.Fatalf("poll(%d): %d %v", fd, n, err)
		}
		return
	}
}

// kernelHostPty opens a host pty in raw mode, with its replica at host fd
// replicaTo and its master at masterTo, makes it the newest console pty,
// and returns both fds.
func kernelHostPty(f *kernelFixture, replicaTo, masterTo int) (int, int) {
	master, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		f.t.Fatalf("open ptmx: %v", err)
	}
	if err := unix.IoctlSetPointerInt(master, unix.TIOCSPTLCK, 0); err != nil {
		f.t.Fatalf("TIOCSPTLCK: %v", err)
	}
	r, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(master), unix.TIOCGPTPEER, unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC)
	if errno != 0 {
		f.t.Fatalf("TIOCGPTPEER: %v", errno)
	}
	replica := int(r)
	tio, err := unix.IoctlGetTermios(replica, unix.TCGETS)
	if err != nil {
		f.t.Fatalf("TCGETS: %v", err)
	}
	// cfmakeraw(3).
	tio.Iflag &^= unix.IGNBRK | unix.BRKINT | unix.PARMRK | unix.ISTRIP | unix.INLCR | unix.IGNCR | unix.ICRNL | unix.IXON
	tio.Oflag &^= unix.OPOST
	tio.Lflag &^= unix.ECHO | unix.ECHONL | unix.ICANON | unix.ISIG | unix.IEXTEN
	tio.Cflag &^= unix.CSIZE | unix.PARENB
	tio.Cflag |= unix.CS8
	tio.Cc[unix.VMIN] = 1
	tio.Cc[unix.VTIME] = 0
	if err := unix.IoctlSetTermios(replica, unix.TCSETS, tio); err != nil {
		f.t.Fatalf("TCSETS: %v", err)
	}
	kernelHostTTYMaster = kernelHostPin(f, master, masterTo)
	kernelHostTTYReplica = kernelHostPin(f, replica, replicaTo)
	return kernelHostTTYMaster, kernelHostTTYReplica
}
