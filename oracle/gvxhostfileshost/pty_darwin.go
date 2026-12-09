//go:build ignore

package main

import (
	"fmt"
	"os"
	"unsafe"

	"golang.org/x/sys/unix"
)

// openPTY opens a pseudo-terminal pair through /dev/ptmx (posix_openpt,
// grantpt, unlockpt, and ptsname as ioctls).
func openPTY() (*os.File, *os.File, string, error) {
	m, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		return nil, nil, "", err
	}
	fd := m.Fd()
	for _, req := range []uintptr{unix.TIOCPTYGRANT, unix.TIOCPTYUNLK} {
		if _, _, errno := unix.Syscall(unix.SYS_IOCTL, fd, req, 0); errno != 0 {
			m.Close()
			return nil, nil, "", errno
		}
	}
	var buf [128]byte
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, fd, unix.TIOCPTYGNAME, uintptr(unsafe.Pointer(&buf[0]))); errno != 0 {
		m.Close()
		return nil, nil, "", errno
	}
	name := unix.ByteSliceToString(buf[:])
	s, err := os.OpenFile(name, os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		m.Close()
		return nil, nil, "", err
	}
	return m, s, name, nil
}

func setWinsize(f *os.File, rows, cols uint16) error {
	return unix.IoctlSetWinsize(int(f.Fd()), unix.TIOCSWINSZ, &unix.Winsize{Row: rows, Col: cols})
}

func termState(f *os.File) string {
	t, err := unix.IoctlGetTermios(int(f.Fd()), unix.TIOCGETA)
	if err != nil {
		return "error"
	}
	return fmt.Sprintf("iflag=%#x oflag=%#x cflag=%#x lflag=%#x vmin=%d vtime=%d", t.Iflag, t.Oflag, t.Cflag, t.Lflag, t.Cc[unix.VMIN], t.Cc[unix.VTIME])
}

// The helper commands of helperLines on this host.
var (
	helperExitPath    = "/bin/sh"
	helperExitArgs    = []string{"-c", "exit 3"}
	helperSleepPath   = "/bin/sleep"
	helperSleepArgs   = []string{"30"}
	helperMissingPath = "/nonexistent-gvx/helper"
)
