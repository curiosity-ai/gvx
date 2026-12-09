//go:build ignore

package main

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// openPTY opens a pseudo-terminal pair through /dev/ptmx.
func openPTY() (*os.File, *os.File, string, error) {
	m, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		return nil, nil, "", err
	}
	if err := unix.IoctlSetPointerInt(int(m.Fd()), unix.TIOCSPTLCK, 0); err != nil {
		m.Close()
		return nil, nil, "", err
	}
	n, err := unix.IoctlGetInt(int(m.Fd()), unix.TIOCGPTN)
	if err != nil {
		m.Close()
		return nil, nil, "", err
	}
	name := fmt.Sprintf("/dev/pts/%d", n)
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
	t, err := unix.IoctlGetTermios(int(f.Fd()), unix.TCGETS)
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
