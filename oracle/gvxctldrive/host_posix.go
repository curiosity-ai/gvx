//go:build !windows

package gvxctldrive

import (
	"runtime"
	"syscall"
)

func pipeFDs() (int, int, error) {
	var p [2]int
	if err := syscall.Pipe(p[:]); err != nil {
		return -1, -1, err
	}
	return p[0], p[1], nil
}

func readFD(fd int, b []byte) (int, error) {
	for {
		n, err := syscall.Read(fd, b)
		if err == syscall.EINTR {
			continue
		}
		return n, err
	}
}

func writeFD(fd int, b []byte) { syscall.Write(fd, b) }

func closeFD(fd int) { syscall.Close(fd) }

// errnoCodes lists every errno of the host.
func errnoCodes() []int {
	n := 133
	if runtime.GOOS == "darwin" {
		n = 106
	}
	out := make([]int, 0, n+1)
	for i := 0; i <= n; i++ {
		out = append(out, i)
	}
	return out
}

func errnoOf(n int) error { return syscall.Errno(n) }

// tokenSDDL is empty on Unix hosts.
func tokenSDDL(path string) string { return "" }
