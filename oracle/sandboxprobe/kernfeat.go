//go:build linux

package main

// kernfeat prints the user-visible results of kernel features that gVisor
// implements partly: keyrings (keyctl, add_key, request_key), seccomp
// without user notification, the Pid and NSpid lines of pidfd fdinfo, the
// Seccomp line of status, and the absent kcov file.

import (
	"fmt"
	"os"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

// kfResult prints the errno of a failed call, else ok, or r when ok is empty.
func kfResult(name string, r uintptr, errno unix.Errno, ok string) {
	if errno != 0 {
		fmt.Printf("%s: errno %d\n", name, int(errno))
		return
	}
	if ok == "" {
		fmt.Printf("%s: %d\n", name, int64(r))
		return
	}
	fmt.Printf("%s: %s\n", name, ok)
}

func kernfeat() {
	// Session keyrings. Key IDs are random, so only their sign prints.
	id, _, errno := unix.Syscall(unix.SYS_KEYCTL, unix.KEYCTL_GET_KEYRING_ID, uintptr(0xfffffffd) /* KEY_SPEC_SESSION_KEYRING */, 1)
	kfResult("keyctl get session", id, errno, "positive")
	buf := make([]byte, 128)
	n, _, errno := unix.Syscall6(unix.SYS_KEYCTL, unix.KEYCTL_DESCRIBE, id, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), 0, 0)
	if errno == 0 && n > 0 {
		fmt.Printf("keyctl describe: %q\n", strings.TrimRight(string(buf[:n]), "\x00"))
	} else {
		kfResult("keyctl describe", n, errno, "")
	}
	name := []byte("kfring\x00")
	id2, _, errno := unix.Syscall(unix.SYS_KEYCTL, unix.KEYCTL_JOIN_SESSION_KEYRING, uintptr(unsafe.Pointer(&name[0])), 0)
	kfResult("keyctl join", id2, errno, "positive")
	n, _, errno = unix.Syscall6(unix.SYS_KEYCTL, unix.KEYCTL_DESCRIBE, id2, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), 0, 0)
	if errno == 0 && n > 0 {
		fmt.Printf("keyctl describe: %q\n", strings.TrimRight(string(buf[:n]), "\x00"))
	} else {
		kfResult("keyctl describe", n, errno, "")
	}
	_, _, errno = unix.Syscall(unix.SYS_KEYCTL, unix.KEYCTL_SETPERM, id2, 0x3f010000)
	kfResult("keyctl setperm", 0, errno, "")
	_, _, errno = unix.Syscall(unix.SYS_KEYCTL, unix.KEYCTL_CLEAR, id2, 0)
	kfResult("keyctl clear", 0, errno, "")
	typ := []byte("user\x00")
	desc := []byte("kfkey\x00")
	_, _, errno = unix.Syscall6(unix.SYS_ADD_KEY, uintptr(unsafe.Pointer(&typ[0])), uintptr(unsafe.Pointer(&desc[0])), uintptr(unsafe.Pointer(&buf[0])), 4, uintptr(0xfffffffd), 0)
	kfResult("add_key", 0, errno, "")
	_, _, errno = unix.Syscall6(unix.SYS_REQUEST_KEY, uintptr(unsafe.Pointer(&typ[0])), uintptr(unsafe.Pointer(&desc[0])), 0, 0, 0, 0)
	kfResult("request_key", 0, errno, "")

	// Seccomp user notification is not implemented.
	prog := []unix.SockFilter{{Code: 0x06, K: 0x7fff0000}}
	fprog := unix.SockFprog{Len: 1, Filter: &prog[0]}
	_, _, errno = unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_NEW_LISTENER, uintptr(unsafe.Pointer(&fprog)))
	kfResult("seccomp new listener", 0, errno, "")
	_, _, errno = unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_GET_NOTIF_SIZES, 0, uintptr(unsafe.Pointer(&buf[0])))
	kfResult("seccomp notif sizes", 0, errno, "")
	_, _, errno = unix.Syscall(unix.SYS_IOCTL, 0, 0xc0502100 /* SECCOMP_IOCTL_NOTIF_RECV */, uintptr(unsafe.Pointer(&buf[0])))
	kfResult("ioctl notif recv", 0, errno, "")

	// The Pid and NSpid lines of a pidfd's fdinfo.
	pfd, _, errno := unix.Syscall(unix.SYS_PIDFD_OPEN, uintptr(os.Getpid()), 0, 0)
	if errno != 0 {
		kfResult("pidfd_open", 0, errno, "")
	} else {
		b, err := os.ReadFile(fmt.Sprintf("/proc/self/fdinfo/%d", pfd))
		if err != nil {
			fmt.Printf("fdinfo: %v\n", describe(err))
		}
		for _, l := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(l, "Pid:") || strings.HasPrefix(l, "NSpid:") || strings.HasPrefix(l, "flags:") {
				fmt.Printf("fdinfo %q\n", l)
			}
		}
		unix.Close(int(pfd))
	}

	// The Seccomp line of status, before and after a filter.
	kfStatus := func() {
		b, err := os.ReadFile("/proc/self/status")
		if err != nil {
			fmt.Printf("status: %v\n", describe(err))
			return
		}
		for _, l := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(l, "Seccomp:") || strings.HasPrefix(l, "NoNewPrivs:") {
				fmt.Printf("status %q\n", l)
			}
		}
	}
	kfStatus()
	_, _, errno = unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_TSYNC, uintptr(unsafe.Pointer(&fprog)))
	kfResult("seccomp allow filter", 0, errno, "")
	kfStatus()

	// kcov exists only in coverage builds.
	if _, err := os.Stat("/sys/kernel/debug/kcov"); err != nil {
		fmt.Printf("kcov: %v\n", describe(err))
	} else {
		fmt.Println("kcov: present")
	}
	fmt.Println("DONE")
}
