//go:build windows

package gvxctldrive

import (
	"errors"
	"syscall"

	"golang.org/x/sys/windows"
)

func pipeFDs() (int, int, error) { return -1, -1, errors.New("no pipes") }

func readFD(fd int, b []byte) (int, error) { return 0, errors.New("no fds") }

func writeFD(fd int, b []byte) {}

func closeFD(fd int) {}

// errnoCodes lists the Win32 codes that errno_windows.go names, their
// neighbors, and the codes behind Go's os.Err* sentinels.
func errnoCodes() []int {
	var out []int
	for i := 0; i <= 300; i++ {
		out = append(out, i)
	}
	return append(out, 1920, 1921, 1922, 10013)
}

func errnoOf(n int) error { return syscall.Errno(n) }

// tokenSDDL returns the DACL of path in SDDL form.
func tokenSDDL(path string) string {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return "error " + err.Error()
	}
	return sd.String()
}
