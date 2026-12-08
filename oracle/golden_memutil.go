package main

// Golden data for pkg/memutil: scripts over memfds and their mappings (see
// golden_hostscript.go).

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"z.gfire.dev/gvx/pkg/memutil"
)

const hostMemutilScript = `
# CreateMemFD, file I/O, and the /proc link name.
memfd m gvx-test 1
fdlink m
write m 1 100
readat m 100 0
memfd n @249 0
memfd n @250 0
memfd n bad 0x100

reset
# MapSlice over a memfd: shared writes reach the file, private ones do not.
memfd m map 1
ftruncate m 8192
write m 2 300
mapslice v m 8192 3 1 0
mapread v 0 300
mapread v 4096 16
mapwrite v 10 3 20
readat m 40 0
mapslice p m 4096 3 2 0
mapwrite p 0 4 8
mapread p 0 16
readat m 16 0
mapread v 0 16
unmap p
mapslice q m 4096 1 1 4096
mapread q 0 8
unmap q
unmap v

reset
# MapFile errors and anonymous mappings.
memfd m err 1
ftruncate m 4096
mapslice v m 0 1 1 0
mapslice v m 4096 1 1 1
mapslice v m 4096 1 3 0
mapslice v - 4096 3 0x22 0
mapread v 0 8
mapwrite v 100 5 50
mapread v 90 70
unmap v
mapslice v - 4096 3 0x21 4096
open f ro 0x42 0o644
ftruncate f 4096
open g ro 0 0
mapslice v g 4096 3 1 0
mapslice v g 4096 1 1 0
unmap v
close g
mapslice v g 4096 1 1 0

reset
# VerifyExecMapping.
memfd m exec 1
ftruncate m 4096
verifyexec m
`

type hostMapping struct{ b []byte }

func init() {
	registerGolden("memutil", func(dir string) error {
		return runHostScript(filepath.Join(dir, "script.txt"), hostMemutilScript)
	})

	hostOps["memfd"] = func(s *hostState, a []string) string {
		fdv, err := memutil.CreateMemFD(hostName(a[1]), hostAtoi(a[2]))
		if err != nil {
			return hostErr(err)
		}
		s.put(a[0], fdv)
		return "0"
	}
	hostOps["fdlink"] = func(s *hostState, a []string) string {
		l, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", s.raw(a[0])))
		if err != nil {
			return hostErr(err)
		}
		return l
	}
	hostOps["ftruncate"] = func(s *hostState, a []string) string {
		return hostErr(syscall.Ftruncate(s.raw(a[0]), int64(hostAtoi(a[1]))))
	}
	// mapslice <slot> <fd slot or -> <size> <prot> <flags> <offset>
	hostOps["mapslice"] = func(s *hostState, a []string) string {
		fdv := ^uintptr(0)
		if a[1] != "-" {
			fdv = uintptr(s.raw(a[1]))
		}
		b, err := memutil.MapSlice(0, uintptr(hostAtoi(a[2])), uintptr(hostAtoi(a[3])), uintptr(hostAtoi(a[4])), fdv, uintptr(hostAtoi(a[5])))
		if err != nil {
			return hostErr(err)
		}
		s.extra[a[0]] = &hostMapping{b}
		return fmt.Sprint(len(b))
	}
	hostOps["mapread"] = func(s *hostState, a []string) string {
		b := s.extra[a[0]].(*hostMapping).b
		off := hostAtoi(a[1])
		return hostDigest(b[off : off+hostAtoi(a[2])])
	}
	hostOps["mapwrite"] = func(s *hostState, a []string) string {
		b := s.extra[a[0]].(*hostMapping).b
		return fmt.Sprint(copy(b[hostAtoi(a[1]):], hostPattern(hostAtoi(a[3]), hostAtoi(a[2]))))
	}
	hostOps["unmap"] = func(s *hostState, a []string) string {
		m := s.extra[a[0]].(*hostMapping)
		delete(s.extra, a[0])
		return hostErr(memutil.UnmapSlice(m.b))
	}
	hostOps["verifyexec"] = func(s *hostState, a []string) string {
		err := memutil.VerifyExecMapping(s.raw(a[0]))
		if err == nil {
			return "0"
		}
		return hostErr(err) + " " + strings.TrimSuffix(err.Error(), ": "+errUnwrapText(err))
	}
}

func (m *hostMapping) hostCleanup() { memutil.UnmapSlice(m.b) }

// hostName expands "@N" to N 'x' bytes.
func hostName(s string) string {
	if strings.HasPrefix(s, "@") {
		return strings.Repeat("x", hostAtoi(s[1:]))
	}
	return s
}

func errUnwrapText(err error) string {
	if u, ok := err.(interface{ Unwrap() error }); ok && u.Unwrap() != nil {
		return u.Unwrap().Error()
	}
	return ""
}
