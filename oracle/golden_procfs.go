package main

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path/filepath"

	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/limits"
	"z.gfire.dev/gvx/runsc/boot/procfs"
)

func init() { registerGolden("procfs", goldenProcfs) }

// goldenProcfs writes json.Marshal of procfs dumps that exercise omitempty,
// nested structs, the limits map, and string escaping. Each dump is built by
// procfsDump(i); the C# test builds the same values.
func goldenProcfs(dir string) error {
	return createText(filepath.Join(dir, "dumps.txt"), func(w *bufio.Writer) {
		for i := 0; i < 4; i++ {
			j, err := json.Marshal(procfsDump(i))
			if err != nil {
				panic(err)
			}
			fmt.Fprintf(w, "%s\n", hex.EncodeToString(j))
		}
	})
}

func procfsDump(i int) *procfs.ProcessProcfsDump {
	switch i {
	case 0:
		return &procfs.ProcessProcfsDump{}
	case 1:
		return &procfs.ProcessProcfsDump{
			Exe:       "/bin/sh",
			Args:      []string{"sh", "-c", "echo <a&b> \"q\"\n"},
			Env:       []string{"A=1", "\xff\x00 é"},
			CWD:       "/",
			FDs:       []procfs.FDInfo{{Number: 0, Path: "/dev/null", Mode: 0o20666}, {Number: 3, Mode: 1}},
			StartTime: 1700000000123456789,
			Root:      "/",
			Limits: map[string]limits.Limit{
				"RLIMIT_NOFILE": {Cur: 1024, Max: 4096},
				"RLIMIT_AS":     {Cur: 0, Max: limits.Infinity},
				"Z":             {},
			},
			Cgroup: []procfs.CgroupEntry{{HierarchyID: 0, Path: "/"}, {HierarchyID: 2, Controllers: "cpu,memory", Path: "/x"}},
			Status: procfs.Status{Comm: "sh", PID: 1, PPID: 0, UID: procfs.UIDGID{Real: 1, Effective: 2, Saved: 3, Filesystem: 4},
				VMSize: 4096, VMRSS: 1},
			Stat: procfs.Stat{PGID: 1, SID: 1},
			Maps: []procfs.Mapping{
				{Address: hostarch.AddrRange{Start: 0x400000, End: 0x401000}, Permissions: hostarch.ReadExecute, Private: "p",
					Offset: 0, DevMajor: 8, DevMinor: 1, Inode: 1234, Pathname: "/bin/sh"},
				{Address: hostarch.AddrRange{Start: 0x7fff0000, End: 0x80000000}, Permissions: hostarch.ReadWrite, Offset: 9},
			},
		}
	case 2:
		return &procfs.ProcessProcfsDump{Args: []string{}, Limits: map[string]limits.Limit{}, Status: procfs.Status{PID: -1}}
	default:
		return &procfs.ProcessProcfsDump{Exe: "x", StartTime: -5, Stat: procfs.Stat{PGID: -2, SID: 3},
			Maps: []procfs.Mapping{{Permissions: hostarch.NoAccess}}}
	}
}
