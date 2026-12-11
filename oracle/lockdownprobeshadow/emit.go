//go:build ignore

// This file is not part of the oracle build. oracle/golden_lockdown.go runs
// it with runPackageShadow next to .references/internal/lockdownprobe, which
// the oracle module cannot import.

package main

import (
	"encoding/json"
	"fmt"
	"os"

	"z.gfire.dev/gvx/pkg/hostlockdown"
)

func main() {
	f, err := os.Create(os.Args[1])
	if err != nil {
		panic(err)
	}
	defer f.Close()
	fmt.Fprintf(f, "const %q %q %q\n", WireGuardRemote, WireGuardPayload, WireGuardReply)
	reports := []Report{
		{},
		{
			Platform: "systrap",
			Lockdown: hostlockdown.Status{
				Applied: true, SubprocessBlocked: true, UnboundFileOpenBlocked: true, CPUQuotaEnforced: true,
				IntegrityDowngraded: true, Win32kBlocked: true, NetworkOutboundBlocked: true,
				SeatbeltProfile: "(version 1)\n(deny default)\n",
			},
			LockedAPI:           true,
			ReadOutsideErr:      "open /etc/passwd: operation not permitted",
			WriteOutsideErr:     "<&>\"quoted\"\t\u2028\u00e9\x01",
			SpawnErr:            "fork/exec /bin/true: operation not permitted",
			OutsideReadBytes:    "bytes\x00\xff",
			DirfdProbed:         true,
			RootDirfdReadErr:    "a",
			WorkspaceEscapeErr:  "b",
			WorkspaceRWProbeErr: "c",
			DialAttempted:       true,
			DialErr:             "dial tcp 127.0.0.1:1: connect: connection refused",
			WireGuardErr:        "wg",
			GuestExitCode:       -3,
			GuestStdout:         "hello\n",
			GuestRunErr:         "run",
			NewErr:              "new",
		},
		{GuestExitCode: 1 << 40, NewErr: "\u00e9\U0001F600"},
	}
	for _, r := range reports {
		b, err := json.Marshal(r)
		if err != nil {
			panic(err)
		}
		fmt.Fprintf(f, "report %s\n", b)
	}
}
