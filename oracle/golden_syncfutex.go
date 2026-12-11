package main

import "path/filepath"

func init() { registerGolden("syncfutex", goldenSyncFutex) }

// goldenSyncFutex writes windows.txt: the waiter bookkeeping of
// pkg/sync/futex_windows.go, built on Linux by runOSShadow without the
// WaitOnAddress calls. oracle/hostgolden checks the real waits on each host.
func goldenSyncFutex(dir string) error {
	return runOSShadow(osShadow{
		src:   "pkg/sync",
		pkg:   "sync",
		files: []string{"futex_windows.go"},
		drop: []string{
			"modSynch", "procWaitOnAddress", "procWakeByAddrSingle", "procWakeByAddrAll",
			"maxWaitMillis", "FutexWait", "FutexWake", "FutexWakeAll",
		},
		emitDir: "syncfutexshadow",
	}, filepath.Join(dir, "windows.txt"))
}
