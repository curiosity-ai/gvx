package main

// The autosave probe: `sandboxprobe autosave` builds state that a save must
// keep (a heap pattern and a tmpfs file), prints "before", and calls
// init_module, the syscall after which a sandbox started with
// --TESTONLY-autosave-image-path saves itself. With
// --TESTONLY-autosave-resume the sandbox keeps running; otherwise it exits
// after the save, and a restore from the image continues after the call.
// The probe then prints the call's errno, checks its state, and reports
// whether the CLOCK_REALTIME and CLOCK_MONOTONIC gap jumped by more than a
// second, which only a restore does.

import (
	"bytes"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

func autosaveProbe() {
	heap := make([]byte, 1<<20)
	for i := range heap {
		heap[i] = byte(i*13 + 5)
	}
	if err := os.WriteFile("/tmp/autosave.txt", []byte("tmpfs-before-autosave"), 0o644); err != nil {
		fmt.Println("FAIL write:", err)
		os.Exit(1)
	}
	gap := ckpClockGap()
	fmt.Println("before")
	_, _, errno := unix.Syscall(unix.SYS_INIT_MODULE, 0, 0, 0)
	jump := ckpClockGap() - gap
	fmt.Printf("init_module errno %d\n", errno)
	heapOK := true
	for i := range heap {
		if heap[i] != byte(i*13+5) {
			heapOK = false
			break
		}
	}
	fmt.Println("heap intact:", heapOK)
	b, err := os.ReadFile("/tmp/autosave.txt")
	fmt.Println("tmpfs intact:", err == nil && bytes.Equal(b, []byte("tmpfs-before-autosave")))
	fmt.Println("restored:", jump > 1e9 || jump < -1e9)
}
