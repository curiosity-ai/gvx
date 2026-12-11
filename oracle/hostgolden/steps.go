package main

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"syscall"
	"time"

	"z.gfire.dev/gvx/pkg/sentry/hostcpu"
	gsync "z.gfire.dev/gvx/pkg/sync"
)

func init() {
	register("hostcerts", hostcertsStep)
	register("futex", futexStep)
	register("hostcpu", hostcpuStep)
	register("winerr", winerrStep)
}

// hostcertsStep reruns the hostcerts emitter of the oracle (whose "tree"
// section reads real files through the host's path rules) on this host.
func hostcertsStep(w *bufio.Writer) error {
	tmp, err := os.MkdirTemp("", "hostgolden_hostcerts_")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	out := filepath.Join(tmp, "hostcerts.txt")
	files := []string{"collect.go", "install.go", "macostrust.go", "pem.go", "unix.go"}
	if err := runHostShadow("pkg/gvx/hostcerts", "hostcerts", files, "hostcertsshadow", out); err != nil {
		return err
	}
	return copyFileTo(w, out)
}

// futexStep records pkg/sync's futex results that every host must give, and
// the error texts, which differ by host.
func futexStep(w *bufio.Writer) error {
	word := new(uint32)
	*word = 7
	errText := func(err error) string {
		if err == nil {
			return "<nil>"
		}
		return fmt.Sprintf("%t %t %q", errors.Is(err, gsync.ErrFutexAgain), errors.Is(err, gsync.ErrFutexTimedOut), err.Error())
	}
	fmt.Fprintf(w, "again %s\n", errText(gsync.FutexWait(word, 99, time.Second)))
	fmt.Fprintf(w, "timeout %s\n", errText(gsync.FutexWait(word, 7, time.Millisecond)))
	fmt.Fprintf(w, "timeout0 %s\n", errText(gsync.FutexWait(word, 7, 0)))
	fmt.Fprintf(w, "nil %q %d %d\n", gsync.FutexWait(nil, 0, time.Second).Error(), gsync.FutexWake(nil, 1), gsync.FutexWakeAll(nil))
	fmt.Fprintf(w, "nowaiters %d %d %d\n", gsync.FutexWake(word, 1), gsync.FutexWake(word, 0), gsync.FutexWakeAll(word))
	// A waiter that rechecks the word, as real users do, ends after a store
	// and a wake. How many threads the wake reports is racy, so only the end
	// is recorded.
	for _, all := range []bool{false, true} {
		*word = 0
		done := make(chan error, 1)
		go func() {
			for atomic.LoadUint32(word) == 0 {
				if err := gsync.FutexWait(word, 0, -1); err != nil && !errors.Is(err, gsync.ErrFutexAgain) {
					done <- err
					return
				}
			}
			done <- nil
		}()
		time.Sleep(20 * time.Millisecond)
		atomic.StoreUint32(word, 1)
		for {
			if all {
				gsync.FutexWakeAll(word)
			} else {
				gsync.FutexWake(word, 1)
			}
			select {
			case err := <-done:
				fmt.Fprintf(w, "wakeup all=%t %s\n", all, errText(err))
			case <-time.After(10 * time.Millisecond):
				continue
			}
			break
		}
	}
	runtime.KeepAlive(word)
	return nil
}

func hostcpuStep(w *bufio.Writer) error {
	maxCPU, err := hostcpu.MaxPossibleCPU()
	if err != nil {
		fmt.Fprintf(w, "max err %q\n", err.Error())
		return nil
	}
	fmt.Fprintf(w, "max %d\n", maxCPU)
	fmt.Fprintf(w, "getcpu_le_max %t\n", hostcpu.GetCPU() <= maxCPU)
	return nil
}

// winerrStep records syscall.Errno texts for Win32 error codes, which Go
// reads from FormatMessage. Other hosts write nothing.
func winerrStep(w *bufio.Writer) error {
	if runtime.GOOS != "windows" {
		return nil
	}
	for _, code := range []uint32{1, 2, 3, 5, 6, 38, 87, 109, 183, 232, 995, 1460, 10035, 10054, 0x1ffffff} {
		fmt.Fprintf(w, "%d %q\n", code, syscall.Errno(code).Error())
	}
	return nil
}
