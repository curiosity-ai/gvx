//go:build linux

package main

// sandboxprobe sysbench times the system calls whose cost the platform
// decides: a null call, one-byte reads and writes, a futex wake with no
// waiter, sched_yield, and thread round trips through a futex and a pipe.
// It prints one line per benchmark, "SYSBENCH NAME NS", the median of five
// runs of about 100 ms each (-ms=N sets the run length). The harness
// (scripts/sandbox-e2e.sh bench) runs it natively and under each runtime and
// platform. The output depends on the host, so no golden records it.

import (
	"fmt"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

func sysbench(names []string) {
	all := []struct {
		name string
		op   func(n int) error
	}{
		{"getpid", sbGetpid},
		{"read1", sbReadWrite("/dev/zero", false)},
		{"write1", sbReadWrite("/dev/null", true)},
		{"futex_wake", sbFutexWake},
		{"sched_yield", sbYield},
		{"futex_pingpong", sbFutexPingPong},
		{"pipe_pingpong", sbPipePingPong},
	}
	want := map[string]bool{}
	for _, n := range names {
		if ms, ok := strings.CutPrefix(n, "-ms="); ok {
			// Longer runs, for profiling.
			v, _ := strconv.Atoi(ms)
			sbRunTime = time.Duration(v) * time.Millisecond
			continue
		}
		want[n] = true
	}
	runtime.LockOSThread()
	for _, b := range all {
		if len(want) != 0 && !want[b.name] {
			continue
		}
		ns, err := sbMeasure(b.op)
		if err != nil {
			fmt.Printf("SYSBENCH_ERR %s: %v\n", b.name, err)
			continue
		}
		fmt.Printf("SYSBENCH %s %.1f\n", b.name, ns)
	}
}

// sbRunTime is the length of one timed run.
var sbRunTime = 100 * time.Millisecond

// sbMeasure calibrates an iteration count that takes about 100 ms, then
// returns the median cost per operation of five runs.
func sbMeasure(op func(n int) error) (float64, error) {
	n := 64
	for {
		start := time.Now()
		if err := op(n); err != nil {
			return 0, err
		}
		el := time.Since(start)
		if el >= 50*time.Millisecond || n >= 1<<26 {
			n = int(float64(n) * float64(sbRunTime) / float64(max(el, 1)))
			n = max(n, 1)
			break
		}
		n *= 4
	}
	var res []float64
	for range 5 {
		start := time.Now()
		if err := op(n); err != nil {
			return 0, err
		}
		res = append(res, float64(time.Since(start).Nanoseconds())/float64(n))
	}
	sort.Float64s(res)
	return res[2], nil
}

func sbGetpid(n int) error {
	for range n {
		syscall.RawSyscall(syscall.SYS_GETPID, 0, 0, 0)
	}
	return nil
}

func sbReadWrite(path string, write bool) func(n int) error {
	return func(n int) error {
		mode := os.O_RDONLY
		if write {
			mode = os.O_WRONLY
		}
		fd, err := syscall.Open(path, mode, 0)
		if err != nil {
			return err
		}
		defer syscall.Close(fd)
		var b [1]byte
		nr := uintptr(syscall.SYS_READ)
		if write {
			nr = syscall.SYS_WRITE
		}
		for range n {
			if r, _, e := syscall.RawSyscall(nr, uintptr(fd), uintptr(unsafe.Pointer(&b[0])), 1); e != 0 || r != 1 {
				return fmt.Errorf("%s: %d %v", path, r, e)
			}
		}
		return nil
	}
}

func sbFutexWake(n int) error {
	var w uint32
	for range n {
		syscall.RawSyscall6(syscall.SYS_FUTEX, uintptr(unsafe.Pointer(&w)), 129, 1, 0, 0, 0)
	}
	return nil
}

func sbYield(n int) error {
	for range n {
		syscall.RawSyscall(syscall.SYS_SCHED_YIELD, 0, 0, 0)
	}
	return nil
}

func sbPair(a, b func() error) error {
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i, fn := range []func() error{a, b} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			runtime.LockOSThread()
			errs[i] = fn()
		}()
	}
	wg.Wait()
	if errs[0] != nil {
		return errs[0]
	}
	return errs[1]
}

func sbFutex(addr *uint32, op int, val uint32) {
	syscall.Syscall6(syscall.SYS_FUTEX, uintptr(unsafe.Pointer(addr)), uintptr(op), uintptr(val), 0, 0, 0)
}

func sbFutexPingPong(n int) error {
	w := new([2]uint32)
	return sbPair(
		func() error {
			for range n {
				atomic.StoreUint32(&w[0], 1)
				sbFutex(&w[0], 129, 1)
				for atomic.LoadUint32(&w[1]) == 0 {
					sbFutex(&w[1], 128, 0)
				}
				atomic.StoreUint32(&w[1], 0)
			}
			return nil
		},
		func() error {
			for range n {
				for atomic.LoadUint32(&w[0]) == 0 {
					sbFutex(&w[0], 128, 0)
				}
				atomic.StoreUint32(&w[0], 0)
				atomic.StoreUint32(&w[1], 1)
				sbFutex(&w[1], 129, 1)
			}
			return nil
		},
	)
}

func sbPipePingPong(n int) error {
	var p1, p2 [2]int
	if err := syscall.Pipe(p1[:]); err != nil {
		return err
	}
	if err := syscall.Pipe(p2[:]); err != nil {
		return err
	}
	defer func() {
		for _, fd := range []int{p1[0], p1[1], p2[0], p2[1]} {
			syscall.Close(fd)
		}
	}()
	return sbPair(
		func() error {
			b := make([]byte, 1)
			for range n {
				if _, err := syscall.Write(p1[1], b); err != nil {
					return err
				}
				if _, err := syscall.Read(p2[0], b); err != nil {
					return err
				}
			}
			return nil
		},
		func() error {
			b := make([]byte, 1)
			for range n {
				if _, err := syscall.Read(p1[0], b); err != nil {
					return err
				}
				if _, err := syscall.Write(p2[1], b); err != nil {
					return err
				}
			}
			return nil
		},
	)
}
