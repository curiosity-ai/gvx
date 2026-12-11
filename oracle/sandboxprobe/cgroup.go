//go:build linux

// The cgroup v2 limit probes: a CPU burner under cpu.max and a memory hog
// under memory.max, in child cgroups of the sandbox's cgroup2 mount at
// /sys/fs/cgroup (runsc --in-sandbox-cgroup=v2 with a cgroup2 mount in the
// spec). They print verdicts, not measurements, so the output does not
// depend on the host's speed or load.

package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const cgroupRoot = "/sys/fs/cgroup"

// cgroupMake enables the cpu and memory controllers below the root and
// makes the child cgroup name with the given control file values.
func cgroupMake(name string, files ...string) (string, error) {
	if err := os.WriteFile(cgroupRoot+"/cgroup.subtree_control", []byte("+cpu +memory"), 0); err != nil {
		return "", fmt.Errorf("enable controllers: %w", err)
	}
	dir := cgroupRoot + "/" + name
	if err := os.Mkdir(dir, 0o755); err != nil {
		return "", err
	}
	for i := 0; i+1 < len(files); i += 2 {
		if err := os.WriteFile(dir+"/"+files[i], []byte(files[i+1]), 0); err != nil {
			return "", err
		}
		b, err := os.ReadFile(dir + "/" + files[i])
		if err != nil {
			return "", err
		}
		info("cgroup", "%s %s %q", name, files[i], b)
	}
	return dir, nil
}

// cgroupRun starts this program as `child args...` stopped on its stdin,
// moves it into the cgroup dir, lets it run, and returns its output and
// wait status.
func cgroupRun(dir string, args ...string) (string, syscall.WaitStatus, error) {
	cmd := exec.Command("/proc/self/exe", append([]string{"child"}, args...)...)
	in, err := cmd.StdinPipe()
	if err != nil {
		return "", 0, err
	}
	var out strings.Builder
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Start(); err != nil {
		return "", 0, err
	}
	werr := os.WriteFile(dir+"/cgroup.procs", []byte(fmt.Sprint(cmd.Process.Pid)), 0)
	in.Write([]byte("go\n"))
	in.Close()
	err = cmd.Wait()
	if werr != nil {
		return out.String(), 0, fmt.Errorf("join cgroup: %w", werr)
	}
	ws := cmd.ProcessState.Sys().(syscall.WaitStatus)
	if _, ok := err.(*exec.ExitError); ok {
		err = nil
	}
	return out.String(), ws, err
}

func describeStatus(ws syscall.WaitStatus) string {
	if ws.Signaled() {
		return fmt.Sprintf("signal %d", int(ws.Signal()))
	}
	return fmt.Sprintf("exit %d", ws.ExitStatus())
}

// cgroupStat returns the value of key in a flat-keyed control file.
func cgroupStat(path, key string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	for s.Scan() {
		k, v, _ := strings.Cut(s.Text(), " ")
		if k == key {
			return v, nil
		}
	}
	return "", fmt.Errorf("%s: no %s", path, key)
}

// checkCgroupCPU runs a CPU burner under cpu.max "10000 100000" (a tenth of
// a CPU) for 600ms of wall time.
func checkCgroupCPU() error {
	dir, err := cgroupMake("burn", "cpu.max", "10000 100000")
	if err != nil {
		return err
	}
	out, ws, err := cgroupRun(dir, "cpuburn")
	if err != nil {
		return err
	}
	info("cpuburn", "%s %q", describeStatus(ws), out)
	v, err := cgroupStat(dir+"/cpu.stat", "nr_throttled")
	if err != nil {
		return err
	}
	info("cpu.stat", "throttled %v", v != "0")
	return nil
}

// checkCgroupMemory runs a memory hog of 128 MiB under memory.max 32 MiB,
// and a small allocation of 4 MiB under the same limit.
func checkCgroupMemory() error {
	dir, err := cgroupMake("hog", "memory.max", "33554432")
	if err != nil {
		return err
	}
	out, ws, err := cgroupRun(dir, "memhog", "4")
	if err != nil {
		return err
	}
	info("memhog 4", "%s %q", describeStatus(ws), out)
	out, ws, err = cgroupRun(dir, "memhog", "128")
	if err != nil {
		return err
	}
	info("memhog 128", "%s %q", describeStatus(ws), out)
	v, err := cgroupStat(dir+"/memory.events", "oom_kill")
	if err != nil {
		return err
	}
	info("memory.events", "oom_kill %v", v != "0")
	return nil
}

// childCPUBurn waits for its stdin, then burns CPU for 600ms of wall time and
// reports whether it got less than half of one CPU.
func childCPUBurn() {
	io.ReadAll(os.Stdin)
	cpu := func() time.Duration {
		var ts unix.Timespec
		unix.ClockGettime(unix.CLOCK_PROCESS_CPUTIME_ID, &ts)
		return time.Duration(ts.Nano())
	}
	start, cpu0 := time.Now(), cpu()
	x := uint64(1)
	for time.Since(start) < 600*time.Millisecond {
		for i := 0; i < 10000; i++ {
			x = x*6364136223846793005 + 1442695040888963407
		}
	}
	used, wall := cpu()-cpu0, time.Since(start)
	fmt.Printf("below-half-cpu %v nonzero %v", used*2 < wall, used > 0 && x != 0)
}

// childMemHog waits for its stdin, then maps and touches mib MiB. A hog
// larger than 64 MiB holds its memory for 20 seconds, so that the limit is
// enforced before it exits.
func childMemHog(mib int) {
	io.ReadAll(os.Stdin)
	b, err := syscall.Mmap(-1, 0, mib<<20, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_PRIVATE|syscall.MAP_ANON)
	if err != nil {
		fmt.Printf("mmap: %v", describe(err))
		os.Exit(1)
	}
	for i := 0; i < len(b); i += 4096 {
		b[i] = 1
	}
	if mib > 64 {
		time.Sleep(20 * time.Second)
	}
	fmt.Print("survived")
}
