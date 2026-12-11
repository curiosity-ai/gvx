package main

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

func init() { register("hostinet", hostinetStep) }

// hostinetNetns lists the ways to enter a fresh network namespace, in the
// order tried: unshare as root, unshare in a new user namespace, and unshare
// through passwordless sudo.
func hostinetNetns() [][]string {
	var m [][]string
	if os.Geteuid() == 0 {
		m = append(m, []string{"unshare", "-n"})
	}
	return append(m, []string{"unshare", "-r", "-n"}, []string{"sudo", "-n", "unshare", "-n"})
}

// hostinetStep records pkg/sentry/socket/hostinet against host sockets
// (oracle/syscallsgolden/hostinet_golden_test.go) on Linux. The scripts run
// in a fresh network namespace, so only loopback exists. The first line
// names the command that entered it, which the C# test reuses; "skip
// <reason>" means this host has no way to make one.
func hostinetStep(w *bufio.Writer) error {
	if runtime.GOOS != "linux" {
		fmt.Fprintf(w, "skip hostinet runs on Linux only\n")
		return nil
	}
	if runtime.GOARCH != "amd64" {
		// The syscalls fixture loads an x86-64 ELF, which the sentry's
		// loader rejects on other architectures.
		fmt.Fprintf(w, "skip hostinet runs on linux/amd64 only: the syscalls fixture is x86-64 code\n")
		return nil
	}
	var method []string
	for _, m := range hostinetNetns() {
		cmd := exec.Command(m[0], append(m[1:], "true")...)
		if err := cmd.Run(); err == nil {
			method = m
			break
		}
	}
	if method == nil {
		fmt.Fprintf(w, "skip no way to create a network namespace on this host\n")
		return nil
	}
	od, err := oracleDir()
	if err != nil {
		return err
	}
	tmp, err := os.MkdirTemp("", "hostgolden_hostinet_")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	bin := filepath.Join(tmp, "syscallsgolden.test")
	build := exec.Command("go", "test", "-c", "-o", bin, "./syscallsgolden")
	build.Dir = od
	build.WaitDelay = time.Minute
	var stderr bytes.Buffer
	build.Stderr = &stderr
	if err := build.Run(); err != nil {
		return fmt.Errorf("go test -c: %v: %s", err, stderr.String())
	}
	out := filepath.Join(tmp, "out.txt")
	args := append(append([]string(nil), method[1:]...), "env", "GVX_GOLDEN_HOSTINET="+out, bin, "-test.count=1", "-test.run", "^TestGoldenHostinet$")
	run := exec.Command(method[0], args...)
	run.Dir = filepath.Join(od, "syscallsgolden")
	run.WaitDelay = time.Minute
	stderr.Reset()
	run.Stdout = &stderr
	run.Stderr = &stderr
	if err := run.Run(); err != nil {
		return fmt.Errorf("%s: %v: %s", strings.Join(method, " "), err, stderr.String())
	}
	fmt.Fprintf(w, "netns %s\n", strings.Join(method, " "))
	return copyFileTo(w, out)
}
