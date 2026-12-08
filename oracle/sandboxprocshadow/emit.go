//go:build ignore

// This file is not part of the oracle build. oracle/golden_runschostcontainer.go
// copies it next to the sources of .references/runsc/sandbox in a nested
// module, with the call to specutils.StartInNS in createSandboxProcess
// replaced by sbRecordStart. So New builds the sandbox command line, file
// layout, and process attributes, records them, and fails before any
// process starts.

package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"z.gfire.dev/gvx/pkg/log"
	"z.gfire.dev/gvx/runsc/cgroup"
	"z.gfire.dev/gvx/runsc/config"
	"z.gfire.dev/gvx/runsc/specutils"
)

var sbTmp string

type sbProcRecord struct {
	Path  string   `json:"path"`
	Flags []string `json:"flags"`
	Args  []string `json:"args"`
	Env   []string `json:"env"`
	Files []string `json:"files"`
	Sys   string   `json:"sys"`
	NSS   []string `json:"nss"`
	Stdio string   `json:"stdio"`
}

var sbRecord *sbProcRecord

var (
	sbTimestamp = regexp.MustCompile(`[0-9]{8}-[0-9]{6}\.[0-9]{6}`)
	sbPts       = regexp.MustCompile(`^/dev/pts/[0-9]+$`)
)

// sbRel replaces the temporary directory, log file timestamps, and pty
// numbers, which change between runs.
func sbRel(s string) string {
	s = strings.ReplaceAll(s, sbTmp, "$T")
	s = sbTimestamp.ReplaceAllString(s, "TS")
	return sbPts.ReplaceAllString(s, "/dev/pts/N")
}

// sbNormalize replaces values that depend on the host: memory sizes and the
// spawn time.
func sbNormalize(args []string) []string {
	out := append([]string(nil), args...)
	for i := range out {
		if i > 0 && (out[i-1] == "--total-host-memory" || out[i-1] == "--total-memory") {
			out[i] = "N"
		}
		out[i] = sbRel(out[i])
	}
	return out
}

func sbRecordStart(cmd *exec.Cmd, nss []specs.LinuxNamespace) error {
	r := &sbProcRecord{Path: sbRel(cmd.Path)}
	boot := len(cmd.Args)
	for i, a := range cmd.Args {
		if a == "boot" {
			boot = i
			break
		}
	}
	// ToFlags returns flags in map order.
	for _, a := range cmd.Args[1:boot] {
		r.Flags = append(r.Flags, sbRel(a))
	}
	sort.Strings(r.Flags)
	r.Args = sbNormalize(append([]string{cmd.Args[0]}, cmd.Args[boot:]...))
	for _, e := range cmd.Env {
		if strings.HasPrefix(e, "RUNSC_START_TIME") || strings.HasPrefix(e, "GVISOR_START_TIME") {
			e = e[:strings.IndexByte(e, '=')+1] + "T"
		}
		r.Env = append(r.Env, sbRel(e))
	}
	for _, f := range cmd.ExtraFiles {
		r.Files = append(r.Files, sbRel(f.Name()))
	}
	s := cmd.SysProcAttr
	r.Sys = fmt.Sprintf("setsid=%v setctty=%v ctty=%d pdeathsig=%d cgroupfd=%v cloneflags=%#x cred=%v uidmap=%v gidmap=%v setgroups=%v ambient=%v",
		s.Setsid, s.Setctty, s.Ctty, int(s.Pdeathsig), s.UseCgroupFD, s.Cloneflags, s.Credential, s.UidMappings, s.GidMappings, s.GidMappingsEnableSetgroups, s.AmbientCaps)
	for _, ns := range nss {
		r.NSS = append(r.NSS, string(ns.Type)+":"+ns.Path)
	}
	r.Stdio = fmt.Sprintf("%v %v %v", cmd.Stdin != nil, cmd.Stdout != nil, cmd.Stderr != nil)
	sbRecord = r
	return errors.New("stub start")
}

func main() {
	log.SetTarget(log.GoogleEmitter{Writer: &log.Writer{Next: io.Discard}})
	f, err := os.Create(os.Args[1])
	if err != nil {
		panic(err)
	}
	w := bufio.NewWriter(f)
	line := func(op string, args []string, out, e string) {
		b, err := json.Marshal(map[string]any{"op": op, "args": args, "out": out, "err": e})
		if err != nil {
			panic(err)
		}
		w.Write(b)
		w.WriteByte('\n')
	}
	sbTmp, err = os.MkdirTemp("", "gvx-sbproc-")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(sbTmp)
	sbTmp, _ = filepath.EvalSymlinks(sbTmp)
	bin := filepath.Join(sbTmp, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		panic(err)
	}
	for _, n := range []string{"gvisor_sentry", "gvisor-sentry-prewarmer", "gvisor-proc-umounter"} {
		if err := os.WriteFile(filepath.Join(bin, n), []byte("#!/bin/false\n"), 0o755); err != nil {
			panic(err)
		}
	}
	os.Setenv("GVISOR_SIDECAR_BINARIES_DIR", bin)
	os.Unsetenv("GVISOR_ENFORCE_RELEASE")
	os.Setenv("TMPDIR", "/tmp")
	// A cgroup whose files the sandbox reads for CPU and memory limits.
	cgDir := filepath.Join(sbTmp, "cg", "sb")
	if err := os.MkdirAll(cgDir, 0o755); err != nil {
		panic(err)
	}
	for name, v := range map[string]string{"cpuset.cpus.effective": "0-5\n", "cpu.max": "250000 100000\n", "memory.max": "1073741824\n"} {
		if err := os.WriteFile(filepath.Join(cgDir, name), []byte(v), 0o644); err != nil {
			panic(err)
		}
	}
	var cj cgroup.CgroupJSON
	if err := json.Unmarshal([]byte(`{"cgroupv2":{"mountpoint":"`+filepath.Join(sbTmp, "cg")+`","path":"/sb","controllers":["cpu","cpuset","memory"],"own":null}}`), &cj); err != nil {
		panic(err)
	}
	// A console socket that accepts the pty master.
	sockPath := filepath.Join(sbTmp, "console.sock")
	l, err := net.Listen("unix", sockPath)
	if err != nil {
		panic(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			io.Copy(io.Discard, c)
			c.Close()
		}
	}()
	passFile, err := os.Create(filepath.Join(sbTmp, "pass"))
	if err != nil {
		panic(err)
	}
	defer passFile.Close()

	type sbCase struct {
		name   string
		conf   func(c *config.Config)
		spec   string
		args   func(a *Args)
		cgroup bool
	}
	cases := []sbCase{
		{name: "none", conf: func(c *config.Config) { c.Network = config.NetworkNone }, spec: `{"process":{"terminal":true,"user":{"uid":0,"gid":0},"cwd":"/"},"linux":{}}`, args: func(a *Args) { a.ConsoleSocket = sockPath }},
		{name: "directfs-host", conf: func(c *config.Config) {
			c.Network = config.NetworkHost
			c.DirectFS = true
			c.LogFilename = filepath.Join(sbTmp, "logs/runsc.log")
			c.DebugLog = filepath.Join(sbTmp, "debug") + "/"
			c.PanicLog = filepath.Join(sbTmp, "panic.log")
			c.ProfilingMetricsLog = "-"
			c.CPUNumFromQuota = true
		}, spec: `{"process":{"terminal":true,"user":{"uid":0,"gid":0},"cwd":"/"},"linux":{"namespaces":[{"type":"network","path":"/proc/self/ns/net"}]},"annotations":{"io.kubernetes.cri.sandbox-name":"p","io.kubernetes.cri.sandbox-namespace":"n"}}`, args: func(a *Args) {
			a.ConsoleSocket = sockPath
			a.Attached = true
			a.NoRootContainer = true
			a.UserLog = filepath.Join(sbTmp, "user.log")
			a.NvidiaDriverVersion = "550.1"
			a.PassFiles = map[int]*os.File{7: passFile}
			if err := a.GoferMountConfs.Set("lisafs:self,erofs:none"); err != nil {
				panic(err)
			}
		}, cgroup: true},
		{name: "sandbox-netns", conf: func(c *config.Config) { c.Network = config.NetworkSandbox; c.Rootless = true }, spec: `{"process":{"terminal":true,"user":{"uid":0,"gid":0},"cwd":"/"},"linux":{"namespaces":[{"type":"network","path":"/proc/self/ns/net"}]}}`, args: func(a *Args) { a.ConsoleSocket = sockPath }},
	}
	for _, c := range cases {
		conf := &config.Config{RootDir: sbTmp, Platform: "systrap"}
		c.conf(conf)
		var spec specs.Spec
		if err := json.Unmarshal([]byte(c.spec), &spec); err != nil {
			panic(err)
		}
		specFile, err := specutils.CopySpec(&spec)
		if err != nil {
			panic(err)
		}
		a := &Args{ID: "sb-" + c.name, Spec: &spec, BundleDir: "/bundle", SpecFile: specFile}
		c.args(a)
		if c.cgroup {
			a.Cgroup = cj.Cgroup
		}
		sbRecord = nil
		s, err := New(conf, a)
		specFile.Close()
		if s != nil {
			panic("sandbox started")
		}
		rec := ""
		if sbRecord != nil {
			b, _ := json.Marshal(sbRecord)
			rec = string(b)
		}
		line("New", []string{c.name}, rec, sbRel(fmt.Sprint(err)))
	}
	// A missing prewarmer stops creation before the command exists.
	if err := os.Remove(filepath.Join(bin, "gvisor-sentry-prewarmer")); err != nil {
		panic(err)
	}
	conf := &config.Config{RootDir: sbTmp, Platform: "systrap"}
	_, err = New(conf, &Args{ID: "sb-missing", Spec: &specs.Spec{}})
	line("New", []string{"missing-prewarmer"}, "", sbRel(fmt.Sprint(err)))

	if err := w.Flush(); err != nil {
		panic(err)
	}
	if err := f.Close(); err != nil {
		panic(err)
	}
}
