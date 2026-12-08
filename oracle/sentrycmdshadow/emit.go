//go:build ignore

// This file is not part of the oracle build. oracle/golden_sentrycmd.go
// copies it next to the sources of .references/runsc/cmd/sentry/sentrycmd
// into a temporary main package built with cgo, and rewrites the host calls
// of chroot.go and boot.go to the rec* functions below. They record the
// syscall plan (mounts, directories, links, the pivot, capability sets, the
// re-exec argv) instead of touching the host.
//
// The binary is built with cgo because the C# boot always re-executes to
// change credentials, as Go does with cgo: .NET has threads it cannot reach.
//
// Part one calls setUpChroot and tpuProxyUpdateChroot in process. Part two
// runs Boot.Execute in a child process per case (ExtraFiles give the spec,
// umounter, and userns sync descriptors the numbers 3, 4, and 5) and records
// the plan up to the re-exec or the loader, the exit code, and the stderr.

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/moby/sys/capability"
	specs "github.com/opencontainers/runtime-spec/specs-go"
	"z.gfire.dev/gvx/internal/xsys/unix"
	"z.gfire.dev/gvx/pkg/log"
	"z.gfire.dev/gvx/pkg/timing"
	"z.gfire.dev/gvx/runsc/boot"
	"z.gfire.dev/gvx/runsc/config"
)

var (
	recOut   io.Writer = io.Discard
	recFail  = map[string]int{} // op -> mask of failing calls: bit n-1 fails call n
	recCalls = map[string]int{}
	// recPermitted is the permitted set that recNewPid2 reports.
	recPermitted   = map[capability.Cap]bool{}
	recTPUHostRoot = "/"
	// recFDNames maps descriptor numbers to the placeholders printed for them.
	recFDNames = map[string]string{}
)

func rp(format string, args ...any) {
	fmt.Fprintf(recOut, format+"\n", args...)
}

// recErr counts a call of op and returns its injected failure, if any.
func recErr(op string) error {
	recCalls[op]++
	if n := recCalls[op]; n <= 30 && recFail[op]&(1<<(n-1)) != 0 {
		return errors.New("injected " + op + " failure")
	}
	return nil
}

func q(s string) string {
	if recTPUHostRoot != "/" {
		s = strings.ReplaceAll(s, recTPUHostRoot, "$HOST")
	}
	return strconv.Quote(s)
}

func recSafeMount(src, dst, fstype string, flags uintptr, data, procPath string) error {
	rp("safemount %s %s %s %#x %s %s", q(src), q(dst), q(fstype), flags, q(data), q(procPath))
	return recErr("safemount")
}

func recSafeSetupAndMount(src, dst, typ string, flags uint32, procPath string) error {
	rp("setupandmount %s %s %s %#x %s", q(src), q(dst), q(typ), flags, q(procPath))
	return recErr("setupandmount")
}

func recMkdir(path string, mode os.FileMode) error {
	rp("mkdir %s %#o", q(path), uint32(mode))
	return recErr("mkdir")
}

func recSymlink(oldname, newname string) error {
	rp("symlink %s %s", q(oldname), q(newname))
	return recErr("symlink")
}

func recChmod(path string, mode os.FileMode) error {
	rp("chmod %s %#o", q(path), uint32(mode))
	return recErr("chmod")
}

func recCopyFile(dst, src string) error {
	rp("copyfile %s %s", q(dst), q(src))
	return recErr("copyfile")
}

func recPivotRoot(root string) error {
	rp("pivotroot %s", q(root))
	return recErr("pivotroot")
}

func recTempDir() string { return "/tmp" }

func argText(args []string) string {
	parts := make([]string, len(args))
	for i, a := range args {
		if eq := strings.IndexByte(a, '='); eq > 0 {
			if name, ok := recFDNames[a[eq+1:]]; ok && strings.HasSuffix(a[:eq], "-fd") {
				a = a[:eq+1] + name
			}
		}
		parts[i] = strconv.Quote(a)
	}
	return "[" + strings.Join(parts, " ") + "]"
}

func capsText(c *specs.LinuxCapabilities) string {
	// MergeCapabilities builds sets from maps; print them sorted.
	l := func(v []string) string {
		v = append([]string(nil), v...)
		sort.Strings(v)
		return "[" + strings.Join(v, ",") + "]"
	}
	return fmt.Sprintf("b=%s e=%s p=%s i=%s a=%s", l(c.Bounding), l(c.Effective), l(c.Permitted), l(c.Inheritable), l(c.Ambient))
}

func recSyncUsernsForRootless(fd int, uid, gid uint32) {
	rp("syncuserns %s %d %d", recFDNames[strconv.Itoa(fd)], uid, gid)
}

func recExecProcUmounter(umounter *os.File) (*exec.Cmd, *os.File) {
	rp("procumounter %s", recFDNames[strconv.Itoa(int(umounter.Fd()))])
	r, w, err := os.Pipe()
	if err != nil {
		panic(err)
	}
	r.Close()
	recFDNames[strconv.Itoa(int(w.Fd()))] = "{SYNC}"
	return &exec.Cmd{}, w
}

func recClearCloexec(fd uintptr) (uintptr, uintptr, unix.Errno) {
	rp("clearcloexec %s", recFDNames[strconv.Itoa(int(fd))])
	return 0, 0, 0
}

func recCallSelfAsNobody(args []string) error {
	rp("callselfasnobody %s", argText(args))
	os.Exit(0)
	return nil
}

func recSetCapsAndCallSelf(args []string, caps *specs.LinuxCapabilities) error {
	rp("setcapsandcallself %s %s", argText(args), capsText(caps))
	os.Exit(0)
	return nil
}

func recApplyCapsAllThreads(caps *specs.LinuxCapabilities, _ *timing.Timer) error {
	rp("applycapsallthreads %s", capsText(caps))
	return recErr("applycaps")
}

func recPrctl(option int, arg2, arg3, arg4, arg5 uintptr) error {
	rp("prctl %d %d", option, arg2)
	return recErr("prctl")
}

func recSetrlimit(resource int, rlim *unix.Rlimit) error {
	rp("setrlimit %d %d %d", resource, rlim.Cur, rlim.Max)
	if err := recErr("setrlimit"); err != nil {
		return unix.EPERM
	}
	return nil
}

func recUmask(mask int) int {
	rp("umask %#o", mask)
	return 0o22
}

func recOpen(path string, mode int, perm uint32) (int, error) {
	rp("open %s %#x", q(path), mode)
	if err := recErr("open"); err != nil {
		return -1, err
	}
	recFDNames["77"] = "{PROCSELF}"
	return 77, nil
}

// fakeCaps reports recPermitted as the permitted set.
type fakeCaps struct{ capability.Capabilities }

func (fakeCaps) Load() error { return nil }

func (fakeCaps) Get(which capability.CapType, what capability.Cap) bool {
	return which == capability.PERMITTED && recPermitted[what]
}

func recNewPid2(pid int) (capability.Capabilities, error) {
	return fakeCaps{}, nil
}

func fdName(fd int) string {
	if n, ok := recFDNames[strconv.Itoa(fd)]; ok {
		return n
	}
	return strconv.Itoa(fd)
}

func recBootNew(a boot.Args) (*boot.Loader, error) {
	stdio := make([]string, len(a.StdioFDs))
	for i, fd := range a.StdioFDs {
		stdio[i] = strconv.Itoa(fd)
	}
	rp("loader id=%s controller=%d procselffd=%s stdio=[%s] cpus=%d product=%s thp=%s/%s dmafd=%d nocontainer=%t",
		q(a.ID), a.ControllerFD, fdName(a.ProcSelfFD), strings.Join(stdio, ","), a.NumCPU, q(a.ProductName),
		a.HostTHP.ShmemEnabled, a.HostTHP.Defrag, a.CPUDMALatencyFD, a.NoRootContainer)
	os.Exit(0)
	return nil, nil
}

// ---------------------------------------------------------------- part one

var out *bufio.Writer

func p(format string, args ...any) {
	fmt.Fprintf(out, format, args...)
	out.WriteByte('\n')
}

func newConf(flags []string) *config.Config {
	fs := flag.NewFlagSet("boot", flag.ContinueOnError)
	config.RegisterFlags(fs)
	if err := fs.Parse(flags); err != nil {
		panic(err)
	}
	conf, err := config.NewFromFlags(fs)
	if err != nil {
		panic(err)
	}
	return conf
}

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}

func failText() string {
	keys := make([]string, 0, len(recFail))
	for k := range recFail {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = fmt.Sprintf("%s:%d", k, recFail[k])
	}
	if len(parts) == 0 {
		return "-"
	}
	return strings.Join(parts, ",")
}

type chrootCase struct {
	name  string
	flags []string
	spec  *specs.Spec
	fail  map[string]int
}

func chrootCases() {
	base := &specs.Spec{Process: &specs.Process{Args: []string{"/init"}}}
	cases := []chrootCase{
		{name: "default"},
		{name: "no-directfs", flags: []string{"--directfs=false"}},
		{name: "no-directfs-fallback", flags: []string{"--directfs=false"}, fail: map[string]int{"setupandmount": 1}},
		{name: "proc-fallback", fail: map[string]int{"setupandmount": 1}},
		{name: "proc-fallback-bind-fails", fail: map[string]int{"setupandmount": 5}},
		{name: "proc-both-fail", fail: map[string]int{"setupandmount": 3}},
		{name: "slave-fails", fail: map[string]int{"safemount": 1}},
		{name: "root-tmpfs-fails", fail: map[string]int{"safemount": 2}},
		{name: "proc-tmpfs-fails", fail: map[string]int{"safemount": 4}},
		{name: "seal-fails", fail: map[string]int{"safemount": 8}},
		{name: "etc-fails", fail: map[string]int{"mkdir": 1}},
		{name: "procdir-fails", fail: map[string]int{"mkdir": 2}},
		{name: "procsys-fails", fail: map[string]int{"mkdir": 4}},
		{name: "procvm-fails", fail: map[string]int{"mkdir": 16}},
		{name: "localtime-fails", fail: map[string]int{"copyfile": 1}},
		{name: "mmapmin-fails", fail: map[string]int{"copyfile": 2}},
		{name: "caplast-fails", fail: map[string]int{"copyfile": 4}},
		{name: "self-fails", fail: map[string]int{"symlink": 1}},
		{name: "cpuinfo-fails", fail: map[string]int{"symlink": 2}},
		{name: "chmod-fails", fail: map[string]int{"chmod": 1}},
		{name: "directfs-bind-fails", flags: []string{"--directfs"}, fail: map[string]int{"setupandmount": 2}},
		{name: "pivot-fails", fail: map[string]int{"pivotroot": 1}},
	}
	for _, c := range cases {
		spec := c.spec
		if spec == nil {
			spec = base
		}
		runChrootCase(c.name, c.flags, spec, c.fail, func(conf *config.Config) error {
			return setUpChroot(spec, conf, timing.New("test", time.Time{}))
		})
	}
}

func runChrootCase(name string, flags []string, spec *specs.Spec, fail map[string]int, fn func(*config.Config) error) {
	var buf bytes.Buffer
	recOut = &buf
	recFail = fail
	if recFail == nil {
		recFail = map[string]int{}
	}
	recCalls = map[string]int{}
	conf := newConf(flags)
	p("chroot %s flags=%s fail=%s", name, mustJSON(flags), failText())
	p("spec %s", mustJSON(spec))
	err := fn(conf)
	out.Write(buf.Bytes())
	if err != nil {
		p("err %s", q(err.Error()))
	} else {
		p("ok")
	}
	p("end")
}

// tree is a fake host root for the TPU steps: "d path" makes a directory,
// "f path content" a file.
func makeTree(root string, tree []string) {
	for _, e := range tree {
		f := strings.SplitN(e, " ", 3)
		path := filepath.Join(root, f[1])
		switch f[0] {
		case "d":
			if err := os.MkdirAll(path, 0o755); err != nil {
				panic(err)
			}
		case "f":
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				panic(err)
			}
			if err := os.WriteFile(path, []byte(f[2]), 0o644); err != nil {
				panic(err)
			}
		}
	}
}

func tpuCases() {
	vfio := []string{
		"d dev/vfio",
		"f dev/vfio/vfio x",
		"f dev/vfio/0 x",
		"f dev/vfio/3 x",
		"d dev/vfio/sub",
		"f sys/devices/pci0000:00/0000:00:04.0/vendor 0x1ae0\n",
		"f sys/devices/pci0000:00/0000:00:04.0/device 0x0062\n",
		"f sys/devices/pci0000:00/0000:00:05.0/vendor 0x1ae0\n",
		"f sys/devices/pci0000:00/0000:00:05.0/device 0x0027\n",
		"f sys/devices/pci0000:00/0000:00:06.0/vendor 0x10de\n",
		"f sys/devices/pci0000:00/0000:00:06.0/device 0x0062\n",
		"d sys/devices/pci0000:00/0000:00:07.0",
		"f sys/devices/pci0000:00/0000:00:04.0/0000:01:00.0/vendor 0x1ae0\n",
		"f sys/devices/pci0000:00/0000:00:04.0/0000:01:00.0/device 0x006f\n",
		"d sys/devices/pci0000:40/notapci",
	}
	accel := []string{
		"f dev/accel0 x",
		"f dev/accel1 x",
		"f sys/devices/pci0000:00/0000:00:04.0/vendor 0x1ae0\n",
		"f sys/devices/pci0000:00/0000:00:04.0/device 0x005e\n",
		"f sys/devices/pci0000:00/0000:00:05.0/vendor 0x1ae0\n",
		"f sys/devices/pci0000:00/0000:00:05.0/device 0x0056\n",
		"f sys/devices/pci0000:00/0000:00:06.0/vendor 0x1ae0\n",
		"f sys/devices/pci0000:00/0000:00:06.0/device 0x0062\n",
	}
	cases := []struct {
		name string
		tree []string
		fail map[string]int
	}{
		{"tpu-vfio", vfio, nil},
		{"tpu-accel", accel, nil},
		{"tpu-none", []string{"d dev", "d sys/devices"}, nil},
		{"tpu-iommu-fails", vfio, map[string]int{"setupandmount": 1}},
		{"tpu-remount-fails", accel, map[string]int{"safemount": 1}},
	}
	spec := &specs.Spec{Process: &specs.Process{Args: []string{"/init"}}}
	for _, c := range cases {
		root, err := os.MkdirTemp("", "sentrycmd_tpu_")
		if err != nil {
			panic(err)
		}
		makeTree(root, c.tree)
		p("tree %s", mustJSON(c.tree))
		recTPUHostRoot = root
		runChrootCase(c.name, []string{"--tpuproxy"}, spec, c.fail, func(conf *config.Config) error {
			return tpuProxyUpdateChroot(root, "/tmp", spec, conf)
		})
		// The whole chroot setup with TPU on.
		runChrootCase(c.name+"-chroot", []string{"--tpuproxy"}, spec, c.fail, func(conf *config.Config) error {
			return setUpChroot(spec, conf, timing.New("test", time.Time{}))
		})
		recTPUHostRoot = "/"
		os.RemoveAll(root)
	}
}

// ---------------------------------------------------------------- part two

type execCase struct {
	name      string
	global    []string
	boot      []string
	fail      map[string]int
	permitted []string
}

var capNums = map[string]capability.Cap{
	"CAP_NET_ADMIN":        capability.CAP_NET_ADMIN,
	"CAP_NET_RAW":          capability.CAP_NET_RAW,
	"CAP_NET_BIND_SERVICE": capability.CAP_NET_BIND_SERVICE,
}

func execCases(self string) {
	spec := &specs.Spec{
		Version: "1.0.0",
		Process: &specs.Process{Args: []string{"/init"}, Cwd: "/"},
		Root:    &specs.Root{Path: "/"},
	}
	specJSON := mustJSON(spec)
	common := []string{"--bundle=/bundle", "--spec-fd=3", "--controller-fd=10", "--product-name=gvx", "--host-thp-shmem-enabled=never", "--host-thp-defrag=madvise", "--stdio-fds=20,21,22"}
	cases := []execCase{
		{name: "plain", global: []string{"--platform=ptrace"}},
		{name: "plain-systrap", global: []string{"--platform=systrap"}},
		{name: "plain-nodirectfs", global: []string{"--platform=systrap", "--directfs=false"}},
		{name: "setup-root-nodirectfs", global: []string{"--platform=ptrace", "--directfs=false"}, boot: []string{"--setup-root", "--apply-caps", "--proc-umounter-fd=4"}},
		{name: "setup-root-caps", global: []string{"--platform=ptrace"}, boot: []string{"--setup-root", "--apply-caps", "--proc-umounter-fd=4"}},
		{name: "setup-root-nobody", global: []string{"--platform=systrap"}, boot: []string{"--setup-root", "--proc-umounter-fd=4", "--cpu-num=4"}},
		{name: "setup-root-no-umounter", global: []string{"--platform=systrap"}, boot: []string{"--setup-root"}},
		{name: "setup-root-fails", global: []string{"--platform=systrap"}, boot: []string{"--setup-root", "--proc-umounter-fd=4"}, fail: map[string]int{"pivotroot": 1}},
		{name: "rootless", global: []string{"--platform=systrap", "--rootless"}, boot: []string{"--setup-root", "--apply-caps", "--sync-userns-fd=5", "--uid=1000", "--gid=1001"}},
		{name: "rootless-no-root", global: []string{"--platform=ptrace", "--rootless"}, boot: []string{"--apply-caps", "--sync-userns-fd=5", "--uid=0", "--gid=0"}},
		{name: "caps-systrap", global: []string{"--platform=systrap"}, boot: []string{"--apply-caps"}},
		{name: "caps-hostnet", global: []string{"--platform=systrap", "--network=host"}, boot: []string{"--apply-caps"}, permitted: []string{"CAP_NET_ADMIN", "CAP_NET_RAW"}},
		{name: "caps-hostnet-raw", global: []string{"--platform=ptrace", "--network=host", "--net-raw"}, boot: []string{"--apply-caps"}, permitted: []string{"CAP_NET_ADMIN", "CAP_NET_RAW", "CAP_NET_BIND_SERVICE"}},
		{name: "caps-hostnet-none", global: []string{"--platform=systrap", "--network=host"}, boot: []string{"--apply-caps"}},
		{name: "caps-directfs", global: []string{"--platform=ptrace", "--directfs"}, boot: []string{"--apply-caps", "--setup-root", "--proc-umounter-fd=4"}},
		{name: "attached-fdlimit", global: []string{"--platform=systrap", "--fdlimit=4096"}, boot: []string{"--attached"}},
		{name: "attached-fails", global: []string{"--platform=systrap"}, boot: []string{"--attached"}, fail: map[string]int{"prctl": 1}},
		{name: "fdlimit-eperm", global: []string{"--platform=systrap", "--fdlimit=99999999"}, fail: map[string]int{"setrlimit": 1}},
		{name: "directfs-noroot", global: []string{"--platform=systrap", "--directfs"}},
		{name: "directfs-open-fails", global: []string{"--platform=systrap", "--directfs"}, fail: map[string]int{"open": 1}},
		{name: "directfs-testonly", global: []string{"--platform=systrap", "--directfs", "--TESTONLY-unsafe-nonroot"}},
		{name: "no-root-container", global: []string{"--platform=systrap"}, boot: []string{"--no-root-container"}},
	}
	for _, c := range cases {
		args := append([]string{"runsc"}, c.global...)
		args = append(args, "boot")
		args = append(args, common...)
		args = append(args, c.boot...)
		args = append(args, "cid")
		f := make(map[string]int)
		for k, v := range c.fail {
			f[k] = v
		}
		recFail = f
		p("exec %s fail=%s permitted=%s", c.name, failText(), mustJSON(c.permitted))
		p("argv %s", mustJSON(args))
		p("spec %s", specJSON)

		specFile, err := os.CreateTemp("", "sentrycmd_spec_")
		if err != nil {
			panic(err)
		}
		os.Remove(specFile.Name())
		if _, err := specFile.WriteString(specJSON); err != nil {
			panic(err)
		}
		umounter, err := os.Open("/dev/null")
		if err != nil {
			panic(err)
		}
		ur, uw, err := os.Pipe()
		if err != nil {
			panic(err)
		}
		cmd := exec.Command(self)
		cmd.Args = args
		cmd.ExtraFiles = []*os.File{specFile, umounter, ur}
		cmd.Env = append(os.Environ(), "SENTRYCMD_CASE=1", "SENTRYCMD_FAIL="+failText(), "SENTRYCMD_PERMITTED="+strings.Join(c.permitted, ","))
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		err = cmd.Run()
		specFile.Close()
		umounter.Close()
		ur.Close()
		uw.Close()
		code := 0
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			code = ee.ExitCode()
		} else if err != nil {
			panic(err)
		}
		out.Write(stdout.Bytes())
		p("exit %d", code)
		p("stderr %s", strconv.Quote(stderr.String()))
		p("end")
	}
}

func runChild() {
	log.SetTarget(log.GoogleEmitter{Writer: &log.Writer{Next: io.Discard}})
	recOut = os.Stdout
	recFDNames = map[string]string{"3": "{SPEC}", "4": "{UMOUNTER}", "5": "{USERNS}"}
	if s := os.Getenv("SENTRYCMD_FAIL"); s != "-" {
		for _, e := range strings.Split(s, ",") {
			kv := strings.Split(e, ":")
			n, _ := strconv.Atoi(kv[1])
			recFail[kv[0]] = n
		}
	}
	if s := os.Getenv("SENTRYCMD_PERMITTED"); s != "" {
		for _, c := range strings.Split(s, ",") {
			recPermitted[capNums[c]] = true
		}
	}
	i := 0
	for i < len(os.Args) && os.Args[i] != "boot" {
		i++
	}
	conf := newConf(os.Args[1:i])
	bf := flag.NewFlagSet("boot", flag.ContinueOnError)
	b := &Boot{}
	b.SetFlags(bf)
	if err := bf.Parse(os.Args[i+1:]); err != nil {
		panic(err)
	}
	var ws unix.WaitStatus
	st := b.Execute(context.Background(), bf, conf, &ws)
	rp("status %d", st)
}

func main() {
	if os.Getenv("SENTRYCMD_CASE") != "" {
		runChild()
		return
	}
	log.SetTarget(log.GoogleEmitter{Writer: &log.Writer{Next: io.Discard}})
	self, err := os.Executable()
	if err != nil {
		panic(err)
	}
	f, err := os.Create(os.Args[1])
	if err != nil {
		panic(err)
	}
	defer f.Close()
	out = bufio.NewWriter(f)
	defer out.Flush()
	chrootCases()
	tpuCases()
	execCases(self)
}
