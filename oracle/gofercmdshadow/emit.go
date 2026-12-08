//go:build ignore

// This file is not part of the oracle build. oracle/golden_gofercmd.go copies
// it next to the sources of .references/runsc/cmd into a temporary main
// package built with cgo, and rewrites the host calls of gofer.go to the rec*
// functions below. They record the plan of Gofer.Execute (root setup, the
// re-exec, the proc unmount, the chroot, the seccomp options, and the lisafs
// connections) instead of touching the host.
//
// The binary is built with cgo because the C# gofer always re-executes to
// drop capabilities, as Go does with cgo: .NET has threads it cannot reach.
//
// Each case runs Gofer.Execute in a child process. ExtraFiles give the spec
// (3), the userns sync pipe (4), the chroot sync socket (5), the RPC socket
// (6), and the mounts file (7).

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"sort"
	"strconv"
	"strings"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"z.gfire.dev/gvx/internal/xsys/unix"
	"z.gfire.dev/gvx/pkg/lisafs"
	"z.gfire.dev/gvx/pkg/log"
	"z.gfire.dev/gvx/pkg/unet"
	"z.gfire.dev/gvx/runsc/cmd/sandboxsetup"
	"z.gfire.dev/gvx/runsc/config"
	"z.gfire.dev/gvx/runsc/flag"
	fsgofer "z.gfire.dev/gvx/runsc/gofer/fs"
	"z.gfire.dev/gvx/runsc/gofer/fs/filter"
	"z.gfire.dev/gvx/runsc/specutils"
)

var (
	recOut   io.Writer = io.Discard
	recFail  = map[string]int{} // op -> mask of failing calls: bit n-1 fails call n
	recCalls = map[string]int{}
	// recFDNames maps descriptor numbers to the placeholders printed for them.
	recFDNames = map[string]string{}
	// recSetgroupsOK is what recSetgroupsAllowed reports.
	recSetgroupsOK = true
	recProcSelf    = -1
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

func fdName(fd int) string {
	if n, ok := recFDNames[strconv.Itoa(fd)]; ok {
		return n
	}
	return strconv.Itoa(fd)
}

// argText prints a re-exec argv. PrepareArgs appends the overrides that the
// command line did not set in map order, so the flags after the subcommand
// are sorted.
func argText(args []string) string {
	args = append([]string(nil), args...)
	if i := slices.Index(args, "gofer"); i >= 0 {
		j := i + 1
		for j < len(args) && strings.HasPrefix(args[j], "--") {
			j++
		}
		sort.Strings(args[i+1 : j])
	}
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
	rp("syncuserns %s %d %d", fdName(fd), uid, gid)
}

func recNewRPCSocket(fd int) (*unet.Socket, error) {
	rp("rpcsocket %s", fdName(fd))
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		panic(err)
	}
	unix.Close(fds[1])
	return unet.NewSocket(fds[0])
}

func recCloseRPC(c interface{ Close() error }) {
	rp("rpcclose")
	c.Close()
}

func recOpenProcUmounter() *os.File {
	rp("openumounter")
	f, err := os.Open("/dev/null")
	if err != nil {
		panic(err)
	}
	recFDNames[strconv.Itoa(int(f.Fd()))] = "{UMOUNTER}"
	return f
}

func recSetupRootFS(spec *specs.Spec, conf *config.Config, mountConfs specutils.GoferMountConfFlags, devIoFD int, opener sandboxsetup.MountOpener, syncChroot func(bool) error, cid, bundle string) error {
	rp("setuprootfs confs=%s dev=%d opener=%t cid=%q bundle=%q", mountConfs.String(), devIoFD, opener != nil, cid, bundle)
	if err := syncChroot(false); err != nil {
		rp("syncchroot err %q", err.Error())
	} else {
		rp("syncchroot ok")
	}
	return recErr("setuprootfs")
}

func recExecProcUmounter(umounter *os.File) (*exec.Cmd, *os.File) {
	rp("procumounter %s", fdName(int(umounter.Fd())))
	r, w, err := os.Pipe()
	if err != nil {
		panic(err)
	}
	r.Close()
	recFDNames[strconv.Itoa(int(w.Fd()))] = "{SYNC}"
	return &exec.Cmd{}, w
}

func recClearCloexec(fd uintptr) (uintptr, uintptr, unix.Errno) {
	rp("clearcloexec %s", fdName(int(fd)))
	if recErr("clearcloexec") != nil {
		return 0, 0, unix.EBADF
	}
	return 0, 0, 0
}

func recSetCapsAndCallSelf(args []string, caps *specs.LinuxCapabilities) error {
	rp("setcapsandcallself %s %s", argText(args), capsText(caps))
	if err := recErr("callself"); err != nil {
		return err
	}
	os.Exit(0)
	return nil
}

func recResolveMounts(conf *config.Config, mounts []specs.Mount, root string, mountConfs []specutils.GoferMountConf) ([]specutils.ResolvedMount, error) {
	rp("resolvemounts root=%q n=%d", root, len(mounts))
	if err := recErr("resolvemounts"); err != nil {
		return nil, err
	}
	resolved := make([]specutils.ResolvedMount, 0, len(mounts))
	for _, m := range mounts {
		resolved = append(resolved, specutils.ResolvedMount{
			Spec:   m,
			NonDir: specutils.HasMountConfig(m) && strings.HasSuffix(m.Destination, ".file"),
		})
	}
	return resolved, nil
}

func recWriteMounts(fd int, mounts []specutils.ResolvedMount) error {
	b, err := json.Marshal(mounts)
	if err != nil {
		panic(err)
	}
	rp("writemounts %s %s", fdName(fd), b)
	return nil
}

func recUmask(mask int) int {
	rp("umask %#o", mask)
	return 0o22
}

func recOpenProcSelfFD(path string) error {
	rp("openprocselffd %q", path)
	if err := recErr("openprocselffd"); err != nil {
		return fmt.Errorf("error opening /proc/self/fd: %v", err)
	}
	recProcSelf = 77
	recFDNames["77"] = "{PROCSELF}"
	return nil
}

func recProcSelfFD() int {
	return recProcSelf
}

func recSetgroupsAllowed() bool {
	rp("setgroupsallowed %t", recSetgroupsOK)
	return recSetgroupsOK
}

func recResolveThreadCaps(caps *specs.LinuxCapabilities, _ any) (*sandboxsetup.ResolvedThreadCaps, error) {
	rp("resolvethreadcaps %s", capsText(caps))
	if err := recErr("resolvethreadcaps"); err != nil {
		return nil, err
	}
	return &sandboxsetup.ResolvedThreadCaps{}, nil
}

func recApplyCaps(*sandboxsetup.ResolvedThreadCaps) error {
	rp("applycaps")
	return recErr("applycaps")
}

func recUmountProcInProcess() {
	rp("umountprocinprocess")
}

func recUmountProc(fd int) {
	rp("umountproc %s", fdName(fd))
}

func recSetrlimit(resource int, rlim *unix.Rlimit) error {
	rp("setrlimit %d %d %d", resource, rlim.Cur, rlim.Max)
	if err := recErr("setrlimit"); err != nil {
		return unix.EPERM
	}
	if err := recErr("setrlimit-einval"); err != nil {
		return unix.EINVAL
	}
	return nil
}

func recChroot(path string) error {
	rp("chroot %q", path)
	if err := recErr("chroot"); err != nil {
		return unix.EPERM
	}
	return nil
}

func recChdir(path string) error {
	rp("chdir %q", path)
	if err := recErr("chdir"); err != nil {
		return unix.ENOENT
	}
	return nil
}

func recSetgroups(gids []int) error {
	rp("setgroups %v", gids)
	if err := recErr("setgroups"); err != nil {
		return unix.EPERM
	}
	if err := recErr("setgroups-einval"); err != nil {
		return unix.EINVAL
	}
	return nil
}

func recGetuid() int  { return 1000 }
func recGeteuid() int { return 0 }
func recGetgid() int  { return 1001 }
func recGetegid() int { return 0 }

func recGetgroups() ([]int, error) {
	rp("getgroups")
	if err := recErr("getgroups"); err != nil {
		return nil, unix.EINVAL
	}
	return []int{4, 27}, nil
}

func recInstall(opts filter.Options) error {
	rp("filter udsopen=%t udscreate=%t profile=%t hostfs=%s procselffd=%s extra=%d",
		opts.UDSOpenEnabled, opts.UDSCreateEnabled, opts.ProfileEnabled, opts.HostFS, fdName(int(opts.ProcSelfFD)), len(opts.ExtraRules))
	return recErr("install")
}

// fakeImpl is a ConnectionImpl that only names the config it was made with.
type fakeImpl struct {
	lisafs.ConnectionImpl
}

func recNewConnectionImpl(c *fsgofer.Config) lisafs.ConnectionImpl {
	rp("connimpl hostuds=%v hostfifo=%v chardev=%v inodes=%v donate=%t ruid=%d euid=%d rgid=%d egid=%d groups=%v cansetgroups=%t rejectdir=%t",
		c.HostUDS, c.HostFifo, c.CharDevicePolicy, c.InodeNumbers, c.DonateMountPointFD, c.RUID, c.EUID, c.RGID, c.EGID, c.Groups, c.CanSetGroups, c.RejectDirOrSymlinkRoot)
	return fakeImpl{}
}

func recNewSocket(fd int) *unet.Socket {
	rp("newsocket %d", fd)
	return nil
}

func recCreateConnection(_ *lisafs.Server, _ *unet.Socket, mountPath string, o lisafs.ConnectionOpts, _ lisafs.ConnectionImpl) (*lisafs.Connection, error) {
	rp("createconnection path=%q readonly=%t walkstat=%t setattrdel=%t allocdel=%t opendel=%t",
		mountPath, o.Readonly, o.WalkStatSupported, o.SetAttrOnDeleted, o.AllocateOnDeleted, o.OpenOnDeleted)
	if err := recErr("createconnection"); err != nil {
		return nil, err
	}
	return nil, nil
}

func recStartConnection(_ *lisafs.Server, _ *lisafs.Connection) {
	rp("startconnection")
}

// ---------------------------------------------------------------- cases

var out *bufio.Writer

func p(format string, args ...any) {
	fmt.Fprintf(out, format, args...)
	out.WriteByte('\n')
}

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}

func failText(fail map[string]int) string {
	keys := make([]string, 0, len(fail))
	for k := range fail {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = fmt.Sprintf("%s:%d", k, fail[k])
	}
	if len(parts) == 0 {
		return "-"
	}
	return strings.Join(parts, ",")
}

type execCase struct {
	name     string
	global   []string
	gofer    []string
	fail     map[string]int
	spec     *specs.Spec
	chroot   string // "" (no byte), "byte": the sync socket peer writes one byte
	noGroups bool   // setgroups is not allowed in the user namespace
}

func execCases(self string) {
	base := &specs.Spec{
		Version: "1.0.0",
		Process: &specs.Process{Args: []string{"/init"}, Cwd: "/"},
		Root:    &specs.Root{Path: "/bundle/rootfs"},
	}
	ro := &specs.Spec{
		Version: "1.0.0",
		Process: &specs.Process{Args: []string{"/init"}, Cwd: "/"},
		Root:    &specs.Root{Path: "/bundle/rootfs", Readonly: true},
	}
	mounts := &specs.Spec{
		Version: "1.0.0",
		Process: &specs.Process{Args: []string{"/init"}, Cwd: "/"},
		Root:    &specs.Root{Path: "/bundle/rootfs"},
		Mounts: []specs.Mount{
			{Destination: "/proc", Type: "proc", Source: "proc"},
			{Destination: "/data", Type: "bind", Source: "/host/data", Options: []string{"rbind"}},
			{Destination: "/ro", Type: "bind", Source: "/host/ro", Options: []string{"rbind", "ro"}},
			{Destination: "/tmp", Type: "tmpfs", Source: "tmpfs"},
			{Destination: "/etc/hosts.file", Type: "bind", Source: "/host/hosts", Options: []string{"bind"}},
			{Destination: "/cache", Type: "bind", Source: "/host/cache", Options: []string{"rbind"}},
		},
	}
	common := []string{"--bundle=/bundle", "--spec-fd=3", "--mounts-fd=7"}
	reexec := []string{"--apply-caps=false", "--setup-root=false"}
	cases := []execCase{
		{name: "first", gofer: []string{"--io-fds=1010", "--gofer-mount-confs=lisafs:self"}},
		{name: "first-rpc-chroot", gofer: []string{"--io-fds=1010", "--gofer-mount-confs=lisafs:self", "--rpc-fd=6", "--sync-chroot-fd=5"}, chroot: "byte"},
		{name: "first-chroot-eof", gofer: []string{"--io-fds=1010", "--gofer-mount-confs=lisafs:self", "--sync-chroot-fd=5"}},
		{name: "first-setup-fails", gofer: []string{"--io-fds=1010", "--gofer-mount-confs=lisafs:self"}, fail: map[string]int{"setuprootfs": 1}},
		{name: "first-cloexec-fails", gofer: []string{"--io-fds=1010", "--gofer-mount-confs=lisafs:self"}, fail: map[string]int{"clearcloexec": 1}},
		{name: "first-uds", global: []string{"--host-uds=all"}, gofer: []string{"--io-fds=1010", "--gofer-mount-confs=lisafs:self"}},
		{name: "first-rootless", global: []string{"--rootless"}, gofer: []string{"--io-fds=1010", "--gofer-mount-confs=lisafs:self", "--sync-userns-fd=4", "--uid=1000", "--gid=1001"}},
		{name: "first-testonly", global: []string{"--TESTONLY-unsafe-nonroot"}, gofer: []string{"--io-fds=1010", "--gofer-mount-confs=lisafs:self"}},
		{name: "first-mounts", gofer: []string{"--io-fds=1010,1011,1012,1013", "--gofer-mount-confs=lisafs:self,lisafs:none,none:self,lisafs:none,lisafs:none:nodirectfs", "--dev-io-fd=1014"}, spec: mounts},
		{name: "reexec", gofer: append([]string{"--io-fds=1010", "--gofer-mount-confs=lisafs:self", "--proc-mount-sync-fd=1009"}, reexec...)},
		{name: "reexec-directfs", global: []string{"--directfs"}, gofer: append([]string{"--io-fds=1010", "--gofer-mount-confs=lisafs:self", "--proc-mount-sync-fd=1009"}, reexec...)},
		{name: "reexec-nodirectfs", global: []string{"--directfs=false"}, gofer: append([]string{"--io-fds=1010", "--gofer-mount-confs=lisafs:self", "--proc-mount-sync-fd=1009"}, reexec...)},
		{name: "reexec-ro", global: []string{"--directfs=false"}, gofer: append([]string{"--io-fds=1010", "--gofer-mount-confs=lisafs:none", "--proc-mount-sync-fd=1009"}, reexec...), spec: ro},
		{name: "reexec-mounts", global: []string{"--directfs=false"}, gofer: append([]string{"--io-fds=1010,1011,1012,1013", "--gofer-mount-confs=lisafs:self,lisafs:none,none:self,lisafs:none,lisafs:none:nodirectfs", "--dev-io-fd=1014", "--proc-mount-sync-fd=1009"}, reexec...), spec: mounts},
		{name: "reexec-mounts-directfs", global: []string{"--directfs"}, gofer: append([]string{"--io-fds=1010,1011,1012,1013", "--gofer-mount-confs=lisafs:self,lisafs:none,none:self,lisafs:none,lisafs:none:nodirectfs", "--dev-io-fd=1014", "--proc-mount-sync-fd=1009"}, reexec...), spec: mounts},
		{name: "reexec-uds", global: []string{"--host-uds=all", "--directfs=false"}, gofer: append([]string{"--io-fds=1010,1011,1012,1013", "--gofer-mount-confs=lisafs:self,lisafs:none,none:self,lisafs:none,lisafs:none:nodirectfs", "--proc-mount-sync-fd=1009"}, reexec...), spec: mounts},
		{name: "reexec-uds-ro", global: []string{"--host-uds=create"}, gofer: append([]string{"--io-fds=1010", "--gofer-mount-confs=lisafs:none", "--proc-mount-sync-fd=1009"}, reexec...), spec: ro},
		{name: "reexec-uds-nosetgroups", global: []string{"--host-uds=open"}, gofer: append([]string{"--io-fds=1010", "--gofer-mount-confs=lisafs:self", "--proc-mount-sync-fd=1009"}, reexec...), noGroups: true},
		{name: "reexec-setgroups-eperm", global: []string{"--host-uds=open"}, gofer: append([]string{"--io-fds=1010", "--gofer-mount-confs=lisafs:self", "--proc-mount-sync-fd=1009"}, reexec...), fail: map[string]int{"setgroups": 1}},
		{name: "reexec-setgroups-einval", global: []string{"--host-uds=open"}, gofer: append([]string{"--io-fds=1010", "--gofer-mount-confs=lisafs:self", "--proc-mount-sync-fd=1009"}, reexec...), fail: map[string]int{"setgroups-einval": 1}},
		{name: "reexec-fdlimit", global: []string{"--fdlimit=4096"}, gofer: append([]string{"--io-fds=1010", "--gofer-mount-confs=lisafs:self", "--proc-mount-sync-fd=1009"}, reexec...)},
		{name: "reexec-fdlimit-eperm", global: []string{"--fdlimit=4096"}, gofer: append([]string{"--io-fds=1010", "--gofer-mount-confs=lisafs:self", "--proc-mount-sync-fd=1009"}, reexec...), fail: map[string]int{"setrlimit": 1}},
		{name: "reexec-fdlimit-einval", global: []string{"--fdlimit=4096"}, gofer: append([]string{"--io-fds=1010", "--gofer-mount-confs=lisafs:self", "--proc-mount-sync-fd=1009"}, reexec...), fail: map[string]int{"setrlimit-einval": 1}},
		{name: "reexec-testonly", global: []string{"--TESTONLY-unsafe-nonroot"}, gofer: append([]string{"--io-fds=1010", "--gofer-mount-confs=lisafs:self"}, reexec...)},
		{name: "reexec-resolve-fails", gofer: append([]string{"--io-fds=1010", "--gofer-mount-confs=lisafs:self", "--proc-mount-sync-fd=1009"}, reexec...), fail: map[string]int{"resolvemounts": 1}},
		{name: "reexec-procself-fails", gofer: append([]string{"--io-fds=1010", "--gofer-mount-confs=lisafs:self", "--proc-mount-sync-fd=1009"}, reexec...), fail: map[string]int{"openprocselffd": 1}},
		{name: "reexec-chroot-fails", gofer: append([]string{"--io-fds=1010", "--gofer-mount-confs=lisafs:self", "--proc-mount-sync-fd=1009"}, reexec...), fail: map[string]int{"chroot": 1}},
		{name: "reexec-chdir-fails", gofer: append([]string{"--io-fds=1010", "--gofer-mount-confs=lisafs:self", "--proc-mount-sync-fd=1009"}, reexec...), fail: map[string]int{"chdir": 1}},
		{name: "reexec-getgroups-fails", gofer: append([]string{"--io-fds=1010", "--gofer-mount-confs=lisafs:self", "--proc-mount-sync-fd=1009"}, reexec...), fail: map[string]int{"getgroups": 1}},
		{name: "reexec-install-fails", gofer: append([]string{"--io-fds=1010", "--gofer-mount-confs=lisafs:self", "--proc-mount-sync-fd=1009"}, reexec...), fail: map[string]int{"install": 1}},
		{name: "reexec-connection-fails", global: []string{"--directfs=false"}, gofer: append([]string{"--io-fds=1010,1011,1012,1013", "--gofer-mount-confs=lisafs:self,lisafs:none,none:self,lisafs:none,lisafs:none:nodirectfs", "--proc-mount-sync-fd=1009"}, reexec...), spec: mounts, fail: map[string]int{"createconnection": 2}},
		{name: "caps-in-process", gofer: []string{"--io-fds=1010", "--gofer-mount-confs=lisafs:self", "--setup-root=false", "--apply-caps"}},
		{name: "setup-no-caps", gofer: []string{"--io-fds=1010", "--gofer-mount-confs=lisafs:self", "--apply-caps=false"}},
		{name: "setup-no-caps-fails", gofer: []string{"--io-fds=1010", "--gofer-mount-confs=lisafs:self", "--apply-caps=false"}, fail: map[string]int{"applycaps": 1}},
		{name: "too-many-fds", gofer: append([]string{"--io-fds=1010,1011", "--gofer-mount-confs=lisafs:self"}, reexec...)},
		{name: "no-fd-for-mount", gofer: append([]string{"--io-fds=1010", "--gofer-mount-confs=lisafs:self,lisafs:none,none:self,lisafs:none,lisafs:none:nodirectfs"}, reexec...), spec: mounts},
		{name: "usage", gofer: []string{"--gofer-mount-confs=lisafs:self"}},
	}
	for _, c := range cases {
		spec := c.spec
		if spec == nil {
			spec = base
		}
		args := append([]string{"runsc"}, c.global...)
		args = append(args, "gofer")
		args = append(args, common...)
		args = append(args, c.gofer...)
		args = append(args, "cid")
		fail := c.fail
		if fail == nil {
			fail = map[string]int{}
		}
		p("exec %s fail=%s chroot=%q setgroups=%t", c.name, failText(fail), c.chroot, !c.noGroups)
		p("argv %s", mustJSON(args))
		p("spec %s", mustJSON(spec))

		specFile, err := os.CreateTemp("", "gofercmd_spec_")
		if err != nil {
			panic(err)
		}
		os.Remove(specFile.Name())
		if _, err := specFile.WriteString(mustJSON(spec)); err != nil {
			panic(err)
		}
		if _, err := specFile.Seek(0, 0); err != nil {
			panic(err)
		}
		ur, uw, err := os.Pipe()
		if err != nil {
			panic(err)
		}
		cs, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			panic(err)
		}
		if c.chroot == "byte" {
			if _, err := unix.Write(cs[1], []byte{0}); err != nil {
				panic(err)
			}
		}
		unix.Close(cs[1])
		chrootSock := os.NewFile(uintptr(cs[0]), "chroot")
		rs, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			panic(err)
		}
		unix.Close(rs[1])
		rpcSock := os.NewFile(uintptr(rs[0]), "rpc")
		mountsFile, err := os.Open("/dev/null")
		if err != nil {
			panic(err)
		}
		cmd := exec.Command(self)
		cmd.Args = args
		cmd.ExtraFiles = []*os.File{specFile, ur, chrootSock, rpcSock, mountsFile}
		cmd.Env = append(os.Environ(), "GOFERCMD_CASE=1", "GOFERCMD_FAIL="+failText(fail), fmt.Sprintf("GOFERCMD_SETGROUPS=%t", !c.noGroups))
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		err = cmd.Run()
		for _, f := range []*os.File{specFile, ur, uw, chrootSock, rpcSock, mountsFile} {
			f.Close()
		}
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
	recFDNames = map[string]string{"3": "{SPEC}", "4": "{USERNS}", "5": "{CHROOT}", "6": "{RPC}", "7": "{MOUNTS}"}
	if s := os.Getenv("GOFERCMD_FAIL"); s != "-" {
		for _, e := range strings.Split(s, ",") {
			kv := strings.Split(e, ":")
			n, _ := strconv.Atoi(kv[1])
			recFail[kv[0]] = n
		}
	}
	recSetgroupsOK = os.Getenv("GOFERCMD_SETGROUPS") == "true"
	i := 0
	for i < len(os.Args) && os.Args[i] != "gofer" {
		i++
	}
	fs := flag.NewFlagSet("runsc", flag.ContinueOnError)
	config.RegisterFlags(fs)
	if err := fs.Parse(os.Args[1:i]); err != nil {
		panic(err)
	}
	conf, err := config.NewFromFlags(fs)
	if err != nil {
		panic(err)
	}
	gf := flag.NewFlagSet("gofer", flag.ContinueOnError)
	gf.SetOutput(io.Discard)
	gf.Usage = func() { rp("usage") }
	g := &Gofer{}
	g.SetFlags(gf)
	if err := gf.Parse(os.Args[i+1:]); err != nil {
		panic(err)
	}
	st := g.Execute(context.Background(), gf, conf)
	rp("status %d", st)
}

func main() {
	if os.Getenv("GOFERCMD_CASE") != "" {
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
	execCases(self)
}
