//go:build ignore

// This file is not part of the oracle build. oracle/golden_boot.go copies it
// next to the sources of .references/runsc/boot into a temporary main
// package, so it reaches the unexported loader helpers.
//
// Each case prints its inputs (config flags, spec JSON, gofer mount
// configurations, network arguments) followed by the results of the real
// runsc/boot functions, so the C# replay needs no copy of the inputs.

package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"z.gfire.dev/gvx/pkg/fd"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/erofs"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/gofer"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/proc"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/sys"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/tmpfs"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/limits"
	"z.gfire.dev/gvx/pkg/sentry/socket/netstack"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/stack"
	"z.gfire.dev/gvx/runsc/boot/sentryapi"
	"z.gfire.dev/gvx/runsc/config"
	"z.gfire.dev/gvx/runsc/specutils"
)

var out *bufio.Writer

func p(format string, args ...any) {
	fmt.Fprintf(out, format, args...)
	out.WriteByte('\n')
}

var heapAddr = regexp.MustCompile(`0x[0-9a-f]+`)

// errStr normalizes heap addresses, which Go prints for %v of pointers.
func errStr(err error) string {
	if err == nil {
		return ""
	}
	return heapAddr.ReplaceAllString(err.Error(), "0xADDR")
}

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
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

func parseSpec(s string) *specs.Spec {
	var spec specs.Spec
	if err := json.Unmarshal([]byte(s), &spec); err != nil {
		panic(err)
	}
	return &spec
}

type uniq struct{ n uint64 }

func (u *uniq) UniqueID() uint64 { u.n++; return u.n }

// The process cases: createProcessArgs and getRootCredentials.
var procCases = []struct {
	name  string
	flags []string
	spec  string
}{
	{"basic", nil, `{"process":{"user":{"uid":1000,"gid":1001,"additionalGids":[5,6]},"args":["/bin/sh","-c","exit 3"],"env":["A=1","PATH=/bin:/usr/bin"],"cwd":"","noNewPrivileges":true,"capabilities":{"bounding":["CAP_CHOWN","CAP_NET_RAW"],"effective":["CAP_CHOWN","CAP_NET_RAW"],"permitted":["CAP_CHOWN"]},"rlimits":[{"type":"RLIMIT_NOFILE","hard":2048,"soft":1024},{"type":"RLIMIT_FSIZE","hard":18446744073709551615,"soft":18446744073709551615}]},"root":{"path":"/"}}`},
	{"umask-raw", []string{"-net-raw"}, `{"process":{"user":{"uid":0,"gid":0,"umask":511},"args":["init"],"env":["X=y"],"cwd":"/work","capabilities":{"bounding":["CAP_NET_RAW","CAP_SYS_ADMIN"],"ambient":["CAP_NET_RAW"]},"rlimits":[{"type":"RLIMIT_NOFILE","hard":64,"soft":32},{"type":"RLIMIT_FSIZE","hard":4096,"soft":1024},{"type":"RLIMIT_STACK","hard":1048576,"soft":65536},{"type":"RLIMIT_NPROC","hard":100,"soft":50}]},"root":{"path":"/"}}`},
	{"tpu-memlock", []string{"-tpuproxy"}, `{"process":{"user":{"uid":1,"gid":1},"args":["/a"],"cwd":"/","rlimits":[{"type":"RLIMIT_NOFILE","hard":10,"soft":10},{"type":"RLIMIT_FSIZE","hard":10,"soft":10}]},"root":{"path":"/"},"linux":{"devices":[{"path":"/dev/accel0","type":"c","major":120,"minor":0}]}}`},
	{"bad-rlimit", nil, `{"process":{"user":{"uid":0,"gid":0},"args":["/a"],"cwd":"/","rlimits":[{"type":"RLIMIT_BOGUS","hard":1,"soft":1}]},"root":{"path":"/"}}`},
	{"bad-env", nil, `{"process":{"user":{"uid":0,"gid":0},"args":["/a"],"env":["NOEQUALS"],"cwd":"/","rlimits":[{"type":"RLIMIT_NOFILE","hard":10,"soft":10},{"type":"RLIMIT_FSIZE","hard":10,"soft":10}]},"root":{"path":"/"}}`},
	{"bad-cap", nil, `{"process":{"user":{"uid":0,"gid":0},"args":["/a"],"cwd":"/","capabilities":{"bounding":["CAP_BOGUS"]}},"root":{"path":"/"}}`},
}

func emitProcCases() {
	k := &kernel.Kernel{}
	var names []string
	for n := range limits.FromLinuxResourceName {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, c := range procCases {
		p("case proc %s", c.name)
		p("flags %s", mustJSON(c.flags))
		p("spec %s", c.spec)
		conf := newConf(c.flags)
		spec := parseSpec(c.spec)
		creds := getRootCredentials(spec, conf, nil)
		if creds == nil {
			p("creds nil")
			continue
		}
		p("creds uid=%d gid=%d extra=%v p=%#x i=%#x e=%#x b=%#x a=%#x", creds.RealKUID, creds.RealKGID, creds.ExtraKGIDs,
			uint64(creds.PermittedCaps), uint64(creds.InheritableCaps), uint64(creds.EffectiveCaps), uint64(creds.BoundingCaps), uint64(creds.AmbientCaps))
		args, err := createProcessArgs("cid-"+c.name, spec, conf, creds, k, nil)
		if err != nil {
			p("err %s", err)
			continue
		}
		env := append([]string(nil), args.Envv...)
		// specutils.ResolveEnvs walks a map; sort its result.
		sort.Strings(env)
		p("args argv=%s envv=%s wd=%q umask=%#o nnp=%t symlinks=%d cid=%q", mustJSON(args.Argv), mustJSON(env), args.WorkingDirectory, args.Umask, args.NoNewPrivs, args.MaxSymlinkTraversals, args.ContainerID)
		for _, n := range names {
			l := args.Limits.Get(limits.FromLinuxResourceName[n])
			p("lim %s %d %d", n, l.Cur, l.Max)
		}
	}
}

// The mount cases: compileMounts, prepareMounts, getMountNameAndOptions,
// and containerHostFSAccess.
var mountCases = []struct {
	name  string
	flags []string
	spec  string
	confs string
}{
	{"defaults", nil, `{"process":{"user":{"uid":0,"gid":0},"args":["/a"],"cwd":"/"},"root":{"path":"/","readonly":true},"mounts":[{"destination":"/tmp","type":"tmpfs","source":"tmpfs","options":["rw","nosuid","size=65536k","mode=755"]},{"destination":"/data","type":"bind","source":"/host/data","options":["rbind","ro","noexec"]},{"destination":"/img","type":"erofs","source":"/host/img.erofs","options":["ro"]},{"destination":"/proc","type":"proc","source":"proc"},{"destination":"/x/none","type":"none","source":"none"},{"destination":"/weird","type":"weirdfs","source":"w"}]}`, "lisafs:self,lisafs:none,erofs:none"},
	{"tmpfs-conf", []string{"-file-access-mounts=shared", "-host-fifo=open", "-character-device-policy=passthrough", "-inode-numbers=virtual", "-gvisor-marker-file"}, `{"process":{"user":{"uid":7,"gid":8},"args":["/a"],"cwd":"/"},"root":{"path":"/"},"mounts":[{"destination":"/dev","type":"tmpfs","source":"dev"},{"destination":"/dev/pts","type":"devpts","source":"devpts","options":["newinstance"]},{"destination":"/sys","type":"sysfs","source":"sysfs","options":["ro","noatime"]},{"destination":"/vol","type":"bind","source":"/host/vol","options":["rw","dcache=100"]},{"destination":"/sys/fs/cgroup","type":"cgroup","source":"cgroup","options":["ro","cpu"]},{"destination":"/a/b/c","type":"bind","source":"/host/abc"}]}`, "erofs:none,none:memory,lisafs:anon"},
	{"hints", nil, `{"process":{"user":{"uid":0,"gid":0},"args":["/a"],"cwd":"/"},"root":{"path":"/"},"annotations":{"dev.gvisor.spec.mount.shm.share":"pod","dev.gvisor.spec.mount.shm.type":"tmpfs","dev.gvisor.spec.mount.shm.source":"/shared/shm","dev.gvisor.spec.mount.shm.options":"rw,noexec"},"mounts":[{"destination":"/dev/shm","type":"bind","source":"/shared/shm","options":["rw","noexec"]}]}`, "lisafs:self,none:memory"},
	{"missing-conf", nil, `{"process":{"user":{"uid":0,"gid":0},"args":["/a"],"cwd":"/"},"root":{"path":"/"},"mounts":[{"destination":"/v","type":"bind","source":"/host/v"}]}`, "lisafs:none"},
	{"mismatch", nil, `{"process":{"user":{"uid":0,"gid":0},"args":["/a"],"cwd":"/"},"root":{"path":"/"},"mounts":[{"destination":"/v","type":"bind","source":"/host/v"}]}`, "lisafs:none,erofs:none"},
	{"extra-fd", nil, `{"process":{"user":{"uid":0,"gid":0},"args":["/a"],"cwd":"/"},"root":{"path":"/"},"mounts":[]}`, "erofs:none,lisafs:none"},
	{"directfs", []string{"-directfs"}, `{"process":{"user":{"uid":0,"gid":0},"args":["/a"],"cwd":"/"},"root":{"path":"/"},"mounts":[{"destination":"/v","type":"bind","source":"/host/v"},{"destination":"/w","type":"bind","source":"/host/w"}]}`, "lisafs:self,lisafs:self,lisafs:none"},
	{"directfs-ro", []string{"-directfs"}, `{"process":{"user":{"uid":0,"gid":0},"args":["/a"],"cwd":"/"},"root":{"path":"/"},"mounts":[{"destination":"/v","type":"bind","source":"/host/v"}]}`, "lisafs:self,lisafs:self"},
	{"cgroupv2", []string{"-in-sandbox-cgroup=v2"}, `{"process":{"user":{"uid":0,"gid":0},"args":["/a"],"cwd":"/"},"root":{"path":"/"},"mounts":[{"destination":"/sys/fs/cgroup","type":"cgroup","source":"cgroup"},{"destination":"/sys/fs/cgroup/cpu","type":"cgroup","source":"cgroup","options":["cpu"]},{"destination":"/sys","type":"sysfs","source":"sysfs"}]}`, "erofs:none"},
}

func parseConfs(s string) []specutils.GoferMountConf {
	var confs []specutils.GoferMountConf
	if s == "" {
		return confs
	}
	for _, c := range strings.Split(s, ",") {
		var gc specutils.GoferMountConf
		if err := gc.Set(c); err != nil {
			panic(err)
		}
		confs = append(confs, gc)
	}
	return confs
}

func internalDesc(v any) string {
	switch d := v.(type) {
	case nil:
		return "nil"
	case *proc.InternalData:
		return fmt.Sprintf("proc{marker=%t overrides=%v save=%t fscp=%t name=%q uid=%d gid=%d}", d.GVisorMarkerFile, d.OverrideProcs, d.SaveTriggerEnabled, d.FSCheckpointEnabled, d.ContainerName, d.ContainerUID, d.ContainerGID)
	case *sys.InternalData:
		return fmt.Sprintf("sys{product=%q tpu=%t}", d.ProductName, d.EnableTPUProxyPaths)
	case gofer.InternalFilesystemOptions:
		return fmt.Sprintf("gofer{%s}", d.UniqueID.Path)
	case erofs.InternalFilesystemOptions:
		return fmt.Sprintf("erofs{%s:%s}", d.UniqueID.ContainerName, d.UniqueID.Path)
	case tmpfs.FilesystemOpts:
		return "tmpfs{}"
	default:
		return fmt.Sprintf("%T", v)
	}
}

func optsDesc(o *vfs.MountOptions) string {
	return fmt.Sprintf("ro=%t noatime=%t noexec=%t nosuid=%t data=%q internal=%t", o.ReadOnly, o.Flags.NoATime, o.Flags.NoExec, o.Flags.NoSUID, o.GetFilesystemOptions.Data, o.GetFilesystemOptions.InternalMount)
}

// safePrepare turns a dispenser panic into an error line.
func safePrepare(cm *containerMounter, conf *config.Config) (infos []mountInfo, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic: %v", r)
		}
	}()
	return cm.prepareMounts(conf)
}

func emitMountCases() {
	for _, c := range mountCases {
		if c.spec == "" {
			continue
		}
		p("case mount %s", c.name)
		p("flags %s", mustJSON(c.flags))
		p("spec %s", c.spec)
		p("confs %s", c.confs)
		conf := newConf(c.flags)
		spec := parseSpec(c.spec)
		confs := parseConfs(c.confs)
		hints, err := sentryapi.NewPodMountHints(spec)
		if err != nil {
			p("err hints %s", err)
			continue
		}
		access, err := containerHostFSAccess(conf, spec, confs, hints, false)
		p("hostfs %s err=%q", access, errStr(err))
		mounts := compileMounts(spec, conf, "cid")
		for _, m := range mounts {
			p("compiled %s %s %s %v", m.Destination, m.Type, m.Source, m.Options)
		}
		// Gofer descriptors are numbered from 100; the first is the rootfs.
		var fds []*fd.FD
		n := 0
		for _, gc := range confs {
			if gc.ShouldUseLisafs() || gc.ShouldUseErofs() {
				n++
			}
		}
		if c.name == "extra-fd" {
			n++
		}
		for i := 0; i < n; i++ {
			fds = append(fds, fd.New(100+i))
		}
		if len(fds) == 0 {
			p("nofds")
			continue
		}
		// Filestore descriptors of the submounts are numbered from 200.
		var filestores []*fd.FD
		for i, gc := range confs {
			if i > 0 && gc.IsFilestorePresent() {
				filestores = append(filestores, fd.New(200+len(filestores)))
			}
		}
		l := &Loader{mountHints: hints, productName: "prod"}
		l.root.conf = conf
		cm := &containerMounter{
			l:                 l,
			root:              spec.Root,
			mounts:            mounts,
			goferFDs:          fdDispenser{fds: fds},
			goferFilestoreFDs: fdDispenser{fds: filestores},
			goferMountConfs:   confs,
			containerID:       "cid",
			containerName:     "cname",
			conf:              conf,
		}
		rootFD := cm.goferFDs.remove()
		p("rootfd %d", rootFD)
		infos, err := safePrepare(cm, conf)
		if err != nil {
			p("err prepare %s", errStr(err))
			continue
		}
		for _, mi := range infos {
			goferFD := -1
			if mi.goferFD != nil {
				goferFD = mi.goferFD.FD()
			}
			hint := ""
			if mi.hint != nil {
				hint = mi.hint.Name
			}
			filestoreFD := -1
			if mi.filestoreFD != nil {
				filestoreFD = mi.filestoreFD.FD()
			}
			p("prepared %s %s %s %v fd=%d filestore=%d hint=%q conf=%s", mi.mount.Destination, mi.mount.Type, mi.mount.Source, mi.mount.Options, goferFD, filestoreFD, hint, mi.goferMountConf)
			if mi.hint != nil && mi.hint.ShouldShareMount() {
				p("shared compat=%q", errStr(checkCompatible(mi.hint, mi.mount)))
				continue
			}
			fsName, opts, err := getMountNameAndOptions(spec, conf, &mi, l.productName, "cname", "cid", nil, nil)
			if err != nil {
				p("opts err %s", err)
				continue
			}
			if fsName == "" {
				p("opts skip")
				continue
			}
			p("opts %s %s %s", fsName, optsDesc(opts), internalDesc(opts.GetFilesystemOptions.InternalData))
		}
	}
}

// emitMisc covers the small helpers.
func emitMisc() {
	for _, opts := range [][]string{nil, {"ro"}, {"rro", "noatime", "noexec", "nosuid"}, {"rw", "atime", "exec", "bind", "rbind", "bogus"}} {
		p("parseopts %s %s", mustJSON(opts), optsDesc(ParseMountOptions(opts)))
	}
	for _, opts := range [][]string{{"size=1k", "mode=0700", "ro", "nosuid"}, {"uid=1", "a=b=c"}, {"mode=1,2"}, {"huge=always", "gid=3"}} {
		rem, o, err := consumeMountOptions(opts, tmpfsAllowedData...)
		p("consume %s rem=%s out=%s err=%q", mustJSON(opts), mustJSON(rem), mustJSON(o), errStr(err))
	}
	for _, qp := range [][2]int64{{0, 0}, {-1, -1}, {50000, 100000}, {200000, 0}} {
		d := cgroupfsCPUDefaults(qp[0], qp[1])
		p("cpudefaults %d %d quota=%d period=%d", qp[0], qp[1], d["cpu.cfs_quota_us"], d["cpu.cfs_period_us"])
	}
	for _, m := range []uint64{0, 1 << 30} {
		p("memdefaults %d %v", m, cgroupfsMemoryDefaults(m))
	}
	for _, n := range []string{"__no_name_0", "__no_name_17", "__no_name_x", "name", "__no_name_"} {
		v, ok := unnamedContainerNumber(n)
		p("unnamed %q %d %t", n, v, ok)
	}
	conf := newConf([]string{"-file-access-mounts=shared", "-host-fifo=open", "-directfs", "-character-device-policy=passthrough", "-inode-numbers=virtual"})
	p("goferdata %s", mustJSON(goferMountData(7, config.FileAccessShared, conf, false)))
	p("goferdata %s", mustJSON(goferMountData(8, config.FileAccessExclusive, conf, true)))
	p("goferdata %s", mustJSON(goferMountData(9, config.FileAccessExclusive, newConf(nil), false)))
	for st := created; st <= restored+1; st++ {
		p("state %d %s", st, st)
	}
}

// Network cases: CreateLinksAndRoutes over a fresh sandbox stack.
var netCases = []string{
	`{"LoopbackLinks":[{"Name":"lo","Addresses":[{"Address":"127.0.0.1","PrefixLen":8},{"Address":"::1","PrefixLen":128}],"Routes":[{"Destination":{"IP":"127.0.0.0","Mask":"/wAAAA=="},"Gateway":null,"MTU":0},{"Destination":{"IP":"::1","Mask":"/////////////////////w=="},"Gateway":null,"MTU":0}]}],"Defaultv4Gateway":{"Route":{"Destination":{"IP":"0.0.0.0","Mask":"AAAAAA=="},"Gateway":"127.0.0.1","MTU":1400},"Name":"lo"}}`,
	`{"LoopbackLinks":[{"Name":"lo0","Multicast":true,"Addresses":[{"Address":"10.1.2.3","PrefixLen":24}]},{"Name":"lo1","Addresses":[{"Address":"fd00::5","PrefixLen":64}],"Routes":[{"Destination":{"IP":"fd00::","Mask":"//////////8AAAAAAAAAAA=="}}]}],"Defaultv6Gateway":{"Route":{"Destination":{"IP":"::","Mask":"AAAAAAAAAAAAAAAAAAAAAA=="},"Gateway":"fd00::1"},"Name":"lo1"}}`,
	`{"LoopbackLinks":[{"Name":"lo"}],"Defaultv4Gateway":{"Route":{"Destination":{"IP":"0.0.0.0","Mask":"AAAAAA=="},"Gateway":"10.0.0.1"},"Name":"eth9"}}`,
	`{"LoopbackLinks":[{"Name":"lo"}],"PCAP":true}`,
	`{"XDPLinks":[{"Name":"x","Bind":7}]}`,
}

func hexAddr(a tcpip.Address) string { return fmt.Sprintf("%x", a.AsSlice()) }

func emitNetCases() {
	for i, c := range netCases {
		p("case net %d", i)
		p("netargs %s", c)
		var args sentryapi.CreateLinksAndRoutesArgs
		if err := json.Unmarshal([]byte(c), &args); err != nil {
			panic(err)
		}
		creator := newSandboxNetstackCreator(newConf(nil), nil, &uniq{})
		s, err := creator.newEmptySandboxNetworkStack()
		if err != nil {
			panic(err)
		}
		n := &Network{Stack: s.Stack}
		err = n.CreateLinksAndRoutes(&args, nil)
		p("result %q", errStr(err))
		dumpStack(s.Stack)
	}
	for _, up := range []bool{false, true} {
		p("case loopback %t", up)
		creator := newSandboxNetstackCreator(newConf(nil), nil, &uniq{})
		st, err := creator.createStack(up)
		if err != nil {
			panic(err)
		}
		dumpStack(st.(*netstack.Stack).Stack)
	}
}

func dumpStack(s *stack.Stack) {
	infos := s.NICInfo()
	var ids []int
	for id := range infos {
		ids = append(ids, int(id))
	}
	sort.Ints(ids)
	for _, id := range ids {
		info := infos[tcpip.NICID(id)]
		var addrs []string
		for _, a := range info.ProtocolAddresses {
			addrs = append(addrs, fmt.Sprintf("%d:%s/%d", a.Protocol, hexAddr(a.AddressWithPrefix.Address), a.AddressWithPrefix.PrefixLen))
		}
		sort.Strings(addrs)
		p("nic %d %q up=%t loopback=%t multicast=%t mtu=%d addrs=%v", id, info.Name, info.Flags.Up, info.Flags.Loopback, info.Flags.Multicast, info.MTU, addrs)
	}
	for _, r := range s.GetRouteTable() {
		p("route dst=%s/%d gw=%s nic=%d mtu=%d", hexAddr(r.Destination.ID()), r.Destination.Prefix(), hexAddr(r.Gateway), r.NIC, r.MTU)
	}
}

func main() {
	f, err := os.Create(os.Args[1])
	if err != nil {
		panic(err)
	}
	out = bufio.NewWriter(f)
	emitProcCases()
	emitMountCases()
	emitMisc()
	emitNetCases()
	emitCheckpointCases()
	emitDeviceRemapCases()
	emitFSRestoreCases()
	emitNATCases()
	emitCompatCases()
	if err := out.Flush(); err != nil {
		panic(err)
	}
	if err := f.Close(); err != nil {
		panic(err)
	}
	_ = auth.NewRootUserNamespace
}

// Checkpoint cases: the pure helpers of restore.go and loader.go.
func emitCheckpointCases() {
	for _, c := range [][5]uint64{
		{1000, 1_000_000_000, 5_000_000_000, 900, 6_000_000_000},
		{1 << 40, 3_000_000_000, 100, 1 << 41, 50},
		{0, 2_500_000_000, 0, 7, 1<<63 - 1},
		{12345, 1, 0, 0, 999_999_999},
		{5, 4_000_000_000, 1_000, 10, 1_000 + 3600*1_000_000_000},
	} {
		off, ok := tscOffsetFromSnapshot(c[0], c[1], c[2], c[3], c[4])
		p("case ckp tsc %d %d %d %d %d", c[0], c[1], c[2], c[3], c[4])
		p("tsc offset=%d ok=%t", off, ok)
	}
	for _, m := range []map[string]string{nil, {"host_fs": "none"}, {"host_fs": "readonly"}, {"host_fs": "readwriteexistingfiles"}, {"host_fs": "readwrite"}, {"host_fs": "bogus"}} {
		acc, err := savedHostFSAccess(m)
		p("case ckp hostfs %s", mustJSON(m))
		p("hostfs %s err=%q", acc, errStr(err))
	}
	for _, c := range []struct {
		ann   map[string]string
		files int
		gofer bool
	}{
		{nil, 1, false},
		{map[string]string{"dev.gvisor.internal.checkpoint.resume": "true", "dev.gvisor.internal.checkpoint.exclude-committed-zero-pages": "true"}, 3, false},
		{map[string]string{"dev.gvisor.internal.checkpoint.compression": "flate-best-speed", "dev.gvisor.internal.checkpoint.cuda-checkpoint-path": "/cuda", "dev.gvisor.internal.checkpoint.cuda-checkpoint-sequential": "true"}, 1, true},
		{map[string]string{"dev.gvisor.internal.checkpoint.compression": "none"}, 1, true},
		{map[string]string{"dev.gvisor.internal.checkpoint.compression": "zip"}, 1, false},
		{map[string]string{"dev.gvisor.internal.checkpoint.save-restore-exec-argv": "/bin/hook a b"}, 1, false},
		{map[string]string{"dev.gvisor.internal.checkpoint.save-restore-exec-argv": "/bin/hook", "dev.gvisor.internal.checkpoint.save-restore-exec-timeout": "90s"}, 1, false},
		{map[string]string{"dev.gvisor.internal.checkpoint.save-restore-exec-argv": "/bin/hook", "dev.gvisor.internal.checkpoint.save-restore-exec-timeout": "soon"}, 1, false},
	} {
		var fds []*fd.FD
		for i := 0; i < c.files; i++ {
			f, err := fd.Open("/dev/null", os.O_RDONLY, 0)
			if err != nil {
				panic(err)
			}
			fds = append(fds, f)
		}
		o, err := saveOptsFromSpec(&specs.Spec{Annotations: c.ann}, fds, c.gofer)
		p("case ckp saveopts %s %d %t", mustJSON(c.ann), c.files, c.gofer)
		if err != nil {
			p("saveopts err=%q", errStr(err))
		} else {
			p("saveopts files=%d %s", len(o.Files), mustJSON(o))
			o.Close()
		}
		for _, f := range fds {
			f.Close()
		}
	}
}
