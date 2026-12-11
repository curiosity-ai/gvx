package main

// Golden data for runsc/specutils and the OCI runtime spec types it uses:
// spec JSON decoding and encoding, fmt's %#v, %+v, and %v of specs, spec
// validation, restore validation, mount options, capabilities, env helpers,
// NVIDIA and TPU detection, config fixes from annotations, resolved mounts,
// and hook execution. Each case is one JSON object per line.
//
// Go heap addresses in %#v, %v, and %+v text depend on the run; both sides
// replace them with 0xADDR before comparing.

import (
	"bufio"
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"z.gfire.dev/gvx/pkg/log"
	"z.gfire.dev/gvx/runsc/config"
	runscflag "z.gfire.dev/gvx/runsc/flag"
	"z.gfire.dev/gvx/runsc/specutils"
)

func init() { registerGolden("specutils", goldenSpecutils) }

var (
	sharpAddr = regexp.MustCompile(`\)\(0x[0-9a-f]+\)`)
	plusAddr  = regexp.MustCompile(`0x[0-9a-f]+`)
)

// normAddr replaces the pointer addresses of %#v text.
func normAddr(s string) string { return sharpAddr.ReplaceAllString(s, ")(0xADDR)") }

// normPlus replaces the pointer addresses of %v and %+v text, where no
// other hex numbers appear.
func normPlus(s string) string { return plusAddr.ReplaceAllString(s, "0xADDR") }

func suErr(err error) string {
	if err == nil {
		return ""
	}
	return normAddr(err.Error())
}

// specJSONInputs exercise json.Unmarshal and Decoder.Decode of a spec.
var specJSONInputs = []string{
	`{"ociVersion":"1.0.2","process":{"terminal":true,"user":{"uid":1,"gid":2,"umask":18,"additionalGids":[3,4]},"args":["sh","-c","echo <hi> & bye"],"env":["PATH=/bin","A=\u2028"],"cwd":"/","capabilities":{"bounding":["CAP_CHOWN"],"effective":[]},"rlimits":[{"type":"RLIMIT_NOFILE","hard":1024,"soft":1024}],"noNewPrivileges":true,"oomScoreAdj":-500},"root":{"path":"rootfs","readonly":true},"hostname":"h","mounts":[{"destination":"/proc","type":"proc","source":"proc"},{"destination":"/data","type":"bind","source":"data","options":["rbind","ro"],"uidMappings":[{"containerID":0,"hostID":1000,"size":1}]}],"hooks":{"prestart":[{"path":"/bin/true","args":["true"],"timeout":5}]},"annotations":{"b":"2","a":"1"},"linux":{"uidMappings":[{"containerID":0,"hostID":1000,"size":65536}],"sysctl":{"net.ipv4.ip_forward":"1"},"resources":{"devices":[{"allow":false,"access":"rwm"}],"memory":{"limit":1073741824,"swap":-1,"disableOOMKiller":false},"cpu":{"shares":1024,"quota":50000,"period":100000,"cpus":"0-3"},"pids":{"limit":100},"blockIO":{"weight":500,"weightDevice":[{"major":8,"minor":0,"weight":300}],"throttleReadBpsDevice":[{"major":8,"minor":0,"rate":1048576}]},"hugepageLimits":[{"pageSize":"2MB","limit":0}],"network":{"classID":16,"priorities":[{"name":"eth0","priority":5}]},"rdma":{"mlx":{"hcaHandles":3}},"unified":{"memory.high":"max"}},"cgroupsPath":"/a/b","namespaces":[{"type":"pid"},{"type":"network","path":"/proc/1/ns/net"}],"devices":[{"path":"/dev/fuse","type":"c","major":10,"minor":229,"fileMode":438,"uid":0,"gid":0}],"seccomp":{"defaultAction":"SCMP_ACT_ERRNO","defaultErrnoRet":1,"architectures":["SCMP_ARCH_X86_64"],"syscalls":[{"names":["read","write"],"action":"SCMP_ACT_ALLOW","args":[{"index":0,"value":1,"valueTwo":2,"op":"SCMP_CMP_EQ"}]}]},"rootfsPropagation":"rprivate","maskedPaths":["/proc/kcore"],"readonlyPaths":["/proc/sys"],"timeOffsets":{"monotonic":{"secs":5,"nanosecs":7}}}}`,
	`{"ociVersion":"1","process":{"args":"x"}}`,
	`{"ociVersion":"1","process":{"user":{"uid":-1}}}`,
	`{"ociVersion":"1","process":{"user":{"uid":1.5}}}`,
	`{"ociVersion":"1","linux":{"resources":{"cpu":{"shares":"a"}}}}`,
	`{"ociVersion":"1","linux":{"devices":[{"path":"a","major":"x"}]}}`,
	`{"ociVersion":"1","mounts":[{"destination":1}]}`,
	`{"ociVersion":"1","annotations":{"a":1}}`,
	`{"ociVersion":"1","linux":{"resources":{"blockIO":{"weightDevice":[{"major":"x"}]}}}}`,
	`{"OCIVERSION":"2","Process":{"Args":["a"]}, "foo":1}`,
	`{"ociVersion":"1","process":{"args":["a"]},"process":{"cwd":"/"}}`,
	`{"ociVersion":"1","annotations":{"a":"1"},"annotations":{"b":"2"}}`,
	`{"ociVersion":1}`,
	`[1]`,
	`{"ociVersion":"1"} x`,
	`{"ociVersion":"1"`,
	``,
	`   `,
	`{"ociVersion":"1","linux":{"timeOffsets":{"a":{"secs":"x"}}}}`,
	`{"ociVersion":"1","windows":{"credentialSpec":{"a":[1,2.5,"s",true,null,{"z":-1e-7}]}}}`,
	`{"ociVersion":"1","process":{"user":{"uid":4294967296}}}`,
	`{"ociVersion":"1","process":{"oomScoreAdj":"x","cwd":5}}`,
	`{"ociVersion":"1","process":{"user":{"uid":1e2}}}`,
	`{"ociVersion":"1","process":{"args":["a",null,"b"]}}`,
	`{"ociVersion":"1","process":{"terminal":null,"user":null}}`,
	`{"ociVersion":"1","oci_version":"x","OciVersion":"y"}`,
	`{"ociVersion":"1","linux":{"uidMappings":[{"containerID":1,"hostID":2,"size":3,"extra":1}]}}`,
	`null`,
	`{"ociVersion":"1","process":{"args":[1]},"hostname":5}`,
	`{"process":{"args":"x","cwd":"/a"},"hostname":"h"}`,
	`{"Process":{"ARGS":"x"}}`,
	`{"process":"x"}`,
	`{"hostname":true}`,
	`{"hostname":{"a":1}}`,
	`{"mounts":{"a":1}}`,
	`{"linux":{"sysctl":[1]}}`,
	`{"linux":{"resources":{"memory":{"limit":1.5}}}}`,
	`{"linux":{"resources":{"memory":{"limit":-9223372036854775809}}}}`,
	`{"root":{"readonly":"true"}}`,
	`{"process":{"user":{"additionalGids":[1,-2,3]}}}`,
	`{"process":{"consoleSize":{"height":1,"width":2}},"mounts":null,"annotations":null}`,
	`{"vm":{"kernel":{"path":"k"}}}`,
	`{"process":{"args":["\ud800x","\u00e9","\ud83d\ude00"]}}`,
	"{\"process\":{\"args\":[\"\xff\xfe\"]}}",
	`{"annotations":{"a/b~c":1}}`,
	`{"annotations":{"5":1}}`,
	`{"process":{"user":{"uid":"1"},"args":5}}`,
	`{"linux":{"resources":{"devices":[{"allow":true,"type":"c","major":1,"minor":-1,"access":"rwm"}]}}}`,
	`{"solaris":{"anet":[{"linkname":"l"}],"cappedCPU":{"ncpus":"2"}},"zos":{"namespaces":[{"type":"pid"}]}}`,
	`{"windows":{"layerFolders":["a"],"resources":{"cpu":{"count":2,"affinity":[{"mask":3}]}},"hyperv":{},"network":{"DNSSearchList":["x"]}}}`,
	`{"process":{"scheduler":{"policy":"SCHED_RR","flags":["SCHED_FLAG_RECLAIM"]},"ioPriority":{"class":"IOPRIO_CLASS_RT","priority":3},"execCPUAffinity":{"initial":"0"}}}`,
	`{"linux":{"personality":{"domain":"LINUX","flags":["x"]},"intelRdt":{"closID":"c","enableCMT":true}}}`,
	`{"process":{"rlimits":[{"type":"A","hard":18446744073709551615,"soft":18446744073709551616}]}}`,
	`{"linux":{"resources":{"blockIO":{"weight":65536}}}}`,
	`{"process":{"user":{"umask":null}},"linux":{"devices":null,"seccomp":{"defaultAction":"x","syscalls":[{"names":null,"action":"y"}]}}}`,
	`{"hooks":{"prestart":[{"path":"/a","timeout":5}],"poststop":[]},"process":{"env":[]}}`,
}

type specJSONCase struct {
	In          string `json:"in"`
	Err         string `json:"err,omitempty"`
	Out         string `json:"out"`
	Indent      string `json:"indent"`
	StrictErr   string `json:"strict_err,omitempty"`
	StrictOut   string `json:"strict_out"`
	SharpV      string `json:"sharp_v"`
	PlusV       string `json:"plus_v"`
	ProcessV    string `json:"process_v"`
	DeepEqCopy  bool   `json:"deep_eq_copy"`
	DeepEqEmpty bool   `json:"deep_eq_empty"`
}

func goldenSpecutils(dir string) error {
	// Warnings of the package go nowhere.
	oldTarget := log.Log()
	log.SetTarget(log.GoogleEmitter{Writer: &log.Writer{Next: io.Discard}})
	defer log.SetTarget(oldTarget.Emitter)
	// The default --root depends on XDG_RUNTIME_DIR; the C# test sets the
	// same value.
	prev, had := os.LookupEnv("XDG_RUNTIME_DIR")
	os.Setenv("XDG_RUNTIME_DIR", configXDGRuntimeDir)
	defer func() {
		if had {
			os.Setenv("XDG_RUNTIME_DIR", prev)
		} else {
			os.Unsetenv("XDG_RUNTIME_DIR")
		}
	}()
	steps := []struct {
		name string
		fn   func(w *bufio.Writer) error
	}{
		{"json.txt", specutilsJSON},
		{"funcs.txt", specutilsFuncs},
		{"validate.txt", specutilsValidate},
		{"readspec.txt", specutilsReadSpec},
		{"fixconfig.txt", specutilsFixConfig},
		{"restore.txt", specutilsRestore},
		{"mounts.txt", specutilsMounts},
		{"hooks.txt", specutilsHooks},
	}
	for _, s := range steps {
		var err error
		if e := createText(filepath.Join(dir, s.name), func(w *bufio.Writer) { err = s.fn(w) }); e != nil {
			return e
		}
		if err != nil {
			return fmt.Errorf("%s: %w", s.name, err)
		}
	}
	return nil
}

func writeJSONLine(w *bufio.Writer, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	w.Write(b)
	w.WriteByte('\n')
}

func specutilsJSON(w *bufio.Writer) error {
	for _, in := range specJSONInputs {
		c := specJSONCase{In: in}
		var s specs.Spec
		c.Err = suErr(json.Unmarshal([]byte(in), &s))
		out, _ := json.Marshal(&s)
		c.Out = string(out)
		ind, _ := json.MarshalIndent(&s, "", "  ")
		c.Indent = string(ind)
		var s2 specs.Spec
		d := json.NewDecoder(bytes.NewReader([]byte(in)))
		d.DisallowUnknownFields()
		c.StrictErr = suErr(d.Decode(&s2))
		out2, _ := json.Marshal(&s2)
		c.StrictOut = string(out2)
		c.SharpV = normAddr(fmt.Sprintf("%#v", s))
		c.PlusV = normPlus(fmt.Sprintf("%+v", &s))
		if s.Process != nil {
			c.ProcessV = normPlus(fmt.Sprintf("%v", s.Process))
		}
		var again specs.Spec
		json.Unmarshal(out, &again)
		c.DeepEqCopy = deepEqualSpec(&s, &again)
		c.DeepEqEmpty = deepEqualSpec(&s, &specs.Spec{})
		writeJSONLine(w, c)
	}
	return nil
}

// funcCase is one call of a package function: its name, its inputs, and its
// result or error.
type funcCase struct {
	Fn   string   `json:"fn"`
	Args []string `json:"args,omitempty"`
	Spec string   `json:"spec,omitempty"`
	Conf []string `json:"conf,omitempty"`
	Out  string   `json:"out"`
	Err  string   `json:"err,omitempty"`
}

func parseSpec(js string) *specs.Spec {
	var s specs.Spec
	if err := json.Unmarshal([]byte(js), &s); err != nil {
		panic(fmt.Sprintf("%s: %v", js, err))
	}
	return &s
}

func newRunscConf(args []string) *config.Config {
	fs := runscflag.NewFlagSet("runsc", runscflag.ContinueOnError)
	fs.SetOutput(io.Discard)
	config.RegisterFlags(fs)
	if err := fs.Parse(args); err != nil {
		panic(err)
	}
	conf, err := config.NewFromFlags(fs)
	if err != nil {
		panic(err)
	}
	return conf
}

func jsonOf(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}

func sortedCopy(ss []string) []string {
	if ss == nil {
		return nil
	}
	c := append([]string(nil), ss...)
	sort.Strings(c)
	return c
}

func specutilsFuncs(w *bufio.Writer) error {
	emit := func(c funcCase) { writeJSONLine(w, c) }
	optSets := [][]string{
		nil, {"ro"}, {"rw", "ro"}, {"ro", "rw"}, {"bind", "nosuid", "nodev", "noexec"}, {"rbind", "rro"},
		{"defaults", "acl", "noacl", "async", "sync", "atime", "noatime", "dev", "diratime", "nodiratime", "dirsync"},
		{"exec", "iversion", "noiversion", "loud", "silent", "mand", "nomand", "relatime", "norelatime", "strictatime", "nostrictatime", "suid", "remount", "unknown"},
		{"private", "rprivate"}, {"slave", "rslave", "unbindable", "runbindable", "shared", "rshared"}, {"rprivate", "rslave"},
	}
	for _, o := range optSets {
		emit(funcCase{Fn: "OptionsToFlags", Args: o, Out: strconv.FormatUint(uint64(specutils.OptionsToFlags(o)), 10)})
		emit(funcCase{Fn: "PropOptionsToFlags", Args: o, Out: strconv.FormatUint(uint64(specutils.PropOptionsToFlags(o)), 10)})
		emit(funcCase{Fn: "IsReadonlyMount", Args: o, Out: strconv.FormatBool(specutils.IsReadonlyMount(o))})
		emit(funcCase{Fn: "FilterMountOptions", Args: o, Out: jsonOf(specutils.FilterMountOptions(o))})
		emit(funcCase{Fn: "ValidateMountOptions", Args: o, Err: suErr(specutils.ValidateMountOptions(o))})
	}
	emit(funcCase{Fn: "KnownMountOptions", Out: jsonOf(specutils.KnownMountOptions())})
	emit(funcCase{Fn: "KnownNamespaces", Out: jsonOf(specutils.KnownNamespaces())})
	feat := *specutils.Features()
	linux := *feat.Linux
	linux.Capabilities = sortedCopy(linux.Capabilities)
	feat.Linux = &linux
	fb, _ := json.MarshalIndent(&feat, "", "  ")
	emit(funcCase{Fn: "Features", Out: string(fb)})

	for _, v := range []string{
		"lisafs:none", "lisafs:memory", "lisafs:self", "lisafs:anon", "none:memory", "none:self", "erofs:self",
		"none:none", "lisafs", "bogus:memory", "lisafs:bogus", "lisafs:self:nodirectfs", "lisafs:self:size=10M",
		"lisafs:self:nodirectfs:size=1G", "lisafs:self:size=1:extra", "lisafs:self:other", "lisafs:self:nodirectfs:nodirectfs", "",
	} {
		var g specutils.GoferMountConf
		err := g.Set(v)
		out := ""
		if err == nil {
			b, _ := json.Marshal(g)
			out = g.String() + " " + string(b) + fmt.Sprintf(" %t %t %t %t %t %t", g.IsFilestorePresent(), g.IsSelfBacked(), g.ShouldUseOverlayfs(), g.ShouldUseTmpfs(), g.ShouldUseLisafs(), g.ShouldUseErofs())
		}
		emit(funcCase{Fn: "GoferMountConf.Set", Args: []string{v}, Out: out, Err: suErr(err)})
	}
	for _, v := range []string{"lisafs:self,erofs:none,none:memory", "lisafs:self,bad", "", "lisafs:none:size=5"} {
		var g specutils.GoferMountConfFlags
		err := g.Set(v)
		emit(funcCase{Fn: "GoferMountConfFlags.Set", Args: []string{v}, Out: g.String(), Err: suErr(err)})
	}

	mountCases := []string{
		`{"destination":"/a","type":"bind","source":"/s"}`,
		`{"destination":"/a","type":"none","source":"/s","options":["rbind","ro"]}`,
		`{"destination":"/a","type":"tmpfs","source":"","options":["bind"]}`,
		`{"destination":"/a","type":"erofs","source":"/img"}`,
		`{"destination":"/a","type":"proc"}`,
		`{"destination":"/a","type":"bind","source":"/s","options":["bind","rbind","x"],"uidMappings":[{"containerID":0,"hostID":1,"size":1}],"gidMappings":[{"containerID":0,"hostID":1,"size":1}]}`,
		`{"destination":"/a","type":"bind","source":"/s","uidMappings":[{"containerID":0,"hostID":1,"size":1}]}`,
	}
	for _, mc := range mountCases {
		var m specs.Mount
		json.Unmarshal([]byte(mc), &m)
		emit(funcCase{Fn: "MountPredicates", Spec: mc, Out: fmt.Sprintf("%t %t %t %t", specutils.IsGoferMount(m), specutils.IsErofsMount(m), specutils.HasMountConfig(m), specutils.IsIDMappedMount(m))})
		for _, nt := range []string{"bind", "tmpfs", "none"} {
			var m2 specs.Mount
			json.Unmarshal([]byte(mc), &m2)
			changed := specutils.ChangeMountType(&m2, nt)
			emit(funcCase{Fn: "ChangeMountType", Spec: mc, Args: []string{nt}, Out: fmt.Sprintf("%t %s", changed, jsonOf(m2))})
		}
		var m3 specs.Mount
		json.Unmarshal([]byte(mc), &m3)
		specutils.MaybeConvertToBindMount(&m3)
		emit(funcCase{Fn: "MaybeConvertToBindMount", Spec: mc, Out: jsonOf(m3)})
	}

	capCases := []string{
		`null`,
		`{}`,
		`{"bounding":["CAP_CHOWN","CAP_NET_RAW"],"effective":["CAP_SYS_ADMIN"],"inheritable":["CAP_NET_RAW"],"permitted":["CAP_KILL","CAP_BPF"],"ambient":["CAP_CHECKPOINT_RESTORE"]}`,
		`{"bounding":["CAP_CHOWN","CAP_BOGUS"]}`,
		`{"ambient":["CAP_NET_RAW","nope"]}`,
	}
	for _, cc := range capCases {
		var lc *specs.LinuxCapabilities
		json.Unmarshal([]byte(cc), &lc)
		for _, raw := range []bool{false, true} {
			tc, err := specutils.Capabilities(raw, lc)
			out := ""
			if err == nil {
				out = fmt.Sprintf("%d %d %d %d %d", tc.BoundingCaps, tc.EffectiveCaps, tc.InheritableCaps, tc.PermittedCaps, tc.AmbientCaps)
			}
			emit(funcCase{Fn: "Capabilities", Spec: cc, Args: []string{strconv.FormatBool(raw)}, Out: out, Err: suErr(err)})
		}
	}
	all := specutils.AllCapabilities()
	emit(funcCase{Fn: "AllCapabilities", Out: jsonOf(sortedCopy(all.Bounding))})
	emit(funcCase{Fn: "AllCapabilitiesSet", Out: strconv.FormatUint(uint64(specutils.AllCapabilitiesSet()), 10)})
	a := &specs.LinuxCapabilities{Bounding: []string{"A", "B"}, Effective: []string{"A"}, Permitted: nil, Ambient: []string{"X", "X"}}
	b := &specs.LinuxCapabilities{Bounding: []string{"B", "C"}, Inheritable: []string{"I"}, Ambient: []string{"X"}}
	m := specutils.MergeCapabilities(a, b)
	m.Bounding, m.Effective, m.Inheritable, m.Permitted, m.Ambient = sortedCopy(m.Bounding), sortedCopy(m.Effective), sortedCopy(m.Inheritable), sortedCopy(m.Permitted), sortedCopy(m.Ambient)
	emit(funcCase{Fn: "MergeCapabilities", Out: jsonOf(m)})
	d := &specs.LinuxCapabilities{Bounding: []string{"A", "B", "A"}, Effective: []string{"A"}, Inheritable: []string{"B"}}
	specutils.DropCapability(d, "A")
	emit(funcCase{Fn: "DropCapability", Out: fmt.Sprintf("%#v", *d)})

	envCases := [][]string{nil, {"A=1", "B=2", "A=3"}, {"A=1", "BAD"}, {"A=", "AB=x", "A=b=c"}, {"PATH=/bin"}}
	for _, e := range envCases {
		for _, name := range []string{"A", "B", "PATH", "AB", ""} {
			v, ok := specutils.EnvVar(e, name)
			emit(funcCase{Fn: "EnvVar", Args: append([]string{name}, e...), Out: fmt.Sprintf("%q %t", v, ok)})
		}
		r, err := specutils.ResolveEnvs(e, []string{"Z=9"})
		sort.Strings(r)
		emit(funcCase{Fn: "ResolveEnvs", Args: e, Out: jsonOf(r), Err: suErr(err)})
	}
	emit(funcCase{Fn: "FaqErrorMsg", Out: specutils.FaqErrorMsg("anchor", "msg")})

	annSpecs := []string{
		`{}`,
		`{"annotations":{"io.kubernetes.cri.container-type":"sandbox"}}`,
		`{"annotations":{"io.kubernetes.cri.container-type":"container","io.kubernetes.cri.sandbox-id":"sb"}}`,
		`{"annotations":{"io.kubernetes.cri.container-type":"weird"}}`,
		`{"annotations":{"io.kubernetes.cri-o.ContainerType":"container","io.kubernetes.cri-o.SandboxID":"x"}}`,
		`{"annotations":{"io.kubernetes.cri-o.ContainerType":"sandbox","io.kubernetes.cri.container-type":"container"}}`,
		`{"annotations":{"io.kubernetes.cri-o.ContainerType":"?"}}`,
		`{"annotations":{"io.kubernetes.cri.container-name":"cont","dev.gvisor.container-name-remap.1":"cont=old","dev.gvisor.tar.rootfs.upper.old":"/up-old","dev.gvisor.tar.rootfs.upper":"/up"}}`,
		`{"annotations":{"io.kubernetes.cri.container-name":"cont","dev.gvisor.container-name-remap.1":"bad","dev.gvisor.tar.rootfs.upper.cont":"/up-cont"}}`,
		`{"annotations":{"dev.gvisor.tar.rootfs.upper":"/up"}}`,
		`{"annotations":{"dev.gvisor.tar.rootfs.upper":"/up","io.kubernetes.cri.container-type":"sandbox"}}`,
		`{"annotations":{"dev.gvisor.dmi.product-name":"Prod"}}`,
		`{"annotations":{"dev.gvisor.dmi.product-name":"   "}}`,
		`{"annotations":{"dev.gvisor.dmi.product-name":"a\u0000b"}}`,
		`{"annotations":{"dev.gvisor.internal.tpuproxy":"true","dev.gvisor.internal.nvproxy":"1"}}`,
		`{"annotations":{"dev.gvisor.internal.tpuproxy":"yes","dev.gvisor.internal.nvproxy":"F"}}`,
	}
	for _, sj := range annSpecs {
		s := parseSpec(sj)
		id, ok := specutils.SandboxID(s)
		pn, perr := specutils.ProductName(s)
		emit(funcCase{Fn: "Annotations", Spec: sj, Out: fmt.Sprintf("%d %t %q %t %q %q %q %t %t", specutils.SpecContainerType(s), specutils.IsRootContainer(s), id, ok,
			specutils.ContainerName(s), specutils.RootfsTarUpperPath(s), pn,
			specutils.AnnotationToBool(s, specutils.AnnotationTPU), specutils.AnnotationToBool(s, specutils.AnnotationNVProxy)), Err: suErr(perr)})
	}
	for _, p := range []string{"/proc/self/fd/3", "/proc/self/fd/", "/proc/self/fd/x", "/proc/thread-self/fd/2147483647", "/proc/thread-self/fd/2147483648", "/dev/fd/0", "/dev/fd/+1", "/dev/fdx/1", "/proc/self/fd/3/x"} {
		emit(funcCase{Fn: "IsProcFDPath", Args: []string{p}, Out: strconv.FormatBool(specutils.IsProcFDPath(p))})
	}
	for _, dc := range []string{"", "boot", "create,start", "!boot", "!boot,events"} {
		conf := newRunscConf([]string{"--debug-command=" + dc})
		var outs []string
		for _, cmd := range []string{"boot", "create", "start", "events", "gofer"} {
			outs = append(outs, strconv.FormatBool(specutils.IsDebugCommand(conf, cmd)))
		}
		emit(funcCase{Fn: "IsDebugCommand", Conf: []string{"--debug-command=" + dc}, Out: strings.Join(outs, " ")})
	}

	devSpecs := []string{
		`{"process":{"env":["NVIDIA_VISIBLE_DEVICES=all"]}}`,
		`{"linux":{"devices":[{"path":"/dev/nvidiactl","type":"c","major":195,"minor":255}]},"process":{"env":[]}}`,
		`{"hooks":{"prestart":[{"path":"/usr/bin/nvidia-container-runtime-hook"}]},"process":{"env":["NVIDIA_VISIBLE_DEVICES=0,1,GPU-abc"]}}`,
		`{"hooks":{"prestart":[{"path":"/usr/bin/nvidia-container-runtime-hook"}]},"process":{"env":["NVIDIA_VISIBLE_DEVICES=void"]}}`,
		`{"hooks":{"prestart":[{"path":"/usr/bin/nvidia-container-runtime-hook"}]},"process":{"env":["NVIDIA_VISIBLE_DEVICES=none","NVIDIA_DRIVER_CAPABILITIES=compute,video"]}}`,
		`{"hooks":{"createContainer":[{"path":"/usr/bin/nvidia-cdi-hook"}]},"process":{"env":["NVIDIA_VISIBLE_DEVICES=1","NVIDIA_VISIBLE_DEVICES=void"]}}`,
		`{"hooks":{"createContainer":[{"path":"/usr/bin/nvidia-cdi-hook"}]},"process":{"env":["NVIDIA_VISIBLE_DEVICES=void"]}}`,
		`{"hooks":{"createContainer":[{"path":"/usr/bin/nvidia-cdi-hook"}]},"process":{"env":["NVIDIA_VISIBLE_DEVICES=2,x","NVIDIA_DRIVER_CAPABILITIES=all"]}}`,
		`{"hooks":{"prestart":[{"path":"/x/nvidia-container-runtime-hook"}]},"process":{"env":["NVIDIA_VISIBLE_DEVICES=all","NVIDIA_DRIVER_CAPABILITIES=","CUDA_VERSION=11"]}}`,
		`{"hooks":{"prestart":[{"path":"/x/nvidia-container-runtime-hook"}]},"process":{"env":["NVIDIA_VISIBLE_DEVICES=all","CUDA_VERSION=11"]}}`,
		`{"hooks":{"prestart":[{"path":"/x/nvidia-container-runtime-hook"}]},"process":{"env":["NVIDIA_VISIBLE_DEVICES=all","CUDA_VERSION=11","NVIDIA_REQUIRE_CUDA=x"]}}`,
		`{"hooks":{"prestart":[{"path":"/x/nvidia-container-runtime-hook"}]},"process":{"env":["NVIDIA_VISIBLE_DEVICES=4294967296","NVIDIA_DRIVER_CAPABILITIES=bogus"]}}`,
		`{"hooks":{"prestart":[{"path":"/x/nvidia-container-runtime-hook"}]},"process":{"env":["NVIDIA_VISIBLE_DEVICES=all","NVIDIA_DRIVER_CAPABILITIES=display,compute"]}}`,
		`{"linux":{"devices":[{"path":"/dev/accel0"},{"path":"/dev/infiniband/uverbs3","major":231,"minor":195}]},"process":{"env":[]}}`,
		`{"linux":{"devices":[{"path":"/dev/vfio/vfio"},{"path":"/dev/infiniband/uverbs0"},{"path":"/dev/infiniband/uverbs1","major":1,"minor":2}]},"process":{"env":[]}}`,
		`{"linux":{"devices":[{"path":"/dev/vfio/12"}]},"process":{"env":[]}}`,
		`{"process":{"env":["NVIDIA_VISIBLE_DEVICES=all"]},"annotations":{"dev.gvisor.internal.nvproxy":"true"}}`,
	}
	confSets := [][]string{nil, {"--nvproxy-docker"}, {"--nvproxy", "--tpuproxy", "--rdmaproxy"}, {"--nvproxy-allowed-driver-capabilities=all"}, {"--nvproxy-allowed-driver-capabilities=compute,graphics,video"}}
	for _, sj := range devSpecs {
		for _, cs := range confSets {
			s := parseSpec(sj)
			conf := newRunscConf(cs)
			nvd, nvdErr := specutils.ParseNvidiaVisibleDevices(s, conf)
			caps, capsErr := specutils.NVProxyDriverCapsFromEnv(s, conf)
			out := fmt.Sprintf("%t %t %t %t %t %t %q %d %v", specutils.NVProxyEnabled(s, conf), specutils.GPUFunctionalityRequested(s, conf), specutils.GPUFunctionalityRequestedViaHook(s, conf),
				specutils.TPUProxyEnabled(s, conf), specutils.TPUFunctionalityRequested(s, conf), specutils.RDMAEnabled(s, conf), nvd, caps, specutils.IsLegacyCudaImage(s))
			emit(funcCase{Fn: "Devices", Spec: sj, Conf: cs, Out: out, Err: suErr(nvdErr) + "|" + suErr(capsErr)})
		}
		s := parseSpec(sj)
		emit(funcCase{Fn: "UverbsDevicesInSpec", Spec: sj, Out: jsonOf(specutils.UverbsDevicesInSpec(s))})
	}
	for _, cs := range [][]string{nil, {"--rdmaproxy"}, {"--nvproxy-allowed-driver-capabilities=all"}, {"--nvproxy-allowed-driver-capabilities=compute,video"}} {
		caps, err := specutils.NVProxyDriverCapsAllowed(newRunscConf(cs))
		emit(funcCase{Fn: "NVProxyDriverCapsAllowed", Conf: cs, Out: fmt.Sprintf("%d %v", caps, caps), Err: suErr(err)})
	}
	for _, dev := range []string{"/dev/vfio/1", "/dev/vfio/vfio", "/dev/vfiox", "/dev/accel3", "/dev/acce"} {
		d := specs.LinuxDevice{Path: dev}
		emit(funcCase{Fn: "DevicePredicates", Args: []string{dev}, Out: fmt.Sprintf("%t %t", specutils.VFIOFunctionalityRequested(&d), specutils.AcceleratorFunctionalityRequested(&d))})
	}
	for _, conf := range [][]string{nil, {"--TESTONLY-test-name-env=TEST_NAME"}} {
		s := parseSpec(`{"process":{"env":["TEST_NAME=mytest","X=1"]}}`)
		emit(funcCase{Fn: "TestName", Conf: conf, Out: specutils.TestName(newRunscConf(conf), s)})
	}
	opts := specutils.LogFileOpts{SandboxID: "sb", CID: "cid", Command: "boot", Test: "t1", Timestamp: time.Date(2024, 3, 5, 7, 8, 9, 123456789, time.UTC)}
	for _, p := range []string{"/tmp/%ID%/%CID%.%COMMAND%.%TEST%.%TIMESTAMP%", "plain", "%TIMESTAMP%%TIMESTAMP%"} {
		emit(funcCase{Fn: "LogFileOpts.Build", Args: []string{p}, Out: opts.Build(p)})
	}
	for _, ns := range []string{"ipc", "mount", "network", "pid", "uts", "user", "cgroup", "time"} {
		nsSpec := parseSpec(`{"linux":{"namespaces":[{"type":"pid"},{"type":"uts","path":"/proc/1/ns/uts"}]}}`)
		got, ok := specutils.GetNS(specs.LinuxNamespaceType(ns), nsSpec)
		emit(funcCase{Fn: "GetNS", Args: []string{ns}, Out: fmt.Sprintf("%t %s", ok, jsonOf(got))})
	}
	return nil
}

var validateSpecs = []struct {
	spec   string
	conf   []string
	noRoot bool
}{
	{spec: `{"process":{"args":["sh"],"cwd":"/"},"root":{"path":"/r"}}`},
	{spec: `{"root":{"path":"/r"}}`},
	{spec: `{"process":{"cwd":"/","user":{"uid":1}},"root":{"path":"/r"}}`},
	{spec: `{"process":{"args":["sh"]}}`},
	{spec: `{"process":{"args":["sh"]},"root":{}}`},
	{spec: `{"process":{"args":["sh"]},"root":{"path":"/r","readonly":true}}`, noRoot: true},
	{spec: `{"root":{"path":"/r","readonly":true}}`, noRoot: true},
	{spec: `{}`, noRoot: true},
	{spec: `{"solaris":{}}`, noRoot: true},
	{spec: `{"windows":{"layerFolders":["a"]}}`, noRoot: true},
	{spec: `{"process":{"args":["sh"],"selinuxLabel":"l"},"root":{"path":"/r"}}`},
	{spec: `{"process":{"args":["sh"],"apparmorProfile":"p"},"root":{"path":"/r"}}`},
	{spec: `{"process":{"args":["sh"]},"root":{"path":"/r"},"linux":{"rootfsPropagation":"rslave"}}`},
	{spec: `{"process":{"args":["sh"]},"root":{"path":"/r"},"linux":{"rootfsPropagation":"shared"}}`},
	{spec: `{"process":{"args":["sh"]},"root":{"path":"/r"},"linux":{"rootfsPropagation":"bogus"}}`},
	{spec: `{"process":{"args":["sh"]},"root":{"path":"/r"},"linux":{"namespaces":[{"type":"uts","path":"/proc/1/ns/uts"}]}}`},
	{spec: `{"process":{"args":["sh"]},"root":{"path":"/r"},"linux":{"namespaces":[{"type":"uts","path":"/proc/1/ns/uts"}]},"annotations":{"io.kubernetes.cri.container-type":"container","io.kubernetes.cri.sandbox-id":"s"}}`},
	{spec: `{"process":{"args":["sh"]},"root":{"path":"/r"},"mounts":[{"destination":"rel","type":"bind","source":"/s"}]}`},
	{spec: `{"process":{"args":["sh"]},"root":{"path":"/r"},"mounts":[{"destination":"/d","type":"bind","source":"/s","options":["shared"]}]}`},
	{spec: `{"process":{"args":["sh"]},"root":{"path":"/r"},"mounts":[{"destination":"/d","type":"tmpfs","options":["shared"]}]}`},
	{spec: `{"process":{"args":["sh"]},"root":{"path":"/r"},"mounts":[{"destination":"/d","source":"/s","options":["rbind","private"]}]}`},
	{spec: `{"process":{"args":["sh"]},"root":{"path":"/r"},"annotations":{"dev.gvisor.tar.rootfs.upper":"/t"}}`},
	{spec: `{"process":{"args":["sh"]},"root":{"path":"/r"},"annotations":{"dev.gvisor.tar.rootfs.upper":"/t"}}`, conf: []string{"--allow-rootfs-tar-annotation"}},
	{spec: `{"process":{"args":["sh"]},"root":{"path":"/r","readonly":true},"annotations":{"dev.gvisor.tar.rootfs.upper":"/t"}}`, conf: []string{"--allow-rootfs-tar-annotation"}},
	{spec: `{"annotations":{"dev.gvisor.tar.rootfs.upper":"/t"}}`, conf: []string{"--allow-rootfs-tar-annotation"}, noRoot: true},
	{spec: `{"process":{"args":["sh"]},"root":{"path":"/r"},"annotations":{"dev.gvisor.dmi.product-name":""}}`},
	{spec: `{"process":{"args":["sh"]},"root":{"path":"/r"},"annotations":{"io.kubernetes.cri.container-type":"container"}}`},
	{spec: `{"process":{"args":["sh"]},"root":{"path":"/r"},"annotations":{"io.kubernetes.cri.container-type":"zzz"}}`},
	{spec: `{"process":{"args":["sh"],"consoleSize":{"height":1,"width":2},"capabilities":{"bounding":["A"]},"oomScoreAdj":3},"root":{"path":""},"mounts":[{"destination":"/x"}],"linux":{"resources":{"memory":{"limit":5}}}}`},
}

func specutilsValidate(w *bufio.Writer) error {
	for _, c := range validateSpecs {
		err := specutils.ValidateSpec(parseSpec(c.spec), newRunscConf(c.conf), c.noRoot)
		writeJSONLine(w, funcCase{Fn: "ValidateSpec", Spec: c.spec, Conf: c.conf, Args: []string{strconv.FormatBool(c.noRoot)}, Err: normPlus(suErr(err))})
	}
	return nil
}

func specutilsReadSpec(w *bufio.Writer) error {
	tmp, err := os.MkdirTemp("", "gvx-specutils-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	inputs := []string{
		`{"ociVersion":"1.0.0","process":{"args":["sh"],"cwd":"/"},"root":{"path":"rootfs"},"mounts":[{"destination":"/a","source":"rel/src","type":"bind"},{"destination":"/b","source":"/abs","type":"bind"},{"destination":"/c","type":"tmpfs"}]}`,
		`{"ociVersion":"1.0.0","process":{"args":["sh"]},"root":{"path":"/abs/root"},"unknown":1}`,
		`{"ociVersion":"1.0.0","process":{"args":"sh"},"root":{"path":"/r"}}`,
		`{"ociVersion":"1.0.0"`,
		`{"process":{"args":["sh"]},"root":{"path":"r"},"linux":{"seccomp":{"defaultAction":"SCMP_ACT_ERRNO"}},"annotations":{"io.kubernetes.cri.container-name":"cont","dev.gvisor.internal.seccomp.cont":"RuntimeDefault"}}`,
		`{"process":{"args":["sh"]},"root":{"path":"r"},"linux":{"seccomp":{"defaultAction":"SCMP_ACT_ERRNO"}},"annotations":{"io.kubernetes.cri.container-name":"cont","dev.gvisor.internal.seccomp.cont":"Unconfined"}}`,
		`{"process":{"args":["sh"]}}`,
		`{"process":{"args":["sh"]},"root":{"path":"r"}} trailing`,
	}
	for i, in := range inputs {
		p := filepath.Join(tmp, fmt.Sprintf("config%d.json", i))
		if err := os.WriteFile(p, []byte(in), 0o644); err != nil {
			return err
		}
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		// Dup the descriptor: two Files on one number would let a finalizer
		// close it after a later step reused it.
		nfd, err := unix.Dup(int(f.Fd()))
		if err != nil {
			return err
		}
		named := os.NewFile(uintptr(nfd), "config.json")
		// Move the offset to show that ReadSpecFromFile reads from 0.
		named.Seek(3, io.SeekStart)
		s, rerr := specutils.ReadSpecFromFile("/bundle/dir", named, specutils.SpecOpts{Conf: newRunscConf(nil)})
		out := ""
		if rerr == nil {
			out = jsonOf(s)
		}
		off, _ := named.Seek(0, io.SeekCurrent)
		writeJSONLine(w, funcCase{Fn: "ReadSpecFromFile", Spec: in, Out: out + " " + strconv.FormatInt(off, 10), Err: normPlus(suErr(rerr))})
		named.Close()
		f.Close()
	}
	return nil
}

var registerCommandLine = func() func() {
	done := false
	return func() {
		if !done {
			config.RegisterFlags(runscflag.CommandLine)
			done = true
		}
	}
}()

// resetCommandLine sets every flag of the command line back to its default.
func resetCommandLine() {
	runscflag.CommandLine.VisitAll(func(f *flag.Flag) {
		if err := f.Value.Set(f.DefValue); err != nil {
			panic(fmt.Sprintf("%s=%q: %v", f.Name, f.DefValue, err))
		}
	})
}

func specutilsFixConfig(w *bufio.Writer) error {
	registerCommandLine()
	cases := []struct {
		conf []string
		ann  string
	}{
		{nil, `{}`},
		{nil, `{"dev.gvisor.flag.debug":"true"}`},
		{nil, `{"dev.gvisor.flag.debug":"maybe"}`},
		{nil, `{"dev.gvisor.flag.root":"/x"}`},
		{[]string{"--allow-flag-override"}, `{"dev.gvisor.flag.root":"/x"}`},
		{nil, `{"dev.gvisor.flag.nonexistent":"1"}`},
		{nil, `{"dev.gvisor.bundle.experimental-runtime-performance":"true"}`},
		{nil, `{"dev.gvisor.bundle.nonexistent":"true"}`},
		{nil, `{"dev.gvisor.bundle.experimental-runtime-performance":"yes"}`},
		{nil, `{"dev.gvisor.flag.oci-seccomp":"true","other":"x"}`},
		{nil, `{"dev.gvisor.flag.oci-seccomp":"false"}`},
		{nil, `{"dev.gvisor.flag.qdisc":"tbf"}`},
		{nil, `{"dev.gvisor.flag.overlay2":"root:self"}`},
		{nil, `{"dev.gvisor.flag.profile-heap":"/h"}`},
	}
	for _, c := range cases {
		resetCommandLine()
		conf := newRunscConf(c.conf)
		var ann map[string]string
		json.Unmarshal([]byte(c.ann), &ann)
		err := specutils.FixConfig(conf, &specs.Spec{Annotations: ann})
		out := ""
		if err == nil {
			out = strings.Join(sortedFlags(conf), " ")
		}
		writeJSONLine(w, funcCase{Fn: "FixConfig", Conf: c.conf, Spec: c.ann, Out: out, Err: suErr(err)})
	}
	resetCommandLine()
	return nil
}

func deepEqualSpec(a, b *specs.Spec) bool { return reflect.DeepEqual(a, b) }

type restoreCase struct {
	Policy string `json:"policy"`
	Old    string `json:"old"`
	New    string `json:"new"`
	Err    string `json:"err,omitempty"`
	OldOut string `json:"old_out"`
}

func specutilsRestore(w *bufio.Writer) error {
	base := `{"ociVersion":"1.0.0","process":{"user":{"uid":0,"gid":0},"args":["/bin/app","-x"],"env":["A=1"],"cwd":"/","capabilities":{"bounding":["CAP_CHOWN","CAP_KILL"],"effective":["CAP_CHOWN"]},"rlimits":[{"type":"RLIMIT_NOFILE","hard":10,"soft":10}],"oomScoreAdj":5},"root":{"path":"/root/a"},"hostname":"h1","mounts":[{"destination":"/proc","type":"proc","source":"proc"},{"destination":"/data","type":"bind","source":"/src1","options":["rbind","ro"]}],"annotations":{"dev.gvisor.flag.debug":"true","dev.gvisor.spec.mount.m.options":"rw,size=1M","dev.gvisor.spec.mount.m.source":"/a","io.kubernetes.cri.container-name":"c"},"linux":{"uidMappings":[{"containerID":0,"hostID":1000,"size":1}],"sysctl":{"a":"1"},"resources":{"memory":{"limit":100}},"cgroupsPath":"/cg/a","namespaces":[{"type":"pid"},{"type":"network","path":"/n1"}],"devices":[{"path":"/dev/fuse","type":"c","major":10,"minor":229},{"path":"/dev/nvidia0","type":"c","major":195,"minor":0}],"maskedPaths":["/m"]}}`
	edits := []struct {
		name string
		old  string
		new  string
	}{
		{"same", "", ""},
		{"version", "", `{"ociVersion":"1.1.0"}`},
		{"root-readonly", "", `{"root":{"path":"/root/b","readonly":true}}`},
		{"root-path", "", `{"root":{"path":"/root/b"}}`},
		{"hostname", "", `{"hostname":"h2","domainname":"d"}`},
		{"mount-source", "", `{"mounts":[{"destination":"/proc","type":"proc","source":"proc"},{"destination":"/data","type":"bind","source":"/src2","options":["ro","rbind"]}]}`},
		{"mount-type", "", `{"mounts":[{"destination":"/proc","type":"proc","source":"proc"},{"destination":"/data","type":"tmpfs","source":"/src1","options":["rbind","ro"]}]}`},
		{"mount-missing", "", `{"mounts":[{"destination":"/proc","type":"proc","source":"proc"}]}`},
		{"mount-new", "", `{"mounts":[{"destination":"/proc","type":"proc","source":"proc"},{"destination":"/data","type":"bind","source":"/src1","options":["rbind","ro"]},{"destination":"/other","type":"bind"}]}`},
		{"mount-dup-same", "", `{"mounts":[{"destination":"/proc","type":"proc","source":"proc"},{"destination":"/data","type":"bind","source":"/src1","options":["rbind","ro"]},{"destination":"/data","type":"bind","source":"/src1","options":["ro","rbind"]}]}`},
		{"mount-dup-diff", "", `{"mounts":[{"destination":"/proc","type":"proc","source":"proc"},{"destination":"/data","type":"bind","source":"/src1","options":["rbind","ro"]},{"destination":"/data","type":"bind","source":"/src3","options":["ro","rbind"]}]}`},
		{"mount-uid", "", `{"mounts":[{"destination":"/proc","type":"proc","source":"proc","uidMappings":[{"containerID":0,"hostID":5,"size":1}]},{"destination":"/data","type":"bind","source":"/src1","options":["rbind","ro"]}]}`},
		{"annotations-flag-debug", "", `{"annotations":{"dev.gvisor.flag.debug":"false","dev.gvisor.spec.mount.m.options":"rw,size=2M","dev.gvisor.spec.mount.m.source":"/b","io.kubernetes.cri.container-name":"c"}}`},
		{"annotations-flag-other", "", `{"annotations":{"dev.gvisor.flag.debug":"true","dev.gvisor.flag.platform":"kvm","dev.gvisor.spec.mount.m.options":"rw,size=1M","io.kubernetes.cri.container-name":"c"}}`},
		{"annotations-options", "", `{"annotations":{"dev.gvisor.flag.debug":"true","dev.gvisor.spec.mount.m.options":"ro","io.kubernetes.cri.container-name":"c"}}`},
		{"annotations-options-sizeonly", `{"annotations":{"dev.gvisor.spec.mount.m.options":"size=1M"}}`, `{"annotations":{"dev.gvisor.spec.mount.n.options":"size=5,","dev.gvisor.internal.x":"y","dev.gvisor.container-name-remap.1":"a=b"}}`},
		{"terminal", "", `{"process":{"terminal":true,"user":{"uid":0,"gid":0},"args":["/bin/app","-x"],"cwd":"/"}}`},
		{"cwd", "", `{"process":{"user":{"uid":0,"gid":0},"args":["/bin/app","-x"],"cwd":"/tmp"}}`},
		{"user", "", `{"process":{"user":{"uid":1,"gid":0,"additionalGids":[5]},"args":["/bin/app","-x"],"cwd":"/","capabilities":{"bounding":["CAP_CHOWN","CAP_KILL"],"effective":["CAP_CHOWN"]},"rlimits":[{"type":"RLIMIT_NOFILE","hard":10,"soft":10}]}}`},
		{"rlimits", "", `{"process":{"user":{"uid":0,"gid":0},"args":["/bin/app","-x"],"cwd":"/","capabilities":{"bounding":["CAP_CHOWN","CAP_KILL"],"effective":["CAP_CHOWN"]},"rlimits":[{"type":"RLIMIT_NOFILE","hard":11,"soft":10}]}}`},
		{"args-path", "", `{"process":{"user":{"uid":0,"gid":0},"args":["/usr/bin/app","-x"],"env":["B=2"],"cwd":"/","capabilities":{"bounding":["CAP_KILL","CAP_CHOWN"],"effective":["CAP_CHOWN"]},"rlimits":[{"type":"RLIMIT_NOFILE","hard":10,"soft":10}],"oomScoreAdj":7}}`},
		{"args-name", "", `{"process":{"user":{"uid":0,"gid":0},"args":["/bin/other","-x"],"cwd":"/","capabilities":{"bounding":["CAP_CHOWN","CAP_KILL"],"effective":["CAP_CHOWN"]},"rlimits":[{"type":"RLIMIT_NOFILE","hard":10,"soft":10}]}}`},
		{"args-tail", "", `{"process":{"user":{"uid":0,"gid":0},"args":["/bin/app","-y"],"cwd":"/","capabilities":{"bounding":["CAP_CHOWN","CAP_KILL"],"effective":["CAP_CHOWN"]},"rlimits":[{"type":"RLIMIT_NOFILE","hard":10,"soft":10}]}}`},
		{"caps-dup", "", `{"process":{"user":{"uid":0,"gid":0},"args":["/bin/app","-x"],"cwd":"/","capabilities":{"bounding":["CAP_CHOWN","CAP_CHOWN"],"effective":["CAP_CHOWN"]},"rlimits":[{"type":"RLIMIT_NOFILE","hard":10,"soft":10}]}}`},
		{"caps-nil", "", `{"process":{"user":{"uid":0,"gid":0},"args":["/bin/app","-x"],"cwd":"/","rlimits":[{"type":"RLIMIT_NOFILE","hard":10,"soft":10}]}}`},
		{"caps-len", "", `{"process":{"user":{"uid":0,"gid":0},"args":["/bin/app","-x"],"cwd":"/","capabilities":{"bounding":["CAP_CHOWN"],"effective":["CAP_CHOWN"]},"rlimits":[{"type":"RLIMIT_NOFILE","hard":10,"soft":10}]}}`},
		{"process-other", "", `{"process":{"user":{"uid":0,"gid":0},"args":["/bin/app","-x"],"cwd":"/","noNewPrivileges":true,"capabilities":{"bounding":["CAP_CHOWN","CAP_KILL"],"effective":["CAP_CHOWN"]},"rlimits":[{"type":"RLIMIT_NOFILE","hard":10,"soft":10}]}}`},
		{"process-nil", "", `{"process":null}`},
		{"sysctl", "", `{"linux":{"uidMappings":[{"containerID":0,"hostID":1000,"size":1}],"sysctl":{"a":"2"},"namespaces":[{"type":"pid"},{"type":"network","path":"/n1"}],"devices":[{"path":"/dev/fuse","type":"c","major":10,"minor":229},{"path":"/dev/nvidia0","type":"c","major":195,"minor":0}],"maskedPaths":["/m"]}}`},
		{"seccomp", "", `{"linux":{"uidMappings":[{"containerID":0,"hostID":1000,"size":1}],"sysctl":{"a":"1"},"namespaces":[{"type":"pid"},{"type":"network","path":"/n1"}],"devices":[{"path":"/dev/fuse","type":"c","major":10,"minor":229}],"seccomp":{"defaultAction":"SCMP_ACT_ALLOW"},"maskedPaths":["/m"]}}`},
		{"devices-nvidia", "", `{"linux":{"uidMappings":[{"containerID":0,"hostID":1000,"size":1}],"sysctl":{"a":"1"},"namespaces":[{"type":"pid"},{"type":"network","path":"/n2"}],"devices":[{"path":"/dev/fuse","type":"c","major":10,"minor":229,"fileMode":438},{"path":"/dev/nvidia3","type":"c","major":195,"minor":3}],"maskedPaths":["/m"],"cgroupsPath":"/other"}}`},
		{"devices-missing", "", `{"linux":{"uidMappings":[{"containerID":0,"hostID":1000,"size":1}],"sysctl":{"a":"1"},"namespaces":[{"type":"pid"},{"type":"network","path":"/n1"}],"devices":[{"path":"/dev/fuse2","type":"c","major":10,"minor":229}],"maskedPaths":["/m"]}}`},
		{"devices-dup", `{"linux":{"devices":[{"path":"/dev/a","type":"c"},{"path":"/dev/a","type":"c","major":1}]}}`, `{"linux":{"devices":[{"path":"/dev/a","type":"c"},{"path":"/dev/b","type":"c"}]}}`},
		{"devices-len", "", `{"linux":{"uidMappings":[{"containerID":0,"hostID":1000,"size":1}],"sysctl":{"a":"1"},"namespaces":[{"type":"pid"},{"type":"network","path":"/n1"}],"maskedPaths":["/m"]}}`},
		{"resources", "", `{"linux":{"uidMappings":[{"containerID":0,"hostID":1000,"size":1}],"sysctl":{"a":"1"},"resources":{"memory":{"limit":200},"rdma":{"x":{}}},"namespaces":[{"type":"pid"},{"type":"network","path":"/n1"}],"devices":[{"path":"/dev/fuse","type":"c","major":10,"minor":229}],"maskedPaths":["/m"]}}`},
		{"uidmappings", "", `{"linux":{"uidMappings":[{"containerID":0,"hostID":1001,"size":1}],"sysctl":{"a":"1"},"namespaces":[{"type":"pid"},{"type":"network","path":"/n1"}],"devices":[{"path":"/dev/fuse","type":"c","major":10,"minor":229}],"maskedPaths":["/m"]}}`},
		{"namespaces", "", `{"linux":{"uidMappings":[{"containerID":0,"hostID":1000,"size":1}],"sysctl":{"a":"1"},"namespaces":[{"type":"pid"},{"type":"ipc"}],"devices":[{"path":"/dev/fuse","type":"c","major":10,"minor":229}],"maskedPaths":["/m"]}}`},
		{"linux-other", "", `{"linux":{"uidMappings":[{"containerID":0,"hostID":1000,"size":1}],"sysctl":{"a":"1"},"namespaces":[{"type":"pid"},{"type":"network","path":"/n1"}],"devices":[{"path":"/dev/fuse","type":"c","major":10,"minor":229}],"maskedPaths":["/m2"]}}`},
		{"linux-nil", "", `{"linux":null}`},
		{"spec-other", "", `{"vm":{"kernel":{"path":"k"}}}`},
		{"resources-rdma", `{"linux":{"resources":{"rdma":{"x":{"hcaHandles":1}}}}}`, `{"linux":{"resources":{"rdma":{"x":{"hcaHandles":1}}}}}`},
		{"resources-unified", `{"linux":{"resources":{"unified":{"a":"1"},"hugepageLimits":[{"pageSize":"2MB","limit":1}]}}}`, `{"linux":{"resources":{"unified":{"a":"2"},"hugepageLimits":[{"pageSize":"2MB","limit":1}]}}}`},
		{"resources-huge", `{"linux":{"resources":{"hugepageLimits":[{"pageSize":"2MB","limit":1}]}}}`, `{"linux":{"resources":{"hugepageLimits":[{"pageSize":"1GB","limit":1}]}}}`},
		{"resources-nil", `{"linux":{"resources":{}}}`, `{"linux":{}}`},
	}
	merge := func(patch string) string {
		if patch == "" {
			return base
		}
		var m map[string]json.RawMessage
		json.Unmarshal([]byte(base), &m)
		var p map[string]json.RawMessage
		json.Unmarshal([]byte(patch), &p)
		for k, v := range p {
			m[k] = v
		}
		return jsonOf(m)
	}
	for _, e := range edits {
		oldJS, newJS := merge(e.old), merge(e.new)
		if e.old != "" && strings.HasPrefix(e.name, "devices-dup") || strings.HasPrefix(e.name, "resources-") || e.name == "annotations-options-sizeonly" {
			oldJS, newJS = e.old, e.new
		}
		for _, policy := range []string{"enforce", "warning", "ignore"} {
			oldSpec, newSpec := parseSpec(oldJS), parseSpec(newJS)
			conf := newRunscConf([]string{"--restore-spec-validation=" + policy})
			err := specutils.RestoreValidateSpec(map[string]*specs.Spec{"c": oldSpec}, map[string]*specs.Spec{"c": newSpec}, conf)
			writeJSONLine(w, restoreCase{Policy: policy, Old: oldJS, New: newJS, Err: suErr(err), OldOut: jsonOf(oldSpec)})
		}
	}
	// A container missing from the checkpoint.
	conf := newRunscConf(nil)
	err := specutils.RestoreValidateSpec(map[string]*specs.Spec{"a": parseSpec(base)}, map[string]*specs.Spec{"b": parseSpec(base)}, conf)
	writeJSONLine(w, restoreCase{Policy: "enforce-missing", Old: base, New: base, Err: suErr(err)})

	// ConvertSpecsToString and GetSpecsFromString.
	str, err := specutils.ConvertSpecsToString(map[string]*specs.Spec{"b": parseSpec(base), "a": nil, "c": {Version: "x"}})
	writeJSONLine(w, funcCase{Fn: "ConvertSpecsToString", Out: str, Err: suErr(err)})
	for _, in := range []string{str, `{"a":{"process":{"args":"x"}}}`, `{"a":1}`, `[]`, `{`, `null`, `{"5":{"process":{"args":"x"}}}`} {
		m, err := specutils.GetSpecsFromString(in)
		out := ""
		if err == nil {
			out, _ = specutils.ConvertSpecsToString(m)
		}
		writeJSONLine(w, funcCase{Fn: "GetSpecsFromString", Args: []string{in}, Out: out, Err: suErr(err)})
	}
	return nil
}

func specutilsMounts(w *bufio.Writer) error {
	inputs := []string{
		`[{"spec":{"destination":"/a","type":"bind","source":"/s"},"nonDir":true},{"spec":{"destination":"/p","type":"proc"}},{"spec":{"destination":"/e","type":"erofs","source":"/img"}}]`,
		`[{"spec":{"destination":"/a","type":"bind","source":"/s"}}]`,
		`[]`,
		`null`,
		`{"spec":{}}`,
		`[{"spec":{"destination":5}}]`,
		`[{`,
	}
	for _, in := range inputs {
		f, err := os.CreateTemp("", "gvx-mounts-")
		if err != nil {
			return err
		}
		f.WriteString(in)
		f.Seek(0, io.SeekStart)
		mounts, rerr := specutils.ReadMounts(f)
		f.Close()
		os.Remove(f.Name())
		out := ""
		if rerr == nil {
			out = jsonOf(mounts)
		}
		writeJSONLine(w, funcCase{Fn: "ReadMounts", Args: []string{in}, Out: out, Err: suErr(rerr)})
		if rerr != nil {
			continue
		}
		for _, n := range []int{1, 2, 3, 4} {
			confs := make([]specutils.GoferMountConf, n)
			for i := range confs {
				confs[i] = specutils.GoferMountConf{Lower: specutils.Lisafs, Upper: specutils.SelfOverlay}
			}
			spec := &specs.Spec{Mounts: []specs.Mount{{Destination: "/old"}}}
			aerr := specutils.ApplyResolvedMounts(spec, confs, mounts)
			writeJSONLine(w, funcCase{Fn: "ApplyResolvedMounts", Args: []string{in, strconv.Itoa(n)}, Out: jsonOf(spec) + " " + jsonOf(confs), Err: suErr(aerr)})
		}
	}
	return nil
}

func specutilsHooks(w *bufio.Writer) error {
	state := specs.State{Version: "1.2.1", ID: "cid", Status: specs.StateCreated, Pid: 42, Bundle: "/b<&>", Annotations: map[string]string{"z": "1", "a": "2"}}
	five, one := 5, 1
	hooks := []specs.Hook{
		{Path: ""},
		{Path: "  "},
		{Path: "rel/hook"},
		{Path: "/usr/bin/nvidia-container-runtime-hook"},
		{Path: "/usr/bin/nvidia-cdi-hook", Args: []string{"nvidia-cdi-hook", "disable-device-node-modification"}},
		{Path: "/bin/sh", Args: []string{"sh", "-c", "cat; echo err >&2; exit 3"}},
		{Path: "/bin/sh", Args: []string{"sh", "-c", "exit 0"}, Timeout: &five},
		{Path: "/bin/sh", Args: []string{"sh", "-c", "echo \"$GVX_HOOK\"; exit 1"}, Env: []string{"GVX_HOOK=env-value"}},
		{Path: "/bin/sh", Args: []string{"sh", "-c", "echo out; exec sleep 5"}, Timeout: &one},
		{Path: "/nonexistent/hook"},
	}
	for _, h := range hooks {
		err := specutilsRunHook(h, state)
		writeJSONLine(w, funcCase{Fn: "ExecuteHooks", Args: append([]string{h.Path}, h.Args...), Spec: jsonOf(h), Err: suErr(err)})
	}
	return nil
}

// specutilsRunHook runs one hook under a watchdog. On timeout, Go's
// executeHook calls cmd.Wait while its helper goroutine is still in
// cmd.Wait, and the two can block on the same process forever. A hung
// attempt is abandoned (its hook is already killed) and the case reruns;
// the timeout case's result text does not depend on which attempt finishes.
func specutilsRunHook(h specs.Hook, state specs.State) error {
	for attempt := 0; ; attempt++ {
		done := make(chan error, 1)
		go func() { done <- specutils.ExecuteHooks([]specs.Hook{h}, state) }()
		select {
		case err := <-done:
			return err
		case <-time.After(30 * time.Second):
			if attempt == 4 {
				panic(fmt.Sprintf("hook %q hung on every attempt", h.Path))
			}
		}
	}
}
