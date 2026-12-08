package main

// Golden data for runsc/boot/sapi.
//
//	consts.txt  const <name> <hex value>
//	json.txt    <type> <hex encoding/json of a value>
//	funcs.txt   helper results (see goldenSentryapiFuncs)

import (
	"bufio"
	"fmt"
	"net"
	"path/filepath"
	"sort"
	"strings"
	"time"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"z.gfire.dev/gvx/pkg/sentry/checkpoint"
	"z.gfire.dev/gvx/pkg/sentry/fscheckpoint"
	"z.gfire.dev/gvx/pkg/sentry/seccheck"
	"z.gfire.dev/gvx/pkg/urpc"
	sapi "z.gfire.dev/gvx/runsc/boot/sentryapi"
	"z.gfire.dev/gvx/runsc/config"
	"z.gfire.dev/gvx/runsc/specutils"
)

func init() {
	registerGolden("sentryapi", goldenSentryapi)
}

func goldenSentryapi(dir string) error {
	if err := createText(filepath.Join(dir, "consts.txt"), sentryapiConsts); err != nil {
		return err
	}
	if err := createText(filepath.Join(dir, "json.txt"), sentryapiJSON); err != nil {
		return err
	}
	return createText(filepath.Join(dir, "funcs.txt"), sentryapiFuncs)
}

func sentryapiConsts(w *bufio.Writer) {
	cs := []struct{ name, val string }{
		{"CgroupsReadControlFiles", sapi.CgroupsReadControlFiles}, {"CgroupsWriteControlFiles", sapi.CgroupsWriteControlFiles},
		{"DebugStacks", sapi.DebugStacks}, {"FsTarRootfsUpperLayer", sapi.FsTarRootfsUpperLayer}, {"FsRead", sapi.FsRead},
		{"LoggingChange", sapi.LoggingChange}, {"MetricsGetRegistered", sapi.MetricsGetRegistered}, {"MetricsExport", sapi.MetricsExport},
		{"ProfileCPU", sapi.ProfileCPU}, {"ProfileHeap", sapi.ProfileHeap}, {"ProfileGoroutine", sapi.ProfileGoroutine},
		{"ProfileBlock", sapi.ProfileBlock}, {"ProfileMutex", sapi.ProfileMutex}, {"ProfileTrace", sapi.ProfileTrace},
		{"UsageCollect", sapi.UsageCollect}, {"UsageUsageFD", sapi.UsageUsageFD}, {"ContMgrEvent", sapi.ContMgrEvent},
		{"NetworkCreateLinksAndRoutes", sapi.NetworkCreateLinksAndRoutes}, {"NetworkInitPluginStack", sapi.NetworkInitPluginStack},
		{"ContMgrRootContainerStart", sapi.ContMgrRootContainerStart}, {"ContMgrProcesses", sapi.ContMgrProcesses},
		{"ContMgrCreateSubcontainer", sapi.ContMgrCreateSubcontainer}, {"ContMgrStartSubcontainer", sapi.ContMgrStartSubcontainer},
		{"ContMgrDestroySubcontainer", sapi.ContMgrDestroySubcontainer}, {"ContMgrExecuteAsync", sapi.ContMgrExecuteAsync},
		{"ContMgrCheckpoint", sapi.ContMgrCheckpoint}, {"ContMgrPortForward", sapi.ContMgrPortForward},
		{"ContMgrRestore", sapi.ContMgrRestore}, {"ContMgrRestoreSubcontainer", sapi.ContMgrRestoreSubcontainer},
		{"ContMgrPause", sapi.ContMgrPause}, {"ContMgrResume", sapi.ContMgrResume}, {"ContMgrWait", sapi.ContMgrWait},
		{"ContMgrWaitPID", sapi.ContMgrWaitPID}, {"ContMgrWaitCheckpoint", sapi.ContMgrWaitCheckpoint},
		{"ContMgrWaitRestore", sapi.ContMgrWaitRestore}, {"ContMgrWaitFSCheckpoint", sapi.ContMgrWaitFSCheckpoint},
		{"ContMgrWaitFSRestore", sapi.ContMgrWaitFSRestore}, {"ContMgrSignal", sapi.ContMgrSignal},
		{"ContMgrCreateTraceSession", sapi.ContMgrCreateTraceSession}, {"ContMgrDeleteTraceSession", sapi.ContMgrDeleteTraceSession},
		{"ContMgrListTraceSessions", sapi.ContMgrListTraceSessions}, {"ContMgrProcfsDump", sapi.ContMgrProcfsDump},
		{"ContMgrDrainDentryCache", sapi.ContMgrDrainDentryCache}, {"ContMgrMount", sapi.ContMgrMount},
		{"ContMgrContainerRuntimeState", sapi.ContMgrContainerRuntimeState}, {"ContMgrFSSave", sapi.ContMgrFSSave},
		{"ContMgrGetSavings", sapi.ContMgrGetSavings}, {"ContMgrSetNetworkArgs", sapi.ContMgrSetNetworkArgs},
		{"ContMgrGetNetworkConfig", sapi.ContMgrGetNetworkConfig}, {"Bind", sapi.Bind}, {"Nonefs", sapi.Nonefs},
		{"AnnotationFSCheckpointPrefix", sapi.AnnotationFSCheckpointPrefix}, {"AnnotationFSCheckpointPath", sapi.AnnotationFSCheckpointPath},
		{"AnnotationFSCheckpointDirect", sapi.AnnotationFSCheckpointDirect}, {"AnnotationFSCheckpointPaths", sapi.AnnotationFSCheckpointPaths},
		{"CPUFeaturesKey", sapi.CPUFeaturesKey}, {"AnnotationCheckpointPrefix", sapi.AnnotationCheckpointPrefix},
		{"AnnotationCheckpointPath", sapi.AnnotationCheckpointPath}, {"AnnotationCheckpointCompression", sapi.AnnotationCheckpointCompression},
		{"AnnotationCheckpointDirect", sapi.AnnotationCheckpointDirect}, {"MountPrefix", sapi.MountPrefix}, {"RootfsPrefix", sapi.RootfsPrefix},
	}
	for _, c := range cs {
		fmt.Fprintf(w, "const %s %s\n", c.name, urpcHex([]byte(c.val)))
	}
}

func sentryapiSpec() *specs.Spec {
	return &specs.Spec{
		Version:     "1.0.2",
		Process:     &specs.Process{Args: []string{"/bin/sh", "-c", "echo <hi>"}, Cwd: "/", Env: []string{"A=1"}},
		Root:        &specs.Root{Path: "/rootfs", Readonly: true},
		Hostname:    "box",
		Mounts:      []specs.Mount{{Destination: "/tmp", Type: "tmpfs", Source: "tmpfs", Options: []string{"rw"}}},
		Annotations: map[string]string{"z": "1", "a": "2"},
	}
}

func sentryapiJSON(w *bufio.Writer) {
	conf, _, c := configParse([]string{"--network=host", "--overlay2=root:memory", "--debug", "--ref-leak-mode=log-names"})
	if conf == nil {
		panic(fmt.Sprintf("config: %+v", c))
	}
	conf.XDP = config.XDP{Mode: config.XDPModeRedirect, IfaceName: "eth0"}
	conf.TBFRate = 123
	def, _, _ := configParse(nil)
	gm := []specutils.GoferMountConf{{Lower: specutils.Lisafs, Upper: specutils.MemoryOverlay, Size: "10M"}, {Lower: specutils.NoneLower, Upper: specutils.NoOverlay, NonDir: true, SuppressDirectFS: true}}
	sess := seccheck.SessionConfig{
		Name:   "Default",
		Points: []seccheck.PointConfig{{Name: "syscall/openat/enter", OptionalFields: []string{"fd_path"}}, {Name: "container/start", ContextFields: []string{"time", "cwd"}}},
		Sinks: []seccheck.SinkConfig{
			{Name: "remote", Config: map[string]any{"endpoint": "/tmp/sock", "retries": 3.0, "list": []any{"a", 1.5, true, nil}, "nested": map[string]any{"z": 1.0, "a": "x"}}, IgnoreSetupError: true},
			{Name: "null"},
		},
		Options: map[string]any{"b": false},
	}
	vals := []struct {
		kind string
		v    any
	}{
		{"CreateArgs", &sapi.CreateArgs{CID: "c1"}},
		{"StartArgs", &sapi.StartArgs{}},
		{"StartArgs", &sapi.StartArgs{Spec: sentryapiSpec(), Conf: conf, CID: "c<2>", NumGoferFilestoreFDs: 2, IsDevIoFilePresent: true, GoferMountConfs: gm, IsRootfsUpperTarFilePresent: true}},
		{"StartArgs", &sapi.StartArgs{Conf: def}},
		{"PortForwardOpts", &sapi.PortForwardOpts{ContainerID: "c1", Port: 65535}},
		{"RestoreOpts", &sapi.RestoreOpts{HavePagesFile: true, HaveDeviceFile: true, Background: true, UseCheckpointGofer: true, SplitFSRestore: true}},
		{"RestoreReply", &sapi.RestoreReply{KernelStarted: true}},
		{"WaitPIDArgs", &sapi.WaitPIDArgs{PID: -1, CID: "x"}},
		{"WaitFSRestoreArgs", &sapi.WaitFSRestoreArgs{CID: "y"}},
		{"SignalArgs", &sapi.SignalArgs{CID: "c1", Signo: 9, PID: 4, Mode: sapi.DeliverToProcessGroup}},
		{"CreateTraceSessionArgs", &sapi.CreateTraceSessionArgs{Config: sess, Force: true, SinkIndexes: []int{0}}},
		{"CreateTraceSessionArgs", &sapi.CreateTraceSessionArgs{}},
		{"DrainDentryCacheArgs", &sapi.DrainDentryCacheArgs{ContainerID: "c", Path: "/p"}},
		{"MountArgs", &sapi.MountArgs{ContainerID: "c", Source: "/s", Destination: "/d", FsType: "erofs", FilePayload: urpc.FilePayload{}}},
		{"FSSaveArgs", &sapi.FSSaveArgs{Paths: []fscheckpoint.Bundle{{Prefix: "p", Paths: []checkpoint.ResourceID{{Path: "/data"}}}}, ExitAfterSaving: true, UseCheckpointGofer: true}},
		{"Savings", &sapi.Savings{CPUTimeSaved: 1500 * time.Millisecond, WallTimeSaved: -1}},
		{"EventOut", &sapi.EventOut{}},
		{"EventOut", &sapi.EventOut{
			Event: sapi.Event{Type: "stats", ID: "c1", Data: sapi.Stats{
				CPU:               sapi.CPU{Usage: sapi.CPUUsage{Kernel: 1, User: 2, Total: 3, PerCPU: []uint64{1, 2}}},
				Memory:            sapi.Memory{Cache: 5, Usage: sapi.MemoryEntry{Limit: 10, Usage: 4, Max: 9, Failcnt: 1}, Raw: map[string]uint64{"z": 1, "a": 2}},
				Pids:              sapi.Pids{Current: 3, Limit: 100},
				NetworkInterfaces: []*sapi.NetworkInterface{{Name: "eth0", RxBytes: 1, TxDropped: 2}, nil},
			}},
			ContainerUsage: map[string]uint64{"c2": 7, "c1": 8},
		}},
		{"CreateLinksAndRoutesArgs", &sapi.CreateLinksAndRoutesArgs{}},
		{"CreateLinksAndRoutesArgs", &sapi.CreateLinksAndRoutesArgs{
			LoopbackLinks: []sapi.LoopbackLink{sapi.DefaultLoopbackLink},
			FDBasedLinks: []sapi.FDBasedLink{{
				Name: "eth0", InterfaceIndex: 2, MTU: 1500, Multicast: true,
				Addresses:  []sapi.IPWithPrefix{{Address: net.ParseIP("10.0.0.2"), PrefixLen: 24}, {Address: net.ParseIP("fe80::1:2"), PrefixLen: 64}},
				Routes:     []sapi.Route{{Destination: net.IPNet{IP: net.IP{10, 0, 0, 0}, Mask: net.CIDRMask(24, 32)}, Gateway: net.ParseIP("10.0.0.1"), MTU: 1400}},
				GSOMaxSize: 65536, GVisorGSOEnabled: true, GVisorGRO: true, TXChecksumOffload: true, RXChecksumOffload: true,
				LinkAddress: net.HardwareAddr{2, 0x42, 0xac, 0x11, 0, 2}, QDisc: config.QDiscFIFO, TBFRate: 1 << 40, TBFBurst: 5,
				Neighbors:   []sapi.Neighbor{{IP: net.ParseIP("10.0.0.1"), HardwareAddr: net.HardwareAddr{1, 2, 3, 4, 5, 6}}},
				NumChannels: 2, ProcessorsPerChannel: 4, IsPacket: []bool{true, false}, PreConfigured: true, IsProxy: true,
			}},
			XDPLinks:         []sapi.XDPLink{{Name: "x", Bind: sapi.BindRunsc, NumChannels: 1}},
			Defaultv4Gateway: sapi.DefaultRoute{Route: sapi.Route{Gateway: net.ParseIP("10.0.0.1")}, Name: "eth0"},
			PCAP:             true, LogPackets: true, NATBlob: true, PauseExternalNetworking: true, AllowConnectedOnSave: true,
			AllowExternalLoopbackTraffic: true, IsRestore: true,
		}},
		{"InitPluginStackArgs", &sapi.InitPluginStackArgs{InitStr: "init"}},
		{"FDMapping", &sapi.FDMapping{Guest: 3, Host: 10}},
	}
	for _, v := range vals {
		fmt.Fprintf(w, "%s %s\n", v.kind, urpcHex(mustJSON(v.v)))
	}
}

// sentryapiAnnots builds a spec whose annotations are the key=value pairs.
func sentryapiAnnots(kv ...string) *specs.Spec {
	s := &specs.Spec{Annotations: map[string]string{}}
	for i := 0; i < len(kv); i += 2 {
		s.Annotations[kv[i]] = kv[i+1]
	}
	return s
}

// sentryapiOutcomes runs f repeatedly, because Go's map order changes its
// result, and returns the sorted set of results joined by "|".
func sentryapiOutcomes(f func() string) string {
	seen := map[string]bool{}
	for i := 0; i < 200; i++ {
		seen[urpcHex([]byte(f()))] = true
	}
	var out []string
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return strings.Join(out, "|")
}

// sentryapiFuncs writes:
//
//	mode <n> <hex String>
//	share <n> <hex String>
//	podhints <hex annotations JSON> <outcomes of "J"+JSON or "E"+error>
//	rootfs <hex annotations JSON> <outcomes of "V"+%+v or "N" or "E"+error>
//	hint <hex MountHint JSON> <ShouldShareMount> <IsSandboxLocal> <FileAccessType>
//	annot <hex annotations JSON> <fs path> <fs direct> <fs paths JSON> <ckpt path or E> <compression or E> <ckpt direct>
//	initconfig <hex input> <"E"+error or session JSON>
//	ipprefix <hex JSON> <hex String>
//	route <hex JSON> <Empty>
//	filestore <hex src> <hex id> <hex path> <hex name>
func sentryapiFuncs(w *bufio.Writer) {
	for i := -1; i < 6; i++ {
		fmt.Fprintf(w, "mode %d %s\n", i, urpcHex([]byte(sapi.SignalDeliveryMode(i).String())))
	}
	for _, kv := range [][]string{
		{},
		{"dev.gvisor.spec.mount.vol.source", "/src", "dev.gvisor.spec.mount.vol.type", "tmpfs", "dev.gvisor.spec.mount.vol.share", "pod",
			"dev.gvisor.spec.mount.vol.options", "rw,noexec,bogus,ro", "dev.gvisor.spec.mount.vol.directfs", "off", "other", "x"},
		{"dev.gvisor.spec.mount.a.source", "/s", "dev.gvisor.spec.mount.a.type", "bind", "dev.gvisor.spec.mount.a.share", "shared",
			"dev.gvisor.spec.mount.b.source", "/t", "dev.gvisor.spec.mount.b.type", "tmpfs", "dev.gvisor.spec.mount.b.share", "container"},
		{"dev.gvisor.spec.mount.a.source", "/s", "dev.gvisor.spec.mount.a.type", "nfs", "dev.gvisor.spec.mount.a.share", "bogus",
			"dev.gvisor.spec.mount.a.directfs", "maybe", "dev.gvisor.spec.mount.a.color", "red", "dev.gvisor.spec.mount.a.source", ""},
		{"dev.gvisor.spec.mount.a.b.c", "x"},
		{"dev.gvisor.spec.mount..source", "/x"},
		{"dev.gvisor.spec.mount.a.source", "/same", "dev.gvisor.spec.mount.a.type", "tmpfs", "dev.gvisor.spec.mount.a.share", "pod",
			"dev.gvisor.spec.mount.b.source", "/same", "dev.gvisor.spec.mount.b.type", "bind", "dev.gvisor.spec.mount.b.share", "shared"},
	} {
		spec := sentryapiAnnots(kv...)
		out := sentryapiOutcomes(func() string {
			h, err := sapi.NewPodMountHints(spec)
			if err != nil {
				return "E" + err.Error()
			}
			return "J" + string(mustJSON(h))
		})
		fmt.Fprintf(w, "podhints %s %s\n", urpcHex(mustJSON(spec.Annotations)), out)
	}
	for _, kv := range [][]string{
		{},
		{"dev.gvisor.spec.rootfs.source", "/img", "dev.gvisor.spec.rootfs.type", "erofs", "dev.gvisor.spec.rootfs.overlay", "memory",
			"dev.gvisor.spec.rootfs.options", "size=1G", "dev.gvisor.spec.rootfs.directfs", "off"},
		{"dev.gvisor.spec.rootfs.source", "rel"},
		{"dev.gvisor.spec.rootfs.type", "ext4"},
		{"dev.gvisor.spec.rootfs.overlay", "dir=rel"},
		{"dev.gvisor.spec.rootfs.options", "size"},
		{"dev.gvisor.spec.rootfs.options", "uid=1"},
		{"dev.gvisor.spec.rootfs.directfs", "no"},
		{"dev.gvisor.spec.rootfs.color", "red"},
		{"dev.gvisor.spec.rootfs.source", "/img"},
		{"dev.gvisor.spec.rootfs.type", "bind", "dev.gvisor.spec.rootfs.overlay", "self"},
	} {
		spec := sentryapiAnnots(kv...)
		out := sentryapiOutcomes(func() string {
			h, err := sapi.NewRootfsHint(spec)
			if err != nil {
				return "E" + err.Error()
			}
			if h == nil {
				return "N"
			}
			return fmt.Sprintf("V%+v", h)
		})
		fmt.Fprintf(w, "rootfs %s %s\n", urpcHex(mustJSON(spec.Annotations)), out)
	}
	for _, h := range []sapi.MountHint{
		{Name: "a", Share: 1, Mount: specs.Mount{Type: "tmpfs", Source: "/s"}},
		{Name: "b", Share: 2, Mount: specs.Mount{Type: "tmpfs"}},
		{Name: "c", Share: 3, Mount: specs.Mount{Type: "tmpfs"}},
		{Name: "d", Share: 1, Mount: specs.Mount{Type: "bind", Options: []string{"ro"}}, SuppressDirectFS: true},
		{Name: "e", Share: 2, Mount: specs.Mount{Type: "bind"}},
		{Name: "f", Share: 0},
	} {
		fmt.Fprintf(w, "hint %s %t %t %d\n", urpcHex(mustJSON(&h)), h.ShouldShareMount(), h.IsSandboxLocal(), h.FileAccessType())
	}
	for _, kv := range [][]string{
		{},
		{sapi.AnnotationFSCheckpointPath, "/fs", sapi.AnnotationFSCheckpointDirect, "true", sapi.AnnotationFSCheckpointPaths, "/a,/b,,c",
			sapi.AnnotationCheckpointPath, "/ck", sapi.AnnotationCheckpointCompression, "none", sapi.AnnotationCheckpointDirect, "false"},
		{sapi.AnnotationCheckpointCompression, "zstd", sapi.AnnotationFSCheckpointDirect, "yes"},
		{sapi.AnnotationCheckpointCompression, "flate-best-speed"},
	} {
		spec := sentryapiAnnots(kv...)
		for _, autosave := range []string{"", "/auto"} {
			conf := &config.Config{TestOnlyAutosaveImagePath: autosave}
			ck, err := sapi.GetAnnotationCheckpointPath(conf, spec)
			if err != nil {
				ck = "E" + err.Error()
			}
			comp, err := sapi.GetAnnotationCheckpointCompression(spec)
			cs := string(comp)
			if err != nil {
				cs = "E" + err.Error()
			}
			fmt.Fprintf(w, "annot %s %s %s %t %s %s %s %t\n", urpcHex(mustJSON(spec.Annotations)), urpcHex([]byte(autosave)),
				urpcHex([]byte(sapi.GetAnnotationFSCheckpointPath(spec))), sapi.GetAnnotationFSCheckpointDirect(spec),
				urpcHex(mustJSON(sapi.GetAnnotationFSCheckpointPaths(spec))), urpcHex([]byte(ck)), urpcHex([]byte(cs)),
				sapi.GetAnnotationCheckpointDirect(spec))
		}
	}
	for _, in := range []string{
		`{"trace_session":{"name":"Default","points":[{"name":"container/start"}],"sinks":[{"name":"null"}]}}`,
		`{}`,
		`{"bogus":1}`,
		`{"trace_session":{"name":"x","bogus":2}}`,
		`{"trace_session":{"name":"y"}} trailing`,
	} {
		c, err := sapi.ReadInitConfig(strings.NewReader(in))
		out := ""
		if err != nil {
			out = "E" + err.Error()
		} else {
			out = string(mustJSON(&c.TraceSession))
		}
		fmt.Fprintf(w, "initconfig %s %s\n", urpcHex([]byte(in)), urpcHex([]byte(out)))
	}
	for _, p := range []sapi.IPWithPrefix{
		{Address: net.IP{10, 1, 2, 3}, PrefixLen: 8}, {Address: net.ParseIP("10.1.2.3"), PrefixLen: 32},
		{Address: net.ParseIP("2001:db8::1"), PrefixLen: 64}, {Address: net.ParseIP("::"), PrefixLen: 0},
		{Address: net.ParseIP("2001:db8:0:0:1:0:0:1"), PrefixLen: 1}, {PrefixLen: 3},
	} {
		fmt.Fprintf(w, "ipprefix %s %s\n", urpcHex(mustJSON(p)), urpcHex([]byte(p.String())))
	}
	for _, r := range []sapi.Route{{}, {Gateway: net.IP{1, 2, 3, 4}}, {Destination: net.IPNet{Mask: net.CIDRMask(8, 32)}}, sapi.DefaultLoopbackLink.Routes[0]} {
		fmt.Fprintf(w, "route %s %t\n", urpcHex(mustJSON(r)), r.Empty())
	}
	for _, c := range [][2]string{{"/mnt/vol", "sb-1"}, {"/", ""}, {"rel/dir/", "x"}} {
		fmt.Fprintf(w, "filestore %s %s %s %s\n", urpcHex([]byte(c[0])), urpcHex([]byte(c[1])),
			urpcHex([]byte(sapi.SelfFilestorePath(c[0], c[1]))), urpcHex([]byte(sapi.SelfFilestoreName(c[1]))))
	}
}
