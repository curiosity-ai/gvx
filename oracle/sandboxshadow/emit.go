//go:build ignore

// This file is not part of the oracle build. oracle/golden_runschostcontainer.go
// copies it next to the sources of .references/runsc/sandbox in a nested
// module (see runschostShadow), so it reaches unexported helpers.

package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"z.gfire.dev/gvx/pkg/log"
	"z.gfire.dev/gvx/runsc/config"
)

type sbLine struct {
	Op   string   `json:"op"`
	Args []string `json:"args,omitempty"`
	Out  string   `json:"out"`
	Err  string   `json:"err,omitempty"`
}

func sbJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}

func sbI64(v int64) *int64   { return &v }
func sbU64(v uint64) *uint64 { return &v }
func sbPolicy(s string) config.SandboxCPUPolicy {
	var p config.SandboxCPUPolicy
	if err := p.Set(s); err != nil {
		panic(err)
	}
	return p
}

func main() {
	log.SetTarget(log.GoogleEmitter{Writer: &log.Writer{Next: io.Discard}})
	f, err := os.Create(os.Args[1])
	if err != nil {
		panic(err)
	}
	w := bufio.NewWriter(f)
	line := func(v sbLine) {
		w.WriteString(sbJSON(v))
		w.WriteByte('\n')
	}
	os.Unsetenv("GVISOR_ENFORCE_RELEASE")

	// CPU limits.
	resources := []*specs.LinuxResources{
		nil,
		{},
		{CPU: &specs.LinuxCPU{Quota: sbI64(50000)}},
		{CPU: &specs.LinuxCPU{Quota: sbI64(250000), Period: sbU64(100000), Shares: sbU64(7)}},
		{CPU: &specs.LinuxCPU{Quota: sbI64(-1), Period: sbU64(100000)}},
		{CPU: &specs.LinuxCPU{Quota: sbI64(100), Period: sbU64(0)}, Unified: map[string]string{"cpu.max": "300000 200000", "memory.max": "1G"}},
		{Unified: map[string]string{"cpu.max": "max 100000"}},
		{Unified: map[string]string{"cpu.max": "bogus"}},
		{CPU: &specs.LinuxCPU{Quota: sbI64(1000), Period: sbU64(1000000)}},
	}
	policies := [][2]string{{"1x", "1x"}, {"uncapped", "max(4x,1000m)"}, {"2x", "500m"}, {"1x", "3000m"}, {"uncapped", "uncapped"}}
	for ri, res := range resources {
		for _, pol := range policies {
			creation, lifecycle := sbPolicy(pol[0]), sbPolicy(pol[1])
			if pol == [2]string{"1x", "1x"} {
				creation, lifecycle = config.SandboxCPUPolicy{}, config.SandboxCPUPolicy{}
			}
			l := NewCPULimits(creation, lifecycle, res)
			out := sbJSON(l)
			if l != nil && res != nil {
				out += " " + sbJSON(l.CreationResources(res))
				var nums []string
				for _, n := range []int{1, 2, 3, 8, 64} {
					nums = append(nums, fmt.Sprint(l.lifecycleCPUNum(n)))
				}
				out += " " + strings.Join(nums, ",")
				var cpus []string
				for _, n := range []int{1, 2, 3, 8, 64} {
					c, q, p, err := calculateCPUNum(nil, n, l, true)
					cpus = append(cpus, fmt.Sprintf("%d/%d/%d/%v", c, q, p, err))
					c, _, _, _ = calculateCPUNum(nil, n, l, false)
					cpus = append(cpus, fmt.Sprint(c))
				}
				out += " " + strings.Join(cpus, ",")
			}
			line(sbLine{Op: "NewCPULimits", Args: []string{fmt.Sprint(ri), pol[0], pol[1]}, Out: out})
		}
	}
	for _, p := range []cpuPhase{cpuPhaseApp, cpuPhaseCreation, cpuPhaseLifecycle} {
		line(sbLine{Op: "cpuPhase", Args: []string{fmt.Sprint(int(p))}, Out: p.String()})
	}
	for _, app := range []specs.LinuxCPU{{}, {Quota: sbI64(150000)}, {Quota: sbI64(150000), Period: sbU64(1 << 63)}, {Quota: sbI64(10), Period: sbU64(100)}, {Quota: sbI64(-5), Period: sbU64(100)}} {
		var outs []string
		for _, n := range []int{1, 4, 16} {
			c, q, p, err := calculateCPUNum(nil, n, &CPULimits{App: app}, true)
			outs = append(outs, fmt.Sprintf("%d/%d/%d/%v", c, q, p, err))
		}
		line(sbLine{Op: "calculateCPUNum", Args: []string{sbJSON(app)}, Out: strings.Join(outs, ",")})
	}

	// Direct I/O flag.
	for _, v := range []string{"auto", "on", "off", "bogus", ""} {
		var d DirectIO = DirectIOOff
		err := d.Set(v)
		line(sbLine{Op: "DirectIO", Args: []string{v}, Out: d.String(), Err: fmt.Sprint(err)})
	}

	// Process environment and GODEBUG.
	os.Setenv("TMPDIR", "/tmp/x y")
	for _, tmp := range []string{"/tmp/x y", ""} {
		if tmp == "" {
			os.Unsetenv("TMPDIR")
		}
		for _, cgo := range []bool{false, true} {
			conf := &config.Config{}
			line(sbLine{Op: "sandboxProcessEnv", Args: []string{tmp, fmt.Sprint(cgo)}, Out: sbJSON(sandboxProcessEnv(conf, sandboxProcessEnvOptions{sentryUsesCgo: cgo}))})
		}
	}
	for _, c := range []struct {
		platform string
		network  config.NetworkType
		profile  bool
		rate     int
	}{
		{"systrap", config.NetworkSandbox, false, 0},
		{"kvm", config.NetworkHost, false, 0},
		{"slimvm", config.NetworkPlugin, true, 0},
		{"ptrace", config.NetworkNone, true, 4096},
		{"kvm", config.NetworkPlugin, false, 99},
	} {
		conf := &config.Config{Platform: c.platform, Network: c.network, ProfileEnable: c.profile, ProfileHeapRate: c.rate}
		line(sbLine{Op: "sentryGODEBUG", Args: []string{c.platform, c.network.String(), fmt.Sprint(c.profile), fmt.Sprint(c.rate)}, Out: strings.Join(sentryGODEBUG(conf), ",")})
		line(sbLine{Op: "sentryBinary", Args: []string{c.network.String()}, Out: sentryBinary(conf).Name})
	}

	// Ids and names.
	for _, id := range []string{"abc", "", "a/b"} {
		line(sbLine{Op: "controlSocketName", Args: []string{id}, Out: controlSocketName(id)})
	}
	for _, s := range []string{
		`{}`,
		`{"process":{"user":{"uid":5,"gid":6}},"linux":{}}`,
		`{"process":{"user":{"uid":5,"gid":6}},"linux":{"uidMappings":[{"containerID":0,"hostID":1000,"size":1}],"gidMappings":[{"containerID":1,"hostID":1000,"size":1}]}}`,
		`{"process":{"user":{"uid":5,"gid":6}},"linux":{"uidMappings":[{"containerID":3,"hostID":1000,"size":1}],"gidMappings":[{"containerID":0,"hostID":1000,"size":1}]}}`,
	} {
		var spec specs.Spec
		if err := json.Unmarshal([]byte(s), &spec); err != nil {
			panic(err)
		}
		uid, gid := SandboxUserGroupIDs(&spec)
		line(sbLine{Op: "SandboxUserGroupIDs", Args: []string{s}, Out: fmt.Sprintf("%d %d", uid, gid)})
	}
	for _, p := range []string{"/tmp/x.tar", "/proc/self/fd/3", "/proc/self/fd/x", "/proc/1/fd/3", ""} {
		line(sbLine{Op: "rootfsUpperTarFlags", Args: []string{p}, Out: fmt.Sprint(rootfsUpperTarFlags(p))})
	}

	if err := w.Flush(); err != nil {
		panic(err)
	}
	if err := f.Close(); err != nil {
		panic(err)
	}
}
