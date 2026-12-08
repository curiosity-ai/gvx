//go:build ignore

// This file is not part of the oracle build. oracle/golden_runschostcontainer.go
// copies it next to the sources of .references/runsc/container in a nested
// module (see runschostShadow): the oracle module does not carry the
// container package's dependencies.

package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"z.gfire.dev/gvx/pkg/log"
	metricpb "z.gfire.dev/gvx/pkg/metric/metric_go_proto"
	"z.gfire.dev/gvx/runsc/boot/sentryapi"
	"z.gfire.dev/gvx/runsc/cgroup"
	"z.gfire.dev/gvx/runsc/config"
	"z.gfire.dev/gvx/runsc/sandbox"
	"z.gfire.dev/gvx/runsc/specutils"
)

type ccLine struct {
	Op   string   `json:"op"`
	Args []string `json:"args,omitempty"`
	Out  string   `json:"out"`
	Err  string   `json:"err,omitempty"`
}

func ccWriteLine(w *bufio.Writer, v ccLine) {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	w.Write(b)
	w.WriteByte('\n')
}

func ccCreateText(p string, fn func(w *bufio.Writer)) error {
	f, err := os.Create(p)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(f)
	fn(w)
	if err := w.Flush(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func main() {
	log.SetTarget(log.GoogleEmitter{Writer: &log.Writer{Next: io.Discard}})
	dir := os.Args[1]
	if err := runschostContainerState(filepath.Join(dir, "state.txt")); err != nil {
		panic(err)
	}
	if err := runschostHints(filepath.Join(dir, "hints.txt")); err != nil {
		panic(err)
	}
}

const runschostSpecJSON = `{"ociVersion":"1.0.0","process":{"user":{"uid":1000,"gid":1000},"args":["/bin/true"],"cwd":"/","oomScoreAdj":5},"root":{"path":"/rootfs","readonly":true},"mounts":[{"destination":"/data","type":"bind","source":"/host/data","options":["rbind"]},{"destination":"/tmp","type":"tmpfs","source":"tmpfs"}],"annotations":{"io.kubernetes.cri.sandbox-name":"pod<1>","dev.gvisor.spec.mount.vol.source":"/host/data","dev.gvisor.spec.mount.vol.type":"bind","dev.gvisor.spec.mount.vol.share":"pod","dev.gvisor.spec.mount.scratch.source":"/host/scratch","dev.gvisor.spec.mount.scratch.type":"tmpfs","dev.gvisor.spec.mount.scratch.share":"container","dev.gvisor.spec.mount.scratch.options":"rw,noexec"},"linux":{"resources":{"cpu":{"quota":200000,"period":100000}},"cgroupsPath":"/sb"}}`

func runschostMustSpec() *specs.Spec {
	var s specs.Spec
	if err := json.Unmarshal([]byte(runschostSpecJSON), &s); err != nil {
		panic(err)
	}
	return &s
}

func runschostCgroup(js string) cgroup.CgroupJSON {
	var cj cgroup.CgroupJSON
	if err := json.Unmarshal([]byte(js), &cj); err != nil {
		panic(err)
	}
	return cj
}

// runschostContainers builds the containers whose state files the golden
// step saves. The sandbox of each is a value a real runsc would save.
func runschostContainers(root string) []*Container {
	spec := runschostMustSpec()
	hints, err := sentryapi.NewPodMountHints(spec)
	if err != nil {
		panic(err)
	}
	var creation, lifecycle config.SandboxCPUPolicy
	if err := creation.Set("uncapped"); err != nil {
		panic(err)
	}
	if err := lifecycle.Set("max(4x,1000m)"); err != nil {
		panic(err)
	}
	limits := sandbox.NewCPULimits(creation, lifecycle, spec.Linux.Resources)
	start := time.Date(2026, 3, 4, 5, 6, 7, 891011121, time.UTC)

	full := &sandbox.Sandbox{
		ID:                  "sb1",
		PodName:             "pod<1>",
		Namespace:           "ns&",
		PidIdentity:         987654321,
		UID:                 1000,
		GID:                 -1,
		CgroupJSON:          runschostCgroup(`{"cgroupv2":{"mountpoint":"/sys/fs/cgroup","path":"/sb1","controllers":["cpu","memory"],"own":["/sys/fs/cgroup/sb1"]}}`),
		CPULimits:           limits,
		Creating:            true,
		OriginalOOMScoreAdj: -998,
		RegisteredMetrics: &metricpb.MetricRegistration{
			Metrics: []*metricpb.MetricMetadata{{
				Name: "/fs/opens", PrometheusName: "fs_opens", Description: "Opens <a>", Cumulative: true,
				Type: metricpb.MetricMetadata_TYPE_UINT64, Units: metricpb.MetricMetadata_UNITS_NANOSECONDS,
				Fields:                        []*metricpb.MetricMetadata_Field{{FieldName: "kind", AllowedValues: []string{"a", "b"}}, {FieldName: "empty"}},
				DistributionBucketLowerBounds: []int64{0, 10, -5},
			}, {Name: "/plain", Sync: true}},
			Stages: []string{"start", "end"},
		},
		MetricMetadata:      map[string]string{"z": "1", "a": "é", "m": ""},
		MetricServerAddress: "unix:///run/metrics.sock",
		ControlSocketPath:   filepath.Join(root, "runsc-sb1.sock"),
		MountHints:          hints,
		FSRestore:           true,
		StartTime:           start,
		NoRootContainer:     false,
		Checkpointed:        true,
		Restored:            false,
		CPUTimeSaved:        1500 * time.Millisecond,
		WallTimeSaved:       -3,
	}
	full.Pid.Store(4242)
	full.NetgoferPid.Store(77)
	minimal := &sandbox.Sandbox{ID: "sb2", UID: -1, GID: -1, StartTime: time.Date(1999, 12, 31, 23, 59, 59, 0, time.FixedZone("x", 3600))}

	var confs specutils.GoferMountConfFlags
	if err := confs.Set("lisafs:self,lisafs:none:size=5M,erofs:none,lisafs:anon:nodirectfs"); err != nil {
		panic(err)
	}
	confs[1].NonDir = true

	c1 := &Container{
		ID:               "sb1",
		Spec:             spec,
		BundleDir:        "/bundle/sb1",
		CreatedAt:        start.Add(-time.Hour),
		Owner:            "owner",
		ConsoleSocket:    "/run/console.sock",
		Status:           Running,
		GoferPidIdentity: 31337,
		Sandbox:          full,
		CompatCgroup:     runschostCgroup(`{"cgroupv1":{"name":"/c1","parents":{"cpu":"/p"},"own":{"cpu":true}}}`),
		Saver:            StateFile{RootDir: root, ID: FullID{SandboxID: "sb1", ContainerID: "sb1"}},
		GoferMountConfs:  confs,
	}
	c1.GoferPid.Store(4243)
	c2 := &Container{
		ID:        "c-2.x+y",
		Spec:      &specs.Spec{Version: "1.0.2"},
		CreatedAt: time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC),
		Status:    Paused,
		Sandbox:   minimal,
		Saver:     StateFile{RootDir: root, ID: FullID{SandboxID: "sb2", ContainerID: "c-2.x+y"}},
	}
	return []*Container{c1, c2}
}

func runschostContainerState(out string) error {
	tmp, err := os.MkdirTemp("", "gvx-containerstate-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	tmp, _ = filepath.EvalSymlinks(tmp)
	rel := func(s string) string { return strings.ReplaceAll(s, tmp, "$T") }
	return ccCreateText(out, func(w *bufio.Writer) {
		line := func(v ccLine) { ccWriteLine(w, v) }
		for _, c := range runschostContainers(tmp) {
			b, err := json.Marshal(c)
			if err != nil {
				panic(err)
			}
			line(ccLine{Op: "Marshal", Args: []string{c.ID}, Out: rel(string(b))})
			if err := c.Saver.LockForNew(); err != nil {
				panic(err)
			}
			if err := c.Saver.SaveLocked(c); err != nil {
				panic(err)
			}
			c.Saver.UnlockOrDie()
			err = c.Saver.LockForNew()
			line(ccLine{Op: "LockForNew.exists", Args: []string{c.ID}, Err: rel(fmt.Sprint(err))})
			loaded, err := Load(tmp, c.Saver.ID, LoadOpts{Exact: true, SkipCheck: true})
			if err != nil {
				panic(err)
			}
			b, err = json.Marshal(loaded)
			if err != nil {
				panic(err)
			}
			st := loaded.State()
			sb, _ := json.Marshal(st)
			line(ccLine{Op: "Load", Args: []string{c.ID}, Out: rel(string(b)), Err: string(sb)})
		}

		// Lookups over a directory of state files.
		look, err := os.MkdirTemp(tmp, "look")
		if err != nil {
			panic(err)
		}
		base := runschostContainers(look)[1]
		ids := [][2]string{{"sb1", "sb1"}, {"sb1", "c1"}, {"sb1", "c12"}, {"sb2", "sb2"}, {"sb2", "abc"}, {"sb3", "ab"}}
		for _, id := range ids {
			base.ID = id[1]
			base.Sandbox.ID = id[0]
			base.Saver = StateFile{RootDir: look, ID: FullID{SandboxID: id[0], ContainerID: id[1]}}
			if err := base.Saver.LockForNew(); err != nil {
				panic(err)
			}
			if err := base.Saver.SaveLocked(base); err != nil {
				panic(err)
			}
			base.Saver.UnlockOrDie()
		}
		for _, junk := range []string{"x_sandbox:y.lock", "bad id_sandbox:sb9.state", "a,b_sandbox:c.state", "nounderscore.state", "q_sandbox:r.state.tmp"} {
			if err := os.WriteFile(filepath.Join(look, junk), []byte("{}"), 0o644); err != nil {
				panic(err)
			}
		}
		lrel := func(s string) string { return strings.ReplaceAll(s, look, "$L") }
		list, err := List(look)
		line(ccLine{Op: "List", Out: fmt.Sprintf("%v", list), Err: lrel(fmt.Sprint(err))})
		sbs, err := ListSandboxes(look)
		var names []string
		for _, s := range sbs {
			names = append(names, s.String())
		}
		sort.Strings(names)
		line(ccLine{Op: "ListSandboxes", Out: strings.Join(names, " "), Err: lrel(fmt.Sprint(err))})
		for _, sid := range []string{"sb1", "sb2", "sb", "none"} {
			cs, err := LoadSandbox(look, sid, LoadOpts{})
			var got []string
			for _, c := range cs {
				got = append(got, c.Saver.ID.String()+"="+c.ID)
			}
			line(ccLine{Op: "LoadSandbox", Args: []string{sid}, Out: strings.Join(got, " "), Err: lrel(fmt.Sprint(err))})
		}
		for _, partial := range []string{"c12", "c1", "ab", "abc", "sb", "zzz", "", "[", "c*"} {
			c, err := Load(look, FullID{ContainerID: partial}, LoadOpts{SkipCheck: true, ReadOnly: true})
			got := ""
			if c != nil {
				got = c.Saver.ID.String()
			}
			line(ccLine{Op: "Load.partial", Args: []string{partial}, Out: got, Err: lrel(fmt.Sprint(err))})
		}
		for _, id := range [][2]string{{"sb1", "c1"}, {"sb1", "sb1"}, {"sb1", "nope"}, {"sb1", "bad id"}, {"", "c1"}} {
			c, err := Load(look, FullID{SandboxID: id[0], ContainerID: id[1]}, LoadOpts{Exact: true, SkipCheck: true, RootContainer: true})
			got := ""
			if c != nil {
				got = c.ID
			}
			line(ccLine{Op: "Load.exact", Args: id[:], Out: got, Err: lrel(fmt.Sprint(err))})
		}
		c, err := Load(look, FullID{SandboxID: "sb2", ContainerID: "abc"}, LoadOpts{Exact: true, SkipCheck: true})
		if err != nil {
			panic(err)
		}
		err = c.Saver.Destroy()
		after, _ := List(look)
		line(ccLine{Op: "Destroy", Out: fmt.Sprintf("%v", after), Err: lrel(fmt.Sprint(err))})
	})
}

func runschostHints(out string) error {
	return ccCreateText(out, func(w *bufio.Writer) {
		line := func(v ccLine) { ccWriteLine(w, v) }
		cases := []map[string]string{
			nil,
			{"dev.gvisor.spec.mount.a.source": "/s", "dev.gvisor.spec.mount.a.type": "tmpfs", "dev.gvisor.spec.mount.a.share": "pod", "dev.gvisor.spec.mount.a.directfs": "off"},
			{"dev.gvisor.spec.mount.a.source": "/s", "dev.gvisor.spec.mount.a.type": "bind"},
			{"dev.gvisor.spec.mount.a.source": "/s", "dev.gvisor.spec.mount.a.type": "nfs", "dev.gvisor.spec.mount.a.share": "shared"},
			{"dev.gvisor.spec.mount.a.b.c": "x"},
			{"dev.gvisor.spec.mount..source": "/s"},
			{"dev.gvisor.spec.mount.a.bogus": "x", "dev.gvisor.spec.mount.a.source": "/s", "dev.gvisor.spec.mount.a.type": "bind", "dev.gvisor.spec.mount.a.share": "container", "dev.gvisor.spec.mount.a.options": "ro,bogus,rbind"},
			{"dev.gvisor.spec.mount.a.source": "", "dev.gvisor.spec.mount.a.share": "x", "dev.gvisor.spec.mount.a.directfs": "on"},
		}
		for _, ann := range cases {
			spec := &specs.Spec{Annotations: ann}
			h, err := sentryapi.NewPodMountHints(spec)
			b, _ := json.Marshal(h)
			var keys []string
			for k, v := range ann {
				keys = append(keys, k+"="+v)
			}
			sort.Strings(keys)
			desc := ""
			if h != nil {
				var names []string
				for n, m := range h.Mounts {
					names = append(names, fmt.Sprintf("%s:%v:%v:%v", n, m.ShouldShareMount(), m.IsSandboxLocal(), m.FileAccessType()))
				}
				sort.Strings(names)
				desc = strings.Join(names, " ")
			}
			line(ccLine{Op: "NewPodMountHints", Args: keys, Out: string(b) + " " + desc, Err: fmt.Sprint(err)})
		}
		rcases := []map[string]string{
			nil,
			{"dev.gvisor.spec.rootfs.source": "/img.erofs", "dev.gvisor.spec.rootfs.type": "erofs", "dev.gvisor.spec.rootfs.overlay": "memory", "dev.gvisor.spec.rootfs.options": "size=10M", "dev.gvisor.spec.rootfs.directfs": "off"},
			{"dev.gvisor.spec.rootfs.source": "rel"},
			{"dev.gvisor.spec.rootfs.type": "bind"},
			{"dev.gvisor.spec.rootfs.options": "nokey"},
			{"dev.gvisor.spec.rootfs.options": "a=b"},
			{"dev.gvisor.spec.rootfs.bogus": "1"},
			{"dev.gvisor.spec.rootfs.overlay": "bad"},
		}
		for _, ann := range rcases {
			h, err := sentryapi.NewRootfsHint(&specs.Spec{Annotations: ann})
			var keys []string
			for k, v := range ann {
				keys = append(keys, k+"="+v)
			}
			sort.Strings(keys)
			got := "<nil>"
			if h != nil {
				got = fmt.Sprintf("%+v", *h)
			}
			line(ccLine{Op: "NewRootfsHint", Args: keys, Out: got, Err: fmt.Sprint(err)})
		}
	})
}
