package main

// Container golden data: the real Go runsc runs workloads in real images
// (busybox, alpine, debian, python, node, golang, eclipse-temurin, redis,
// postgres, nginx) and the step records what each container prints and its
// exit status. tests/Gvx.Tests/ContainerE2ETests.cs runs the C# runsc on the
// same bundles and compares. docs/port/container-validation.md describes the
// harness, the images, and the workloads.
//
// The step needs the images that `go run . container-images DIR` prepares
// (tests/containers/images.txt pins them) and root on a Linux amd64 host. It
// runs only when GVX_CONTAINER_IMAGES names the prepared directory; otherwise
// it keeps the committed data, because a full run takes about an hour.
// GVX_CONTAINER_E2E_KIT may name a kit of scripts/sandbox-e2e.sh to reuse its
// Go runsc; otherwise the step builds one.
//
// cases.jsonl holds one case per line, in the format of the sandboxe2e step
// plus the image whose root file system the bundle gets. Every case runs
// twice; the step fails when the normalized outputs differ.
//
// `go run . containere2e-run KIT IMAGES RUNTIME [CASE...]` runs cases of the
// committed data with the go or cs runsc of KIT, compares them, and prints
// wall time and peak RSS; scripts/container-e2e.sh bench uses it.

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	specs "github.com/opencontainers/runtime-spec/specs-go"
)

func init() { registerGolden("containere2e", goldenContainerE2E) }

type ctCase struct {
	Name     string   `json:"name"`
	Image    string   `json:"image"`
	Platform string   `json:"platform"`
	Network  string   `json:"network"`
	Flags    []string `json:"flags,omitempty"`
	// Spec is the bundle's config.json. $NETNS is a network namespace with
	// loopback up (made with `sandboxprobe lo-up`).
	Spec string `json:"spec"`
	// Copy gives the bundle a full copy of the image's root file system
	// instead of hard links, for cases whose writes reach the host.
	Copy bool `json:"copy,omitempty"`
	// Probe hard-links the kit's sandboxprobe into the root file system at
	// /.e2e/sandboxprobe.
	Probe bool      `json:"probe,omitempty"`
	Rules []e2eRule `json:"rules,omitempty"`
	Steps []e2eStep `json:"steps,omitempty"`
	Exit  int       `json:"exit"`
	// Stdout and Stderr are the normalized outputs of the run (of the last
	// step, for a case with steps).
	Stdout string `json:"stdout"`
	Stderr string `json:"stderr"`
}

// ctImageConfig is the part of an image config the harness uses.
type ctImageConfig struct {
	Config struct {
		Env []string `json:"Env"`
	} `json:"config"`
}

// ctDockerCaps is Docker's default capability set.
var ctDockerCaps = []string{
	"CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_FSETID", "CAP_FOWNER", "CAP_MKNOD", "CAP_NET_RAW", "CAP_SETGID",
	"CAP_SETUID", "CAP_SETFCAP", "CAP_SETPCAP", "CAP_NET_BIND_SERVICE", "CAP_SYS_CHROOT", "CAP_KILL", "CAP_AUDIT_WRITE",
}

// ctSpecOpts are the parts of a case's spec that vary.
type ctSpecOpts struct {
	uid, gid uint32
	shell    string
	cgroup2  bool
}

// ctSpec returns a spec close to the one Docker generates for the image: the
// image's environment, Docker's default mounts and capabilities, and a
// network namespace with loopback up.
func ctSpec(images, image, script string, o ctSpecOpts) (string, error) {
	var cfg ctImageConfig
	b, err := os.ReadFile(filepath.Join(images, "rootfs", image+".json"))
	if err != nil {
		return "", err
	}
	if err := json.Unmarshal(b, &cfg); err != nil {
		return "", err
	}
	env := append([]string{}, cfg.Config.Env...)
	hasHome := false
	for _, e := range env {
		hasHome = hasHome || strings.HasPrefix(e, "HOME=")
	}
	if !hasHome {
		home := "/root"
		if o.uid != 0 {
			home = "/tmp"
		}
		env = append(env, "HOME="+home)
	}
	shell := o.shell
	if shell == "" {
		shell = "/bin/sh"
	}
	caps := append([]string{}, ctDockerCaps...)
	mounts := []specs.Mount{
		{Destination: "/proc", Type: "proc", Source: "proc", Options: []string{"nosuid", "noexec", "nodev"}},
		{Destination: "/dev", Type: "tmpfs", Source: "tmpfs", Options: []string{"nosuid", "strictatime", "mode=755", "size=65536k"}},
		{Destination: "/dev/pts", Type: "devpts", Source: "devpts", Options: []string{"nosuid", "noexec", "newinstance", "ptmxmode=0666", "mode=0620", "gid=5"}},
		{Destination: "/dev/shm", Type: "tmpfs", Source: "shm", Options: []string{"nosuid", "noexec", "nodev", "mode=1777", "size=67108864"}},
		{Destination: "/dev/mqueue", Type: "mqueue", Source: "mqueue", Options: []string{"nosuid", "noexec", "nodev"}},
		{Destination: "/sys", Type: "sysfs", Source: "sysfs", Options: []string{"nosuid", "noexec", "nodev", "ro"}},
	}
	if o.cgroup2 {
		mounts = append(mounts, specs.Mount{Destination: "/sys/fs/cgroup", Type: "cgroup2", Source: "cgroup"})
	}
	s := specs.Spec{
		Version: "1.0.2",
		Process: &specs.Process{
			User: specs.User{UID: o.uid, GID: o.gid},
			Args: []string{shell, "-c", script},
			Env:  env,
			Cwd:  "/",
			Capabilities: &specs.LinuxCapabilities{
				Bounding: caps, Effective: caps, Permitted: caps,
			},
			Rlimits:         []specs.POSIXRlimit{{Type: "RLIMIT_NOFILE", Hard: 65536, Soft: 65536}},
			NoNewPrivileges: true,
		},
		Root:     &specs.Root{Path: "rootfs"},
		Hostname: "ct",
		Mounts:   mounts,
		Linux: &specs.Linux{
			Namespaces: []specs.LinuxNamespace{
				{Type: "pid"}, {Type: "network", Path: "$NETNS"}, {Type: "ipc"}, {Type: "uts"}, {Type: "mount"},
			},
		},
	}
	out, err := json.Marshal(s)
	if err != nil {
		return "", err
	}
	return string(out) + "\n", nil
}

// ctCases returns the cases. images is the prepared image directory, whose
// image configs give each spec its environment.
func ctCases(images string) ([]ctCase, error) {
	var cs []ctCase
	var err error
	add := func(name, image, script string, o ctSpecOpts, rules ...e2eRule) *ctCase {
		spec, e := ctSpec(images, image, script, o)
		if e != nil && err == nil {
			err = e
		}
		cs = append(cs, ctCase{Name: name, Image: image, Platform: "systrap", Network: "sandbox", Spec: spec, Rules: append(rules, e2eHexRule)})
		return &cs[len(cs)-1]
	}
	// matrix adds the platform and file access variants of a case: ptrace
	// and lisafs (--directfs=false), and both.
	matrix := func(c *ctCase) {
		base := *c
		for _, v := range []struct {
			suffix, platform string
			flags            []string
		}{
			{"-lisafs", "systrap", []string{"--directfs=false"}},
			{"-ptrace", "ptrace", nil},
			{"-ptrace-lisafs", "ptrace", []string{"--directfs=false"}},
		} {
			n := base
			n.Name += v.suffix
			n.Platform = v.platform
			n.Flags = append(append([]string{}, base.Flags...), v.flags...)
			n.Rules = append([]e2eRule{}, base.Rules...)
			cs = append(cs, n)
		}
	}
	root := ctSpecOpts{}
	matrix(add("busybox", "busybox", ctBusyboxScript, root))
	add("alpine", "alpine", ctAlpineScript, root)
	matrix(add("debian", "debian", ctDebianScript, ctSpecOpts{shell: "/bin/bash"}))
	matrix(add("python", "python", ctPythonScript, root))
	add("node", "node", ctNodeScript, root)
	add("golang", "golang", ctGoScript, root)
	add("gcc", "golang", ctGccScript, root)
	add("java", "temurin", ctJavaScript, root)
	add("redis", "redis", ctRedisScript, root)
	pg := ctSpecOpts{uid: 70, gid: 70}
	matrix(add("postgres", "postgres", "cat > /tmp/w.sql <<'EOF'\n"+ctPostgresSQL+"EOF\n"+ctPostgresScript, pg))
	add("nginx", "nginx", ctNginxScript, root)
	cg := ctSpecOpts{cgroup2: true}
	c := add("stress", "busybox", ctStressScript, cg)
	c.Flags = []string{"--in-sandbox-cgroup=v2"}
	c = add("limits", "python", ctLimitsScript, cg)
	c.Flags = []string{"--in-sandbox-cgroup=v2"}
	c = add("stress-overlay-none", "busybox", ctStressScript, cg)
	c.Flags = []string{"--in-sandbox-cgroup=v2", "--overlay2=none"}
	c.Copy = true
	c = add("stress-overlay-none-lisafs", "busybox", ctStressScript, cg)
	c.Flags = []string{"--in-sandbox-cgroup=v2", "--overlay2=none", "--directfs=false"}
	c.Copy = true
	// Checkpoint and restore of real servers, as the sandboxe2e
	// checkpoint cases do it: the workload builds state, prints "before",
	// and waits until it detects the restore.
	ckpSteps := []e2eStep{
		{Args: []string{"create", "--bundle=$BUNDLE", "$NAME"}},
		{Args: []string{"start", "$NAME"}},
		{Args: []string{"__wait", "0", "before", "300"}},
		{Args: []string{"__sleep", "1"}},
		{Args: []string{"checkpoint", "--image-path=$BUNDLE-img", "$NAME"}},
		{Args: []string{"delete", "$NAME"}},
		{Args: []string{"__sleep", "2"}},
		{Args: []string{"restore", "--bundle=$BUNDLE", "--image-path=$BUNDLE-img", "r-$NAME"}},
	}
	for _, v := range []struct {
		name, image, script string
		o                   ctSpecOpts
	}{
		{"python-ckp", "python", ctPythonCkpScript, root},
		{"redis-ckp", "redis", ctRedisCkpScript, root},
		{"postgres-ckp", "postgres", ctPostgresCkpScript, pg},
	} {
		c := add(v.name, v.image, v.script, v.o)
		c.Probe = true
		c.Steps = append([]e2eStep{}, ckpSteps...)
	}
	// A child cgroup with limits across a checkpoint, in the in-sandbox
	// cgroup v2 mount.
	c = add("cgroup-ckp", "busybox", ctCgroupCkpScript, cg)
	c.Flags = []string{"--in-sandbox-cgroup=v2"}
	c.Probe = true
	c.Steps = append([]e2eStep{}, ckpSteps...)
	return cs, err
}

func goldenContainerE2E(dir string) error {
	keep := func(reason string) error {
		fmt.Fprintf(os.Stderr, "containere2e: skipped, keeping the committed data: %s\n", reason)
		return copyDir(filepath.Join("..", "tests", "golden", "containere2e"), dir)
	}
	images := os.Getenv("GVX_CONTAINER_IMAGES")
	if images == "" {
		return keep("GVX_CONTAINER_IMAGES does not name a prepared image directory (scripts/container-e2e.sh images)")
	}
	if reason := e2eHostBlocker(); reason != "" {
		return keep(reason)
	}
	tmp, err := os.MkdirTemp("", "containere2e_")
	if err != nil {
		return err
	}
	defer e2eRemoveAll(tmp)
	if err := os.Chmod(tmp, 0o755); err != nil {
		return err
	}
	kit := os.Getenv("GVX_CONTAINER_E2E_KIT")
	if kit == "" {
		kit = filepath.Join(tmp, "kit")
		if err := buildSandboxE2EKit(kit); err != nil {
			return err
		}
	}
	cases, err := ctCases(images)
	if err != nil {
		return err
	}
	if only := os.Getenv("GVX_CONTAINER_E2E_ONLY"); only != "" {
		// Rerun some cases and keep the committed results of the others.
		old, err := ctReadCases(filepath.Join("..", "tests", "golden", "containere2e", "cases.jsonl"))
		if err != nil {
			return err
		}
		for i := range cases {
			if strings.Contains(","+only+",", ","+cases[i].Name+",") {
				continue
			}
			for _, o := range old {
				if o.Name == cases[i].Name {
					cases[i] = o
				}
			}
			cases[i].Name = "keep:" + cases[i].Name
		}
	}
	runsc := filepath.Join(kit, "go", "runsc")
	out, err := os.Create(filepath.Join(dir, "cases.jsonl"))
	if err != nil {
		return err
	}
	w := bufio.NewWriter(out)
	for _, c := range cases {
		if name, ok := strings.CutPrefix(c.Name, "keep:"); ok {
			c.Name = name
		} else {
			first := c
			start := time.Now()
			if _, err := ctRun(&first, runsc, kit, images, tmp); err != nil {
				out.Close()
				return fmt.Errorf("%s: %w", c.Name, err)
			}
			second := c
			if _, err := ctRun(&second, runsc, kit, images, tmp); err != nil {
				out.Close()
				return fmt.Errorf("%s: %w", c.Name, err)
			}
			fmt.Fprintf(os.Stderr, "containere2e: %s exit %d (%v per run)\n", c.Name, first.Exit, time.Since(start)/2)
			if a, b := ctResults(first), ctResults(second); a != b {
				out.Close()
				return fmt.Errorf("%s: two runs differ:\n%s\n%s", c.Name, a, b)
			}
			c = first
		}
		b, err := json.Marshal(c)
		if err != nil {
			out.Close()
			return err
		}
		w.Write(b)
		w.WriteByte('\n')
	}
	if err := w.Flush(); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

func ctResults(c ctCase) string {
	b, _ := json.Marshal(struct {
		Steps          []e2eStep
		Exit           int
		Stdout, Stderr string
	}{c.Steps, c.Exit, c.Stdout, c.Stderr})
	return string(b)
}

func ctReadCases(p string) ([]ctCase, error) {
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	var cs []ctCase
	for _, line := range strings.Split(string(b), "\n") {
		if line == "" {
			continue
		}
		var c ctCase
		if err := json.Unmarshal([]byte(line), &c); err != nil {
			return nil, err
		}
		cs = append(cs, c)
	}
	return cs, nil
}

// ctUsage is what a run cost: the wall time from the start of runsc to its
// exit, and the peak resident set of the largest process in its tree.
type ctUsage struct {
	Wall   time.Duration
	MaxRSS int64 // KiB
	// Peak is the peak memory use of the container's memory cgroup (v1
	// memory.max_usage_in_bytes, page cache included) in KiB, with
	// CT_MEMCG; 0 when the host has no such cgroup.
	Peak int64
}

// ctWatchMemcg polls the memory cgroup that runsc makes for the
// container (cgroup v1, named after the container ID) until stop closes, and
// returns the largest memory.max_usage_in_bytes it read, in KiB. runsc
// removes the cgroup when the container exits, so the last reading before
// that is the peak.
func ctWatchMemcg(id string, stop <-chan struct{}) <-chan int64 {
	out := make(chan int64, 1)
	go func() {
		var peak int64
		// runsc makes the cgroup at the root of the hierarchy, runc under
		// the caller's cgroup.
		paths := []string{filepath.Join("/sys/fs/cgroup/memory", id, "memory.max_usage_in_bytes")}
		if b, err := os.ReadFile("/proc/self/cgroup"); err == nil {
			for _, line := range strings.Split(string(b), "\n") {
				if f := strings.SplitN(line, ":", 3); len(f) == 3 && f[1] == "memory" && f[2] != "/" {
					paths = append(paths, filepath.Join("/sys/fs/cgroup/memory", f[2], id, "memory.max_usage_in_bytes"))
				}
			}
		}
		t := time.NewTicker(50 * time.Millisecond)
		defer t.Stop()
		for {
			for _, p := range paths {
				if b, err := os.ReadFile(p); err == nil {
					if n, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64); err == nil && n>>10 > peak {
						peak = n >> 10
					}
				}
			}
			select {
			case <-stop:
				out <- peak
				return
			case <-t.C:
			}
		}
	}()
	return out
}

var ctCaseSeq int

// ctRun runs one case with a fresh bundle and root directory and records its
// normalized outputs in c.
func ctRun(c *ctCase, runsc, kit, images, tmp string) (ctUsage, error) {
	ctCaseSeq++
	caseDir := filepath.Join(tmp, fmt.Sprintf("ct%d", ctCaseSeq))
	defer e2eRemoveAll(caseDir)
	bundle := filepath.Join(caseDir, "bundle")
	root := filepath.Join(caseDir, "root")
	if err := os.MkdirAll(root, 0o700); err != nil {
		return ctUsage{}, err
	}
	if err := os.MkdirAll(bundle, 0o755); err != nil {
		return ctUsage{}, err
	}
	if runsc == ctRunc {
		// runc writes straight to its root: give it an overlayfs over the
		// prepared tree, as Docker does, in this process's mount namespace.
		if err := ctOverlayRootfs(c, kit, images, caseDir, filepath.Join(bundle, "rootfs")); err != nil {
			return ctUsage{}, err
		}
	} else if err := ctMakeRootfs(c, kit, images, filepath.Join(bundle, "rootfs")); err != nil {
		return ctUsage{}, err
	}
	netns := filepath.Join(caseDir, "netns")
	if err := os.WriteFile(netns, nil, 0o644); err != nil {
		return ctUsage{}, err
	}
	cmd := exec.Command("unshare", "--net="+netns, filepath.Join(kit, "rootfs", "sandboxprobe"), "lo-up")
	cmd.WaitDelay = time.Minute
	if out, err := cmd.CombinedOutput(); err != nil {
		return ctUsage{}, fmt.Errorf("making a network namespace: %v: %s", err, out)
	}
	spec := strings.ReplaceAll(strings.ReplaceAll(c.Spec, "$NETNS", netns), "$BUNDLE", bundle)
	if runsc == ctRunc {
		// The host's hard RLIMIT_NOFILE may be below the spec's, which runc
		// cannot raise; keep runc's own limits.
		var s specs.Spec
		if err := json.Unmarshal([]byte(spec), &s); err != nil {
			return ctUsage{}, err
		}
		s.Process.Rlimits = nil
		b, _ := json.Marshal(s)
		spec = string(b)
	}
	if err := os.WriteFile(filepath.Join(bundle, "config.json"), []byte(spec), 0o644); err != nil {
		return ctUsage{}, err
	}
	norm := func(s string) (string, error) {
		s = strings.ReplaceAll(s, bundle, "$BUNDLE")
		s = strings.ReplaceAll(s, root, "$ROOT")
		s = strings.ReplaceAll(s, kit, "$KIT")
		s = strings.ReplaceAll(s, caseDir, "$CASE")
		return e2eApplyRules(s, c.Rules)
	}
	if len(c.Steps) > 0 {
		e := e2eCase{Name: c.Name, Platform: c.Platform, Network: c.Network, Flags: c.Flags, Steps: c.Steps}
		start := time.Now()
		if err := e2eRunSteps(&e, runsc, bundle, "", root, caseDir, norm); err != nil {
			return ctUsage{}, err
		}
		c.Steps, c.Exit, c.Stdout, c.Stderr = e.Steps, e.Exit, e.Stdout, e.Stderr
		return ctUsage{Wall: time.Since(start)}, nil
	}
	args := append([]string{"--root=" + root, "--platform=" + c.Platform, "--network=" + c.Network}, c.Flags...)
	native := runsc == ctRunc
	if native {
		args = []string{"--root=" + root}
	}
	if d := os.Getenv("GVX_CONTAINER_E2E_DEBUG"); d != "" && !native {
		args = append(args, "--debug", "--debug-log="+filepath.Join(d, c.Name)+"/")
	}
	if f := os.Getenv("CT_FLAGS"); f != "" && !native {
		args = append(args, strings.Fields(f)...)
	}
	args = append(args, "run", "--bundle="+bundle, "ct-"+c.Name)
	// runsc gofer pivots the root of its mount namespace: never run runsc
	// in this process's mount namespace.
	cmd = exec.Command("unshare", append([]string{"-m", "--propagation", "private", "--", runsc}, args...)...)
	cmd.Dir = bundle
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "TZ=UTC"}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	cmd.WaitDelay = time.Minute
	start := time.Now()
	if err := cmd.Start(); err != nil {
		return ctUsage{}, err
	}
	stopWatch := make(chan struct{})
	var peak <-chan int64
	if os.Getenv("CT_MEMCG") != "" {
		peak = ctWatchMemcg("ct-"+c.Name, stopWatch)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	var err error
	select {
	case err = <-done:
	case <-time.After(15 * time.Minute):
		cmd.Process.Kill()
		<-done
		return ctUsage{}, errors.New("runsc timed out")
	}
	u := ctUsage{Wall: time.Since(start)}
	if ru, ok := cmd.ProcessState.SysUsage().(*syscall.Rusage); ok {
		u.MaxRSS = ru.Maxrss
	}
	close(stopWatch)
	if peak != nil {
		u.Peak = <-peak
	}
	c.Exit = 0
	if ee, ok := err.(*exec.ExitError); ok {
		c.Exit = ee.ExitCode()
	} else if err != nil {
		return u, err
	}
	if c.Stdout, err = norm(stdout.String()); err != nil {
		return u, err
	}
	c.Stderr, err = norm(stderr.String())
	return u, err
}

// ctMakeRootfs gives a bundle the image's root file system: hard links to
// the prepared tree (the sandbox writes to an overlay), or a full copy.
func ctMakeRootfs(c *ctCase, kit, images, dst string) error {
	src := filepath.Join(images, "rootfs", c.Image)
	if _, err := os.Stat(src + ".done"); err != nil {
		return fmt.Errorf("image %s is not prepared in %s (scripts/container-e2e.sh images)", c.Image, images)
	}
	args := []string{"-a", "--link", src, dst}
	if c.Copy {
		args = []string{"-a", src, dst}
	}
	if out, err := exec.Command("cp", args...).CombinedOutput(); err != nil {
		return fmt.Errorf("cp %v: %v: %s", args, err, out)
	}
	if c.Probe {
		if err := os.MkdirAll(filepath.Join(dst, ".e2e"), 0o755); err != nil {
			return err
		}
		if err := os.Link(filepath.Join(kit, "rootfs", "sandboxprobe"), filepath.Join(dst, ".e2e", "sandboxprobe")); err != nil {
			return err
		}
	}
	return nil
}

// ctRunc is the host's runc, the native baseline of the benchmark.
const ctRunc = "/usr/bin/runc"

// ctOverlayRootfs mounts an overlayfs whose lower layer is the prepared
// tree at dst. It refuses to mount unless it runs in a private mount
// namespace of its own or of scripts/container-e2e.sh.
func ctOverlayRootfs(c *ctCase, kit, images, caseDir, dst string) error {
	self, err := os.Readlink("/proc/self/ns/mnt")
	if err != nil {
		return err
	}
	// Accept the namespace scripts/container-e2e.sh made, or one that
	// unshare made for this process alone.
	parent, err := os.Readlink(fmt.Sprintf("/proc/%d/ns/mnt", os.Getppid()))
	if os.Getenv("GVX_CONTAINER_E2E_MNTNS") != self && (err != nil || parent == self) {
		return fmt.Errorf("native runs mount an overlayfs; run in a private mount namespace (unshare -m --propagation private)")
	}
	src := filepath.Join(images, "rootfs", c.Image)
	if _, err := os.Stat(src + ".done"); err != nil {
		return fmt.Errorf("image %s is not prepared in %s", c.Image, images)
	}
	upper, work := filepath.Join(caseDir, "upper"), filepath.Join(caseDir, "work")
	for _, d := range []string{upper, work, dst} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return err
		}
	}
	if c.Probe {
		if err := os.MkdirAll(filepath.Join(upper, ".e2e"), 0o755); err != nil {
			return err
		}
		if err := os.Link(filepath.Join(kit, "rootfs", "sandboxprobe"), filepath.Join(upper, ".e2e", "sandboxprobe")); err != nil {
			return err
		}
	}
	return syscall.Mount("overlay", dst, "overlay", 0, "lowerdir="+src+",upperdir="+upper+",workdir="+work)
}

// genContainerE2ERun is `go run . containere2e-run KIT IMAGES RUNTIME
// [CASE...]`: it runs the committed cases (all, or the named ones) with
// KIT/RUNTIME/runsc, prints whether each matches the golden data, its wall
// time and peak RSS, and the differences. BENCH_RUNS repeats each case.
func genContainerE2ERun(kit, images, runtime string, names []string) error {
	kit, err := filepath.Abs(kit)
	if err != nil {
		return err
	}
	images, err = filepath.Abs(images)
	if err != nil {
		return err
	}
	// CT_SHOW=1 runs the cases as the step defines them now and prints
	// their outputs, for writing new cases.
	show := os.Getenv("CT_SHOW") != ""
	var cases []ctCase
	if show {
		cases, err = ctCases(images)
		// CT_SCRIPT replaces the workload, to narrow down a difference.
		if script := os.Getenv("CT_SCRIPT"); script != "" && err == nil {
			for i := range cases {
				var s specs.Spec
				if err := json.Unmarshal([]byte(cases[i].Spec), &s); err != nil {
					return err
				}
				s.Process.Args[len(s.Process.Args)-1] = script
				b, _ := json.Marshal(s)
				cases[i].Spec = string(b) + "\n"
			}
		}
	} else {
		cases, err = ctReadCases(filepath.Join("..", "tests", "golden", "containere2e", "cases.jsonl"))
	}
	if err != nil {
		return err
	}
	runs := 1
	if n, err := strconv.Atoi(os.Getenv("BENCH_RUNS")); err == nil && n > 0 {
		runs = n
	}
	tmp, err := os.MkdirTemp("", "containere2e_run_")
	if err != nil {
		return err
	}
	defer e2eRemoveAll(tmp)
	if err := os.Chmod(tmp, 0o755); err != nil {
		return err
	}
	// RUNTIME may list several runtimes (native,go,cs); their runs of a
	// case interleave, so a change in host load hits them alike.
	runtimes := strings.Split(runtime, ",")
	os.Setenv("CT_MEMCG", "1")
	failed := 0
	for _, want := range cases {
		if len(names) > 0 && !ctMatch(names, want.Name) {
			continue
		}
		// A benchmark (several runtimes) leaves out the checkpoint cases
		// unless BENCH_STEPS is set: they time the pauses between steps.
		if len(runtimes) > 1 && len(want.Steps) > 0 && os.Getenv("BENCH_STEPS") == "" {
			continue
		}
		type stats struct {
			walls     []time.Duration
			rss, peak []int64
			verdict   string
		}
		st := map[string]*stats{}
		for _, rt := range runtimes {
			st[rt] = &stats{verdict: "pass"}
		}
		for i := 0; i < runs; i++ {
			for _, rt := range runtimes {
				if rt == "native" && len(want.Steps) > 0 {
					st[rt].verdict = "skip"
					continue
				}
				runsc := filepath.Join(kit, rt, "runsc")
				if rt == "native" {
					runsc = ctRunc
				}
				got := want
				got.Steps = nil
				for _, step := range want.Steps {
					got.Steps = append(got.Steps, e2eStep{Args: step.Args})
				}
				u, err := ctRun(&got, runsc, kit, images, tmp)
				if err != nil {
					return fmt.Errorf("%s (%s): %w", want.Name, rt, err)
				}
				// CT_REFERENCE=RUNTIME makes that runtime's run the
				// reference of the later runtimes of the case: the arm64 VM
				// compares the C# runsc with the Go runsc there, because
				// the golden data is linux/amd64.
				if os.Getenv("CT_REFERENCE") == rt {
					want = got
				}
				if show {
					fmt.Printf("=== %s %s exit %d\n--- stdout\n%s--- stderr\n%s", got.Name, rt, got.Exit, got.Stdout, got.Stderr)
					for j, step := range got.Steps {
						fmt.Printf("--- step %d %v exit %d\n%s%s", j, step.Args, step.Exit, step.Stdout, step.Stderr)
					}
					want = got
				}
				s := st[rt]
				s.walls = append(s.walls, u.Wall)
				s.rss = append(s.rss, u.MaxRSS)
				s.peak = append(s.peak, u.Peak)
				if a, b := ctResults(want), ctResults(got); a != b {
					s.verdict = "FAIL"
					fmt.Printf("--- %s (%s) differs (exit want %d got %d)\n", want.Name, rt, want.Exit, got.Exit)
					ctDiff("stdout", want.Stdout, got.Stdout)
					ctDiff("stderr", want.Stderr, got.Stderr)
					for j := range want.Steps {
						if j < len(got.Steps) && ctResults(ctCase{Steps: want.Steps[j : j+1]}) != ctResults(ctCase{Steps: got.Steps[j : j+1]}) {
							fmt.Printf("step %d %v: exit want %d got %d\n", j, want.Steps[j].Args, want.Steps[j].Exit, got.Steps[j].Exit)
							ctDiff("step stdout", want.Steps[j].Stdout, got.Steps[j].Stdout)
							ctDiff("step stderr", want.Steps[j].Stderr, got.Steps[j].Stderr)
						}
					}
				}
			}
		}
		for _, rt := range runtimes {
			s := st[rt]
			if len(s.walls) == 0 {
				fmt.Printf("RESULT\t%s\t%s\t%s\t0\t0\t0\t0\n", want.Name, rt, s.verdict)
				continue
			}
			// A native run is compared too, but its differences (runc is
			// not gVisor: /proc, cgroups, and kernel versions differ) do
			// not fail the run.
			if s.verdict == "FAIL" && rt != "native" {
				failed++
			}
			sort.Slice(s.walls, func(i, j int) bool { return s.walls[i] < s.walls[j] })
			sort.Slice(s.rss, func(i, j int) bool { return s.rss[i] < s.rss[j] })
			sort.Slice(s.peak, func(i, j int) bool { return s.peak[i] < s.peak[j] })
			fmt.Printf("RESULT\t%s\t%s\t%s\t%d\t%d\t%d\t%d\n", want.Name, rt, s.verdict, s.walls[len(s.walls)/2].Milliseconds(), s.rss[len(s.rss)/2], s.peak[len(s.peak)/2], len(s.walls))
		}
	}
	if failed > 0 {
		return fmt.Errorf("%d cases differ", failed)
	}
	return nil
}

func ctMatch(names []string, name string) bool {
	for _, n := range names {
		if ok, _ := filepath.Match(n, name); ok {
			return true
		}
	}
	return false
}

// ctDiff prints the lines of want and got that differ.
func ctDiff(what, want, got string) {
	if want == got {
		return
	}
	wl, gl := strings.Split(want, "\n"), strings.Split(got, "\n")
	fmt.Printf("%s:\n", what)
	for i := 0; i < len(wl) || i < len(gl); i++ {
		var w, g string
		if i < len(wl) {
			w = wl[i]
		}
		if i < len(gl) {
			g = gl[i]
		}
		if w != g {
			fmt.Printf("  line %d\n    want %q\n    got  %q\n", i+1, w, g)
		}
	}
}
