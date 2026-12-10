package main

// Whole-system golden data: the real Go runsc runs container workloads (the
// static guest probes of .references/internal/acceptprog and
// oracle/sandboxprobe) and the step records what each container prints and
// its exit status. tests/Gvx.Tests/SandboxE2ETests.cs runs the C# runsc on
// the same bundles and compares.
//
// Running a sandbox needs root on a Linux amd64 host with a C compiler (for
// the C sidecars and cstatic). On any other host the step keeps the
// committed data and says why. docs/port/sandbox-e2e.md lists the host setup.
//
// `go run . sandboxe2e-kit DIR` builds the same kit the step uses: the
// probes and data files (DIR/rootfs), the Go runsc with its sidecars
// (DIR/go), and the C sidecars alone (DIR/sidecars), which the C# runsc
// needs too. scripts/sandbox-e2e.sh adds the C# runsc and runs the tests.
//
// cases.jsonl holds one case per line: its runsc flags, the exact
// config.json of its bundle (the rootfs is the bundle's "rootfs"
// directory), the normalization rules, and the outputs. Each case runs
// twice; the step fails when the normalized outputs differ.

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func init() { registerGolden("sandboxe2e", goldenSandboxE2E) }

// e2eRule rewrites the output of a case. The C# test applies the same rules
// in the same order.
type e2eRule struct {
	// Regexp and Repl replace every match (Go regexp syntax that .NET reads
	// the same way; Repl has no group references).
	Regexp string `json:"regexp,omitempty"`
	Repl   string `json:"repl,omitempty"`
	// DropPrefix removes every line that starts with it.
	DropPrefix string `json:"dropPrefix,omitempty"`
	// Compat replaces each COMPATPROBE_JSON= line with a summary.
	Compat bool `json:"compat,omitempty"`
}

type e2eCase struct {
	Name     string   `json:"name"`
	Platform string   `json:"platform"`
	Network  string   `json:"network"`
	Flags    []string `json:"flags,omitempty"`
	Spec     string   `json:"spec"`
	// Netns asks for a network namespace with loopback up: the harness
	// makes one with unshare(1) and `sandboxprobe lo-up`, and puts its path
	// for $NETNS in Spec.
	Netns bool `json:"netns,omitempty"`
	// HostNetns runs runsc itself in such a namespace (nsenter --net), for
	// --network=host, which shares runsc's network namespace.
	HostNetns bool `json:"hostNetns,omitempty"`
	// HostRoot cases run on the host's root file system, read-only
	// (e2eHostSpec): the bundle holds only config.json. Requires names the
	// host programs they need; the C# test skips the case without them.
	HostRoot bool `json:"hostRoot,omitempty"`
	// ProxyNetns asks for the network namespace of the netgofer cases: the
	// harness runs `sandboxprobe proxy-netns` in it for the whole case and
	// puts its path for $NETNS in Spec.
	ProxyNetns bool      `json:"proxyNetns,omitempty"`
	Requires   []string  `json:"requires,omitempty"`
	Rules      []e2eRule `json:"rules,omitempty"`
	// Spec2 is the bundle of a second container, at $BUNDLE2, with its own
	// copy of the rootfs.
	Spec2 string `json:"spec2,omitempty"`
	// Steps replace `runsc run` with a sequence of runsc commands; each
	// records its own results, and the case's are those of the last step.
	Steps  []e2eStep `json:"steps,omitempty"`
	Exit   int       `json:"exit"`
	Stdout string    `json:"stdout"`
	Stderr string    `json:"stderr"`
}

// e2eStep is one runsc command of a multi-step case: its arguments after the
// global flags ($NAME is the case's container ID prefix), and its results.
// A container keeps the stdout and stderr of the runsc command that started
// it and may write to them after that command exits; the harness captures
// them in files and reads them after the last step.
type e2eStep struct {
	Args   []string `json:"args"`
	Exit   int      `json:"exit"`
	Stdout string   `json:"stdout"`
	Stderr string   `json:"stderr"`
	// Runtime "go" makes the C# test run this step with the kit's Go runsc,
	// so a C# step continues from Go's results (a cross restore). The
	// oracle runs every step with the Go runsc.
	Runtime string `json:"runtime,omitempty"`
}

// e2eHexRule hides addresses: hex numbers of eight digits or more.
var e2eHexRule = e2eRule{Regexp: `0x[0-9a-f]{8,}`, Repl: "0xADDR"}

// e2eGoProbes are the acceptprog probes the kit builds, by package name.
var e2eGoProbes = []string{
	"gostatic", "brkgrow", "cowprobe", "eintrprobe", "forkprobe", "membarrierprobe", "microbench",
	"regprobe", "sigframeprobe", "spareprobe", "ptracegs", "codewrite", "compatprobe",
}

func e2eSpec(args ...string) string {
	return e2eSpecNS(`{"type":"network"}`, args...)
}

func e2eSpecNS(netns string, args ...string) string {
	a, _ := json.Marshal(args)
	return `{"ociVersion":"1.0.0","process":{"terminal":false,"user":{"uid":0,"gid":0},"args":` + string(a) + `,` +
		`"env":["PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"],"cwd":"/",` +
		`"capabilities":{"bounding":["CAP_AUDIT_WRITE","CAP_KILL","CAP_NET_BIND_SERVICE"],"effective":["CAP_AUDIT_WRITE","CAP_KILL","CAP_NET_BIND_SERVICE"],"permitted":["CAP_AUDIT_WRITE","CAP_KILL","CAP_NET_BIND_SERVICE"]},` +
		`"rlimits":[{"type":"RLIMIT_NOFILE","hard":1024,"soft":1024}],"noNewPrivileges":true},` +
		`"root":{"path":"rootfs","readonly":false},"hostname":"runsc",` +
		`"mounts":[{"destination":"/proc","type":"proc","source":"proc"},` +
		`{"destination":"/dev","type":"tmpfs","source":"tmpfs","options":["nosuid","strictatime","mode=755","size=65536k"]},` +
		`{"destination":"/sys","type":"sysfs","source":"sysfs","options":["nosuid","noexec","nodev","ro"]},` +
		`{"destination":"/tmp","type":"tmpfs","source":"tmpfs"}],` +
		`"linux":{"namespaces":[{"type":"pid"},` + netns + `,{"type":"ipc"},{"type":"uts"},{"type":"mount"}]}}` + "\n"
}

func e2eCases() []e2eCase {
	var cs []e2eCase
	add := func(name, platform, network string, flags []string, args ...string) *e2eCase {
		cs = append(cs, e2eCase{Name: name, Platform: platform, Network: network, Flags: flags, Spec: e2eSpec(args...), Rules: []e2eRule{e2eHexRule}})
		return &cs[len(cs)-1]
	}
	// The default configuration: systrap, no network.
	// The vector register size that regprobe reports follows the host CPU.
	vecRule := e2eRule{Regexp: `INFO vector registers: [0-9]+ bytes`, Repl: "INFO vector registers: N bytes"}
	for _, p := range []string{"gostatic", "cstatic", "brkgrow", "forkprobe", "regprobe", "sigframeprobe", "spareprobe", "ptracegs"} {
		c := add(p, "systrap", "none", nil, "/"+p)
		if p == "regprobe" {
			c.Rules = append(c.Rules, vecRule)
		}
	}
	add("cowprobe", "systrap", "none", nil, "/cowprobe", "dir=/tmp", "dir=/")
	add("eintrprobe", "systrap", "none", nil, "/eintrprobe", "checks")
	add("membarrierprobe", "systrap", "none", nil, "/membarrierprobe", "checks")
	add("codewrite", "systrap", "none", nil, "/codewrite", "dir=/tmp").Rules = []e2eRule{{DropPrefix: "INFO code-"}, e2eHexRule}
	add("compatprobe", "systrap", "none", nil, "/compatprobe").Rules = []e2eRule{{Compat: true}, e2eHexRule}
	add("sandboxprobe", "systrap", "none", nil, "/sandboxprobe", "all")
	add("exit-status", "systrap", "none", nil, "/sandboxprobe", "exit", "3", "to", "stderr")
	add("missing-binary", "systrap", "none", nil, "/nosuch")
	// The ptrace platform.
	for _, p := range []string{"gostatic", "forkprobe", "regprobe", "sigframeprobe"} {
		c := add("ptrace-"+p, "ptrace", "none", nil, "/"+p)
		if p == "regprobe" {
			c.Rules = append(c.Rules, vecRule)
		}
	}
	add("ptrace-sandboxprobe", "ptrace", "none", nil, "/sandboxprobe", "all")
	// The default netstack. A fresh network namespace has no interface
	// that is up, so the sandbox gets none; with loopback up, it gets lo.
	add("netstack-empty-netns", "systrap", "sandbox", nil, "/sandboxprobe", "netif", "tcp", "udp")
	withLo := func(c *e2eCase) {
		c.Netns = true
		c.Spec = strings.Replace(c.Spec, `{"type":"network"}`, `{"type":"network","path":"$NETNS"}`, 1)
	}
	withLo(add("netstack-gostatic", "systrap", "sandbox", nil, "/gostatic"))
	withLo(add("netstack-sandboxprobe", "systrap", "sandbox", nil, "/sandboxprobe", "all"))
	c := add("netstack-compatprobe", "systrap", "sandbox", nil, "/compatprobe")
	c.Rules = []e2eRule{{Compat: true}, e2eHexRule}
	withLo(c)
	withLo(add("netstack-ptrace-sandboxprobe", "ptrace", "sandbox", nil, "/sandboxprobe", "tcp", "udp", "netif"))
	// File system variants: no overlay (writes reach the gofer), lisafs
	// instead of directfs, and the configuration that avoids the sandbox
	// chroot and the capability re-exec.
	add("overlay-none", "systrap", "none", []string{"--overlay2=none"}, "/sandboxprobe", "all")
	add("lisafs", "systrap", "none", []string{"--directfs=false"}, "/sandboxprobe", "all")
	nonroot := []string{"--TESTONLY-unsafe-nonroot", "--directfs=false"}
	add("nonroot-gostatic", "systrap", "none", nonroot, "/gostatic")
	add("nonroot-sandboxprobe", "systrap", "none", nonroot, "/sandboxprobe", "all")
	add("nonroot-ptrace-gostatic", "ptrace", "none", nonroot, "/gostatic")
	cs = append(cs, e2eHostCases()...)
	// The netgofer: the sandbox's primary link is a UDS to runsc-netgofer,
	// which relays TCP and UDP flows over host sockets in the container's
	// network namespace. proxy-loopback lets it reach 127.0.0.2 there.
	for _, v := range []struct {
		name, platform string
		flags          []string
	}{
		{"netgofer-proxy", "systrap", []string{"--netgofer=proxy-loopback"}},
		{"netgofer-proxy-ptrace", "ptrace", []string{"--netgofer=proxy-loopback"}},
		{"netgofer-proxy-lisafs", "systrap", []string{"--netgofer=proxy-loopback", "--directfs=false"}},
	} {
		c := add(v.name, v.platform, "sandbox", v.flags, "/sandboxprobe", "proxy-client")
		c.ProxyNetns = true
		c.Spec = strings.Replace(c.Spec, `{"type":"network"}`, `{"type":"network","path":"$NETNS"}`, 1)
	}
	// ID-mapped bind mounts: runsc opens them for the gofer through the
	// gofer-to-host RPC, with open_tree and mount_setattr(MOUNT_ATTR_IDMAP)
	// on a helper user namespace. The kit's idmap directory holds files
	// owned by 0:0 and 1001:1002; /plain binds it without a mapping.
	idmapMounts := `{"destination":"/idm","type":"bind","source":"$BUNDLE/rootfs/idmap","options":["rbind","rw"],` +
		`"uidMappings":[{"containerID":1000,"hostID":0,"size":1},{"containerID":2001,"hostID":1001,"size":1}],` +
		`"gidMappings":[{"containerID":1000,"hostID":0,"size":1},{"containerID":2002,"hostID":1002,"size":1}]},` +
		`{"destination":"/plain","type":"bind","source":"$BUNDLE/rootfs/idmap","options":["rbind","ro"]}]`
	for _, v := range []struct {
		name  string
		flags []string
	}{
		{"idmap-mount", nil},
		{"idmap-mount-lisafs", []string{"--directfs=false"}},
	} {
		c := add(v.name, "systrap", "none", v.flags, "/sandboxprobe", "stat", "/idm", "/idm/root.txt", "/idm/owned.txt", "/plain/root.txt", "/plain/owned.txt")
		c.Spec = strings.Replace(c.Spec, `{"destination":"/tmp","type":"tmpfs","source":"tmpfs"}]`, `{"destination":"/tmp","type":"tmpfs","source":"tmpfs"},`+idmapMounts, 1)
	}
	// Host networking (hostinet): runsc runs in a network namespace with
	// only loopback up, and the sandbox uses that namespace's stack.
	hostnet := func(c *e2eCase) {
		c.HostNetns = true
		c.Spec = strings.Replace(c.Spec, `,{"type":"network"}`, "", 1)
	}
	hostnet(add("hostnet-sandboxprobe", "systrap", "host", nil, "/sandboxprobe", "netif", "tcp", "udp"))
	hostnet(add("hostnet-ptrace-sandboxprobe", "ptrace", "host", nil, "/sandboxprobe", "tcp", "udp"))
	// Cgroup v2 limits inside the sandbox: a CPU burner under cpu.max and
	// a memory hog under memory.max, in child cgroups of the cgroup2 mount.
	cgroup2 := func(c *e2eCase) {
		c.Spec = strings.Replace(c.Spec, `{"destination":"/tmp","type":"tmpfs","source":"tmpfs"}]`,
			`{"destination":"/tmp","type":"tmpfs","source":"tmpfs"},{"destination":"/sys/fs/cgroup","type":"cgroup2","source":"cgroup"}]`, 1)
	}
	cgFlags := []string{"--in-sandbox-cgroup=v2"}
	cgroup2(add("cgroup-cpu-max", "systrap", "none", cgFlags, "/sandboxprobe", "cgroup-cpu"))
	cgroup2(add("cgroup-memory-max", "systrap", "none", cgFlags, "/sandboxprobe", "cgroup-memory"))
	// Two containers in one sandbox, started with create and start, and
	// processes started in the sandbox's container with runsc exec.
	for _, v := range []struct {
		name  string
		flags []string
	}{
		{"multi-container", nil},
		{"multi-container-lisafs", []string{"--directfs=false"}},
	} {
		c := add(v.name, "systrap", "none", v.flags, "/sandboxprobe", "child", "sleep", "120")
		c.Spec = e2eAnnotate(c.Spec, `"io.kubernetes.cri.container-type":"sandbox"`)
		c.Spec2 = e2eAnnotate(e2eSpec("/sandboxprobe", "identity", "rootfs-read", "signal"),
			`"io.kubernetes.cri.container-type":"container","io.kubernetes.cri.sandbox-id":"e2e-`+v.name+`"`)
		c.Steps = []e2eStep{
			{Args: []string{"create", "--bundle=$BUNDLE", "$NAME"}},
			{Args: []string{"start", "$NAME"}},
			{Args: []string{"create", "--bundle=$BUNDLE2", "sub-$NAME"}},
			{Args: []string{"start", "sub-$NAME"}},
			{Args: []string{"wait", "sub-$NAME"}},
			{Args: []string{"exec", "$NAME", "/sandboxprobe", "exit", "4", "from exec"}},
			{Args: []string{"exec", "--user=1000:1000", "--cwd=/tmp", "$NAME", "/sandboxprobe", "identity", "tmpfs"}},
			// Commands that reach a sandbox racing its exit (a wait or a
			// delete after a kill) vary, so the exited container goes
			// first and a forced delete stops the sandbox.
			{Args: []string{"delete", "sub-$NAME"}},
			{Args: []string{"delete", "--force", "$NAME"}},
		}
		// An exec'd process takes the next pid of the sandbox's PID
		// namespace, after the threads the Go runtime of init started.
		c.Rules = append(c.Rules, e2eRule{Regexp: `pid: [0-9]+ ppid`, Repl: "pid: N ppid"})
	}
	// Checkpoint and restore: `sandboxprobe ckp` builds state and waits;
	// the sandbox is checkpointed to an image, and a new container is
	// restored from it after a pause, which the probe detects. The tcp
	// variant keeps a loopback TCP connection with data in flight.
	// The cross variants checkpoint with the Go runsc and the wire engine
	// (the graph engine's streams load only into the binary that saved
	// them), and the C# test restores with the C# runsc.
	// The ipc variants keep descriptors passed over Unix sockets,
	// credentials, a named pipe, pending connections, and a child asleep
	// in nanosleep (sandboxprobe/ckpipc.go).
	for _, v := range []struct {
		name  string
		tcp   bool
		cross bool
		ipc   bool
	}{
		{"checkpoint-restore", false, false, false},
		{"checkpoint-restore-tcp", true, false, false},
		{"checkpoint-restore-cross", false, true, false},
		{"checkpoint-restore-tcp-cross", true, true, false},
		{"checkpoint-restore-ipc", false, false, true},
		{"checkpoint-restore-ipc-cross", false, true, true},
	} {
		args := []string{"/sandboxprobe", "ckp"}
		network := "none"
		if v.tcp {
			args = append(args, "tcp")
			network = "sandbox"
		}
		if v.ipc {
			args = append(args, "ipc")
		}
		c := add(v.name, "systrap", network, nil, args...)
		if v.tcp {
			withLo(c)
		}
		c.Steps = []e2eStep{
			{Args: []string{"create", "--bundle=$BUNDLE", "$NAME"}},
			{Args: []string{"start", "$NAME"}},
			{Args: []string{"__sleep", "2"}},
			{Args: []string{"checkpoint", "--image-path=$BUNDLE-img", "$NAME"}},
			{Args: []string{"delete", "$NAME"}},
			{Args: []string{"__sleep", "2"}},
			{Args: []string{"restore", "--bundle=$BUNDLE", "--image-path=$BUNDLE-img", "r-$NAME"}},
		}
		if v.cross {
			c.Steps[3].Args = []string{"checkpoint", "--state-engine=wire", "--image-path=$BUNDLE-img", "$NAME"}
			for i := 0; i < 5; i++ {
				c.Steps[i].Runtime = "go"
			}
		}
	}
	// Filesystem checkpoints: `sandboxprobe fsckp` changes the root file
	// system (the upper layer of the rootfs overlay, a disk-backed tmpfs
	// whose filestore is in the rootfs directory) and waits. `runsc
	// fscheckpoint` saves it, and a second container (bundle2, a fresh copy
	// of the rootfs) is created from the checkpoint with
	// --fs-restore-image-path; `sandboxprobe fsckp-check` prints what it
	// sees. The workload variant enables /proc/gvisor/fscheckpoint with the
	// spec's annotations and starts the checkpoint itself. The split variant
	// checkpoints the sandbox with --fs-checkpoint-paths and restores it
	// with the filesystem checkpoint.
	{
		c := add("fscheckpoint-create", "systrap", "none", nil, "/sandboxprobe", "fsckp")
		c.Spec2 = e2eSpec("/sandboxprobe", "fsckp-check")
		c.Steps = []e2eStep{
			{Args: []string{"create", "--bundle=$BUNDLE", "$NAME"}},
			{Args: []string{"start", "$NAME"}},
			{Args: []string{"__wait", "0", "written", "60"}},
			{Args: []string{"fscheckpoint", "--leave-running", "--image-path=$BUNDLE-fs", "$NAME"}},
			{Args: []string{"delete", "--force", "$NAME"}},
			{Args: []string{"run", "--bundle=$BUNDLE2", "--fs-restore-image-path=$BUNDLE-fs", "r-$NAME"}},
		}
		c = add("fscheckpoint-workload", "systrap", "none", nil)
		c.Spec = e2eAnnotate(e2eSpec("/sandboxprobe", "fsckp", "trigger"),
			`"dev.gvisor.internal.fscheckpoint.enable":"true","dev.gvisor.internal.fscheckpoint.path":"$BUNDLE"`)
		c.Spec2 = e2eSpec("/sandboxprobe", "fsckp-check")
		c.Steps = []e2eStep{
			{Args: []string{"run", "--bundle=$BUNDLE", "$NAME"}},
			{Args: []string{"run", "--bundle=$BUNDLE2", "--fs-restore-image-path=$BUNDLE", "r-$NAME"}},
		}
		c = add("checkpoint-restore-fs", "systrap", "none", nil, "/sandboxprobe", "ckp", "fs")
		c.Steps = []e2eStep{
			{Args: []string{"create", "--bundle=$BUNDLE", "$NAME"}},
			{Args: []string{"start", "$NAME"}},
			{Args: []string{"__sleep", "2"}},
			{Args: []string{"checkpoint", "--fs-checkpoint-paths=/", "--image-path=$BUNDLE-img", "$NAME"}},
			{Args: []string{"delete", "$NAME"}},
			{Args: []string{"__sleep", "2"}},
			{Args: []string{"restore", "--bundle=$BUNDLE", "--image-path=$BUNDLE-img", "--fs-restore-image-path=$BUNDLE-img", "r-$NAME"}},
		}
	}
	// Keyrings, seccomp without user notification, pidfd fdinfo, and the
	// absent kcov file (sandboxprobe/kernfeat.go).
	add("kernfeat", "systrap", "none", nil, "/sandboxprobe", "kernfeat")
	add("ptrace-kernfeat", "ptrace", "none", nil, "/sandboxprobe", "kernfeat")
	// Autosave: `sandboxprobe autosave` calls init_module, after which a
	// sandbox created with --TESTONLY-autosave-image-path saves itself into
	// that directory (here the bundle). With --TESTONLY-autosave-resume the
	// save discards the state and the sandbox keeps running; without it the
	// sandbox exits after the save, and a restore from the image continues
	// after the call.
	{
		c := add("autosave-resume", "systrap", "none", nil, "/sandboxprobe", "autosave")
		c.Steps = []e2eStep{
			{Args: []string{"--TESTONLY-autosave-image-path=$BUNDLE", "--TESTONLY-autosave-resume", "run", "--bundle=$BUNDLE", "$NAME"}},
		}
		c = add("autosave-restore", "systrap", "none", nil, "/sandboxprobe", "autosave")
		c.Steps = []e2eStep{
			{Args: []string{"--TESTONLY-autosave-image-path=$BUNDLE", "create", "--bundle=$BUNDLE", "$NAME"}},
			{Args: []string{"start", "$NAME"}},
			{Args: []string{"wait", "$NAME"}},
			{Args: []string{"delete", "$NAME"}},
			{Args: []string{"__sleep", "2"}},
			{Args: []string{"restore", "--bundle=$BUNDLE", "--image-path=$BUNDLE", "r-$NAME"}},
		}
	}
	return cs
}

// e2eAnnotate adds the annotations to a spec of e2eSpec.
func e2eAnnotate(spec, annotations string) string {
	return strings.Replace(spec, `{"ociVersion":"1.0.0",`, `{"ociVersion":"1.0.0","annotations":{`+annotations+`},`, 1)
}

// e2eHostSpec is a bundle whose root is the host's root file system,
// read-only, with /proc and a tmpfs /tmp. The process runs /bin/sh -c script.
func e2eHostSpec(netns, script string) string {
	a, _ := json.Marshal([]string{"/bin/sh", "-c", script})
	return `{"ociVersion":"1.0.0","process":{"terminal":false,"user":{"uid":0,"gid":0},"args":` + string(a) + `,` +
		`"env":["PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin","LC_ALL=C"],"cwd":"/",` +
		`"capabilities":{"bounding":["CAP_AUDIT_WRITE","CAP_KILL","CAP_NET_BIND_SERVICE"],"effective":["CAP_AUDIT_WRITE","CAP_KILL","CAP_NET_BIND_SERVICE"],"permitted":["CAP_AUDIT_WRITE","CAP_KILL","CAP_NET_BIND_SERVICE"]},` +
		`"rlimits":[{"type":"RLIMIT_NOFILE","hard":1024,"soft":1024}],"noNewPrivileges":true},` +
		`"root":{"path":"/","readonly":true},"hostname":"runsc",` +
		`"mounts":[{"destination":"/proc","type":"proc","source":"proc"},` +
		`{"destination":"/tmp","type":"tmpfs","source":"tmpfs"}],` +
		`"linux":{"namespaces":[{"type":"pid"},` + netns + `,{"type":"ipc"},{"type":"uts"},{"type":"mount"}]}}` + "\n"
}

// e2eShellScript runs ordinary distribution programs: the shell, coreutils,
// grep, and python3.
const e2eShellScript = `echo "uname: $(uname -s -n -r -m)"
echo "os-release: $(. /etc/os-release && echo "$PRETTY_NAME")"
n1=$(ls -A /usr/bin | wc -l)
n2=$(python3 -c 'import os; print(len(os.listdir("/usr/bin")))')
echo "usr-bin entries: $n1"
[ "$n1" = "$n2" ] && echo "usr-bin count agrees with python" || echo "usr-bin count differs: $n1 $n2"
python3 -c 'import os, sys; print("python", sys.version.split()[0], "pid", os.getpid(), "ppid", os.getppid())'
grep -E '^(Name|State|Tgid|Pid|PPid|TracerPid|Uid|Gid|Threads|CapEff|NoNewPrivs):' /proc/self/status
echo "id: $(id -u):$(id -g) cwd: $(pwd)"
echo done
`

// e2eBuildScript compiles and runs an 8-thread C program with gcc, then
// runs python3 threads, a subprocess, and hashlib.
const e2eBuildScript = `set -e
mkdir /tmp/build
cd /tmp/build
cat > threads.c <<'EOF'
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#define N 8
static uint64_t out[N];
static uint64_t total;
static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
static void *work(void *arg) {
  uintptr_t id = (uintptr_t)arg;
  uint64_t x = id + 1;
  for (int i = 0; i < 2000000; i++) x = x * 6364136223846793005ULL + 1442695040888963407ULL;
  out[id] = x;
  pthread_mutex_lock(&mu);
  total += x >> 40;
  pthread_mutex_unlock(&mu);
  return 0;
}
int main(void) {
  pthread_t t[N];
  for (uintptr_t i = 0; i < N; i++)
    if (pthread_create(&t[i], 0, work, (void *)i)) return 1;
  for (int i = 0; i < N; i++) pthread_join(t[i], 0);
  for (int i = 0; i < N; i++) printf("thread %d: %016llx\n", i, (unsigned long long)out[i]);
  printf("total %llu\n", (unsigned long long)total);
  return 0;
}
EOF
gcc -O2 -pthread -o threads threads.c
./threads
echo "gcc exit $?"
python3 - <<'EOF'
import concurrent.futures, hashlib, subprocess
def h(i):
    return hashlib.sha256(str(i).encode() * 100000).hexdigest()[:16]
with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
    for i, d in enumerate(ex.map(h, range(16))):
        print("job", i, d)
gcc = "/usr/bin/gcc"
with open(gcc, "rb") as f:
    a = hashlib.sha256(f.read()).hexdigest()
b = subprocess.run(["sha256sum", gcc], capture_output=True, text=True, check=True).stdout.split()[0]
print("gcc sha256 agrees with sha256sum:", a == b)
print("gcc sha256:", a)
EOF
echo done
`

// e2eHTTPScript serves files with python3 http.server on loopback and
// fetches them from a second python3 process in the same container.
const e2eHTTPScript = `mkdir /tmp/www
printf 'hello over loopback\n' > /tmp/www/hello.txt
cd /tmp/www
python3 -m http.server 8080 --bind 127.0.0.1 >/dev/null 2>&1 &
srv=$!
python3 - <<'EOF'
import time, urllib.error, urllib.request
r = None
for i in range(400):
    try:
        r = urllib.request.urlopen("http://127.0.0.1:8080/hello.txt", timeout=10)
        break
    except OSError:
        time.sleep(0.05)
print("status", r.status, "length", r.headers["Content-Length"], "type", r.headers["Content-Type"])
print("body", r.read().decode().strip())
listing = urllib.request.urlopen("http://127.0.0.1:8080/", timeout=10).read().decode()
print("listing has hello.txt:", "hello.txt" in listing)
try:
    urllib.request.urlopen("http://127.0.0.1:8080/missing", timeout=10)
except urllib.error.HTTPError as e:
    print("missing:", e.code)
EOF
{ kill $srv; wait $srv; } 2>/dev/null
echo "server exit $?"
`

// e2eHostCases run real distribution workloads from the host's root file
// system. Values that follow the host's installed packages are normalized:
// the distribution name, the number of programs in /usr/bin, the python3
// version, and the sha256 of gcc. The count and the hash are also checked
// inside the sandbox against a second way of computing them.
func e2eHostCases() []e2eCase {
	hostRules := []e2eRule{
		{Regexp: `(?m)^os-release: .*$`, Repl: "os-release: HOST"},
		{Regexp: `(?m)^usr-bin entries: [0-9]+$`, Repl: "usr-bin entries: N"},
		{Regexp: `(?m)^python 3\.[0-9]+\.[0-9]+ `, Repl: "python 3.X "},
		{Regexp: `(?m)^gcc sha256: [0-9a-f]{64}$`, Repl: "gcc sha256: HASH"},
		e2eHexRule,
	}
	var cs []e2eCase
	add := func(name, platform, network string, flags, requires []string, script string) *e2eCase {
		cs = append(cs, e2eCase{Name: name, Platform: platform, Network: network, Flags: flags, Spec: e2eHostSpec(`{"type":"network"}`, script),
			HostRoot: true, Requires: requires, Rules: hostRules})
		return &cs[len(cs)-1]
	}
	shell := []string{"python3"}
	build := []string{"gcc", "python3", "sha256sum"}
	add("host-shell", "systrap", "none", nil, shell, e2eShellScript)
	add("host-build", "systrap", "none", nil, build, e2eBuildScript)
	add("ptrace-host-shell", "ptrace", "none", nil, shell, e2eShellScript)
	add("ptrace-host-build", "ptrace", "none", nil, build, e2eBuildScript)
	add("lisafs-host-shell", "systrap", "none", []string{"--directfs=false"}, shell, e2eShellScript)
	add("lisafs-host-build", "systrap", "none", []string{"--directfs=false"}, build, e2eBuildScript)
	c := add("netstack-host-http", "systrap", "sandbox", nil, shell, e2eHTTPScript)
	c.Netns = true
	c.Spec = e2eHostSpec(`{"type":"network","path":"$NETNS"}`, e2eHTTPScript)
	return cs
}

// e2eHostMissing returns the host programs the host-rootfs cases need that
// this host lacks.
func e2eHostMissing() []string {
	var missing []string
	for _, p := range []string{"gcc", "python3", "sha256sum"} {
		if _, err := exec.LookPath(p); err != nil {
			missing = append(missing, p)
		}
	}
	return missing
}

func goldenSandboxE2E(dir string) error {
	keep := func(reason string) error {
		fmt.Fprintf(os.Stderr, "sandboxe2e: skipped, keeping the committed data: %s\n", reason)
		return copyDir(filepath.Join("..", "tests", "golden", "sandboxe2e"), dir)
	}
	if reason := e2eHostBlocker(); reason != "" {
		return keep(reason)
	}
	if missing := e2eHostMissing(); len(missing) > 0 {
		return keep("the host-rootfs cases need " + strings.Join(missing, ", ") + " on the host")
	}
	tmp, err := os.MkdirTemp("", "sandboxe2e_")
	if err != nil {
		return err
	}
	defer e2eRemoveAll(tmp)
	// Without --directfs the sandbox runs as nobody and must reach the
	// sidecars and the bundle.
	if err := os.Chmod(tmp, 0o755); err != nil {
		return err
	}
	kit := filepath.Join(tmp, "kit")
	if err := buildSandboxE2EKit(kit); err != nil {
		return err
	}
	runsc := filepath.Join(kit, "go", "runsc")
	cases := e2eCases()
	// A host that cannot start any sandbox keeps the old data.
	pre := cases[0]
	if err := e2eRun(&pre, runsc, kit, tmp); err != nil {
		return err
	}
	if pre.Exit != 0 {
		return keep(fmt.Sprintf("runsc cannot start a sandbox here (exit %d): %s", pre.Exit, pre.Stderr))
	}
	// GVX_SANDBOXE2E_ONLY=a,b reruns only the named cases and keeps the
	// committed lines of the others.
	var only map[string]bool
	committed := map[string][]byte{}
	if v := os.Getenv("GVX_SANDBOXE2E_ONLY"); v != "" {
		only = map[string]bool{}
		for _, n := range strings.Split(v, ",") {
			only[n] = true
		}
		b, err := os.ReadFile(filepath.Join("..", "tests", "golden", "sandboxe2e", "cases.jsonl"))
		if err != nil {
			return err
		}
		for _, line := range bytes.Split(b, []byte("\n")) {
			var c struct{ Name string }
			if len(line) == 0 {
				continue
			}
			if err := json.Unmarshal(line, &c); err != nil {
				return err
			}
			committed[c.Name] = line
		}
	}
	out, err := os.Create(filepath.Join(dir, "cases.jsonl"))
	if err != nil {
		return err
	}
	w := bufio.NewWriter(out)
	for _, c := range cases {
		if only != nil && !only[c.Name] {
			line, ok := committed[c.Name]
			if !ok {
				out.Close()
				return fmt.Errorf("%s: no committed line to keep", c.Name)
			}
			w.Write(line)
			w.WriteByte('\n')
			continue
		}
		first := c
		if err := e2eRun(&first, runsc, kit, tmp); err != nil {
			out.Close()
			return fmt.Errorf("%s: %w", c.Name, err)
		}
		second := c
		if err := e2eRun(&second, runsc, kit, tmp); err != nil {
			out.Close()
			return fmt.Errorf("%s: %w", c.Name, err)
		}
		if a, b := e2eResults(first), e2eResults(second); a != b {
			out.Close()
			return fmt.Errorf("%s: two runs differ:\n%s\n%s", c.Name, a, b)
		}
		b, err := json.Marshal(first)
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

// e2eResults is the outcome of a run, every step included, for comparing
// two runs.
func e2eResults(c e2eCase) string {
	b, _ := json.Marshal(struct {
		Steps          []e2eStep
		Exit           int
		Stdout, Stderr string
	}{c.Steps, c.Exit, c.Stdout, c.Stderr})
	return string(b)
}

// e2eHostBlocker returns why this host cannot run sandboxes, or "".
func e2eHostBlocker() string {
	if os.Getenv("GVX_SANDBOXE2E_SKIP") != "" {
		return "GVX_SANDBOXE2E_SKIP is set"
	}
	if os.Geteuid() != 0 {
		return "runsc needs root"
	}
	if _, err := exec.LookPath("unshare"); err != nil {
		return "no unshare(1) for network namespaces"
	}
	if _, err := exec.LookPath("nsenter"); err != nil {
		return "no nsenter(1) for host network cases"
	}
	if _, err := exec.LookPath("cc"); err != nil {
		return "no C compiler (cc) for the C sidecars"
	}
	if _, err := os.Stat("/proc/self/ns/user"); err != nil {
		return "no namespaces"
	}
	return ""
}

func copyDir(src, dst string) error {
	ents, err := os.ReadDir(src)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, e := range ents {
		b, err := os.ReadFile(filepath.Join(src, e.Name()))
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dst, e.Name()), b, 0o644); err != nil {
			return err
		}
	}
	return nil
}

// e2eGoArch is the GOARCH of the kit: GVX_E2E_GOARCH, or amd64. A kit for
// another architecture runs in a VM of it (scripts/arm64-vm.sh).
func e2eGoArch() string {
	if a := os.Getenv("GVX_E2E_GOARCH"); a != "" {
		return a
	}
	return "amd64"
}

// e2eCC is the C compiler of the kit: GVX_E2E_CC, or cc. A cross kit names
// a cross compiler, such as aarch64-linux-gnu-gcc.
func e2eCC() string {
	if c := os.Getenv("GVX_E2E_CC"); c != "" {
		return c
	}
	return "cc"
}

// buildSandboxE2EKit builds the Go runsc, its sidecars, and the probes into
// kit. Every binary is static, so a bundle's rootfs needs nothing else.
func buildSandboxE2EKit(kit string) error {
	oracleDir, err := os.Getwd()
	if err != nil {
		return err
	}
	refs := filepath.Join(oracleDir, "..", ".references")
	work := filepath.Join(kit, "work")
	goDir := filepath.Join(kit, "go")
	sideDir := filepath.Join(goDir, "gvisor-bin")
	rootfs := filepath.Join(kit, "rootfs")
	cSide := filepath.Join(kit, "sidecars")
	for _, d := range []string{work, sideDir, rootfs, cSide} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return err
		}
	}
	defer os.RemoveAll(work)
	for _, d := range []string{rootfs, goDir, cSide} {
		if err := os.RemoveAll(d); err != nil {
			return err
		}
	}
	for _, d := range []string{sideDir, rootfs, cSide} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return err
		}
	}
	// runsc and gvisor_sentry, built in the nested module of the runsccmd step.
	if err := runsccmdBuild(work, goDir); err != nil {
		return err
	}
	if err := os.Rename(filepath.Join(goDir, "gvisor_sentry"), filepath.Join(sideDir, "gvisor_sentry")); err != nil {
		return err
	}
	modDir := filepath.Join(work, "mod")
	goBuild := func(dir, out, pkg string) error {
		cmd := exec.Command("go", "build", "-trimpath", "-buildvcs=false", "-o", out, pkg)
		cmd.WaitDelay = time.Minute
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GOFLAGS=-mod=mod", "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+e2eGoArch())
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		if err := runNested(cmd); err != nil {
			return fmt.Errorf("building %s: %v: %s", pkg, err, stderr.String())
		}
		return nil
	}
	for _, p := range e2eGoProbes {
		if err := goBuild(modDir, filepath.Join(rootfs, p), "z.gfire.dev/gvx/internal/acceptprog/"+p); err != nil {
			return err
		}
	}
	// The netgofer sidecar (runsc/cmd/netgofer).
	if err := goBuild(modDir, filepath.Join(sideDir, "runsc-netgofer"), "z.gfire.dev/gvx/runsc/cmd/netgofer"); err != nil {
		return err
	}
	if err := goBuild(oracleDir, filepath.Join(rootfs, "sandboxprobe"), "./sandboxprobe"); err != nil {
		return err
	}
	cc := func(out string, args ...string) error {
		cmd := exec.Command(e2eCC(), append(args, "-o", out)...)
		cmd.WaitDelay = time.Minute
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		if err := runNested(cmd); err != nil {
			return fmt.Errorf("compiling %s: %v: %s", out, err, stderr.String())
		}
		return nil
	}
	if err := cc(filepath.Join(rootfs, "cstatic"), "-O2", "-static", "-no-pie", "-s", "-Wl,--build-id=none", filepath.Join(refs, "internal", "acceptprog", "cstatic", "main.c")); err != nil {
		return err
	}
	// The C sidecars have no build rules in the tree. They are freestanding:
	// each has its own _start and makes raw system calls.
	for _, s := range [][2]string{
		{"prewarmer/prewarmer.c", "gvisor-sentry-prewarmer"},
		{"fdparking/fdparking.c", "runsc-fd-parking"},
		{"procumounter/procumounter.c", "gvisor-proc-umounter"},
	} {
		out := filepath.Join(cSide, s[1])
		if err := cc(out, "-O2", "-static", "-nostdlib", "-fno-stack-protector", "-fno-builtin", "-s", "-Wl,--build-id=none", filepath.Join(refs, "runsc", s[0])); err != nil {
			return err
		}
		b, err := os.ReadFile(out)
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(sideDir, s[1]), b, 0o755); err != nil {
			return err
		}
	}
	// Data files that sandboxprobe reads through the gofer.
	data := filepath.Join(rootfs, "data")
	if err := os.MkdirAll(filepath.Join(data, "dir"), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(data, "hello.txt"), []byte("hello from the rootfs\n"), 0o644); err != nil {
		return err
	}
	big := make([]byte, 300001)
	for i := range big {
		big[i] = byte(i*7 + i/251)
	}
	if err := os.WriteFile(filepath.Join(data, "big.bin"), big, 0o644); err != nil {
		return err
	}
	if err := os.Symlink("hello.txt", filepath.Join(data, "link")); err != nil {
		return err
	}
	// Files for the ID-mapped mount cases, with two owners.
	idmap := filepath.Join(rootfs, "idmap")
	if err := os.MkdirAll(idmap, 0o755); err != nil {
		return err
	}
	for _, f := range []struct {
		name     string
		uid, gid int
	}{{"root.txt", 0, 0}, {"owned.txt", 1001, 1002}} {
		p := filepath.Join(idmap, f.name)
		if err := os.WriteFile(p, []byte(f.name+"\n"), 0o644); err != nil {
			return err
		}
		if err := os.Lchown(p, f.uid, f.gid); err != nil {
			return err
		}
	}
	// Fix modes: the umask of the caller must not leak into the goldens.
	return filepath.Walk(rootfs, func(p string, fi os.FileInfo, err error) error {
		if err != nil || fi.Mode()&os.ModeSymlink != 0 {
			return err
		}
		mode := os.FileMode(0o644)
		if fi.IsDir() || fi.Mode()&0o100 != 0 {
			mode = 0o755
		}
		return os.Chmod(p, mode)
	})
}

// linkTree copies the directory tree src to dst with hard links for files.
func linkTree(src, dst string) error {
	return filepath.Walk(src, func(p string, fi os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		t := filepath.Join(dst, rel)
		switch {
		case fi.IsDir():
			if err := os.MkdirAll(t, 0o755); err != nil {
				return err
			}
			return os.Chmod(t, fi.Mode().Perm())
		case fi.Mode()&os.ModeSymlink != 0:
			target, err := os.Readlink(p)
			if err != nil {
				return err
			}
			return os.Symlink(target, t)
		default:
			return os.Link(p, t)
		}
	})
}

// e2eRemoveAll detaches mounts under dir (runsc binds a network namespace
// file into its root directory), then removes dir.
func e2eRemoveAll(dir string) {
	if b, err := os.ReadFile("/proc/self/mountinfo"); err == nil {
		var points []string
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Fields(line)
			if len(f) > 4 && strings.HasPrefix(f[4], dir+"/") {
				points = append(points, f[4])
			}
		}
		sort.Sort(sort.Reverse(sort.StringSlice(points)))
		for _, p := range points {
			syscall.Unmount(p, syscall.MNT_DETACH)
		}
	}
	os.RemoveAll(dir)
}

var e2eCaseSeq int

// e2eRun runs one case with a fresh bundle and root directory, and records
// its normalized outputs in c.
func e2eRun(c *e2eCase, runsc, kit, tmp string) error {
	e2eCaseSeq++
	caseDir := filepath.Join(tmp, fmt.Sprintf("case%d", e2eCaseSeq))
	defer e2eRemoveAll(caseDir)
	bundle := filepath.Join(caseDir, "bundle")
	root := filepath.Join(caseDir, "root")
	if err := os.MkdirAll(root, 0o700); err != nil {
		return err
	}
	if c.HostRoot {
		if err := os.MkdirAll(bundle, 0o755); err != nil {
			return err
		}
	} else if err := linkTree(filepath.Join(kit, "rootfs"), filepath.Join(bundle, "rootfs")); err != nil {
		return err
	}
	spec := c.Spec
	var netns string
	if c.Netns || c.HostNetns {
		netns = filepath.Join(caseDir, "netns")
		if err := os.WriteFile(netns, nil, 0o644); err != nil {
			return err
		}
		cmd := exec.Command("unshare", "--net="+netns, filepath.Join(kit, "rootfs", "sandboxprobe"), "lo-up")
		cmd.WaitDelay = time.Minute
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("making a network namespace: %v: %s", err, out)
		}
		spec = strings.ReplaceAll(spec, "$NETNS", netns)
	}
	spec = strings.ReplaceAll(spec, "$BUNDLE", bundle)
	if c.ProxyNetns {
		netns := filepath.Join(caseDir, "netns")
		if err := os.WriteFile(netns, nil, 0o644); err != nil {
			return err
		}
		stop, err := e2eStartProxyNetns(netns, filepath.Join(kit, "rootfs", "sandboxprobe"))
		if err != nil {
			return err
		}
		defer stop()
		spec = strings.ReplaceAll(spec, "$NETNS", netns)
	}
	if err := os.WriteFile(filepath.Join(bundle, "config.json"), []byte(spec), 0o644); err != nil {
		return err
	}
	norm := func(s string) (string, error) {
		s = strings.ReplaceAll(s, bundle, "$BUNDLE")
		s = strings.ReplaceAll(s, root, "$ROOT")
		s = strings.ReplaceAll(s, kit, "$KIT")
		s = strings.ReplaceAll(s, caseDir, "$CASE")
		return e2eApplyRules(s, c.Rules)
	}
	if len(c.Steps) > 0 {
		bundle2 := filepath.Join(caseDir, "bundle2")
		if err := linkTree(filepath.Join(kit, "rootfs"), filepath.Join(bundle2, "rootfs")); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(bundle2, "config.json"), []byte(strings.ReplaceAll(c.Spec2, "$BUNDLE", bundle)), 0o644); err != nil {
			return err
		}
		return e2eRunSteps(c, runsc, bundle, bundle2, root, caseDir, func(s string) (string, error) {
			return norm(strings.ReplaceAll(s, bundle2, "$BUNDLE2"))
		})
	}
	args := append([]string{"--root=" + root, "--platform=" + c.Platform, "--network=" + c.Network}, c.Flags...)
	args = append(args, "run", "--bundle="+bundle, "e2e-"+c.Name)
	// runsc gofer pivots the root of its mount namespace: never run runsc
	// in this process's mount namespace.
	cmd := exec.Command("unshare", append([]string{"-m", "--propagation", "private", "--", runsc}, args...)...)
	if c.HostNetns {
		// --network=host shares runsc's network namespace: enter the case's.
		cmd = exec.Command("nsenter", append([]string{"--net=" + netns, "unshare", "-m", "--propagation", "private", "--", runsc}, args...)...)
	}
	cmd.Dir = bundle
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "TZ=UTC"}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	cmd.WaitDelay = time.Minute
	done := make(chan error, 1)
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { done <- cmd.Wait() }()
	var err error
	select {
	case err = <-done:
	case <-time.After(5 * time.Minute):
		cmd.Process.Kill()
		<-done
		return errors.New("runsc timed out")
	}
	c.Exit = 0
	if ee, ok := err.(*exec.ExitError); ok {
		c.Exit = ee.ExitCode()
	} else if err != nil {
		return err
	}
	if c.Stdout, err = norm(stdout.String()); err != nil {
		return err
	}
	c.Stderr, err = norm(stderr.String())
	return err
}

// e2eRunSteps runs the runsc commands of a multi-step case in order, each
// in a fresh private mount namespace, with stdout and stderr in files, and
// records their normalized results once the last step has run. After a
// failed step it still runs the cleanup steps (kill and delete), so no
// sandbox outlives the case.
func e2eRunSteps(c *e2eCase, runsc, bundle, bundle2, root, caseDir string, norm func(string) (string, error)) error {
	steps := make([]e2eStep, len(c.Steps))
	type files struct{ out, err *os.File }
	fs := make([]files, len(c.Steps))
	defer func() {
		for _, f := range fs {
			if f.out != nil {
				f.out.Close()
				f.err.Close()
			}
		}
	}()
	name := "e2e-" + c.Name
	for i, st := range c.Steps {
		var err error
		if fs[i].out, err = os.Create(filepath.Join(caseDir, fmt.Sprintf("step%d.out", i))); err != nil {
			return err
		}
		if fs[i].err, err = os.Create(filepath.Join(caseDir, fmt.Sprintf("step%d.err", i))); err != nil {
			return err
		}
		if st.Args[0] == "__wait" {
			// Waits until the stdout of an earlier step holds a text:
			// __wait STEP TEXT SECONDS.
			j, err := strconv.Atoi(st.Args[1])
			if err != nil {
				return err
			}
			n, err := strconv.Atoi(st.Args[3])
			if err != nil {
				return err
			}
			for deadline := time.Now().Add(time.Duration(n) * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
				if b, _ := os.ReadFile(fs[j].out.Name()); strings.Contains(string(b), st.Args[2]) {
					break
				}
			}
			steps[i] = e2eStep{Args: st.Args}
			continue
		}
		if st.Args[0] == "__sleep" {
			// A pause between commands, in seconds.
			n, err := strconv.Atoi(st.Args[1])
			if err != nil {
				return err
			}
			time.Sleep(time.Duration(n) * time.Second)
			steps[i] = e2eStep{Args: st.Args, Runtime: st.Runtime}
			continue
		}
		args := append([]string{"--root=" + root, "--platform=" + c.Platform, "--network=" + c.Network}, c.Flags...)
		for _, a := range st.Args {
			a = strings.ReplaceAll(a, "$NAME", name)
			a = strings.ReplaceAll(a, "$BUNDLE2", bundle2)
			args = append(args, strings.ReplaceAll(a, "$BUNDLE", bundle))
		}
		cmd := exec.Command("unshare", append([]string{"-m", "--propagation", "private", "--", runsc}, args...)...)
		cmd.Dir = bundle
		cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "TZ=UTC"}
		cmd.Stdout = fs[i].out
		cmd.Stderr = fs[i].err
		if err := cmd.Start(); err != nil {
			return err
		}
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		select {
		case err = <-done:
		case <-time.After(5 * time.Minute):
			cmd.Process.Kill()
			<-done
			return fmt.Errorf("step %d (%v) timed out", i, st.Args)
		}
		steps[i] = e2eStep{Args: st.Args, Runtime: st.Runtime}
		if ee, ok := err.(*exec.ExitError); ok {
			steps[i].Exit = ee.ExitCode()
		} else if err != nil {
			return err
		}
	}
	for i := range steps {
		for _, p := range []struct {
			f   *os.File
			dst *string
		}{{fs[i].out, &steps[i].Stdout}, {fs[i].err, &steps[i].Stderr}} {
			b, err := os.ReadFile(p.f.Name())
			if err != nil {
				return err
			}
			if *p.dst, err = norm(string(b)); err != nil {
				return err
			}
		}
	}
	c.Steps = steps
	last := steps[len(steps)-1]
	c.Exit, c.Stdout, c.Stderr = last.Exit, last.Stdout, last.Stderr
	return nil
}

// e2eStartProxyNetns makes the network namespace of a netgofer case at
// netns with `sandboxprobe proxy-netns`, which serves echo on 127.0.0.2
// until its stdin closes. stop ends the servers.
func e2eStartProxyNetns(netns, probe string) (stop func(), err error) {
	cmd := exec.Command("unshare", "--net="+netns, probe, "proxy-netns")
	cmd.WaitDelay = time.Minute
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	line, _ := bufio.NewReader(out).ReadString('\n')
	if line != "ready\n" {
		in.Close()
		cmd.Wait()
		return nil, fmt.Errorf("proxy-netns: %q %s", line, stderr.String())
	}
	return func() {
		in.Close()
		cmd.Wait()
	}, nil
}

// e2eApplyRules applies rules in order.
func e2eApplyRules(s string, rules []e2eRule) (string, error) {
	for _, r := range rules {
		switch {
		case r.Regexp != "":
			s = regexp.MustCompile(r.Regexp).ReplaceAllLiteralString(s, r.Repl)
		case r.DropPrefix != "":
			lines := strings.SplitAfter(s, "\n")
			var kept []string
			for _, l := range lines {
				if !strings.HasPrefix(l, r.DropPrefix) {
					kept = append(kept, l)
				}
			}
			s = strings.Join(kept, "")
		case r.Compat:
			lines := strings.SplitAfter(s, "\n")
			for i, l := range lines {
				const prefix = "COMPATPROBE_JSON="
				if !strings.HasPrefix(l, prefix) {
					continue
				}
				sum, err := e2eCompatSummary(strings.TrimSuffix(l[len(prefix):], "\n"))
				if err != nil {
					return "", err
				}
				lines[i] = sum
			}
			s = strings.Join(lines, "")
		}
	}
	return s, nil
}

// e2eCompatSummary keeps the parts of a compatprobe report that do not
// depend on the host or on timing: each probe's name, verdict, and digest,
// the benchmark names, and the overall verdict.
func e2eCompatSummary(js string) (string, error) {
	var r struct {
		Probes []struct {
			Name   string `json:"name"`
			Passed bool   `json:"passed"`
			Digest string `json:"digest"`
		} `json:"probes"`
		Benchmarks []struct {
			Name string `json:"name"`
		} `json:"benchmarks"`
		AllPassed bool `json:"all_passed"`
	}
	if err := json.Unmarshal([]byte(js), &r); err != nil {
		return "", fmt.Errorf("compatprobe report: %w", err)
	}
	var b strings.Builder
	for _, p := range r.Probes {
		fmt.Fprintf(&b, "COMPAT probe %s passed=%t digest=%s\n", p.Name, p.Passed, p.Digest)
	}
	for _, m := range r.Benchmarks {
		fmt.Fprintf(&b, "COMPAT benchmark %s\n", m.Name)
	}
	fmt.Fprintf(&b, "COMPAT all_passed=%t\n", r.AllPassed)
	return b.String(), nil
}

// genSandboxE2EKit is `go run . sandboxe2e-kit DIR`.
func genSandboxE2EKit(dir string) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(abs, 0o755); err != nil {
		return err
	}
	return buildSandboxE2EKit(abs)
}
