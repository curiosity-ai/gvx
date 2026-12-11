package main

// Golden data for runsc/cli, runsc/cmd, and the subcommands package: the
// real runsc and gvisor_sentry binaries run once per case, as the CLI runs
// in production, over fixture state directories. No case starts a sandbox:
// the fixture containers are stopped and their sandbox PID does not exist.
//
// cases.jsonl holds one case per line with its inputs (binary, arguments,
// files to create) and its outputs (exit status, stdout, stderr, files read
// back). Paths are normalized: the case directory becomes $CASE, the
// binary becomes $EXE, its directory $BIN, and Go's standard log timestamps
// $TIME. Statefile metadata listings and the trace sink list, which Go
// prints in map order, are recorded with those lines sorted.

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

func init() { registerGolden("runsccmd", goldenRunscCmd) }

type runsccmdCase struct {
	Name       string            `json:"name"`
	Bin        string            `json:"bin"`
	Args       []string          `json:"args"`
	Files      map[string]string `json:"files,omitempty"`
	Capture    []string          `json:"capture,omitempty"`
	SortStdout bool              `json:"sortStdout,omitempty"`
	SortAfter  string            `json:"sortAfter,omitempty"`
	Exit       int               `json:"exit"`
	Stdout     string            `json:"stdout"`
	Stderr     string            `json:"stderr"`
	Captured   map[string]string `json:"captured,omitempty"`
}

// runsccmdState is a container state file. The sandbox PID does not exist,
// so the container counts as stopped.
func runsccmdState(id, sandbox, status, owner string) string {
	return `{"id":"` + id + `","spec":{"ociVersion":"1.0.0","process":{"user":{"uid":0,"gid":0},"args":["sh"],"cwd":"/"},"root":{"path":"rootfs"},"annotations":{"a":"b<&>"},"linux":{"resources":{"cpu":{"quota":5000}}}},` +
		`"bundleDir":"/bundles/` + id + `","createdAt":"2024-01-02T03:04:05.123456789Z","owner":"` + owner + `","consoleSocket":"","status":"` + status + `","goferPid":0,` +
		`"sandbox":{"id":"` + sandbox + `","pid":4194000,"netgoferPid":0,"uid":0,"gid":0,"cgroup":{"cgroup":null},"originalOomScoreAdj":0,"registeredMetrics":null,"metricMetadata":null,"metricServerAddress":"","controlSocketPath":"","mountHints":{"mounts":null},"fsRestore":false,"startTime":"0001-01-01T00:00:00Z","noRootContainer":false,"checkpointed":false,"restored":false,"cpuTimeSaved":0,"wallTimeSaved":0},` +
		`"compatCgroup":{"cgroup":null},"saver":{"RootDir":"$CASE/root","ID":{"SandboxID":"` + sandbox + `","ContainerID":"` + id + `"}},"goferMountConfs":null}`
}

// runsccmdFixture is a root directory with two sandboxes: c1 alone, and
// sb2 with a second container c2.
func runsccmdFixture() map[string]string {
	return map[string]string{
		"root/c1_sandbox:c1.state":   runsccmdState("c1", "c1", "stopped", "alice"),
		"root/sb2_sandbox:sb2.state": runsccmdState("sb2", "sb2", "stopped", ""),
		"root/c2_sandbox:sb2.state":  runsccmdState("c2", "sb2", "created", "bob"),
	}
}

func runsccmdCases() []runsccmdCase {
	var cs []runsccmdCase
	add := func(name, bin string, fixture bool, args ...string) *runsccmdCase {
		c := runsccmdCase{Name: name, Bin: bin, Args: args}
		if fixture {
			c.Files = runsccmdFixture()
		}
		cs = append(cs, c)
		return &cs[len(cs)-1]
	}
	root := "--root=$CASE/root"

	// Top-level dispatch, help, and flags.
	add("noargs", "runsc", false)
	add("help", "runsc", false, "help")
	add("dash-help", "runsc", false, "-help")
	add("dash-h", "runsc", false, "--h")
	add("version", "runsc", false, "--version")
	add("help-unknown", "runsc", false, "help", "nosuch")
	add("help-platforms", "runsc", false, "help", "platforms")
	add("help-syscalls", "runsc", false, "help", "syscalls")
	add("help-two", "runsc", false, "help", "list", "extra")
	add("flags", "runsc", false, "flags")
	add("flags-list", "runsc", false, "flags", "list")
	add("flags-unknown", "runsc", false, "flags", "nosuch")
	add("flags-two", "runsc", false, "flags", "a", "b")
	add("bad-top-flag", "runsc", false, "--nosuchflag", "list")
	add("bad-top-value", "runsc", false, "--debug=maybe", "list")
	add("unknown-command", "runsc", false, root, "nosuch")
	commands := []string{
		"checkpoint", "create", "delete", "events", "exec", "kill", "list", "ps", "pause", "restore", "resume", "run",
		"spec", "start", "state", "update", "wait", "do", "fscheckpoint", "port-forward", "read", "sandboxexec", "tar",
		"install", "mitigate", "uninstall", "nvproxy", "trace", "cpu-features", "features", "debug", "profile",
		"statefile", "symbolize", "usage", "read-control", "write-control", "metric-metadata", "export-metrics",
		"metric-server", "gofer", "bwrap", "help", "flags",
	}
	for _, name := range commands {
		add("help-"+name, "runsc", false, "help", name)
	}
	for _, name := range []string{"list", "spec", "kill", "checkpoint", "exec", "debug", "tar", "trace", "profile"} {
		add(name+"-dash-help", "runsc", false, root, name, "--help")
		add(name+"-bad-flag", "runsc", false, root, name, "--nosuchflag")
	}

	// list, state, delete, and the other commands over the fixture.
	add("list", "runsc", true, root, "list")
	add("list-json", "runsc", true, root, "list", "--format=json")
	add("list-quiet", "runsc", true, root, "list", "-quiet")
	add("list-sandbox", "runsc", true, root, "list", "--sandbox").SortStdout = true
	add("list-sandbox-quiet", "runsc", true, root, "list", "--sandbox", "--quiet").SortStdout = true
	add("list-bad-format", "runsc", true, root, "list", "--format=yaml")
	add("list-extra", "runsc", true, root, "list", "c1")
	add("list-empty", "runsc", false, root, "list")
	add("list-empty-json", "runsc", false, root, "list", "--format=json")
	add("state", "runsc", true, root, "state", "c1")
	add("state-prefix", "runsc", true, root, "state", "sb")
	add("state-created", "runsc", true, root, "state", "c2")
	add("state-ambiguous", "runsc", true, root, "state", "c")
	add("state-missing", "runsc", true, root, "state", "nope")
	add("state-noargs", "runsc", true, root, "state")
	add("state-two", "runsc", true, root, "state", "c1", "c2")
	add("delete", "runsc", true, root, "delete", "c1").Capture = []string{"root/c1_sandbox:c1.state"}
	add("delete-sub", "runsc", true, root, "delete", "c2").Capture = []string{"root/c2_sandbox:sb2.state", "root/sb2_sandbox:sb2.state"}
	add("delete-two", "runsc", true, root, "delete", "--force", "c1", "nope", "sb2").Capture = []string{"root/c1_sandbox:c1.state", "root/sb2_sandbox:sb2.state"}
	add("delete-missing", "runsc", true, root, "delete", "nope")
	add("delete-force-missing", "runsc", true, root, "delete", "--force", "nope")
	add("delete-noargs", "runsc", true, root, "delete")
	add("pause", "runsc", true, root, "pause", "c1")
	add("pause-noargs", "runsc", true, root, "pause")
	add("resume", "runsc", true, root, "resume", "c1")
	add("ps", "runsc", true, root, "ps", "c1")
	add("ps-noargs", "runsc", true, root, "ps")
	add("kill", "runsc", true, root, "kill", "c1")
	add("kill-badsig", "runsc", true, root, "kill", "c1", "SIGNOPE")
	add("kill-badnum", "runsc", true, root, "kill", "c1", "99")
	add("kill-modes", "runsc", true, root, "kill", "--all", "--pid=3", "c1")
	add("kill-args", "runsc", true, root, "kill", "c1", "a", "b")
	add("kill-missing", "runsc", true, root, "kill", "nope")
	add("wait", "runsc", true, root, "wait", "c1")
	add("wait-pids", "runsc", true, root, "wait", "--pid=1", "--rootpid=2", "c1")
	add("wait-modes", "runsc", true, root, "wait", "--checkpoint", "--restore", "c1")
	add("wait-checkpoint", "runsc", true, root, "wait", "--checkpoint", "c1")
	add("events-stats", "runsc", true, root, "events", "--stats", "c1")
	add("events-noargs", "runsc", true, root, "events")
	add("start-noargs", "runsc", true, root, "start")
	add("start-missing", "runsc", true, root, "start", "nope")
	add("create-noargs", "runsc", true, root, "create")
	add("create-nobundle", "runsc", true, root, "create", "--bundle=$CASE/nobundle", "c9")
	add("run-nobundle", "runsc", true, root, "run", "--bundle=$CASE/nobundle", "c9")
	add("run-noargs", "runsc", true, root, "run")
	add("exec-nocmd", "runsc", true, root, "exec", "c1")
	add("exec-exclusive", "runsc", true, root, "exec", "--exec-path=/x", "--exec-fd=3", "c1", "ls")
	add("exec-noprocess", "runsc", true, root, "exec", "--process=$CASE/nofile", "c1")
	add("exec-badgid", "runsc", true, root, "exec", "--additional-gids=abc", "c1", "ls")
	add("exec-baduser", "runsc", true, root, "exec", "--user=x:1", "c1", "ls")
	add("checkpoint-noimage", "runsc", true, root, "checkpoint", "c1")
	add("checkpoint-badcompression", "runsc", true, root, "checkpoint", "--compression=zstd", "c1")
	add("checkpoint-badengine", "runsc", true, root, "checkpoint", "--state-engine=nope", "c1")
	add("checkpoint-noargs", "runsc", true, root, "checkpoint")
	add("restore-noimage", "runsc", true, root, "restore", "c1")
	add("restore-noargs", "runsc", true, root, "restore")
	add("restore-baddirectio", "runsc", true, root, "restore", "--direct-io=maybe", "c1")
	add("fscheckpoint-noimage", "runsc", true, root, "fscheckpoint", "c1")
	add("fscheckpoint-emptypath", "runsc", true, root, "fscheckpoint", "--path= ", "c1")
	add("update-badmemory", "runsc", true, root, "update", "--memory=abc", "c1")
	add("update-badshares", "runsc", true, root, "update", "--cpu-share=-1", "c1")
	add("update-rdt", "runsc", true, root, "update", "--l3-cache-schema=x", "c1")
	add("update-noargs", "runsc", true, root, "update")
	add("debug", "runsc", true, root, "debug", "c1")
	add("debug-pid-and-id", "runsc", true, root, "debug", "--pid=5", "c1")
	add("debug-pid-missing", "runsc", true, root, "debug", "--pid=123")
	add("debug-noargs", "runsc", true, root, "debug")
	add("debug-global-profile", "runsc", true, root, "--profile-cpu=/x", "debug", "c1")
	add("usage-noargs", "runsc", true, root, "usage")
	add("read-noargs", "runsc", true, root, "read", "c1")
	add("read-control", "runsc", true, root, "read-control", "c1", "memory", "/", "memory.current")
	add("read-control-args", "runsc", true, root, "read-control", "c1", "memory")
	add("write-control", "runsc", true, root, "write-control", "c1", "memory", "/", "memory.max", "max")
	add("write-control-args", "runsc", true, root, "write-control", "c1")
	add("export-metrics-noargs", "runsc", true, root, "export-metrics")
	add("port-forward-args", "runsc", true, root, "port-forward", "c1")
	add("port-forward-badport", "runsc", true, root, "port-forward", "c1", "abc")
	add("port-forward-badlocal", "runsc", true, root, "port-forward", "c1", "x:80")
	add("port-forward-range", "runsc", true, root, "port-forward", "c1", "8080:70000")
	add("port-forward-stream-badport", "runsc", true, root, "port-forward", "--stream=/x", "c1", "abc")
	add("do-noargs", "runsc", true, root, "do")
	add("sandboxexec-noargs", "runsc", true, root, "sandboxexec")
	add("tar", "runsc", true, root, "tar")
	add("tar-help", "runsc", true, root, "tar", "help")
	add("tar-help-rootfs-upper", "runsc", true, root, "tar", "help", "rootfs-upper")
	add("tar-flags-rootfs-upper", "runsc", true, root, "tar", "flags", "rootfs-upper")
	add("tar-rootfs-upper-noargs", "runsc", true, root, "tar", "rootfs-upper")
	add("tar-rootfs-upper-missing", "runsc", true, root, "tar", "rootfs-upper", "nope")
	add("profile", "runsc", true, root, "profile")
	add("profile-help-cpu", "runsc", true, root, "profile", "help", "cpu")
	add("profile-cpu", "runsc", true, root, "profile", "cpu", "c1")
	add("profile-heap-noargs", "runsc", true, root, "profile", "heap")
	add("profile-cpu-missing", "runsc", true, root, "profile", "cpu", "nope")
	add("trace", "runsc", true, root, "trace")
	add("trace-help-create", "runsc", true, root, "trace", "help", "create")
	add("trace-metadata", "runsc", true, root, "trace", "metadata").SortAfter = "SINKS ("
	add("trace-create-noconfig", "runsc", true, root, "trace", "create", "c1")
	add("trace-delete-noname", "runsc", true, root, "trace", "delete", "c1")
	add("trace-list-noargs", "runsc", true, root, "trace", "list")
	add("trace-procfs-missing", "runsc", true, root, "trace", "procfs", "nope")
	add("nvproxy", "runsc", false, root, "nvproxy")
	add("metric-metadata", "runsc", false, root, "metric-metadata")
	add("metric-server", "runsc", false, root, "metric-server")
	add("symbolize", "runsc", false, root, "symbolize")
	add("gofer-noflags", "runsc", false, root, "gofer", "c1")
	add("mitigate-dryrun", "runsc", false, root, "mitigate", "--dryrun")
	add("mitigate-args", "runsc", false, root, "mitigate", "x")
	// "features" is left out: its capability list comes from Go map order.
	add("bwrap-version", "runsc", false, root, "bwrap", "--version")

	// spec writes a starter bundle.
	add("spec", "runsc", false, root, "spec", "--bundle=$CASE").Capture = []string{"config.json"}
	add("spec-args", "runsc", false, root, "spec", "--bundle=$CASE", "--cwd=/work", "--netns=/var/run/netns/x", "--", "/bin/echo", "a<b>&").Capture = []string{"config.json"}
	exists := add("spec-exists", "runsc", false, root, "spec", "--bundle=$CASE")
	exists.Files = map[string]string{"config.json": "{}"}
	add("spec-nodir", "runsc", false, root, "spec", "--bundle=$CASE/missing")

	// install and uninstall edit a Docker daemon configuration.
	inst := []string{"--download-sidecars=NEVER", "--require-sidecars=NEVER", "--config_file=$CASE/etc/daemon.json"}
	add("install-new", "runsc", false, append([]string{root, "install"}, inst...)...).Capture = []string{"etc/daemon.json", "etc/daemon.json~"}
	c := add("install-existing", "runsc", false, append([]string{root, "install", "--runtime=gvx", "--experimental", "--cgroupdriver=systemd"}, append(inst, "--", "--debug", "--x=<y>")...)...)
	c.Files = map[string]string{"etc/daemon.json": `{"runtimes":{"gvx":{"path":"/old"},"other":{"path":"/o","runtimeArgs":["a"]}},"exec-opts":["native.cgroupdriver=cgroupfs","x=y",3],"log-level":"warn","n":1.5e30,"m":12345678,"z":null,"u":"\u2028<"}`}
	c.Capture = []string{"etc/daemon.json", "etc/daemon.json~"}
	c = add("install-noclobber", "runsc", false, append([]string{root, "install", "--runtime=gvx", "--clobber=false", "--cgroupdriver=systemd"}, inst...)...)
	c.Files = map[string]string{"etc/daemon.json": `{"runtimes":{"gvx":{"path":"/old"}},"exec-opts":["native.cgroupdriver=cgroupfs"]}`}
	c.Capture = []string{"etc/daemon.json"}
	c = add("install-badjson", "runsc", false, append([]string{root, "install"}, inst...)...)
	c.Files = map[string]string{"etc/daemon.json": `{"runtimes":`}
	add("install-badplatform", "runsc", false, append([]string{root, "--platform=nope", "install"}, inst...)...)
	c = add("uninstall", "runsc", false, root, "uninstall", "--runtime=gvx", "--config_file=$CASE/daemon.json")
	c.Files = map[string]string{"daemon.json": `{"runtimes":{"gvx":{"path":"/old"},"runsc":{"path":"/r"}}}`}
	c.Capture = []string{"daemon.json"}
	c = add("uninstall-missing", "runsc", false, root, "uninstall", "--config_file=$CASE/daemon.json")
	c.Files = map[string]string{"daemon.json": `{"runtimes":{"gvx":{"path":"/old"}}}`}
	add("uninstall-nofile", "runsc", false, root, "uninstall", "--config_file=$CASE/daemon.json")

	// statefile reads metadata itself and forwards the rest to the Sentry.
	sf := "$STATEFILES/none-nokey.bin"
	add("statefile-list", "runsc", false, root, "statefile", "--list", sf).SortStdout = true
	add("statefile-get", "runsc", false, root, "statefile", "--get", "a", sf)
	add("statefile-get-html", "runsc", false, root, "statefile", "--get", "compression", "--html", "$STATEFILES/time.bin")
	add("statefile-get-missing", "runsc", false, root, "statefile", "--get", "nope", sf)
	add("statefile-list-get", "runsc", false, root, "statefile", "--list", "--get", "a", sf)
	add("statefile-bitmask", "runsc", false, root, "statefile", "--bitmask", "--get", "a", sf)
	add("statefile-badfile", "runsc", false, root, "statefile", "--list", "$STATEFILES/bad-key.bin")
	add("statefile-nofile", "runsc", false, root, "statefile", "--list", "$CASE/nope")
	add("statefile-noargs", "runsc", false, root, "statefile", "--list")
	add("statefile-forward", "runsc", false, root, "statefile", sf)

	// The Sentry binary.
	add("sentry-help", "gvisor_sentry", false, "help")
	add("sentry-boot-noflags", "gvisor_sentry", false, root, "boot", "c1")
	add("sentry-help-boot", "gvisor_sentry", false, "help", "boot")
	add("sentry-help-nvproxy", "gvisor_sentry", false, "help", "nvproxy")
	add("sentry-nvproxy", "gvisor_sentry", false, root, "nvproxy")
	add("sentry-statefile-list", "gvisor_sentry", false, root, "statefile", "--list", sf).SortStdout = true
	add("sentry-symbolize", "gvisor_sentry", false, root, "symbolize")
	add("sentry-symbolize-args", "gvisor_sentry", false, root, "symbolize", "x")

	// statefile --output writes the metadata result through a staged file.
	add("statefile-output", "runsc", false, root, "statefile", "--get", "a", "--output=$CASE/out", sf).Capture = []string{"out"}
	c = add("statefile-output-existing", "runsc", false, root, "statefile", "--get", "compression", "--html", "--output=$CASE/out", "$STATEFILES/time.bin")
	c.Files = map[string]string{"out": "old"}
	c.Capture = []string{"out"}
	c = add("statefile-output-missing-key", "runsc", false, root, "statefile", "--get", "nope", "--output=$CASE/out", sf)
	c.Files = map[string]string{"out": "old"}
	c.Capture = []string{"out"}
	add("statefile-output-new-missing-key", "runsc", false, root, "statefile", "--get", "nope", "--output=$CASE/out", sf).Capture = []string{"out"}
	add("statefile-output-dir", "runsc", false, root, "statefile", "--get", "a", "--output=$CASE", sf)
	add("statefile-output-noinput", "runsc", false, root, "statefile", "--get", "a", "--output=$CASE/out", "$CASE/nope").Capture = []string{"out"}

	// The Sentry prints whole state files.
	add("sentry-statefile-print", "gvisor_sentry", false, root, "statefile", "$STATEFILES/time-whole.bin")
	add("sentry-statefile-print-html", "gvisor_sentry", false, root, "statefile", "--html", "$STATEFILES/time-whole.bin")
	add("sentry-statefile-print-none", "gvisor_sentry", false, root, "statefile", "$STATEFILES/none-nokey.bin")
	add("sentry-statefile-print-empty", "gvisor_sentry", false, root, "statefile", "$STATEFILES/empty-nokey.bin")
	add("sentry-statefile-print-badkey", "gvisor_sentry", false, root, "statefile", "$STATEFILES/bad-key.bin")
	add("sentry-statefile-print-badcomp", "gvisor_sentry", false, root, "statefile", "$STATEFILES/bad-compression.bin")
	add("sentry-statefile-print-flate", "gvisor_sentry", false, root, "statefile", "$STATEFILES/flate-nokey.bin")
	add("sentry-statefile-print-output", "gvisor_sentry", false, root, "statefile", "--output=$CASE/out", "$STATEFILES/time-whole.bin").Capture = []string{"out"}
	return cs
}

func goldenRunscCmd(dir string) error {
	tmp, err := os.MkdirTemp("", "runsccmd_build_")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	bin := filepath.Join(tmp, "bin")
	if err := runsccmdBuild(tmp, bin); err != nil {
		return err
	}
	statefiles, err := filepath.Abs(filepath.Join("..", "tests", "golden", "statefile"))
	if err != nil {
		return err
	}
	out, err := os.Create(filepath.Join(dir, "cases.jsonl"))
	if err != nil {
		return err
	}
	w := bufio.NewWriter(out)
	for _, c := range runsccmdCases() {
		if err := runsccmdRun(&c, bin, statefiles); err != nil {
			out.Close()
			return fmt.Errorf("%s: %w", c.Name, err)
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
	if err := out.Close(); err != nil {
		return err
	}
	return runsccmdMetricMetadata(dir, bin)
}

// runsccmdDetrand matches the extra space that prototext inserts after a
// field name in some builds (internal/detrand).
var runsccmdDetrand = regexp.MustCompile(`(?m)^( *[A-Za-z_][A-Za-z0-9_]*:)  `)

// runsccmdMetricMetadata records "gvisor_sentry metric-metadata": the
// registration of every metric the Sentry binary creates. Go prints the
// metrics in map order, so the top-level metrics blocks are sorted; each
// block keeps its lines. The C# port runs the command in a child process,
// because metric.Initialize can run once per process.
func runsccmdMetricMetadata(dir, bin string) error {
	cmd := exec.Command(filepath.Join(bin, "gvisor_sentry"), "metric-metadata")
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "TZ=UTC"}
	cmd.WaitDelay = time.Minute
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	b, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("metric-metadata: %v: %s", err, stderr.String())
	}
	return os.WriteFile(filepath.Join(dir, "metric-metadata.txt"), []byte(runsccmdSortMetricBlocks(runsccmdDetrand.ReplaceAllString(string(b), "$1 "))), 0o644)
}

// runsccmdSortMetricBlocks sorts the consecutive top-level "metrics: {"
// blocks of a multi-line prototext MetricRegistration. A block runs from its
// opening line to the next line at column zero.
func runsccmdSortMetricBlocks(s string) string {
	lines := strings.SplitAfter(s, "\n")
	var out []string
	var blocks []string
	cur := ""
	flush := func() {
		if cur != "" {
			blocks = append(blocks, cur)
			cur = ""
		}
	}
	for _, l := range lines {
		top := l != "" && l[0] != ' '
		switch {
		case top && strings.HasPrefix(l, "metrics: {"):
			flush()
			cur = l
		case cur != "" && !top:
			cur += l
		case cur != "" && l == "}\n":
			cur += l
			flush()
		default:
			flush()
			sort.Strings(blocks)
			out = append(out, blocks...)
			blocks = nil
			out = append(out, l)
		}
	}
	flush()
	sort.Strings(blocks)
	out = append(out, blocks...)
	return strings.Join(out, "")
}

// runsccmdBuild builds runsc and the Sentry binary in a nested module, which
// resolves the runsc dependencies the oracle module does not carry.
func runsccmdBuild(tmp, bin string) error {
	oracleDir, err := os.Getwd()
	if err != nil {
		return err
	}
	refs := filepath.Join(oracleDir, "..", ".references")
	mod, err := os.ReadFile(filepath.Join(oracleDir, "go.mod"))
	if err != nil {
		return err
	}
	m := strings.Replace(string(mod), "module gvx.oracle\n", "module z.gfire.dev/gvx/runsccmdshadow\n", 1)
	m = strings.Replace(m, "=> ../.references", "=> "+refs, 1)
	modDir := filepath.Join(tmp, "mod")
	if err := os.MkdirAll(modDir, 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte(m), 0o644); err != nil {
		return err
	}
	sum, err := os.ReadFile(filepath.Join(oracleDir, "go.sum"))
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(modDir, "go.sum"), sum, 0o644); err != nil {
		return err
	}
	for _, b := range [][2]string{{"runsc", "z.gfire.dev/gvx/runsc"}, {"gvisor_sentry", "z.gfire.dev/gvx/runsc/cmd/sentry"}} {
		cmd := exec.Command("go", "build", "-o", filepath.Join(bin, b[0]), b[1])
		cmd.WaitDelay = time.Minute
		cmd.Dir = modDir
		// The C# port has no cgo; match config.CgoEnabled.
		cmd.Env = append(os.Environ(), "GOFLAGS=-mod=mod", "CGO_ENABLED=0")
		// A cross kit of the sandbox harness (GVX_E2E_GOARCH) builds for
		// its architecture.
		if a := os.Getenv("GVX_E2E_GOARCH"); a != "" {
			cmd.Env = append(cmd.Env, "GOOS=linux", "GOARCH="+a)
		}
		var stderr bytes.Buffer
		cmd.Stdout = os.Stdout
		cmd.Stderr = &stderr
		if err := runNested(cmd); err != nil {
			return fmt.Errorf("building %s: %v: %s", b[0], err, stderr.String())
		}
	}
	return nil
}

var runsccmdLogTime = regexp.MustCompile(`(?m)^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2} `)

// runsccmdRun runs one case in a fresh case directory and records its outputs.
func runsccmdRun(c *runsccmdCase, bin, statefiles string) error {
	caseDir, err := os.MkdirTemp("", "runsccmd_case_")
	if err != nil {
		return err
	}
	defer os.RemoveAll(caseDir)
	expand := func(s string) string {
		s = strings.ReplaceAll(s, "$CASE", caseDir)
		return strings.ReplaceAll(s, "$STATEFILES", statefiles)
	}
	names := make([]string, 0, len(c.Files))
	for name := range c.Files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		p := filepath.Join(caseDir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(p, []byte(expand(c.Files[name])), 0o644); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(filepath.Join(caseDir, "root"), 0o755); err != nil {
		return err
	}
	exe := filepath.Join(bin, c.Bin)
	args := make([]string, len(c.Args))
	for i, a := range c.Args {
		args[i] = expand(a)
	}
	cmd := exec.Command(exe, args...)
	cmd.Dir = caseDir
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "TZ=UTC", "HOME=" + caseDir}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	cmd.WaitDelay = time.Minute
	err = cmd.Run()
	c.Exit = 0
	if ee, ok := err.(*exec.ExitError); ok {
		c.Exit = ee.ExitCode()
	} else if err != nil {
		return err
	}
	norm := func(s string) string {
		s = strings.ReplaceAll(s, exe, "$EXE")
		s = strings.ReplaceAll(s, bin, "$BIN")
		s = strings.ReplaceAll(s, caseDir, "$CASE")
		s = strings.ReplaceAll(s, statefiles, "$STATEFILES")
		return runsccmdLogTime.ReplaceAllString(s, "$$TIME ")
	}
	c.Stdout = norm(stdout.String())
	if c.SortStdout {
		lines := strings.SplitAfter(c.Stdout, "\n")
		sort.Strings(lines)
		c.Stdout = strings.Join(lines, "")
	}
	if c.SortAfter != "" {
		if i := strings.Index(c.Stdout, "\n"+c.SortAfter); i >= 0 {
			j := i + 1 + strings.Index(c.Stdout[i+1:], "\n") + 1
			lines := strings.SplitAfter(c.Stdout[j:], "\n")
			sort.Strings(lines)
			c.Stdout = c.Stdout[:j] + strings.Join(lines, "")
		}
	}
	c.Stderr = norm(stderr.String())
	for _, name := range c.Capture {
		b, err := os.ReadFile(filepath.Join(caseDir, name))
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return err
		}
		if c.Captured == nil {
			c.Captured = map[string]string{}
		}
		c.Captured[name] = norm(string(b))
	}
	return nil
}
