package main

// Whole-system golden data of pkg/gvx: oracle/gvxbootdriver boots sandboxes
// through pkg/gvx and runs the static guest probe of oracle/sandboxprobe; the
// step records what each run prints and its exit status.
// tests/Gvx.Tests/GvxBootE2ETests.cs runs the C# twin (tools/Gvx.SdkBoot.Cli)
// on the same kit and compares.
//
// Every run goes through `unshare -m --propagation private`: a sandbox must
// never boot in the mount namespace of the session. Running sandboxes needs
// root on a Linux amd64 host; any other host keeps the committed data.
//
// `go run . gvxboot-kit DIR` builds the same kit: the Go driver (DIR/go),
// the probe (DIR/sandboxprobe), the root file system layer (DIR/rootfs.tar),
// and a host directory for bind mounts (DIR/hostdir).
//
// cases.jsonl holds one case per line: its driver arguments ($KIT names the
// kit directory), the outputs, and the exit status. A case with "then" boots
// the driver again with each further argument list after the first exits;
// its outputs concatenate and its exit status is the last one. Volume cases
// use it to check that data persists across boots. Each case runs twice; the
// step fails when the two runs differ.

import (
	"archive/tar"
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
)

func init() { registerGolden("gvxboot", goldenGvxBoot) }

type gvxBootCase struct {
	Name string   `json:"name"`
	Args []string `json:"args"`
	// Then lists the arguments of further boots, run in order after Args.
	Then [][]string `json:"then,omitempty"`
	// Stdin is written to the driver; empty means /dev/null.
	Stdin  string `json:"stdin,omitempty"`
	Exit   int    `json:"exit"`
	Stdout string `json:"stdout"`
	Stderr string `json:"stderr"`
}

// gvxBootCases are the workloads. Each runs on systrap.
func gvxBootCases() []gvxBootCase {
	probe := "$KIT/sandboxprobe"
	return []gvxBootCase{
		{Name: "binary-exit-status", Args: []string{"-binary", probe, "--", "exit", "3", "to", "stderr"}},
		{Name: "binary-identity", Args: []string{"-binary", probe, "-hostname", "probehost", "-env", "PATH=/bin", "--", "identity"}},
		{Name: "binary-checks", Args: []string{"-binary", probe, "--", "procfs", "tmpfs", "pipe", "unix", "signal", "threads", "mmap", "time"}},
		{Name: "binary-exec", Args: []string{"-binary", probe, "--", "exec"}},
		{Name: "layer-rootfs", Args: []string{"-layer", "$KIT/rootfs.tar", "--", "/sandboxprobe", "rootfs-read", "rootfs-write"}},
		{Name: "layer-path-lookup", Args: []string{"-layer", "$KIT/rootfs.tar", "-env", "PATH=/usr/bin:/", "--", "sandboxprobe", "exit", "0", "found"}},
		{Name: "layer-missing-executable", Args: []string{"-layer", "$KIT/rootfs.tar", "--", "/nonexistent"}},
		{Name: "layer-user", Args: []string{"-layer", "$KIT/rootfs.tar", "-user", "1000:1000", "-workdir", "/tmp", "--", "/sandboxprobe", "identity", "tmpfs"}},
		{Name: "bind-mount", Args: []string{"-layer", "$KIT/rootfs.tar", "-mount", "type=bind,src=$KIT/hostdir,dst=/host,ro", "--", "/sandboxprobe", "stat", "/host", "/host/file.txt"}},
		{Name: "tmpfs-mount", Args: []string{"-binary", probe, "-tmpfs", "/scratch:size=16m", "--", "stat", "/scratch"}},
		{Name: "readonly-root", Args: []string{"-layer", "$KIT/rootfs.tar", "-readonly-root", "--", "/sandboxprobe", "rootfs-write"}},
		{Name: "stdin-pipe", Args: []string{"-stdin", "-layer", "$KIT/rootfs.tar", "--", "/sandboxprobe", "child", "echo", "x"}, Stdin: "data on stdin\n"},
		{Name: "stdin-none", Args: []string{"-layer", "$KIT/rootfs.tar", "--", "/sandboxprobe", "child", "echo", "y"}},
		{Name: "exit-seven", Args: []string{"-binary", probe, "--", "child", "exit7"}},
		{Name: "exit-signal", Args: []string{"-binary", probe, "--", "child", "sigterm"}},
		{Name: "nat-loopback", Args: []string{"-network", "nat", "-binary", probe, "--", "tcp", "udp", "netif"}},
		{Name: "lockdown-none", Args: []string{"-lockdown", "-binary", probe, "--", "exit", "0", "locked"}},
		{Name: "volume-persist", Args: []string{"-volume-dir", "$KIT/vol-persist", "-reset-volume-dir", "-layer", "$KIT/rootfs.tar", "-mount", "type=volume,src=data,dst=/data", "--", "/sandboxprobe", "fs", "statfs:/data", "ls:/data", "write:/data/note.txt:hello volume", "mkdir:/data/dir", "big:/data/dir/big.bin:200000"},
			Then: [][]string{
				{"-volume-dir", "$KIT/vol-persist", "-layer", "$KIT/rootfs.tar", "-mount", "type=volume,src=data,dst=/data", "--", "/sandboxprobe", "fs", "ls:/data", "cat:/data/note.txt", "append:/data/note.txt: again", "rm:/data/dir/big.bin"},
				{"-volume-dir", "$KIT/vol-persist", "-layer", "$KIT/rootfs.tar", "-volume", "data:/data:ro", "--", "/sandboxprobe", "fs", "cat:/data/note.txt", "ls:/data/dir", "write:/data/ro.txt:x"},
			}},
		{Name: "volume-ephemeral", Args: []string{"-volume-dir", "$KIT/vol-eph", "-reset-volume-dir", "-binary", probe, "-mount", "type=volume,dst=/scratch,ephemeral,size=32m", "--", "fs", "statfs:/scratch", "ls:/scratch", "write:/scratch/a:ephemeral", "cat:/scratch/a", "big:/scratch/b:1000000"},
			Then: [][]string{
				{"-volume-dir", "$KIT/vol-eph", "-binary", probe, "-mount", "type=volume,dst=/scratch,ephemeral", "--", "fs", "ls:/scratch"},
			}},
		{Name: "root-volume", Args: []string{"-volume-dir", "$KIT/vol-root", "-reset-volume-dir", "-root-volume", "rootvol", "-layer", "$KIT/rootfs.tar", "--", "/sandboxprobe", "fs", "cat:/data/hello.txt", "write:/data/hello.txt:changed", "write:/marker:root volume", "rm:/data/link"},
			Then: [][]string{
				{"-volume-dir", "$KIT/vol-root", "-root-volume", "rootvol", "-layer", "$KIT/rootfs.tar", "--", "/sandboxprobe", "fs", "cat:/data/hello.txt", "cat:/marker", "ls:/data"},
				{"-volume-dir", "$KIT/vol-root", "-layer", "$KIT/rootfs.tar", "--", "/sandboxprobe", "fs", "cat:/data/hello.txt", "ls:/data"},
			}},
		{Name: "overlay-volume-upper", Args: []string{"-volume-dir", "$KIT/vol-ov", "-reset-volume-dir", "-layer", "$KIT/rootfs.tar", "-mount", "type=overlay,src=$KIT/hostdir/,dst=/ov,upper=ovup", "--", "/sandboxprobe", "fs", "ls:/ov", "cat:/ov/file.txt", "write:/ov/file.txt:overlaid", "write:/ov/new.txt:new"},
			Then: [][]string{
				{"-volume-dir", "$KIT/vol-ov", "-layer", "$KIT/rootfs.tar", "-mount", "type=overlay,src=$KIT/hostdir/,dst=/ov,upper=ovup", "--", "/sandboxprobe", "fs", "ls:/ov", "cat:/ov/file.txt", "cat:/ov/new.txt"},
				{"-volume-dir", "$KIT/vol-ov", "-layer", "$KIT/rootfs.tar", "-mount", "type=bind,src=$KIT/hostdir,dst=/host,ro", "--", "/sandboxprobe", "fs", "cat:/host/file.txt"},
			}},
		{Name: "volume-lockdown", Args: []string{"-lockdown", "-volume-dir", "$KIT/vol-lock", "-reset-volume-dir", "-binary", probe, "-mount", "type=volume,src=locked,dst=/v", "--", "fs", "write:/v/f:locked", "big:/v/g:300000"},
			Then: [][]string{
				{"-lockdown", "-volume-dir", "$KIT/vol-lock", "-binary", probe, "-mount", "type=volume,src=locked,dst=/v", "--", "fs", "cat:/v/f", "ls:/v"},
			}},
		{Name: "unix-forward", Args: []string{"-host-echo", "$KIT/uf-host.sock", "-unix-forward", "/run/host.sock=$KIT/uf-host.sock,mode=0600", "-unix-forward", "/var/x/y.sock=$KIT/uf-host.sock,uid=1000,gid=1000", "-binary", probe, "--", "fs", "mode:/run/host.sock", "mode:/var/x/y.sock", "dial:/run/host.sock:ping", "dial:/var/x/y.sock:second"}},
		{Name: "publish-unix", Args: []string{"-publish-unix", "$KIT/pub.sock=/tmp/guest.sock", "-host-dial", "$KIT/pub.sock:hello guest", "-binary", probe, "--", "fs", "serve:/tmp/guest.sock:1"}},
		{Name: "control", Args: ctlArgs([]string{"-control", "$KIT/ctl.sock", "-layer", "$KIT/rootfs.tar"},
			`sandbox.events {"filters":["type=mount","type=exec","type=lifecycle","type=resource","type=proc","type=debug","type=unix_forward"]}`,
			`system.ping`, `sandbox.inspect`, `sandbox.stats`, `kernel.log {"tail":1}`,
			`exec.start {"argv":["/sandboxprobe","child","echo","a"],"stdin":true,"env":["X=1"]}`,
			`exec.start {"argv":["/nonexistent"]}`, `exec.start {"argv":[]}`,
			`fs.export {"path":"/data"}`, `fs.export {"path":"/data/link"}`, `fs.stat {"path":"/data/link"}`, `fs.stat {"path":"/data/link","follow_link":true}`, `fs.stat {"path":"/nope"}`, `fs.stat {"path":""}`,
			`mount.add {"type":"tmpfs","target":"/mnt/t","tmpfs_size_bytes":8388608}`, `mount.add {"type":"tmpfs","target":"/mnt/t"}`, `mount.add {"type":"bogus","target":"/x"}`,
			`fs.import {"dest_path":"/mnt/t"}`, `fs.stat {"path":"/mnt/t/imp/a.txt"}`, `fs.stat {"path":"/mnt/t/imp/l","follow_link":true}`, `fs.export {"path":"/mnt/t/imp/h"}`, `fs.import {"dest_path":"/nope"}`,
			`exec.start {"argv":["/sandboxprobe","fs","cat:/mnt/t/imp/a.txt","cat:/mnt/t/imp/sub/b.txt","mode:/mnt/t/imp/a.txt","ls:/mnt/t/imp"]}`,
			`mount.remount {"target":"/mnt/t","read_only":true}`, `exec.start {"argv":["/sandboxprobe","fs","write:/mnt/t/x:y"]}`, `mount.list`, `mount.remove {"target":"/mnt/t"}`, `mount.remove {"target":"/mnt/t"}`,
			`mount.add {"type":"bind","source":"$KIT/hostdir","target":"/host","read_only":true}`, `exec.start {"argv":["/sandboxprobe","fs","cat:/host/file.txt"]}`, `mount.list`, `mount.remove {"target":"/host"}`,
			`net.unix_forward {"guest_path":"/run/cf.sock"}`, `net.unix_forward {"guest_path":"/run/cf.sock"}`, `net.unix_forward {"guest_path":"rel"}`, `events.wait 14`, `proc.list`,
			`exec.start {"argv":["/sandboxprobe","fs","dial:/run/cf.sock:hello"]}`, `net.unix_accept {"conn_id":77}`,
			`lifecycle.pause`, `lifecycle.pause`, `exec.start {"argv":["/sandboxprobe"]}`, `lifecycle.unpause`, `lifecycle.unpause`,
			`resource.update {"pids_limit":100,"cpu_millis":500}`, `resource.update {"memory_bytes":1}`, `resource.update {"tuning":{"bogus":"1"}}`, `resource.update {"tuning":{"net.udp.idle_timeout":"45s"}}`,
			`resource.update {"cpu_quota_usec":20000,"cpu_period_usec":50000}`, `resource.update {"isolate_lan":true}`,
			`proc.signal {"signal":"SIGCONT"}`, `proc.signal {"pid":999}`, `proc.signal {"signal":"BOGUS"}`,
			`debug.log_level {"level":"info"}`, `debug.log_level {"level":"loud"}`, `port.list`, `net.policy_get`, `lifecycle.checkpoint {}`, `no.such`,
			`events.wait 9`, `lifecycle.stop {"timeout_ms":-1}`, `lifecycle.stop {"signal":"SIGTERM"}`,
		)("/sandboxprobe", "child", "sleep", "30")},
		{Name: "control-lockdown", Args: ctlArgs([]string{"-lockdown", "-control", "$KIT/ctl2.sock", "-binary", probe},
			`system.ping`, `sandbox.inspect`, `sandbox.stats`, `exec.start {"argv":["/bin/app","child","echo","locked"],"stdin":true}`,
			`mount.add {"type":"bind","source":"$KIT/hostdir","target":"/host"}`, `mount.add {"type":"volume","target":"/v"}`, `mount.add {"type":"tmpfs","target":"/mnt/t"}`,
			`fs.import {"dest_path":"/mnt/t","archive":true}`, `fs.export {"path":"/mnt/t/imp/a.txt"}`, `fs.stat {"path":"/mnt/t/imp/a.txt"}`,
			`net.unix_forward {"guest_path":"/run/l.sock","mode":384}`, `exec.start {"argv":["/bin/app","fs","mode:/run/l.sock","dial:/run/l.sock:locked hello"]}`,
			`port.add {"specs":["8080:80"]}`, `port.remove {"all_dynamic":true}`, `port.remove {"specs":["9"]}`,
			`lifecycle.stop {"signal":"SIGKILL"}`,
		)("child", "sleep", "30")},
		{Name: "control-ports", Args: ctlArgs([]string{"-control", "$KIT/ctl3.sock", "-binary", probe, "-publish-unix", "$KIT/pub3.sock=/tmp/g3.sock", "-host-dial", "$KIT/dyn.sock:dyn hello"},
			`port.list`, `port.add {"specs":["unix:$KIT/dyn.sock:unix:/tmp/g4.sock"]}`, `port.add {"specs":["unix:$KIT/dyn.sock:unix:/tmp/g4.sock"]}`, `port.add {"specs":["8080:80"]}`, `port.add {"specs":["bogus"]}`, `port.list`,
			`exec.start {"argv":["/bin/app","fs","serve:/tmp/g4.sock:1"]}`,
			`port.remove {"specs":["unix:$KIT/dyn.sock"]}`, `port.remove {"specs":["unix:$KIT/pub3.sock"]}`, `port.remove {}`, `port.list`,
			`net.dial {"guest_port":80}`, `net.dial {"proto":"udp","guest_port":80}`, `net.dial {}`,
			`lifecycle.stop {"signal":"SIGKILL"}`,
		)("child", "sleep", "30")},
		{Name: "ext-lifecycle", Args: []string{"-ext", "a:topo,helper", "-ext", "b:topo", "-binary", probe, "--", "fs", "ls:/sys/class/gvxext", "cat:/sys/class/gvxext/a/hello", "cat:/sys/class/gvxext/b/hello"}},
		{Name: "ext-lockdown-helper", Args: []string{"-lockdown", "-ext", "h:helper", "-binary", probe, "--", "exit", "0", "locked"}},
		{Name: "ext-duplicate", Args: []string{"-ext", "d", "-ext", "d", "-binary", probe, "--", "exit", "0", "x"}},
		{Name: "ext-validate-fail", Args: []string{"-ext", "ok", "-ext", "v:validatefail", "-binary", probe, "--", "exit", "0", "x"}},
		// The guest probe runs without async preemption: a SIGURG that
		// interrupts a task blocked on an rpcfs RPC restarts the syscall, which
		// repeats the request and makes the request log differ between runs.
		// Go lists rpcfs mounts in map order, so mount.list runs while at most
		// one is served.
		// Every Go process stats each mount root when its runtime reads
		// /proc/self/mountinfo at startup, so the script waits until the init
		// runtime has started (init.wait) before it serves a mount.
		{Name: "control-rpcfs", Args: ctlArgs([]string{"-control", "$KIT/ctl4.sock", "-layer", "$KIT/rootfs.tar"},
			`init.wait`, `sandbox.events {"filters":["type=mount"]}`,
			`mount.serve {"target":"/mnt/rpc","label":"/host/rpc"}`, `mount.serve {"target":"/mnt/rpc"}`, `mount.serve {"target":"rel"}`, `mount.list`,
			`exec.start {"env":["GODEBUG=asyncpreemptoff=1"],"argv":["/sandboxprobe","fs","ls:/mnt/rpc","cat:/mnt/rpc/hello.txt","cat:/mnt/rpc/link","mode:/mnt/rpc/sub/a.txt","statfs:/mnt/rpc"]}`, `rpcfs.log`,
			`exec.start {"env":["GODEBUG=asyncpreemptoff=1"],"argv":["/sandboxprobe","fs","write:/mnt/rpc/new.txt:written by guest","append:/mnt/rpc/new.txt: more","cat:/mnt/rpc/new.txt","mkdir:/mnt/rpc/d","rm:/mnt/rpc/sub/a.txt","ls:/mnt/rpc/sub","rm:/mnt/rpc/d","cat:/mnt/rpc/nope"]}`, `rpcfs.log`,
			`mount.remount {"target":"/mnt/rpc","read_only":true}`, `exec.start {"env":["GODEBUG=asyncpreemptoff=1"],"argv":["/sandboxprobe","fs","write:/mnt/rpc/x:y","cat:/mnt/rpc/new.txt"]}`, `rpcfs.log`,
			`mount.serve {"target":"/mnt/one","single_file":true,"read_only":true,"label":"one"}`,
			`exec.start {"env":["GODEBUG=asyncpreemptoff=1"],"argv":["/sandboxprobe","fs","cat:/mnt/one","write:/mnt/one:z","mode:/mnt/one"]}`, `rpcfs.log`,
			`mount.remove {"target":"/mnt/one"}`,
			`mount.attach {"type":"bind","source":"$KIT/hostdir","target":"/attach","read_only":true}`,
			`mount.attach {"type":"bind","source":"$KIT/hostdir","single_file_name":"file.txt","target":"/attach1.txt"}`,
			`mount.attach {"type":"bind","source":"$KIT/hostdir","single_file_name":"nope","target":"/attach2"}`,
			`exec.start {"env":["GODEBUG=asyncpreemptoff=1"],"argv":["/sandboxprobe","fs","ls:/attach","cat:/attach/file.txt","cat:/attach1.txt","write:/attach/x:y"]}`, `mount.list`,
			`mount.remove {"target":"/attach"}`, `mount.remove {"target":"/attach1.txt"}`,
			`mount.unserve /mnt/rpc`, `mount.list`, `rpcfs.log`, `events.wait 9`,
			`lifecycle.stop {"signal":"SIGKILL"}`,
		)("/sandboxprobe", "child", "sleep", "30")},
		// The checkpoint probe builds state, prints "before", and waits; the
		// script checkpoints it into a bundle, which stops the guest. Each
		// further boot restores the bundle in a new process: with the binary
		// as the layer source, from the layer cache alone, and locked down.
		{Name: "checkpoint-restore", Args: ctlArgs([]string{"-control", "$KIT/ckr.sock", "-checkpoint-dir", "$KIT/ckr", "-binary", probe},
			`system.ping`, `sleep 2000`, `lifecycle.checkpoint {"dir":"/elsewhere"}`, `lifecycle.checkpoint {"dir":"$KIT/ckr"}`,
		)("ckp"),
			Then: [][]string{
				{"-delay", "1500", "-binary", probe, "-restore", "$KIT/ckr"},
				{"-restore", "$KIT/ckr"},
				{"-lockdown", "-binary", probe, "-restore", "$KIT/ckr"},
			}},
		// A guest console survives a checkpoint: the restored terminal
		// writes the probe's later output to the new process.
		{Name: "checkpoint-tty", Args: ctlArgs([]string{"-tty", "-control", "$KIT/ckt.sock", "-checkpoint-dir", "$KIT/ckt", "-binary", probe},
			`system.ping`, `sleep 2000`, `lifecycle.checkpoint {"dir":"$KIT/ckt"}`,
		)("ckp"),
			Then: [][]string{
				{"-delay", "1500", "-tty", "-binary", probe, "-restore", "$KIT/ckt"},
			}},
		// An rpcfs mount that a control stream serves survives a checkpoint
		// detached: the restored guest reads EIO until a new mount.serve
		// reattaches the mount. As in control-rpcfs, init.wait comes first.
		{Name: "checkpoint-rpcfs", Args: ctlArgs([]string{"-control", "$KIT/ckf.sock", "-checkpoint-dir", "$KIT/ckf", "-layer", "$KIT/rootfs.tar"},
			`init.wait`, `mount.serve {"target":"/mnt/rpc","label":"/host/rpc"}`,
			`exec.start {"env":["GODEBUG=asyncpreemptoff=1"],"argv":["/sandboxprobe","fs","ls:/mnt/rpc","cat:/mnt/rpc/hello.txt"]}`, `rpcfs.log`,
			`lifecycle.checkpoint {"dir":"$KIT/ckf"}`, `mount.list`,
		)("/sandboxprobe", "child", "sleep", "30"),
			Then: [][]string{
				ctlArgs([]string{"-delay", "1500", "-control", "$KIT/ckf2.sock", "-layer", "$KIT/rootfs.tar", "-restore", "$KIT/ckf"},
					`mount.list`,
					`exec.start {"env":["GODEBUG=asyncpreemptoff=1"],"argv":["/sandboxprobe","fs","cat:/mnt/rpc/hello.txt"]}`,
					`mount.serve {"target":"/mnt/rpc","label":"/host/rpc2"}`, `mount.list`,
					`exec.start {"env":["GODEBUG=asyncpreemptoff=1"],"argv":["/sandboxprobe","fs","ls:/mnt/rpc","cat:/mnt/rpc/hello.txt"]}`, `rpcfs.log`,
					`lifecycle.stop {"signal":"SIGKILL"}`,
				)(),
				// A ServeMount that names a host directory reattaches the
				// mount through the local rpcfs client (rpcfs_local.go).
				ctlArgs([]string{"-delay", "1500", "-control", "$KIT/ckf3.sock", "-layer", "$KIT/rootfs.tar", "-serve", "$KIT/hostdir:/mnt/rpc:ro", "-restore", "$KIT/ckf"},
					`mount.list`,
					`exec.start {"env":["GODEBUG=asyncpreemptoff=1"],"argv":["/sandboxprobe","fs","ls:/mnt/rpc","cat:/mnt/rpc/file.txt","mode:/mnt/rpc/file.txt","cat:/mnt/rpc/hello.txt","write:/mnt/rpc/x:y","statfs:/mnt/rpc"]}`,
					`lifecycle.stop {"signal":"SIGKILL"}`,
				)(),
			}},
		{Name: "control-dial", Args: ctlArgs([]string{"-control", "$KIT/ctl5.sock", "-binary", probe},
			`net.dial {"guest_port":8080,"retry":true}`,
		)("fs", "tcpecho:8080:1")},
		// The network mode "wg" against a host-side wireguard-go peer with the
		// Go netstack (oracle/wgpeer): TCP and UDP echo and HTTP over the tunnel.
		{Name: "wg-tunnel", Args: []string{"-wg-peer", "$KIT/wgpeer", "-binary", probe, "--", "netif"},
			Then: [][]string{
				{"-wg-peer", "$KIT/wgpeer", "-binary", probe, "--", "fs", "tcpdial:10.0.2.2@7:hello wireguard", "udpdial:10.0.2.2@7:udp over wg",
					"httpget:10.0.2.2@80:/", "httpget:10.0.2.2@80:/bytes?n=300000"},
			}},
		// A writable host bind survives a checkpoint: the restore reopens
		// the open file at its offset in a workspace opened in restore
		// mode, and the open unlinked file from the copy the save staged.
		{Name: "checkpoint-bind", Args: ctlArgs([]string{"-control", "$KIT/ckb.sock", "-checkpoint-dir", "$KIT/ckb", "-binary", probe, "-mount", "type=bind,src=$KIT/bindrw,dst=/host"},
			`sleep 2000`, `lifecycle.checkpoint {"dir":"$KIT/ckb"}`,
		)("ckp", "bind:/host"),
			Then: [][]string{
				{"-delay", "1500", "-binary", probe, "-mount", "type=bind,src=$KIT/bindrw,dst=/host", "-restore", "$KIT/ckb"},
			}},
		// The network mode "wg" under the host lockdown. The guest output is
		// complete, then the driver dies with SIGSYS (exit 159) when it stops
		// its wgpeer child: the lockdown filter of pkg/gvx applies to the whole
		// driver process, and Go's os/exec Wait calls waitid, which the filter
		// does not allow. The C# driver dies at the same point, when the .NET
		// socket engine thread that reads the child's stderr calls epoll_wait.
		{Name: "wg-lockdown", Args: []string{"-lockdown", "-wg-peer", "$KIT/wgpeer", "-binary", probe, "--", "fs", "tcpdial:10.0.2.2@7:locked", "udpdial:10.0.2.2@7:locked udp"}},
		// A wireguard link that the guest creates and configures itself
		// (pkg/sentry/socket/netlink/genetlink/wireguard), against a
		// host-side wireguard-go peer that the guest reaches through NAT.
		{Name: "wg-guest-link", Args: []string{"-network", "nat", "-wg-host-peer", "$KIT/wgpeer", "-binary", probe, "--", "wglink", "$WGPORT", "$WGPUB"}},
	}
}

// ctlArgs returns a function that appends one -ctl flag per call, "--", and
// the guest command to the driver flags.
func ctlArgs(flags []string, calls ...string) func(argv ...string) []string {
	return func(argv ...string) []string {
		out := append([]string(nil), flags...)
		for _, c := range calls {
			out = append(out, "-ctl", c)
		}
		out = append(out, "--")
		return append(out, argv...)
	}
}

func goldenGvxBoot(dir string) error {
	keep := func(reason string) error {
		fmt.Fprintf(os.Stderr, "gvxboot: skipped, keeping the committed data: %s\n", reason)
		return copyDir(filepath.Join("..", "tests", "golden", "gvxboot"), dir)
	}
	if os.Getenv("GVX_SANDBOXE2E_SKIP") != "" {
		return keep("GVX_SANDBOXE2E_SKIP is set")
	}
	if os.Geteuid() != 0 {
		return keep("booting a sandbox needs root")
	}
	if _, err := exec.LookPath("unshare"); err != nil {
		return keep("no unshare(1)")
	}
	tmp, err := os.MkdirTemp("", "gvxboot_")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	kit := filepath.Join(tmp, "kit")
	if err := buildGvxBootKit(kit); err != nil {
		return err
	}
	driver := filepath.Join(kit, "go", "gvxbootdriver")
	cases := gvxBootCases()
	pre := cases[0]
	if err := gvxBootRun(&pre, driver, kit); err != nil {
		return err
	}
	if pre.Exit != 3 {
		return keep(fmt.Sprintf("pkg/gvx cannot boot a sandbox here (exit %d): %s", pre.Exit, pre.Stderr))
	}
	out, err := os.Create(filepath.Join(dir, "cases.jsonl"))
	if err != nil {
		return err
	}
	w := bufio.NewWriter(out)
	// GVX_GVXBOOT_ONLY names cases to run (comma-separated) during
	// development; the others keep their committed lines.
	only := os.Getenv("GVX_GVXBOOT_ONLY")
	committed := map[string][]byte{}
	if only != "" {
		data, err := os.ReadFile(filepath.Join("..", "tests", "golden", "gvxboot", "cases.jsonl"))
		if err != nil {
			out.Close()
			return err
		}
		for _, line := range bytes.Split(data, []byte("\n")) {
			var c gvxBootCase
			if len(line) > 0 && json.Unmarshal(line, &c) == nil {
				committed[c.Name] = line
			}
		}
	}
	for _, c := range cases {
		if only != "" && !slices.Contains(strings.Split(only, ","), c.Name) {
			if line, ok := committed[c.Name]; ok {
				w.Write(line)
				w.WriteByte('\n')
			}
			continue
		}
		first, second := c, c
		if err := gvxBootRun(&first, driver, kit); err != nil {
			out.Close()
			return fmt.Errorf("%s: %w", c.Name, err)
		}
		if err := gvxBootRun(&second, driver, kit); err != nil {
			out.Close()
			return fmt.Errorf("%s: %w", c.Name, err)
		}
		if first.Exit != second.Exit || first.Stdout != second.Stdout || first.Stderr != second.Stderr {
			out.Close()
			return fmt.Errorf("%s: two runs differ:\n%+v\n%+v", c.Name, first, second)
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

// gvxBootRun runs one case through the driver in a private mount namespace
// and fills its outputs. Kit paths in the outputs become $KIT.
func gvxBootRun(c *gvxBootCase, driver, kit string) error {
	var stdout, stderr strings.Builder
	for i, runArgs := range append([][]string{c.Args}, c.Then...) {
		stdin := ""
		if i == 0 {
			stdin = c.Stdin
		}
		exit, out, errOut, err := gvxBootRunOnce(runArgs, stdin, driver, kit)
		if err != nil {
			return err
		}
		c.Exit = exit
		stdout.WriteString(out)
		stderr.WriteString(errOut)
	}
	c.Stdout = stdout.String()
	c.Stderr = stderr.String()
	return nil
}

// gvxBootRunOnce boots the driver once with runArgs.
func gvxBootRunOnce(runArgs []string, stdinText, driver, kit string) (int, string, string, error) {
	args := []string{"-m", "--propagation", "private", "--", driver}
	for _, a := range runArgs {
		args = append(args, strings.ReplaceAll(a, "$KIT", kit))
	}
	cmd := exec.Command("unshare", args...)
	cmd.WaitDelay = time.Minute
	// The layer cache of pkg/gvx lives below HOME.
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "TZ=UTC", "HOME=" + filepath.Join(kit, "home")}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if stdinText != "" {
		cmd.Stdin = strings.NewReader(stdinText)
	}
	done := make(chan error, 1)
	if err := cmd.Start(); err != nil {
		return 0, "", "", err
	}
	go func() { done <- cmd.Wait() }()
	var err error
	select {
	case err = <-done:
	case <-time.After(2 * time.Minute):
		_ = cmd.Process.Kill()
		<-done
		return 0, "", "", fmt.Errorf("timed out; stderr: %s", stderr.String())
	}
	exit := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		exit = ee.ExitCode()
		// A driver that a signal kills records 128 plus the signal, as a
		// shell and .NET's Process.ExitCode report it.
		if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			exit = 128 + int(ws.Signal())
		}
	} else if err != nil {
		return 0, "", "", err
	}
	return exit, strings.ReplaceAll(stdout.String(), kit, "$KIT"), strings.ReplaceAll(stderr.String(), kit, "$KIT"), nil
}

// genGvxBootKit is `go run . gvxboot-kit DIR`.
func genGvxBootKit(dir string) error {
	return buildGvxBootKit(dir)
}

// buildGvxBootKit builds the driver, the probe, the root file system layer,
// and the host directory of the bind mount case into kit.
func buildGvxBootKit(kit string) error {
	oracleDir, err := os.Getwd()
	if err != nil {
		return err
	}
	if err := os.RemoveAll(kit); err != nil {
		return err
	}
	for _, d := range []string{filepath.Join(kit, "go"), filepath.Join(kit, "hostdir"), filepath.Join(kit, "home")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return err
		}
	}
	// -buildvcs=false keeps the probe bytes, and so the image digests in the
	// goldens, independent of the commit and of uncommitted changes.
	goBuild := func(out, pkg string) error {
		cmd := exec.Command("go", "build", "-trimpath", "-buildvcs=false", "-o", out, pkg)
		cmd.WaitDelay = time.Minute
		cmd.Dir = oracleDir
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH=amd64")
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		if err := runNested(cmd); err != nil {
			return fmt.Errorf("building %s: %v: %s", pkg, err, stderr.String())
		}
		return nil
	}
	if err := goBuild(filepath.Join(kit, "go", "gvxbootdriver"), "./gvxbootdriver"); err != nil {
		return err
	}
	probe := filepath.Join(kit, "sandboxprobe")
	if err := goBuild(probe, "./sandboxprobe"); err != nil {
		return err
	}
	// The host-side peer of the "wg" cases.
	if err := goBuild(filepath.Join(kit, "wgpeer"), "./wgpeer"); err != nil {
		return err
	}
	if err := os.Chmod(probe, 0o755); err != nil {
		return err
	}
	probeBytes, err := os.ReadFile(probe)
	if err != nil {
		return err
	}
	big := make([]byte, 300001)
	for i := range big {
		big[i] = byte(i*7 + i/251)
	}
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	mtime := time.Unix(1700000000, 0).UTC()
	entries := []struct {
		name string
		mode int64
		typ  byte
		data []byte
		link string
	}{
		{name: "data/", mode: 0o755, typ: tar.TypeDir},
		{name: "data/dir/", mode: 0o755, typ: tar.TypeDir},
		{name: "data/hello.txt", mode: 0o644, typ: tar.TypeReg, data: []byte("hello from the rootfs\n")},
		{name: "data/big.bin", mode: 0o644, typ: tar.TypeReg, data: big},
		{name: "data/link", mode: 0o777, typ: tar.TypeSymlink, link: "hello.txt"},
		{name: "sandboxprobe", mode: 0o755, typ: tar.TypeReg, data: probeBytes},
		{name: "usr/", mode: 0o755, typ: tar.TypeDir},
		{name: "usr/bin/", mode: 0o755, typ: tar.TypeDir},
	}
	for _, e := range entries {
		hdr := &tar.Header{Name: e.name, Mode: e.mode, Typeflag: e.typ, Linkname: e.link, Size: int64(len(e.data)), ModTime: mtime, Format: tar.FormatPAX}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if len(e.data) > 0 {
			if _, err := tw.Write(e.data); err != nil {
				return err
			}
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(kit, "rootfs.tar"), buf.Bytes(), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(kit, "hostdir", "file.txt"), []byte("host file\n"), 0o644); err != nil {
		return err
	}
	if err := os.Chmod(filepath.Join(kit, "hostdir", "file.txt"), 0o644); err != nil {
		return err
	}
	// A writable host directory for the bind of checkpoint-bind.
	return os.MkdirAll(filepath.Join(kit, "bindrw"), 0o755)
}
