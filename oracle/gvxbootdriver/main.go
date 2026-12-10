// Command gvxbootdriver boots one gvx sandbox through pkg/gvx and runs a
// command in it. It is the Go side of the whole-system pkg/gvx harness
// (oracle/golden_gvxboot.go, scripts/gvx-boot-e2e.sh); its C# twin is
// tools/Gvx.SdkBoot.Cli, which takes the same flags through Gvx.Sdk.
//
// The guest writes to the stdout and stderr of the driver. A failure of New
// prints "gvxbootdriver: new: ERR" and exits 125; a Run error prints
// "gvxbootdriver: run: ERR" after the guest output; the exit status is the
// one Run returns.
//
// Never run it outside a fresh mount namespace (unshare -m --propagation
// private): it boots a sandbox.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"z.gfire.dev/gvx/pkg/gvx"
	"z.gfire.dev/gvx/pkg/gvx/control"
)

type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ",") }
func (l *listFlag) Set(v string) error { *l = append(*l, v); return nil }

func main() {
	var (
		network      = flag.String("network", "none", "network mode")
		platform     = flag.String("platform", "systrap", "platform")
		lockdown     = flag.Bool("lockdown", false, "apply the host lockdown")
		binary       = flag.String("binary", "", "static ELF that becomes /bin/app")
		workdir      = flag.String("workdir", "", "guest working directory")
		user         = flag.String("user", "", "guest user")
		hostname     = flag.String("hostname", "", "guest hostname")
		memory       = flag.String("memory", "", "memory limit")
		readOnlyRoot = flag.Bool("readonly-root", false, "read-only root")
		stdin        = flag.Bool("stdin", false, "pass the driver stdin to the guest")
		tty          = flag.Bool("tty", false, "give the guest a console (Config.TTY)")
		volumeDir    = flag.String("volume-dir", "", "directory of named volumes (Config.VolumeDir)")
		resetVolDir  = flag.Bool("reset-volume-dir", false, "remove -volume-dir before booting")
		rootVolume   = flag.String("root-volume", "", "persistent root volume (Config.RootVolume)")
		ckptDir      = flag.String("checkpoint-dir", "", "pre-opened checkpoint directory (Config.CheckpointDir)")
		restoreDir   = flag.String("restore", "", "restore the checkpoint bundle in this directory instead of booting (gvx.Restore)")
		delayMS      = flag.Int("delay", 0, "milliseconds to wait before booting")
		layers       listFlag
		mounts       listFlag
		volumes      listFlag
		serves       listFlag
		tmpfs        listFlag
		envs         listFlag
		unixFwds     listFlag
		hostEchos    listFlag
		publishUnix  listFlag
		hostDials    listFlag
		controlSock  = flag.String("control", "", "serve the control protocol on this Unix socket (Config.ControlListener)")
		wgPeer       = flag.String("wg-peer", "", "network mode wg against the oracle/wgpeer binary at this path, started with fixed keys (see wg.go)")
		wgHostPeer   = flag.String("wg-host-peer", "", "start the oracle/wgpeer binary at this path for a guest wireguard link; $WGPORT and $WGPUB in the guest command name it (see wg.go)")
		ctlCalls     listFlag
		exts         listFlag
	)
	flag.Var(&layers, "layer", "OCI layer tar file (repeatable)")
	flag.Var(&mounts, "mount", "mount spec (repeatable)")
	flag.Var(&volumes, "volume", "volume spec (repeatable)")
	flag.Var(&serves, "serve", "HOST_PATH:GUEST_PATH[:ro|rw] serve mount that -restore reattaches (Config.ServeMounts; repeatable)")
	flag.Var(&tmpfs, "tmpfs", "tmpfs spec (repeatable)")
	flag.Var(&envs, "env", "KEY=VALUE (repeatable)")
	flag.Var(&unixFwds, "unix-forward", "GUEST_PATH=HOST_SOCKET[,uid=N][,gid=N][,mode=0600] (repeatable)")
	flag.Var(&hostEchos, "host-echo", "host Unix socket path the driver serves: it answers each connection with \"host echo: \" and the request (repeatable)")
	flag.Var(&publishUnix, "publish-unix", "HOST_SOCKET=GUEST_SOCKET port forward (repeatable)")
	flag.Var(&hostDials, "host-dial", "PATH:TEXT: after New, dial the host socket PATH, send TEXT, and print the reply after Run (repeatable)")
	flag.Var(&ctlCalls, "ctl", "METHOD JSON: a control RPC that a client sends once the guest runs; the results print after Run (repeatable; needs -control)")
	flag.Var(&exts, "ext", "NAME[:helper,topo,validatefail]: a recording extension (repeatable; see ext.go)")
	flag.Parse()

	cfg := gvx.Config{
		Platform:            gvx.PlatformType(*platform),
		NetworkMode:         gvx.NetworkMode(*network),
		BinaryPath:          *binary,
		WorkDir:             *workdir,
		User:                *user,
		Hostname:            *hostname,
		ReadOnlyRoot:        *readOnlyRoot,
		Argv:                flag.Args(),
		Envv:                envs,
		Stdout:              os.Stdout,
		Stderr:              os.Stderr,
		DisableHostLockdown: !*lockdown,
		VolumeDir:           *volumeDir,
		RootVolume:          *rootVolume,
		CheckpointDir:       *ckptDir,
	}
	cfg.TTY = *tty
	if *stdin {
		cfg.Stdin = os.Stdin
	}
	for _, e := range exts {
		cfg.Extensions = append(cfg.Extensions, parseExt(e))
	}
	fail := func(stage string, err error) {
		printExtEvents()
		fmt.Fprintf(os.Stderr, "gvxbootdriver: %s: %v\n", stage, err)
		wgStop()
		os.Exit(125)
	}
	if *resetVolDir && *volumeDir != "" {
		if err := os.RemoveAll(*volumeDir); err != nil {
			fail("reset-volume-dir", err)
		}
	}
	if *memory != "" {
		n, err := gvx.ParseMemory(*memory)
		if err != nil {
			fail("memory", err)
		}
		cfg.Resources.MemoryBytes = n
	}
	for _, l := range layers {
		b, err := os.ReadFile(l)
		if err != nil {
			fail("layer", err)
		}
		cfg.OCILayerTars = append(cfg.OCILayerTars, b)
	}
	for _, s := range mounts {
		m, err := gvx.ParseMount(s)
		if err != nil {
			fail("mount", err)
		}
		cfg.Mounts = append(cfg.Mounts, m)
	}
	for _, s := range volumes {
		m, err := gvx.ParseVolume(s)
		if err != nil {
			fail("volume", err)
		}
		cfg.Mounts = append(cfg.Mounts, m)
	}
	for _, s := range serves {
		sm, err := gvx.ParseServeMount(s)
		if err != nil {
			fail("serve", err)
		}
		cfg.ServeMounts = append(cfg.ServeMounts, sm)
	}
	if *wgPeer != "" {
		path, stop, err := startWGPeer(*wgPeer)
		if err != nil {
			fail("wg-peer", err)
		}
		wgStop = stop
		cfg.NetworkMode = gvx.NetModeWireGuard
		cfg.WireGuardConfigPath = path
	}
	if *wgHostPeer != "" {
		stop, err := startWGHostPeer(*wgHostPeer, cfg.Argv)
		if err != nil {
			fail("wg-host-peer", err)
		}
		wgStop = stop
	}
	for _, s := range unixFwds {
		uf, err := gvx.ParseUnixForward(s)
		if err != nil {
			fail("unix-forward", err)
		}
		cfg.UnixForwards = append(cfg.UnixForwards, uf)
	}
	for _, s := range publishUnix {
		host, guest, _ := strings.Cut(s, "=")
		cfg.PortForwards = append(cfg.PortForwards, gvx.PortForward{Protocol: "unix", HostSocket: host, GuestSocket: guest})
	}
	for _, p := range hostEchos {
		_ = os.Remove(p)
		ln, err := net.Listen("unix", p)
		if err != nil {
			fail("host-echo", err)
		}
		go serveHostEcho(ln)
	}
	for _, s := range tmpfs {
		m, err := gvx.ParseTmpfs(s)
		if err != nil {
			fail("tmpfs", err)
		}
		cfg.Mounts = append(cfg.Mounts, m)
	}

	var ctlConn net.Conn
	if *controlSock != "" {
		_ = os.Remove(*controlSock)
		ep, err := control.Listen("unix:"+*controlSock, control.ListenOptions{})
		if err != nil {
			fail("control", err)
		}
		cfg.ControlListener = ep.Listener
		// Connect before New: the host lockdown forbids new sockets.
		if ctlConn, err = net.Dial("unix", *controlSock); err != nil {
			fail("control", err)
		}
	}

	ctx := context.Background()
	time.Sleep(time.Duration(*delayMS) * time.Millisecond)
	var sb *gvx.Sandbox
	var err error
	if *restoreDir != "" {
		if sb, err = gvx.Restore(ctx, cfg, gvx.RestoreOptions{Dir: *restoreDir}); err != nil {
			fail("restore", err)
		}
	} else if sb, err = gvx.New(ctx, cfg); err != nil {
		fail("new", err)
	}
	var ctlOut chan string
	ctlDone := make(chan struct{})
	if *controlSock != "" {
		go func() {
			defer close(ctlDone)
			_ = sb.ServeControl(ctx)
		}()
		ctlOut = make(chan string, 1)
		script := &ctlScript{conn: ctlConn, calls: ctlCalls}
		go func() { ctlOut <- script.run(ctx) }()
	}
	dialResults := make([]chan string, len(hostDials))
	for i, d := range hostDials {
		dialResults[i] = make(chan string, 1)
		go hostDial(d, dialResults[i])
	}
	code, err := sb.Run(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "gvxbootdriver: run: %v\n", err)
	}
	for i, d := range hostDials {
		fmt.Fprintf(os.Stderr, "gvxbootdriver: host-dial %s: %s\n", d, <-dialResults[i])
	}
	if ctlOut != nil {
		fmt.Fprint(os.Stderr, <-ctlOut)
		shutCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		_ = sb.ShutdownControl(shutCtx)
		cancel()
	}
	if err := sb.Close(); err != nil {
		fmt.Fprintf(os.Stderr, "gvxbootdriver: close: %v\n", err)
	}
	printExtEvents()
	if ctlOut != nil {
		<-ctlDone
	}
	// GVXBOOT_ALLOC_REPORT=1 reports the bytes the process allocated, for the
	// bench mode of scripts/gvx-boot-e2e.sh.
	if os.Getenv("GVXBOOT_ALLOC_REPORT") == "1" {
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		fmt.Fprintf(os.Stderr, "gvxbootdriver: allocated %d bytes in %d objects\n", ms.TotalAlloc, ms.Mallocs)
	}
	wgStop()
	os.Exit(code)
}

// serveHostEcho answers each connection with "host echo: " and the bytes the
// connection sent before it half-closed.
func serveHostEcho(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			b, err := io.ReadAll(c)
			if err != nil {
				return
			}
			_, _ = c.Write(append([]byte("host echo: "), b...))
		}()
	}
}

// hostDial sends TEXT to the host socket PATH of spec PATH:TEXT once the
// socket accepts, half-closes, and reports the reply or the last error.
func hostDial(spec string, out chan<- string) {
	path, text, _ := strings.Cut(spec, ":")
	var lastErr error
	for i := 0; i < 300; i++ {
		c, err := net.Dial("unix", path)
		if err != nil {
			lastErr = err
			time.Sleep(100 * time.Millisecond)
			continue
		}
		if _, err := c.Write([]byte(text)); err != nil {
			c.Close()
			out <- "write failed"
			return
		}
		_ = c.(*net.UnixConn).CloseWrite()
		b, err := io.ReadAll(c)
		c.Close()
		if err != nil {
			out <- "read failed"
			return
		}
		out <- strconv.Quote(string(b))
		return
	}
	out <- fmt.Sprintf("dial failed: %v", lastErr != nil)
}
