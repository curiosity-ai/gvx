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
	"os"
	"runtime"
	"strings"

	"z.gfire.dev/gvx/pkg/gvx"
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
		layers       listFlag
		mounts       listFlag
		volumes      listFlag
		tmpfs        listFlag
		envs         listFlag
	)
	flag.Var(&layers, "layer", "OCI layer tar file (repeatable)")
	flag.Var(&mounts, "mount", "mount spec (repeatable)")
	flag.Var(&volumes, "volume", "volume spec (repeatable)")
	flag.Var(&tmpfs, "tmpfs", "tmpfs spec (repeatable)")
	flag.Var(&envs, "env", "KEY=VALUE (repeatable)")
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
	}
	if *stdin {
		cfg.Stdin = os.Stdin
	}
	fail := func(stage string, err error) {
		fmt.Fprintf(os.Stderr, "gvxbootdriver: %s: %v\n", stage, err)
		os.Exit(125)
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
	for _, s := range tmpfs {
		m, err := gvx.ParseTmpfs(s)
		if err != nil {
			fail("tmpfs", err)
		}
		cfg.Mounts = append(cfg.Mounts, m)
	}

	ctx := context.Background()
	sb, err := gvx.New(ctx, cfg)
	if err != nil {
		fail("new", err)
	}
	code, err := sb.Run(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "gvxbootdriver: run: %v\n", err)
	}
	if err := sb.Close(); err != nil {
		fmt.Fprintf(os.Stderr, "gvxbootdriver: close: %v\n", err)
	}
	// GVXBOOT_ALLOC_REPORT=1 reports the bytes the process allocated, for the
	// bench mode of scripts/gvx-boot-e2e.sh.
	if os.Getenv("GVXBOOT_ALLOC_REPORT") == "1" {
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		fmt.Fprintf(os.Stderr, "gvxbootdriver: allocated %d bytes in %d objects\n", ms.TotalAlloc, ms.Mallocs)
	}
	os.Exit(code)
}
