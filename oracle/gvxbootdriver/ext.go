package main

// recExt is the recording extension of the -ext flag. SPEC is
// NAME[:OPT,...] with the options helper (spawn /bin/sleep 30 as a helper
// process), topo (add /sys/class/gvxext/NAME/hello), and validatefail.
// The lifecycle events print to stderr after Close (printExtEvents); the
// C# twin is in tools/Gvx.SdkBoot.Cli/Program.cs.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"

	"z.gfire.dev/gvx/pkg/gvx"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/sys"
)

var (
	extMu     sync.Mutex
	extEvents []string
	extBounds []*recBound
)

func extEvent(name, format string, args ...any) {
	extMu.Lock()
	defer extMu.Unlock()
	extEvents = append(extEvents, fmt.Sprintf("gvxbootdriver: ext %s: ", name)+fmt.Sprintf(format, args...))
}

type recExt struct {
	name                       string
	helper, topo, validateFail bool
}

func parseExt(spec string) *recExt {
	name, opts, _ := strings.Cut(spec, ":")
	e := &recExt{name: name}
	for _, o := range strings.Split(opts, ",") {
		switch o {
		case "helper":
			e.helper = true
		case "topo":
			e.topo = true
		case "validatefail":
			e.validateFail = true
		}
	}
	return e
}

func (e *recExt) Name() string { return e.name }

func (e *recExt) Validate(env gvx.ValidationEnv) error {
	extEvent(e.name, "validate goos=%s platform=%s network=%s checkpoint=%t restore=%t", env.GOOS, env.Platform, env.NetworkMode, env.HasCheckpoint, env.IsRestore)
	if e.validateFail {
		return errors.New("refused by the test")
	}
	return nil
}

func (e *recExt) OpenPreLockdown(ctx context.Context, env gvx.PreLockdownEnv) (gvx.BoundExtension, error) {
	extEvent(e.name, "open platform=%s align=%d ram=%t shm=%t", env.PlatformName, env.HostMappingAlign, env.HostRAMBytes > 0, env.SharedMemory != nil)
	b := &recBound{ext: e}
	if e.helper {
		hp, err := env.SpawnHelper(ctx, gvx.HelperSpec{Path: "/bin/sleep", Args: []string{"30"}})
		if err != nil {
			return nil, err
		}
		extEvent(e.name, "helper name=%s pid=%t", hp.Name(), hp.PID() > 0)
		b.helper = hp
	}
	extMu.Lock()
	extBounds = append(extBounds, b)
	extMu.Unlock()
	return b, nil
}

type recBound struct {
	ext     *recExt
	helper  *gvx.HelperProcess
	aborted bool
}

func (b *recBound) NeedsHelperSpawn() bool                       { return b.ext.helper }
func (b *recBound) LockdownRequirements() gvx.ExtensionLockdown { return gvx.ExtensionLockdown{} }
func (b *recBound) CheckpointPolicy() gvx.CheckpointPolicy      { return gvx.CheckpointUnsupported }

func (b *recBound) SysfsTopologies() []sys.TopologyAddition {
	if !b.ext.topo {
		return nil
	}
	return []sys.TopologyAddition{{Class: []sys.NodeSpec{{Name: "gvxext", Kind: sys.NodeDir, Children: []sys.NodeSpec{
		{Name: b.ext.name, Kind: sys.NodeDir, Children: []sys.NodeSpec{{Name: "hello", Kind: sys.NodeFile, Content: "hi " + b.ext.name + "\n"}}},
	}}}}}
}

func (b *recBound) AttachKernel(ctx context.Context, kenv *gvx.KernelEnv) error {
	extEvent(b.ext.name, "attach vfs=%t shm=%t", kenv.VFS != nil, kenv.SharedMemory != nil)
	return nil
}

// AbortPending may run once or twice during Close, depending on which of
// two ready channels Go's select picks; record the first call only.
func (b *recBound) AbortPending() {
	extMu.Lock()
	first := !b.aborted
	b.aborted = true
	extMu.Unlock()
	if first {
		extEvent(b.ext.name, "abort")
	}
}

func (b *recBound) Close(guestUnmapped bool) error {
	extEvent(b.ext.name, "close guestUnmapped=%t", guestUnmapped)
	return nil
}

func (b *recBound) Inspect() (json.RawMessage, error) {
	return json.RawMessage(`{"name":"` + b.ext.name + `"}`), nil
}

func (b *recBound) Stats() (json.RawMessage, error) { return nil, nil }

// printExtEvents prints the recorded events and the exit of each helper.
func printExtEvents() {
	extMu.Lock()
	bounds := append([]*recBound(nil), extBounds...)
	extMu.Unlock()
	for _, b := range bounds {
		if b.helper == nil {
			continue
		}
		err := b.helper.Wait()
		extEvent(b.ext.name, "helper exit %v", err)
	}
	extMu.Lock()
	defer extMu.Unlock()
	for _, e := range extEvents {
		fmt.Fprintln(os.Stderr, e)
	}
}
