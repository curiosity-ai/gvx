package kernelgolden

// TestGoldenKernelSave writes the golden data of Kernel.SaveTo and LoadFrom
// to $GVX_GOLDEN_KERNELSAVE.
//
// Each scenario builds the fixture kernel of tasks.txt in a synctest bubble,
// with a fixed feature set and a random source that returns zeros (so the
// mmap layout, AT_RANDOM, and the boot ID do not depend on the run), runs
// a script, pauses the kernel, and saves it with the wire (object) engine,
// whose streams load by type name in any binary. <name>.state holds the
// SaveTo output: the feature set, the kernel, and the memory files.
// tests/Gvx.Tests/KernelSaveGoldenTests.cs decodes the streams of the Go
// and C# saves to a canonical form and compares them.

import (
	"bufio"
	"bytes"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"testing"
	"unsafe"

	"z.gfire.dev/gvx/pkg/rand"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

// kernelZeroReader is a random source of zeros.
type kernelZeroReader struct{}

func (kernelZeroReader) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

type kernelNopWriteCloser struct{ io.Writer }

func (kernelNopWriteCloser) Close() error { return nil }

// kernelSaveScenarios lists the scripts that run before each save.
var kernelSaveScenarios = []struct {
	name   string
	script []string
}{
	{"init", nil},
	// Processes, a thread, sessions, process groups, and signal state.
	{"procs", []string{
		"fork 1",
		"fork 2",
		"clone 1 0x50f00 1",
		"setsid 2",
		"setpgid 1 3 0",
		"sigaction 1 10 h 0x0 0x200",
		"sigmask 1 0x200",
	}},
}

func TestGoldenKernelSave(t *testing.T) {
	dir := os.Getenv("GVX_GOLDEN_KERNELSAVE")
	if dir == "" {
		t.Skip("GVX_GOLDEN_KERNELSAVE is not set")
	}
	oldReader := rand.Reader
	rand.Reader = kernelZeroReader{}
	defer func() { rand.Reader = oldReader }()
	for _, sc := range kernelSaveScenarios {
		kernelBubble(t, func(t *testing.T) {
			state := kernelSaveScenario(t, sc.script)
			// Keep the committed stream when this run encodes the same
			// graphs: only map order and object numbering differ.
			old, err := os.ReadFile(filepath.Join("..", "..", "tests", "golden", "kernelsave", sc.name+".state"))
			if err == nil && kernelSameGraph(old, state) {
				state = old
			}
			if err := os.WriteFile(filepath.Join(dir, sc.name+".state"), state, 0o644); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// kernelSaveScenario runs script on a fresh fixture kernel and returns its
// SaveTo output.
func kernelSaveScenario(t *testing.T, script []string) []byte {
	fs := procfsFeatureSet()
	f := newKernelFixtureOpts(t, bufio.NewWriter(io.Discard), kernelFixtureOpts{bubble: true, featureSet: &fs})
	for _, line := range script {
		f.op(line)
	}
	f.quiesce()
	return kernelSave(t, f)
}

// kernelSave pauses the fixture's kernel and saves it with the wire engine.
func kernelSave(t *testing.T, f *kernelFixture) []byte {
	f.k.Pause()
	defer f.k.Unpause()
	f.k.ReceiveTaskStates()
	kernelSortCgroupSlots(f.k)
	var b bytes.Buffer
	graph := false
	if err := f.k.SaveTo(f.k.SupervisorContext(), kernelNopWriteCloser{&b}, nil, nil, false, true, nil, vfs.PrepareSaveOptions{}, &graph); err != nil {
		t.Fatalf("SaveTo: %v", err)
	}
	return b.Bytes()
}

// kernelField returns the settable field name of the addressable struct v.
func kernelField(v reflect.Value, name string) reflect.Value {
	f := v.FieldByName(name)
	return reflect.NewAt(f.Type(), unsafe.Pointer(f.UnsafeAddr())).Elem()
}

// kernelSortCgroupSlots orders the children of the cgroup2fs root by inode
// number. kernfs.OrderedChildren.Populate inserts the children of a map in
// Go's random iteration order; the port inserts them in creation order,
// which is inode number order.
func kernelSortCgroupSlots(k *kernel.Kernel) {
	ns := kernelField(reflect.ValueOf(k).Elem(), "rootCgroupNamespace")
	if ns.IsNil() {
		return
	}
	root := kernelField(ns.Elem(), "root")
	if root.IsNil() {
		return
	}
	kernelSortSlots(kernelField(root.Elem().Elem(), "OrderedChildren"))
}

// kernelSortSlots relinks the slot list of a kernfs.OrderedChildren in
// inode number order.
func kernelSortSlots(oc reflect.Value) {
	order := kernelField(oc, "order")
	var slots []reflect.Value
	for s := kernelField(order, "head"); !s.IsNil(); s = kernelField(kernelField(s.Elem(), "slotEntry"), "next") {
		// Copy the pointer: s addresses the field that relinking rewrites.
		c := reflect.New(s.Type()).Elem()
		c.Set(s)
		slots = append(slots, c)
	}
	ino := func(s reflect.Value) uint64 {
		return kernelField(s.Elem(), "inode").Interface().(interface{ Ino() uint64 }).Ino()
	}
	sort.SliceStable(slots, func(i, j int) bool { return ino(slots[i]) < ino(slots[j]) })
	for i, s := range slots {
		e := kernelField(s.Elem(), "slotEntry")
		prev, next := reflect.Zero(s.Type()), reflect.Zero(s.Type())
		if i > 0 {
			prev = slots[i-1]
		}
		if i+1 < len(slots) {
			next = slots[i+1]
		}
		kernelField(e, "prev").Set(prev)
		kernelField(e, "next").Set(next)
	}
	if len(slots) > 0 {
		kernelField(order, "head").Set(slots[0])
		kernelField(order, "tail").Set(slots[len(slots)-1])
	}
}
