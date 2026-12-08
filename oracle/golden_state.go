package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"gvx.oracle/statefixture"
	pkgstate "z.gfire.dev/gvx/pkg/state"
	"z.gfire.dev/gvx/pkg/state/pretty"
	"z.gfire.dev/gvx/pkg/state/wire"
)

func init() { registerGolden("state", goldenState) }

// goldenState writes graphs.txt and errors.txt for pkg/state with the
// legacy wire engine, then the graph engine's graph_*.txt files.
//
// graphs.txt, tab separated:
//
//	<name> <hex stream> <dump of the saved graph> <dump after Go's Load> <hex of the comma-joined afterLoad log>
//
// errors.txt: <name> <hex stream> <innermost Load error>.
//
// The dump grammar is in stateDump. Go saves maps in random order; each
// stream is the smallest of many saves, so the file is deterministic.
func goldenState(dir string) error {
	streams := map[string][]byte{}
	if err := createText(filepath.Join(dir, "graphs.txt"), func(w *bufio.Writer) {
		for _, g := range statefixture.Graphs() {
			stream := stateSaveMin(g.Root, g.Samples)
			streams[g.Name] = stream
			saved := statefixture.Dump(g.Root)
			var log []string
			loaded := &statefixture.Root{}
			ctx := context.WithValue(context.Background(), statefixture.HookLog{}, &log)
			if _, err := pkgstate.Load(ctx, bytes.NewReader(stream), loaded); err != nil {
				panic(fmt.Sprintf("%s: %v", g.Name, err))
			}
			fmt.Fprintf(w, "%s\t%x\t%s\t%s\t%x\n", g.Name, stream, saved, statefixture.Dump(loaded), strings.Join(log, ","))
		}
	}); err != nil {
		return err
	}
	if err := statePretty(dir, streams); err != nil {
		return err
	}
	if err := createText(filepath.Join(dir, "errors.txt"), func(w *bufio.Writer) {
		for _, c := range stateErrorCases(streams) {
			_, err := pkgstate.Load(context.Background(), bytes.NewReader(c.stream), &statefixture.Root{})
			if err == nil {
				panic(c.name + ": loaded without error")
			}
			fmt.Fprintf(w, "%s\t%x\t%s\n", c.name, c.stream, strings.ReplaceAll(stateRootError(err), "\n", `\n`))
		}
	}); err != nil {
		return err
	}
	// The graph engine's streams start with a fingerprint of the binary's
	// registered types, so statefixture's own test binary, which registers
	// only the fixture types, writes them (graph_golden_test.go).
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	cmd := exec.Command("go", "test", "-count=1", "-run", "^TestGoldenGraph$", "./statefixture")
	// Bound the wait for output pipes a stray grandchild may hold open.
	cmd.WaitDelay = time.Minute
	cmd.Env = append(os.Environ(), "GVX_GOLDEN_STATEGRAPH="+abs)
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	return runNested(cmd)
}

// stateSave saves root with the legacy engine.
func stateSave(root *statefixture.Root) []byte {
	prev := pkgstate.GraphEngineEnabled()
	pkgstate.EnableGraphEngine(false)
	defer pkgstate.EnableGraphEngine(prev)
	var b bytes.Buffer
	if _, err := pkgstate.Save(context.Background(), &b, root); err != nil {
		panic(err)
	}
	return b.Bytes()
}

// stateSaveMin returns the smallest stream of n saves; map order varies.
func stateSaveMin(root *statefixture.Root, n int) []byte {
	best := stateSave(root)
	for i := 1; i < n; i++ {
		if s := stateSave(root); bytes.Compare(s, best) < 0 {
			best = s
		}
	}
	return best
}

// stateRootError returns the innermost error of a state error chain.
func stateRootError(err error) string {
	for {
		next := errors.Unwrap(err)
		if next == nil {
			return err.Error()
		}
		err = next
	}
}

type stateErrorCase struct {
	name   string
	stream []byte
}

// stateRewrite decodes a stream into wire objects, applies fn to the list
// of objects (types and ID/object pairs, in stream order), and re-encodes.
func stateRewrite(stream []byte, fn func(objs []wire.Object) []wire.Object) []byte {
	r := &wire.Reader{Reader: bytes.NewReader(stream)}
	hdr := wire.LoadUint(r)
	var objs []wire.Object
	for i := uint64(0); i < hdr&^(1<<63); {
		o := wire.Load(r)
		objs = append(objs, o)
		if _, ok := o.(wire.Uint); ok {
			objs = append(objs, wire.Load(r))
			i++
		}
	}
	objs = fn(objs)
	var count uint64
	for _, o := range objs {
		if _, ok := o.(wire.Uint); ok {
			count++
		}
	}
	var b bytes.Buffer
	w := &wire.Writer{Writer: &b}
	wire.SaveUint(w, count|1<<63)
	for _, o := range objs {
		wire.Save(w, o)
	}
	return b.Bytes()
}

func stateErrorCases(streams map[string][]byte) []stateErrorCase {
	// Waiters that wait on each other.
	cyc := &statefixture.Root{}
	w1 := &statefixture.Waiter{Name: "w1"}
	w2 := &statefixture.Waiter{Name: "w2", Other: w1}
	w1.Other = w2
	cyc.W1 = w1
	typeRename := func(from, to string) func([]wire.Object) []wire.Object {
		return func(objs []wire.Object) []wire.Object {
			for _, o := range objs {
				if t, ok := o.(*wire.Type); ok && t.Name == from {
					t.Name = to
				}
			}
			return objs
		}
	}
	fieldRename := func(typ string, i int, to string) func([]wire.Object) []wire.Object {
		return func(objs []wire.Object) []wire.Object {
			for _, o := range objs {
				if t, ok := o.(*wire.Type); ok && t.Name == typ {
					t.Fields[i] = to
				}
			}
			return objs
		}
	}
	dropField := func(typ string) func([]wire.Object) []wire.Object {
		return func(objs []wire.Object) []wire.Object {
			for _, o := range objs {
				if t, ok := o.(*wire.Type); ok && t.Name == typ {
					t.Fields = t.Fields[:len(t.Fields)-1]
				}
			}
			return objs
		}
	}
	// setField replaces field i of every top-level struct of type typ.
	setField := func(typ string, i int, v wire.Object) func([]wire.Object) []wire.Object {
		return func(objs []wire.Object) []wire.Object {
			id := -1
			n := 0
			for _, o := range objs {
				if t, ok := o.(*wire.Type); ok {
					n++
					if t.Name == typ {
						id = n
					}
				}
			}
			for _, o := range objs {
				if s, ok := o.(*wire.Struct); ok && int(s.TypeID) == id {
					*s.Field(i) = v
				}
			}
			return objs
		}
	}
	setLeafField := func(i int, v wire.Object) func([]wire.Object) []wire.Object {
		return setField("statefixture.Leaf", i, v)
	}
	leaf := streams["leaf"]
	return []stateErrorCase{
		{"cycle", stateSave(cyc)},
		{"unknown-type", stateRewrite(leaf, typeRename("statefixture.Leaf", "statefixture.Gone"))},
		{"conflicting-type", stateRewrite(leaf, typeRename("statefixture.Leaf", "statefixture.Meta"))},
		{"mismatched-fields", stateRewrite(leaf, fieldRename("statefixture.Leaf", 3, "Other"))},
		{"different-fields", stateRewrite(leaf, dropField("statefixture.Leaf"))},
		{"int8-truncated", stateRewrite(leaf, setLeafField(1, wire.Int(300)))},
		{"uint8-truncated", stateRewrite(leaf, setLeafField(6, wire.Uint(256)))},
		{"int32-truncated", stateRewrite(leaf, setLeafField(3, wire.Int(1<<40)))},
		{"type-id-missing", stateRewrite(leaf, func(objs []wire.Object) []wire.Object {
			for _, o := range objs {
				if s, ok := o.(*wire.Struct); ok && s.TypeID == 1 {
					s.TypeID = 99
				}
			}
			return objs
		})},
		{"array-length", stateRewrite(streams["arrays"], setField("statefixture.Node", 6, &wire.Array{Contents: []wire.Object{wire.Uint(1), wire.Uint(2)}}))},
		{"unused-deferred", stateRewrite(leaf, func(objs []wire.Object) []wire.Object {
			s := &wire.Struct{TypeID: 1}
			s.Alloc(0)
			return append(objs, wire.Uint(50), s)
		})},
		{"bad-object", stateRewrite(leaf, func(objs []wire.Object) []wire.Object {
			return append([]wire.Object{wire.Int(5)}, objs...)
		})},
	}
}

// statePretty writes pretty_<name>.txt (pretty.PrintText) for the graphs,
// pretty_regions.txt for a stream of two graphs around raw data, and
// pretty_regions.html (pretty.PrintHTML).
func statePretty(dir string, streams map[string][]byte) error {
	names := make([]string, 0, len(streams))
	for name := range streams {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		var out bytes.Buffer
		if err := pretty.PrintText(&out, bytes.NewReader(streams[name])); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, "pretty_"+name+".txt"), out.Bytes(), 0o644); err != nil {
			return err
		}
	}
	var regions bytes.Buffer
	regions.Write(streams["iface"])
	pkgstate.WriteHeader(&wire.Writer{Writer: &regions}, 5, false)
	regions.WriteString("<raw>")
	pkgstate.WriteHeader(&wire.Writer{Writer: &regions}, 0, false)
	regions.Write(streams["hooks"])
	if err := os.WriteFile(filepath.Join(dir, "regions.bin"), regions.Bytes(), 0o644); err != nil {
		return err
	}
	for _, mode := range []string{"txt", "html"} {
		var out bytes.Buffer
		print := pretty.PrintText
		if mode == "html" {
			print = pretty.PrintHTML
		}
		if err := print(&out, bytes.NewReader(regions.Bytes())); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, "pretty_regions."+mode), out.Bytes(), 0o644); err != nil {
			return err
		}
	}
	return nil
}
