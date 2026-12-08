package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"

	"gvx.oracle/statefixture"
	pkgstate "z.gfire.dev/gvx/pkg/state"
	"z.gfire.dev/gvx/pkg/state/pretty"
	"z.gfire.dev/gvx/pkg/state/wire"
)

func init() { registerGolden("state", goldenState) }

// goldenState writes graphs.txt and errors.txt for pkg/state with the
// legacy wire engine.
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
		for _, g := range stateGraphs() {
			stream := stateSaveMin(g.root, g.samples)
			streams[g.name] = stream
			saved := stateDump(g.root)
			var log []string
			loaded := &statefixture.Root{}
			ctx := context.WithValue(context.Background(), statefixture.HookLog{}, &log)
			if _, err := pkgstate.Load(ctx, bytes.NewReader(stream), loaded); err != nil {
				panic(fmt.Sprintf("%s: %v", g.name, err))
			}
			fmt.Fprintf(w, "%s\t%x\t%s\t%s\t%x\n", g.name, stream, saved, stateDump(loaded), strings.Join(log, ","))
		}
	}); err != nil {
		return err
	}
	if err := statePretty(dir, streams); err != nil {
		return err
	}
	return createText(filepath.Join(dir, "errors.txt"), func(w *bufio.Writer) {
		for _, c := range stateErrorCases(streams) {
			_, err := pkgstate.Load(context.Background(), bytes.NewReader(c.stream), &statefixture.Root{})
			if err == nil {
				panic(c.name + ": loaded without error")
			}
			fmt.Fprintf(w, "%s\t%x\t%s\n", c.name, c.stream, strings.ReplaceAll(stateRootError(err), "\n", `\n`))
		}
	})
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

type stateGraph struct {
	name    string
	root    *statefixture.Root
	samples int
}

func stateLeaf(s string) *statefixture.Leaf {
	return &statefixture.Leaf{Int: -1, I8: math.MinInt8, I16: math.MaxInt16, I32: math.MinInt32, I64: math.MaxInt64,
		U: math.MaxUint64, U8: 255, U16: 1, U32: math.MaxUint32, U64: 1 << 40, Uptr: 0xdead,
		F32: float32(math.Inf(-1)), F64: math.Copysign(0, -1), B: true, S: s, C128: complex(1.5, -2)}
}

func stateGraphs() []stateGraph {
	var gs []stateGraph
	add := func(name string, samples int, fn func(r *statefixture.Root)) {
		r := &statefixture.Root{}
		fn(r)
		gs = append(gs, stateGraph{name, r, samples})
	}
	add("zero", 1, func(r *statefixture.Root) {})
	add("leaf", 1, func(r *statefixture.Root) {
		r.A = &statefixture.Node{Name: "a", Leaf: stateLeaf("x")}
		r.B = &statefixture.Node{Leaf: &statefixture.Leaf{F32: float32(math.NaN()), F64: math.NaN(), S: "\xff\x00"}}
	})
	add("cycle", 1, func(r *statefixture.Root) {
		a := &statefixture.Node{Name: "a"}
		b := &statefixture.Node{Name: "b", Next: a}
		a.Next = b
		r.A, r.B = a, b
		r.Nodes = []*statefixture.Node{b, nil, a, b}
	})
	add("shared", 1, func(r *statefixture.Root) {
		l := stateLeaf("shared")
		a := &statefixture.Node{Name: "a", Leaf: l, WaitLeaf: l}
		b := &statefixture.Node{Name: "b", Leaf: l, Kids: []*statefixture.Node{a}}
		r.A, r.B = a, b
	})
	add("interior-first", 1, func(r *statefixture.Root) {
		a := &statefixture.Node{Name: "a"}
		a.Inner.X = 7
		a.Inner.Self = &a.Inner
		r.First = &a.Inner
		r.A = a
	})
	add("interior-later", 1, func(r *statefixture.Root) {
		a := &statefixture.Node{Name: "a"}
		b := &statefixture.Node{Name: "b"}
		a.InnerPtr = &b.Inner
		b.InnerPtr = &a.Inner
		b.Inner.Self = &a.Inner
		a.Next = b
		r.A = a
	})
	add("interior-two", 1, func(r *statefixture.Root) {
		// Two inline objects are seen before their container.
		a := &statefixture.Node{Name: "a"}
		b := &statefixture.Node{Name: "b", InnerPtr: &a.Inner, Next: a}
		r.First = &b.Inner
		r.B = b
		r.A = a
	})
	add("slices", 1, func(r *statefixture.Root) {
		shared := []int64{1, 2, 3}
		r.Shared, r.Alias = shared, shared
		r.Bytes = []byte("hello")
		a := &statefixture.Node{Name: "a", Vals: []int64{}, Kids: []*statefixture.Node{}}
		r.A = a
		r.B = &statefixture.Node{Name: "b", Vals: []int64{0, 0}}
		r.Leaves = []statefixture.Leaf{{S: "l0"}, {S: "l1", Int: 4}}
		a.Leaf = &r.Leaves[1]
		r.Nodes = []*statefixture.Node{}
	})
	add("maps", 400, func(r *statefixture.Root) {
		m := map[string]int32{"a": 1, "b": 0, "c": -3, "d": 4}
		r.Maps, r.Maps2 = m, m
		l := stateLeaf("m")
		r.A = &statefixture.Node{Name: "a", M: m, MP: map[uint64]*statefixture.Leaf{7: l}}
		r.B = &statefixture.Node{Name: "b", M: map[string]int32{}, MP: map[uint64]*statefixture.Leaf{1: l, 2: nil}}
	})
	add("iface", 1, func(r *statefixture.Root) {
		l := stateLeaf("i")
		a := &statefixture.Node{Name: "a", Any: l, Shape: &statefixture.Square{Side: 3}}
		b := &statefixture.Node{Name: "b", Any: a, Shape: statefixture.Circle{R: 2}}
		r.A, r.B = a, b
		r.Iface = []any{l, statefixture.Circle{R: 5}, &statefixture.Square{Side: 6}, int(5), "str", nil,
			int64(-7), uint8(9), float64(1.5), true, l, statefixture.Circle{}, uint32(0), int(0)}
	})
	add("empty", 1, func(r *statefixture.Root) {
		r.Empty1 = &statefixture.Empty{}
		r.Empty2 = &statefixture.Empty{}
		r.A = &statefixture.Node{Name: "a", Empty: new(statefixture.Empty)}
	})
	add("arrays", 1, func(r *statefixture.Root) {
		r.A = &statefixture.Node{Name: "a", Arr: [3]uint32{1, 0, 3}, Pts: [2]statefixture.Meta{{A: 1}, {B: "p"}}}
		r.B = &statefixture.Node{Name: "b", Meta: statefixture.Meta{A: 9, B: "m"}}
	})
	add("hooks", 1, func(r *statefixture.Root) {
		l1 := stateLeaf("w1")
		l2 := stateLeaf("w2")
		a := &statefixture.Node{Name: "a", WaitLeaf: l1, Leaf: l2}
		b := &statefixture.Node{Name: "b", WaitLeaf: l2, Next: a}
		a.SetItems([]string{"x", "y"})
		b.SetItems([]string{"z"})
		r.A, r.B = b, a
		w1 := &statefixture.Waiter{Name: "w1"}
		w1.Other = &statefixture.Waiter{Name: "w2"}
		r.W1 = w1
	})
	add("mid", 1, func(r *statefixture.Root) { stateMidGraph(r, 200, 1) })
	return gs
}

// stateMidGraph builds a deterministic graph of n nodes with links, leaves,
// slices, arrays, interfaces, and single-entry maps (so map order cannot
// vary). The benchmarks use it too.
func stateMidGraph(r *statefixture.Root, n int, seed uint64) {
	rnd := rand.New(rand.NewPCG(seed, seed+1))
	nodes := make([]*statefixture.Node, n)
	for i := range nodes {
		nodes[i] = &statefixture.Node{Name: fmt.Sprintf("n%d", i)}
	}
	leaves := make([]*statefixture.Leaf, n/4)
	for i := range leaves {
		leaves[i] = stateLeaf(fmt.Sprintf("l%d", i))
	}
	for i, nd := range nodes {
		nd.Next = nodes[(i+1)%n]
		nd.Leaf = leaves[rnd.IntN(len(leaves))]
		nd.Vals = []int64{int64(i), int64(rnd.Uint32()), -int64(i)}
		nd.Arr = [3]uint32{uint32(i), rnd.Uint32(), 7}
		nd.Meta = statefixture.Meta{A: uint32(i), B: "meta"}
		nd.Inner.X = int64(i)
		if i%3 == 0 {
			nd.InnerPtr = &nodes[rnd.IntN(n)].Inner
		}
		if i%5 == 0 {
			nd.Any = leaves[rnd.IntN(len(leaves))]
			nd.Shape = statefixture.Circle{R: int64(i)}
		}
		if i%7 == 0 {
			nd.M = map[string]int32{"k": int32(i)}
		}
		nd.Kids = []*statefixture.Node{nodes[rnd.IntN(n)], nodes[rnd.IntN(n)]}
	}
	r.A = nodes[0]
	r.Nodes = nodes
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

// stateClassTypes are the fixture types that the C# port models as classes;
// their values have identity in the dump.
var stateClassTypes = map[reflect.Type]bool{
	reflect.TypeFor[statefixture.Leaf]():   true,
	reflect.TypeFor[statefixture.Inner]():  true,
	reflect.TypeFor[statefixture.Node]():   true,
	reflect.TypeFor[statefixture.Empty]():  true,
	reflect.TypeFor[statefixture.Square](): true,
	reflect.TypeFor[statefixture.Root]():   true,
	reflect.TypeFor[statefixture.Waiter](): true,
}

// stateDump renders a graph with object identity:
//
//	#n<value>  the first visit of an object with identity n
//	@n         a later reference to object n
//
// Objects with identity are class-type struct values (by address), slices
// (by backing array, length, and element type), and maps. Structs print as
// {Field:value,...} with every field, including unsaved ones; arrays and
// slices as [v,...]; maps as {k=v,...} sorted by key; interfaces as
// (type)value; integers in decimal; floats and complex parts as hex bits;
// strings as hex in quotes.
func stateDump(root *statefixture.Root) string {
	d := &stateDumper{ids: map[stateKey]int{}}
	d.value(reflect.ValueOf(root))
	return d.b.String()
}

type stateKey struct {
	addr uintptr
	typ  reflect.Type
	n    int
}

type stateDumper struct {
	b   strings.Builder
	ids map[stateKey]int
}

// identity writes #n or @n; it returns true if the value must be written.
func (d *stateDumper) identity(k stateKey) bool {
	if id, ok := d.ids[k]; ok {
		fmt.Fprintf(&d.b, "@%d", id)
		return false
	}
	id := len(d.ids) + 1
	d.ids[k] = id
	fmt.Fprintf(&d.b, "#%d", id)
	return true
}

func (d *stateDumper) value(v reflect.Value) {
	switch v.Kind() {
	case reflect.Pointer:
		if v.IsNil() {
			d.b.WriteString("nil")
			return
		}
		d.value(v.Elem())
	case reflect.Struct:
		if stateClassTypes[v.Type()] && v.CanAddr() {
			// Zero-sized values share one identity per type.
			if !d.identity(stateKey{v.Addr().Pointer(), v.Type(), 0}) {
				return
			}
		}
		d.b.WriteString("{")
		for i := 0; i < v.NumField(); i++ {
			if i > 0 {
				d.b.WriteString(",")
			}
			d.b.WriteString(v.Type().Field(i).Name + ":")
			d.value(v.Field(i))
		}
		d.b.WriteString("}")
	case reflect.Slice:
		if v.IsNil() {
			d.b.WriteString("nil")
			return
		}
		if !d.identity(stateKey{v.Pointer(), v.Type(), v.Len()}) {
			return
		}
		d.elems(v)
	case reflect.Array:
		d.elems(v)
	case reflect.Map:
		if v.IsNil() {
			d.b.WriteString("nil")
			return
		}
		if !d.identity(stateKey{v.Pointer(), v.Type(), 0}) {
			return
		}
		type kv struct{ k, v string }
		var items []kv
		for it := v.MapRange(); it.Next(); {
			sub := &stateDumper{ids: d.ids}
			sub.value(it.Key())
			k := sub.b.String()
			sub.b.Reset()
			sub.value(it.Value())
			items = append(items, kv{k, sub.b.String()})
		}
		sort.Slice(items, func(i, j int) bool { return items[i].k < items[j].k })
		d.b.WriteString("{")
		for i, e := range items {
			if i > 0 {
				d.b.WriteString(",")
			}
			d.b.WriteString(e.k + "=" + e.v)
		}
		d.b.WriteString("}")
	case reflect.Interface:
		if v.IsNil() {
			d.b.WriteString("nil")
			return
		}
		d.b.WriteString("(" + v.Elem().Type().String() + ")")
		e := v.Elem()
		if e.Kind() == reflect.Struct {
			// Values in interfaces are copies without identity.
			c := reflect.New(e.Type()).Elem()
			c.Set(e)
			d.b.WriteString("{")
			for i := 0; i < c.NumField(); i++ {
				if i > 0 {
					d.b.WriteString(",")
				}
				d.b.WriteString(c.Type().Field(i).Name + ":")
				d.value(c.Field(i))
			}
			d.b.WriteString("}")
			return
		}
		d.value(e)
	case reflect.Bool:
		fmt.Fprintf(&d.b, "%t", v.Bool())
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		fmt.Fprintf(&d.b, "%d", v.Int())
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		fmt.Fprintf(&d.b, "%d", v.Uint())
	case reflect.Float32:
		fmt.Fprintf(&d.b, "f%08x", math.Float32bits(float32(v.Float())))
	case reflect.Float64:
		fmt.Fprintf(&d.b, "d%016x", math.Float64bits(v.Float()))
	case reflect.Complex128:
		c := v.Complex()
		fmt.Fprintf(&d.b, "c%016x,%016x", math.Float64bits(real(c)), math.Float64bits(imag(c)))
	case reflect.String:
		d.b.WriteString(`"` + hex.EncodeToString([]byte(v.String())) + `"`)
	default:
		panic("stateDump: unsupported kind " + v.Kind().String())
	}
}

func (d *stateDumper) elems(v reflect.Value) {
	d.b.WriteString("[")
	for i := 0; i < v.Len(); i++ {
		if i > 0 {
			d.b.WriteString(",")
		}
		d.value(v.Index(i))
	}
	d.b.WriteString("]")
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
