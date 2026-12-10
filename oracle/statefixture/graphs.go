// Golden graphs and the graph dump shared by the oracle's state golden
// step (legacy engine) and graph_golden_test.go (graph engine).

package statefixture

import (
	"encoding/hex"
	"fmt"
	"math"
	"math/rand/v2"
	"reflect"
	"sort"
	"strings"
)

// Graph is a named object graph for the golden data. Samples is the
// number of saves to take the smallest stream of (map order varies).
type Graph struct {
	Name    string
	Root    *Root
	Samples int
}

// NewLeaf returns a Leaf with extreme values in every field.
func NewLeaf(s string) *Leaf {
	return &Leaf{Int: -1, I8: math.MinInt8, I16: math.MaxInt16, I32: math.MinInt32, I64: math.MaxInt64,
		U: math.MaxUint64, U8: 255, U16: 1, U32: math.MaxUint32, U64: 1 << 40, Uptr: 0xdead,
		F32: float32(math.Inf(-1)), F64: math.Copysign(0, -1), B: true, S: s, C128: complex(1.5, -2)}
}

// Graphs returns the golden graphs.
func Graphs() []Graph {
	var gs []Graph
	add := func(name string, samples int, fn func(r *Root)) {
		r := &Root{}
		fn(r)
		gs = append(gs, Graph{name, r, samples})
	}
	add("zero", 1, func(r *Root) {})
	add("leaf", 1, func(r *Root) {
		r.A = &Node{Name: "a", Leaf: NewLeaf("x")}
		r.B = &Node{Leaf: &Leaf{F32: float32(math.NaN()), F64: math.NaN(), S: "\xff\x00"}}
	})
	add("cycle", 1, func(r *Root) {
		a := &Node{Name: "a"}
		b := &Node{Name: "b", Next: a}
		a.Next = b
		r.A, r.B = a, b
		r.Nodes = []*Node{b, nil, a, b}
	})
	add("shared", 1, func(r *Root) {
		l := NewLeaf("shared")
		a := &Node{Name: "a", Leaf: l, WaitLeaf: l}
		b := &Node{Name: "b", Leaf: l, Kids: []*Node{a}}
		r.A, r.B = a, b
	})
	add("interior-first", 1, func(r *Root) {
		a := &Node{Name: "a"}
		a.Inner.X = 7
		a.Inner.Self = &a.Inner
		r.First = &a.Inner
		r.A = a
	})
	add("interior-later", 1, func(r *Root) {
		a := &Node{Name: "a"}
		b := &Node{Name: "b"}
		a.InnerPtr = &b.Inner
		b.InnerPtr = &a.Inner
		b.Inner.Self = &a.Inner
		a.Next = b
		r.A = a
	})
	add("interior-two", 1, func(r *Root) {
		// Two inline objects are seen before their container.
		a := &Node{Name: "a"}
		b := &Node{Name: "b", InnerPtr: &a.Inner, Next: a}
		r.First = &b.Inner
		r.B = b
		r.A = a
	})
	add("slices", 1, func(r *Root) {
		shared := []int64{1, 2, 3}
		r.Shared, r.Alias = shared, shared
		r.Bytes = []byte("hello")
		a := &Node{Name: "a", Vals: []int64{}, Kids: []*Node{}}
		r.A = a
		r.B = &Node{Name: "b", Vals: []int64{0, 0}}
		r.Leaves = []Leaf{{S: "l0"}, {S: "l1", Int: 4}}
		a.Leaf = &r.Leaves[1]
		r.Nodes = []*Node{}
	})
	add("maps", 400, func(r *Root) {
		m := map[string]int32{"a": 1, "b": 0, "c": -3, "d": 4}
		r.Maps, r.Maps2 = m, m
		l := NewLeaf("m")
		r.A = &Node{Name: "a", M: m, MP: map[uint64]*Leaf{7: l}}
		r.B = &Node{Name: "b", M: map[string]int32{}, MP: map[uint64]*Leaf{1: l, 2: nil}}
	})
	add("iface", 1, func(r *Root) {
		l := NewLeaf("i")
		a := &Node{Name: "a", Any: l, Shape: &Square{Side: 3}}
		b := &Node{Name: "b", Any: a, Shape: Circle{R: 2}}
		r.A, r.B = a, b
		r.Iface = []any{l, Circle{R: 5}, &Square{Side: 6}, int(5), "str", nil,
			int64(-7), uint8(9), float64(1.5), true, l, Circle{}, uint32(0), int(0)}
	})
	add("empty", 1, func(r *Root) {
		r.Empty1 = &Empty{}
		r.Empty2 = &Empty{}
		r.A = &Node{Name: "a", Empty: new(Empty)}
	})
	add("arrays", 1, func(r *Root) {
		r.A = &Node{Name: "a", Arr: [3]uint32{1, 0, 3}, Pts: [2]Meta{{A: 1}, {B: "p"}}}
		r.B = &Node{Name: "b", Meta: Meta{A: 9, B: "m"}}
	})
	add("hooks", 1, func(r *Root) {
		l1 := NewLeaf("w1")
		l2 := NewLeaf("w2")
		a := &Node{Name: "a", WaitLeaf: l1, Leaf: l2}
		b := &Node{Name: "b", WaitLeaf: l2, Next: a}
		a.SetItems([]string{"x", "y"})
		b.SetItems([]string{"z"})
		r.A, r.B = b, a
		w1 := &Waiter{Name: "w1"}
		w1.Other = &Waiter{Name: "w2"}
		r.W1 = w1
	})
	add("mid", 1, func(r *Root) { MidGraph(r, 200, 1) })
	add("extra", 1, func(r *Root) {
		x := &Extra{
			Arr:    []Leaf{{S: "e0"}, {S: "e1", Int: 2}, {S: "e2"}},
			Shapes: []Shape{Circle{R: 1}, &Square{Side: 2}, nil},
			ByName: map[string]Shape{"c": Circle{R: 3}},
			Grid:   [2]Circle{{R: 4}, {R: 0}},
			Pods:   []Circle{{R: 5}, {R: -6}},
			Ints:   []int{-1, 0, 1 << 40},
			U16:    []uint16{1, 65535},
			Sq:     Square{Side: 9},
		}
		// P is saved before Arr, so the graph engine saves Arr in chunks.
		x.P = &x.Arr[1]
		x.Q = &x.Sq
		r.X = x
	})
	add("spliced", 1, func(r *Root) {
		// The graph engine encodes a.Inner before it finds a, then reuses
		// that encoding inside a.
		a := &Node{Name: "a"}
		a.Inner.X = 3
		r.First = &a.Inner
		r.B = &Node{Name: "b", Next: a}
	})
	add("arraykeys", 400, func(r *Root) {
		// Map keys that are arrays (wireguard's peerSet.seq).
		r.X = &Extra{Keys: map[[4]uint8]uint64{{1, 2, 3, 4}: 7, {}: 0, {255, 0, 0, 9}: 1 << 40}}
	})
	add("inlinearray", 1, func(r *Root) {
		// A pointer into an array field of objects, saved before the array
		// (veth's endpoints).
		x := &Extra{}
		x.Two[1].S = "t1"
		x.TwoP = &x.Two[1]
		r.X = x
	})
	return gs
}

// MidGraph builds a deterministic graph of n nodes with links, leaves,
// slices, arrays, interfaces, and single-entry maps (so map order cannot
// vary). The benchmarks use it too.
func MidGraph(r *Root, n int, seed uint64) {
	rnd := rand.New(rand.NewPCG(seed, seed+1))
	nodes := make([]*Node, n)
	for i := range nodes {
		nodes[i] = &Node{Name: fmt.Sprintf("n%d", i)}
	}
	leaves := make([]*Leaf, n/4)
	for i := range leaves {
		leaves[i] = NewLeaf(fmt.Sprintf("l%d", i))
	}
	for i, nd := range nodes {
		nd.Next = nodes[(i+1)%n]
		nd.Leaf = leaves[rnd.IntN(len(leaves))]
		nd.Vals = []int64{int64(i), int64(rnd.Uint32()), -int64(i)}
		nd.Arr = [3]uint32{uint32(i), rnd.Uint32(), 7}
		nd.Meta = Meta{A: uint32(i), B: "meta"}
		nd.Inner.X = int64(i)
		if i%3 == 0 {
			nd.InnerPtr = &nodes[rnd.IntN(n)].Inner
		}
		if i%5 == 0 {
			nd.Any = leaves[rnd.IntN(len(leaves))]
			nd.Shape = Circle{R: int64(i)}
		}
		if i%7 == 0 {
			nd.M = map[string]int32{"k": int32(i)}
		}
		nd.Kids = []*Node{nodes[rnd.IntN(n)], nodes[rnd.IntN(n)]}
	}
	r.A = nodes[0]
	r.Nodes = nodes
}

// classTypes are the fixture types that the C# port models as classes;
// their values have identity in the dump.
var classTypes = map[reflect.Type]bool{
	reflect.TypeFor[Leaf]():   true,
	reflect.TypeFor[Inner]():  true,
	reflect.TypeFor[Node]():   true,
	reflect.TypeFor[Empty]():  true,
	reflect.TypeFor[Square](): true,
	reflect.TypeFor[Root]():   true,
	reflect.TypeFor[Waiter](): true,
	reflect.TypeFor[Extra]():  true,
}

// Dump renders a graph with object identity:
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
func Dump(root *Root) string {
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
		if classTypes[v.Type()] && v.CanAddr() {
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
