// Package statefixture holds +stateify savable types for the pkg/state
// golden data. tools/gostateify generates statefixture_state_autogen.go
// (see scripts/gen.sh); the C# twins live in
// tests/Gvx.Tests/StateFixture.cs.
package statefixture

import (
	"context"
	"strings"
)

// HookLog is the context key of the afterLoad call log.
type HookLog struct{}

// logHook appends name to the afterLoad log in ctx, if any.
func logHook(ctx context.Context, name string) {
	if l, ok := ctx.Value(HookLog{}).(*[]string); ok {
		*l = append(*l, name)
	}
}

// Leaf holds one field of every scalar kind.
//
// +stateify savable
type Leaf struct {
	Int     int
	I8      int8
	I16     int16
	I32     int32
	I64     int64
	U       uint
	U8      uint8
	U16     uint16
	U32     uint32
	U64     uint64
	Uptr    uintptr
	F32     float32
	F64     float64
	B       bool
	S       string
	C128    complex128
	Ready   bool `state:"nosave"`
	ZeroInt int  `state:"zerovalue"`
}

func (l *Leaf) afterLoad(ctx context.Context) {
	l.Ready = true
	logHook(ctx, "leaf:"+l.S)
}

// Meta is a value struct; nothing points to it.
//
// +stateify savable
type Meta struct {
	A uint32
	B string
}

// Inner is a value struct that pointers may target.
//
// +stateify savable
type Inner struct {
	X    int64
	Self *Inner
}

// Empty has no fields, so every pointer to a heap Empty is the same.
//
// +stateify savable
type Empty struct{}

// Shape is an interface of registered types.
type Shape interface {
	Area() int64
}

// Circle is a Shape stored by value.
//
// +stateify savable
type Circle struct {
	R int64
}

// Area implements Shape.
func (c Circle) Area() int64 { return 3 * c.R * c.R }

// Square is a Shape stored by pointer.
//
// +stateify savable
type Square struct {
	Side int64
}

// Area implements Shape.
func (s *Square) Area() int64 { return s.Side * s.Side }

// Node is a graph vertex with every kind of reference.
//
// +stateify savable
type Node struct {
	Meta
	Name     string
	Next     *Node
	Leaf     *Leaf
	Kids     []*Node
	Vals     []int64
	Arr      [3]uint32
	Pts      [2]Meta
	Inner    Inner
	InnerPtr *Inner
	Any      any
	Shape    Shape
	M        map[string]int32
	MP       map[uint64]*Leaf
	Hidden   int   `state:"nosave"`
	WaitLeaf *Leaf `state:"wait"`
	Empty    *Empty
	items    []string `state:".(string)"`
	Ready    bool     `state:"nosave"`
}

// SetItems sets the items saved through a value conversion.
func (n *Node) SetItems(items []string) { n.items = items }

// Items returns the items.
func (n *Node) Items() []string { return n.items }

func (n *Node) beforeSave() {}

func (n *Node) saveItems() string { return strings.Join(n.items, ",") }

func (n *Node) loadItems(_ context.Context, v string) {
	if v != "" {
		n.items = strings.Split(v, ",")
	}
}

func (n *Node) afterLoad(ctx context.Context) {
	if n.WaitLeaf != nil {
		n.Ready = n.WaitLeaf.Ready
	}
	logHook(ctx, "node:"+n.Name)
}

// Root is the saved root object.
//
// +stateify savable
type Root struct {
	First  *Inner
	A      *Node
	B      *Node
	Nodes  []*Node
	Bytes  []byte
	Leaves []Leaf
	Shared []int64
	Alias  []int64
	Empty1 *Empty
	Empty2 *Empty
	Maps   map[string]int32
	Maps2  map[string]int32
	Iface  []any
	W1     *Waiter
	X      *Extra
}

// Extra holds what the graph engine saves in its own ways: pointers into
// a slice found before the slice, interfaces of a non-empty interface type,
// raw ("pod") structs, Go ints, maps keyed by arrays, and pointers into an
// array field of objects (veth.endpoints).
//
// +stateify savable
type Extra struct {
	P      *Leaf
	Arr    []Leaf
	Shapes []Shape
	ByName map[string]Shape
	Grid   [2]Circle
	Pods   []Circle
	Ints   []int
	U16    []uint16
	Q      *Square
	Sq     Square
	Keys   map[[4]uint8]uint64
	TwoP   *Leaf
	Two    [2]Leaf
}

// Waiter waits on another Waiter, so two of them form a dependency cycle.
//
// +stateify savable
type Waiter struct {
	Name  string
	Other *Waiter `state:"wait"`
}

func (w *Waiter) afterLoad(ctx context.Context) {
	logHook(ctx, "waiter:"+w.Name)
}

// Offsets holds slices that may start inside their backing arrays and
// end before them, as s[i:j] gives.
//
// +stateify savable
type Offsets struct {
	A     []int64
	B     []int64
	C     []int64
	Bytes []byte
	Metas []Meta
}
