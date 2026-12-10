// Golden graphs of slices that start inside their backing arrays, shared
// by the legacy and graph engine steps (offsets_golden_test.go).

package statefixture

import (
	"fmt"
	"reflect"
	"strings"
)

// OffsetGraph is a named Offsets value for the golden data.
type OffsetGraph struct {
	Name string
	Root *Offsets
}

// OffsetGraphs returns the golden graphs of slices with offsets.
func OffsetGraphs() []OffsetGraph {
	ints := func() []int64 { return []int64{1, 2, 3, 4, 5, 6} }
	var gs []OffsetGraph
	add := func(name string, fn func(o *Offsets)) {
		o := &Offsets{}
		fn(o)
		gs = append(gs, OffsetGraph{name, o})
	}
	// One slice from an offset, with spare capacity.
	add("tail", func(o *Offsets) {
		o.Bytes = []byte("abcdefgh")[3:6]
		o.A = ints()[2:4]
	})
	// Two slices of one array from different offsets: the first slice
	// holds the second.
	add("pair", func(o *Offsets) {
		s := ints()
		o.A = s[:4]
		o.B = s[2:]
	})
	// The same, with the inner slice saved first.
	add("pair-rev", func(o *Offsets) {
		s := ints()
		o.A = s[3:]
		o.B = s[:5]
	})
	// Two slices from the same offset.
	add("same", func(o *Offsets) {
		s := ints()
		o.A = s[1:]
		o.C = s[1:3]
	})
	// An inner slice, then a slice that holds both earlier ones.
	add("triple", func(o *Offsets) {
		s := ints()
		o.A = s[1:]
		o.B = s[3:5]
		o.C = s[:2]
	})
	// Structs with strings, from an offset.
	add("metas", func(o *Offsets) {
		m := []Meta{{A: 1, B: "x"}, {A: 2, B: "y"}, {A: 3, B: "z"}}
		o.Metas = m[1:2]
	})
	return gs
}

// DumpOffsets renders an Offsets value: each field as
// Name=len/cap@n[values], where n numbers the backing arrays in order of
// first appearance. Go cannot see where an array starts, so slices of one
// array share n and differ in capacity by their distance.
func DumpOffsets(o *Offsets) string {
	ends := map[uintptr]int{}
	var b strings.Builder
	v := reflect.ValueOf(o).Elem()
	for i := 0; i < v.NumField(); i++ {
		if i > 0 {
			b.WriteString(" ")
		}
		f := v.Field(i)
		b.WriteString(v.Type().Field(i).Name + "=")
		if f.IsNil() {
			b.WriteString("nil")
			continue
		}
		end := f.Pointer() + uintptr(f.Cap())*f.Type().Elem().Size()
		id, ok := ends[end]
		if !ok {
			id = len(ends) + 1
			ends[end] = id
		}
		fmt.Fprintf(&b, "%d/%d@%d", f.Len(), f.Cap(), id)
		d := &stateDumper{ids: map[stateKey]int{}}
		d.elems(f)
		b.WriteString(d.b.String())
	}
	return b.String()
}

