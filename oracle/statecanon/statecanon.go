// Package statecanon gives canonical texts of Kernel.SaveTo outputs, for
// the golden steps that checkpoint kernels (kernelgolden and
// syscallsgolden).
package statecanon

// Text returns a canonical text of the object streams of a
// Kernel.SaveTo output, and the bytes that follow them. The wire engine
// numbers objects in discovery order and encodes maps in Go's random
// iteration order, so two saves of the same kernel give different bytes;
// their canonical texts are equal. The golden step keeps the committed
// stream when a new run encodes the same graph, so regenerating golden
// data leaves git clean. tests/Gvx.Tests/StateCanon.cs uses the same
// algorithm for the C# comparisons: objects are labeled by partition
// refinement, map entries sort by their text under the final labels, and
// objects number in the order a walk from the root reaches them.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"z.gfire.dev/gvx/pkg/state"
	"z.gfire.dev/gvx/pkg/state/wire"
)

type canonGraph struct {
	types   []*wire.Type
	objects map[uint64]wire.Object
	// mask, when set, reports struct fields whose text is replaced by "*".
	mask func(typ, field string) bool
}

// Mask reports struct fields whose values a canonical text replaces by "*":
// values that the host gives and that no run can pin, such as host inode
// numbers. tests/Gvx.Tests/KernelSaveGoldenTests.cs masks the same fields.
type Mask func(typ, field string) bool

func Text(b []byte, streams int) (string, []byte, error) {
	return TextMasked(b, streams, nil)
}

// TextMasked is Text with the fields mask names replaced by "*".
func TextMasked(b []byte, streams int, mask Mask) (string, []byte, error) {
	r := bytes.NewReader(b)
	wr := &wire.Reader{Reader: r}
	var sb strings.Builder
	for i := 0; i < streams; i++ {
		hdr, err := state.ReadHeaderMode(wr)
		if err != nil {
			return "", nil, err
		}
		if !hdr.Object || hdr.Graph {
			return "", nil, fmt.Errorf("stream %d is not a wire-engine object stream", i)
		}
		g := &canonGraph{objects: map[uint64]wire.Object{}, mask: mask}
		for n := uint64(0); n < hdr.Length; {
			switch x := wire.Load(wr).(type) {
			case *wire.Type:
				g.types = append(g.types, x)
			case wire.Uint:
				g.objects[uint64(x)] = wire.Load(wr)
				n++
			default:
				return "", nil, fmt.Errorf("wanted type or object ID, got %T", x)
			}
		}
		fmt.Fprintf(&sb, "stream %d\n", i)
		g.canon(&sb)
	}
	return sb.String(), b[len(b)-r.Len():], nil
}

// SameGraph reports whether two SaveTo outputs encode the same graphs
// and the same data.
func SameGraph(a, b []byte) bool {
	return SameGraphMasked(a, b, nil)
}

// SameGraphMasked is SameGraph with the fields mask names left out.
func SameGraphMasked(a, b []byte, mask Mask) bool {
	ta, ra, err := TextMasked(a, 2, mask)
	if err != nil {
		return false
	}
	tb, rb, err := TextMasked(b, 2, mask)
	return err == nil && ta == tb && bytes.Equal(ra, rb)
}

func (g *canonGraph) typeName(id uint64) string {
	if id == 0 {
		return "struct{}"
	}
	if id <= uint64(len(g.types)) {
		return g.types[id-1].Name
	}
	return fmt.Sprintf("?t%d", id)
}

func (g *canonGraph) fieldName(t uint64, i int) string {
	if t == 0 || t > uint64(len(g.types)) || i >= len(g.types[t-1].Fields) {
		return strconv.Itoa(i)
	}
	return g.types[t-1].Fields[i]
}

func (g *canonGraph) canon(sb *strings.Builder) {
	labels := map[uint64]string{}
	for id := range g.objects {
		labels[id] = "#"
	}
	label := func(id uint64) string {
		if l, ok := labels[id]; ok {
			return l
		}
		return "?"
	}
	classes := 1
	for round := 0; round < 64; round++ {
		next := map[uint64]string{}
		for id, obj := range g.objects {
			r := canonRenderer{g: g, name: label, sortName: label}
			r.render(obj)
			h := sha256.Sum256([]byte(r.out.String()))
			next[id] = hex.EncodeToString(h[:])[:24]
		}
		labels = next
		seen := map[string]bool{}
		for _, l := range labels {
			seen[l] = true
		}
		if len(seen) == classes && round > 0 {
			break
		}
		classes = len(seen)
	}
	var order []uint64
	canon := map[uint64]int{}
	reach := func(id uint64) {
		if _, ok := g.objects[id]; ok && id != 0 {
			if _, ok := canon[id]; !ok {
				canon[id] = len(canon) + 1
				order = append(order, id)
			}
		}
	}
	reach(1)
	for i := 0; i < len(order); i++ {
		r := canonRenderer{g: g, name: func(id uint64) string { reach(id); return "" }, sortName: label}
		r.render(g.objects[order[i]])
	}
	// Objects that no ref reaches (the arrays behind slices, which print
	// as their elements) number by their text, then by id: their ids
	// follow the encoder's walk, which map order steers.
	var ids []uint64
	text := map[uint64]string{}
	for id, obj := range g.objects {
		if _, ok := canon[id]; ok {
			continue
		}
		ids = append(ids, id)
		r := canonRenderer{g: g, name: label, sortName: label}
		r.render(obj)
		text[id] = r.out.String()
	}
	sort.Slice(ids, func(i, j int) bool {
		if text[ids[i]] != text[ids[j]] {
			return text[ids[i]] < text[ids[j]]
		}
		return ids[i] < ids[j]
	})
	for _, id := range ids {
		reach(id)
	}
	final := func(x uint64) string {
		if c, ok := canon[x]; ok {
			return "o" + strconv.Itoa(c)
		}
		return fmt.Sprintf("?r%d", x)
	}
	for _, id := range order {
		// Map entries whose text ties under the labels (for example the
		// mappings of two identical forked address spaces) sort by their
		// text under the final numbers, so Go's map order cannot show.
		r := canonRenderer{g: g, name: final, sortName: label, tieName: final}
		r.render(g.objects[id])
		fmt.Fprintf(sb, "o%d = %s\n", canon[id], r.out.String())
	}
}

type canonRenderer struct {
	g        *canonGraph
	name     func(uint64) string
	sortName func(uint64) string
	// tieName, when set, orders map entries that tie under sortName.
	tieName func(uint64) string
	out     strings.Builder
}

func (r *canonRenderer) render(o wire.Object) {
	switch x := o.(type) {
	case nil, wire.Nil:
		r.out.WriteString("nil")
	case wire.Bool:
		r.out.WriteString(strconv.FormatBool(bool(x)))
	case wire.Int:
		r.out.WriteString(strconv.FormatInt(int64(x), 10))
	case wire.Uint:
		r.out.WriteString(strconv.FormatUint(uint64(x), 10))
	case wire.Float32:
		fmt.Fprintf(&r.out, "f32:%x", x)
	case wire.Float64:
		fmt.Fprintf(&r.out, "f64:%x", x)
	case *wire.String:
		r.out.WriteString(strconv.Quote(string(*x)))
	case *wire.Slice:
		if backing, ok := r.g.objects[uint64(x.Ref.Root)]; ok && x.Ref.Root != 0 && len(x.Ref.Dots) == 0 {
			r.out.WriteString("slice[")
			switch b := backing.(type) {
			case *wire.Array:
				for i := 0; i < int(x.Length) && i < len(b.Contents); i++ {
					if i > 0 {
						r.out.WriteString(", ")
					}
					r.render(b.Contents[i])
				}
			case wire.Nil:
				for i := 0; i < int(x.Length); i++ {
					if i > 0 {
						r.out.WriteString(", ")
					}
					r.out.WriteString("0")
				}
			default:
				r.render(backing)
			}
			r.out.WriteString("]")
			return
		}
		r.renderRef(&x.Ref)
		fmt.Fprintf(&r.out, "[:%d:%d]", x.Length, x.Capacity)
	case *wire.Ref:
		r.renderRef(x)
	case *wire.Array:
		r.out.WriteString("[")
		for i, c := range x.Contents {
			if i > 0 {
				r.out.WriteString(", ")
			}
			r.render(c)
		}
		r.out.WriteString("]")
	case *wire.Struct:
		r.out.WriteString(r.g.typeName(uint64(x.TypeID)))
		r.out.WriteString("{")
		for i := 0; i < x.Fields(); i++ {
			if i > 0 {
				r.out.WriteString(", ")
			}
			fn := r.g.fieldName(uint64(x.TypeID), i)
			r.out.WriteString(fn)
			r.out.WriteString(": ")
			if r.g.mask != nil && r.g.mask(r.g.typeName(uint64(x.TypeID)), fn) {
				r.out.WriteString("*")
				continue
			}
			r.render(*x.Field(i))
		}
		r.out.WriteString("}")
	case *wire.Map:
		type entry struct {
			key string
			tie string
			i   int
		}
		entries := make([]entry, len(x.Keys))
		for i := range x.Keys {
			k := canonRenderer{g: r.g, name: r.sortName, sortName: r.sortName}
			k.render(x.Keys[i])
			k.out.WriteString(": ")
			k.render(x.Values[i])
			entries[i] = entry{key: k.out.String(), i: i}
			if r.tieName != nil {
				t := canonRenderer{g: r.g, name: r.tieName, sortName: r.sortName, tieName: r.tieName}
				t.render(x.Keys[i])
				t.out.WriteString(": ")
				t.render(x.Values[i])
				entries[i].tie = t.out.String()
			}
		}
		sort.SliceStable(entries, func(i, j int) bool {
			if entries[i].key != entries[j].key {
				return entries[i].key < entries[j].key
			}
			return entries[i].tie < entries[j].tie
		})
		r.out.WriteString("map{")
		for n, e := range entries {
			if n > 0 {
				r.out.WriteString(", ")
			}
			r.render(x.Keys[e.i])
			r.out.WriteString(": ")
			r.render(x.Values[e.i])
		}
		r.out.WriteString("}")
	case *wire.Interface:
		r.out.WriteString("iface(")
		r.renderType(x.Type)
		r.out.WriteString(")(")
		r.render(x.Value)
		r.out.WriteString(")")
	default:
		fmt.Fprintf(&r.out, "%T", o)
	}
}

func (r *canonRenderer) renderRef(x *wire.Ref) {
	if x.Root == 0 {
		r.out.WriteString("nilref")
		return
	}
	r.out.WriteString("&")
	r.out.WriteString(r.name(uint64(x.Root)))
	// Dots print in their stored (reverse) order, as pretty prints them.
	for _, dot := range x.Dots {
		switch d := dot.(type) {
		case *wire.FieldName:
			r.out.WriteString(".")
			r.out.WriteString(string(*d))
		case wire.Index:
			fmt.Fprintf(&r.out, "[%d]", d)
		}
	}
}

func (r *canonRenderer) renderType(t wire.TypeSpec) {
	switch x := t.(type) {
	case wire.TypeID:
		r.out.WriteString(r.g.typeName(uint64(x)))
	case *wire.TypeSpecPointer:
		r.out.WriteString("*")
		r.renderType(x.Type)
	case *wire.TypeSpecArray:
		fmt.Fprintf(&r.out, "[%d]", x.Count)
		r.renderType(x.Type)
	case *wire.TypeSpecSlice:
		r.out.WriteString("[]")
		r.renderType(x.Type)
	case *wire.TypeSpecMap:
		r.out.WriteString("map[")
		r.renderType(x.Key)
		r.out.WriteString("]")
		r.renderType(x.Value)
	default:
		r.out.WriteString("nil")
	}
}
