package main

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"fmt"
	"math"
	"math/rand/v2"
	"path/filepath"
	"reflect"
	"strings"

	"z.gfire.dev/gvx/pkg/state/wire"
)

func init() { registerGolden("statewire", goldenWire) }

// goldenWire writes three files for pkg/state/wire.
//
// objects.txt, one object per line, tab separated:
//
//	<hex of Save> <dump of the saved object> <dump of Load(bytes)> <rt>
//
// rt is 1 when Save(Load(bytes)) gives the same bytes again.
//
// load_errors.txt: <hex input> <panic text of Load>. "EOF" is io.EOF.
//
// save_errors.txt: <case name> <panic text>.
func goldenWire(dir string) error {
	r := rand.New(rand.NewPCG(31, 32))
	if err := createText(filepath.Join(dir, "objects.txt"), func(w *bufio.Writer) {
		for _, o := range wireFixedObjects() {
			wireVector(w, o)
		}
		for i := 0; i < 1500; i++ {
			wireVector(w, wireGen(r, 3))
		}
	}); err != nil {
		return err
	}
	if err := createText(filepath.Join(dir, "load_errors.txt"), func(w *bufio.Writer) {
		for _, in := range wireBadInputs(r) {
			msg := wirePanic(func() { wire.Load(&wire.Reader{Reader: bytes.NewReader(in)}) })
			if msg == "" {
				panic(fmt.Sprintf("wire: input %x loaded without error", in))
			}
			fmt.Fprintf(w, "%x\t%s\n", in, msg)
		}
	}); err != nil {
		return err
	}
	return createText(filepath.Join(dir, "save_errors.txt"), func(w *bufio.Writer) {
		for _, c := range wireSaveErrors() {
			msg := wirePanic(c.fn)
			if msg == "" {
				panic("wire: save case " + c.name + " did not panic")
			}
			fmt.Fprintf(w, "%s\t%s\n", c.name, msg)
		}
	})
}

func wireSave(o wire.Object) []byte {
	var b bytes.Buffer
	wire.Save(&wire.Writer{Writer: &b}, o)
	return b.Bytes()
}

func wireVector(w *bufio.Writer, o wire.Object) {
	enc := wireSave(o)
	loaded := wire.Load(&wire.Reader{Reader: bytes.NewReader(enc)})
	rt := 0
	if bytes.Equal(wireSave(loaded), enc) {
		rt = 1
	}
	fmt.Fprintf(w, "%x\t%s\t%s\t%d\n", enc, wireDump(o), wireDump(loaded), rt)
}

// wirePanic runs fn and returns the text of its panic, or "" if none.
func wirePanic(fn func()) (msg string) {
	defer func() {
		if p := recover(); p != nil {
			msg = fmt.Sprint(p)
		}
	}()
	fn()
	return ""
}

func wireStr(s string) *wire.String {
	v := wire.String(s)
	return &v
}

func wireField(s string) *wire.FieldName {
	v := wire.FieldName(s)
	return &v
}

func wireStruct(id wire.TypeID, fields ...wire.Object) *wire.Struct {
	s := &wire.Struct{TypeID: id}
	s.Alloc(len(fields))
	for i, f := range fields {
		*s.Field(i) = f
	}
	return s
}

// wireFixedObjects covers boundary values of every scalar kind.
func wireFixedObjects() []wire.Object {
	var out []wire.Object
	for _, u := range []uint64{0, 1, 0x7f, 0x80, 0x3fff, 0x4000, 1<<21 - 1, 1 << 21, 1<<35 - 1, 1 << 35, 1<<56 - 1, 1 << 56, 1<<63 - 1, 1 << 63, math.MaxUint64} {
		out = append(out, wire.Uint(u))
	}
	for _, i := range []int64{0, 1, -1, 63, -64, 64, -65, math.MaxInt64, math.MinInt64, math.MinInt64 + 1} {
		out = append(out, wire.Int(i))
	}
	out = append(out, wire.Bool(true), wire.Bool(false), wire.Nil{})
	for _, f := range []uint32{0, 0x80000000, 0x7f800000, 0xff800000, 0x7fc00001, 0x7f800001, 0x3f800000, 1} {
		out = append(out, wire.Float32(math.Float32frombits(f)))
	}
	for _, f := range []uint64{0, 1 << 63, 0x7ff0000000000000, 0xfff0000000000000, 0x7ff8000000000001, 0x3ff0000000000000, 1} {
		out = append(out, wire.Float64(math.Float64frombits(f)))
	}
	c64 := wire.Complex64(complex(float32(1.5), float32(-2)))
	c128 := wire.Complex128(complex(math.Inf(-1), math.Copysign(0, -1)))
	out = append(out, &c64, &c128)
	out = append(out, wireStr(""), wireStr("hello"), wireStr("\xff\xfe\x00invalid utf-8"), wireStr(strings.Repeat("x", 300)))
	out = append(out,
		&wire.Ref{Root: 5},
		&wire.Ref{Root: 0, Dots: []wire.Dot{wire.Index(0), wire.Index(math.MaxUint32), wireField(""), wireField("field"), wireField(strings.Repeat("y", 200))}, Type: wire.TypeID(9)},
		&wire.Slice{Length: 3, Capacity: 8, Ref: wire.Ref{Root: 2}},
		&wire.Array{},
		&wire.Array{Contents: []wire.Object{wire.Uint(1), wire.Uint(300), wire.Uint(2)}},
		// Heterogeneous: later elements are written without their own tag.
		&wire.Array{Contents: []wire.Object{wire.Int(-3), wire.Uint(5), wire.Bool(true)}},
		&wire.Array{Contents: []wire.Object{wire.Uint(7), wireStr("ab")}},
		&wire.Map{},
		&wire.Map{Keys: []wire.Object{wireStr("a"), wireStr("b")}, Values: []wire.Object{wire.Int(1), wire.Int(-2)}},
		wireStruct(0),
		wireStruct(1, wire.Uint(42)),
		wireStruct(2, wire.Uint(1), wireStr("x"), wire.Nil{}),
		wireStruct(3, wireStruct(4)),
		&wire.Interface{Type: wire.TypeSpecNil{}, Value: wire.Nil{}},
		&wire.Interface{Type: &wire.TypeSpecMap{Key: wire.TypeID(1), Value: &wire.TypeSpecArray{Count: 4, Type: &wire.TypeSpecSlice{Type: &wire.TypeSpecPointer{Type: wire.TypeID(math.MaxUint64)}}}}, Value: wire.Uint(1)},
		&wire.Type{Name: "pkg.T", Fields: []string{"A", "b", ""}},
		&wire.Type{Name: ""},
	)
	return out
}

func wireTypeSpec(r *rand.Rand, depth int) wire.TypeSpec {
	k := r.IntN(6)
	if depth <= 0 {
		k = r.IntN(2) * 5 // TypeID or TypeSpecNil
	}
	switch k {
	case 0:
		return wire.TypeID(wireUint(r))
	case 1:
		return &wire.TypeSpecPointer{Type: wireTypeSpec(r, depth-1)}
	case 2:
		return &wire.TypeSpecArray{Count: wire.Uint(wireUint(r)), Type: wireTypeSpec(r, depth-1)}
	case 3:
		return &wire.TypeSpecSlice{Type: wireTypeSpec(r, depth-1)}
	case 4:
		return &wire.TypeSpecMap{Key: wireTypeSpec(r, depth-1), Value: wireTypeSpec(r, depth-1)}
	default:
		return wire.TypeSpecNil{}
	}
}

// wireUint draws values of every varint length.
func wireUint(r *rand.Rand) uint64 {
	bits := r.IntN(65)
	if bits == 0 {
		return 0
	}
	v := r.Uint64() >> (64 - bits)
	return v | 1<<(bits-1)
}

func wireBytes(r *rand.Rand) string {
	n := r.IntN(12)
	if r.IntN(10) == 0 {
		n = 100 + r.IntN(300)
	}
	b := make([]byte, n)
	for i := range b {
		if r.IntN(4) == 0 {
			b[i] = byte(r.Uint32())
		} else {
			b[i] = 'a' + byte(r.IntN(26))
		}
	}
	return string(b)
}

func wireRef(r *rand.Rand) wire.Ref {
	ref := wire.Ref{Root: wire.Uint(wireUint(r))}
	if r.IntN(2) == 0 {
		return ref
	}
	n := 1 + r.IntN(4)
	for i := 0; i < n; i++ {
		if r.IntN(2) == 0 {
			ref.Dots = append(ref.Dots, wire.Index(r.Uint32()>>r.IntN(32)))
		} else {
			ref.Dots = append(ref.Dots, wireField(wireBytes(r)))
		}
	}
	ref.Type = wireTypeSpec(r, 3)
	return ref
}

// wireGenKind builds an object of kind k.
func wireGenKind(r *rand.Rand, k int, depth int) wire.Object {
	switch k {
	case 0:
		return wire.Bool(r.IntN(2) == 0)
	case 1:
		return wire.Int(int64(wireUint(r)))
	case 2:
		return wire.Uint(wireUint(r))
	case 3:
		return wire.Float32(math.Float32frombits(r.Uint32()))
	case 4:
		return wire.Float64(math.Float64frombits(r.Uint64()))
	case 5:
		c := wire.Complex64(complex(math.Float32frombits(r.Uint32()), math.Float32frombits(r.Uint32())))
		return &c
	case 6:
		c := wire.Complex128(complex(math.Float64frombits(r.Uint64()), math.Float64frombits(r.Uint64())))
		return &c
	case 7:
		return wire.Nil{}
	case 8:
		return wireStr(wireBytes(r))
	case 9:
		ref := wireRef(r)
		return &ref
	case 10:
		return &wire.Slice{Length: wire.Uint(wireUint(r)), Capacity: wire.Uint(wireUint(r)), Ref: wireRef(r)}
	case 11:
		n := r.IntN(5)
		a := &wire.Array{}
		ek := wireLeafOrAny(r, depth)
		for i := 0; i < n; i++ {
			a.Contents = append(a.Contents, wireGenKind(r, ek, depth-1))
		}
		return a
	case 12:
		n := r.IntN(4)
		m := &wire.Map{}
		kk, vk := wireLeafOrAny(r, depth), wireLeafOrAny(r, depth)
		for i := 0; i < n; i++ {
			m.Keys = append(m.Keys, wireGenKind(r, kk, depth-1))
			m.Values = append(m.Values, wireGenKind(r, vk, depth-1))
		}
		return m
	case 13:
		n := r.IntN(4)
		fields := make([]wire.Object, n)
		for i := range fields {
			fields[i] = wireGen(r, depth-1)
		}
		return wireStruct(wire.TypeID(wireUint(r)), fields...)
	case 14:
		return &wire.Interface{Type: wireTypeSpec(r, 3), Value: wireGen(r, depth-1)}
	default:
		t := &wire.Type{Name: wireBytes(r)}
		for i := r.IntN(4); i > 0; i-- {
			t.Fields = append(t.Fields, wireBytes(r))
		}
		return t
	}
}

const wireKinds = 16

func wireLeafOrAny(r *rand.Rand, depth int) int {
	if depth <= 0 {
		return r.IntN(9)
	}
	return r.IntN(wireKinds)
}

func wireGen(r *rand.Rand, depth int) wire.Object {
	return wireGenKind(r, wireLeafOrAny(r, depth), depth)
}

// wireBadInputs returns inputs on which Load panics.
func wireBadInputs(r *rand.Rand) [][]byte {
	uv := func(v uint64) []byte {
		var b bytes.Buffer
		wire.SaveUint(&wire.Writer{Writer: &b}, v)
		return b.Bytes()
	}
	cat := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	in := [][]byte{
		{},
		{0x80},
		{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02},
		{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01},
		{0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00},
		uv(18), uv(1000), uv(math.MaxUint64),
		{7}, {7, 5, 'a', 'b'},
		cat(uv(7), uv(1<<48+1)), cat(uv(7), uv(math.MaxUint64)),
		{9}, cat(uv(9), uv(1<<63)), cat(uv(9), uv(1<<44+1)), cat(uv(9), uv(2)), cat(uv(9), uv(2), uv(99)),
		cat(uv(9), uv(3), uv(2), uv(1)),
		cat(uv(10), uv(1<<44+1)), cat(uv(10), uv(1)), cat(uv(10), uv(1), uv(2), uv(1)),
		cat(uv(13), uv(1<<44+1)), cat(uv(13), uv(2), uv(2), uv(1)),
		cat(uv(11), uv(5)), cat(uv(11), uv(5), uv(13), uv(2), uv(77)),
		cat(uv(14)), cat(uv(14), uv(6)), cat(uv(14), uv(2), uv(3)), cat(uv(14), uv(4), uv(0), uv(1), uv(9)), cat(uv(14), uv(5)),
		cat(uv(6), uv(1), uv(1)), cat(uv(6), uv(1), uv(1<<44+1)), cat(uv(6), uv(1), uv(2), uv(0)),
		cat(uv(6), uv(1), uv(1), uv(1<<64-1)), // Int(math.MinInt64): negating it stays negative.
		cat(uv(6), uv(1), uv(1), uv(5), []byte("ab")),
		cat(uv(6), uv(1), uv(1), uv(2), uv(40)),
		cat(uv(8), uv(1)), cat(uv(8), uv(1), uv(2), uv(3)),
		cat(uv(17)), cat(uv(17), uv(1), []byte("T")), cat(uv(17), uv(0), uv(1<<44+1)), cat(uv(17), uv(0), uv(2), uv(1), []byte("a")),
		cat(uv(15), uv(1)), cat(uv(16), uv(1)), cat(uv(3)), cat(uv(4)), cat(uv(0)), cat(uv(1)), cat(uv(2)),
	}
	// Truncate valid encodings at every length.
	for i := 0; i < 40; i++ {
		enc := wireSave(wireGen(r, 3))
		if len(enc) > 1 {
			in = append(in, enc[:r.IntN(len(enc))])
		}
	}
	return in
}

type wireSaveCase struct {
	name string
	fn   func()
}

func wireSaveErrors() []wireSaveCase {
	discard := func(o wire.Object) { wireSave(o) }
	return []wireSaveCase{
		{"nil", func() { discard(nil) }},
		{"struct-unset", func() { discard(&wire.Struct{TypeID: 1}) }},
		{"struct-one-unset", func() {
			s := &wire.Struct{}
			s.Alloc(1)
			discard(s)
		}},
		{"struct-many-unset", func() {
			s := &wire.Struct{}
			s.Alloc(2)
			*s.Field(0) = wire.Uint(1)
			discard(s)
		}},
		{"alloc-negative", func() { (&wire.Struct{}).Alloc(-1) }},
		{"field-after-alloc-zero", func() {
			s := &wire.Struct{}
			s.Alloc(0)
			s.Field(0)
		}},
		{"field-out-of-range", func() {
			s := &wire.Struct{}
			s.Alloc(2)
			s.Field(2)
		}},
		{"map-mismatch", func() {
			discard(&wire.Map{Keys: []wire.Object{wire.Uint(1), wire.Uint(2)}, Values: []wire.Object{wire.Uint(1)}})
		}},
		{"ref-nil-type", func() { discard(&wire.Ref{Dots: []wire.Dot{wire.Index(1)}}) }},
		{"interface-nil-type", func() { discard(&wire.Interface{Value: wire.Nil{}}) }},
		{"interface-nil-value", func() { discard(&wire.Interface{Type: wire.TypeSpecNil{}}) }},
		{"array-nil-element", func() { discard(&wire.Array{Contents: []wire.Object{nil}}) }},
	}
}

// wireDump renders an object in the text form that the C# tests parse and
// print. See the file comment of tests/Gvx.Tests/StateWireGoldenTests.cs.
func wireDump(o wire.Object) string {
	var b strings.Builder
	wireDumpTo(&b, o)
	return b.String()
}

func wireDumpTo(b *strings.Builder, o wire.Object) {
	switch x := o.(type) {
	case nil:
		b.WriteString("<nil>")
	case wire.Bool:
		fmt.Fprintf(b, "b:%t", bool(x))
	case wire.Int:
		fmt.Fprintf(b, "i:%d", int64(x))
	case wire.Uint:
		fmt.Fprintf(b, "u:%d", uint64(x))
	case wire.Float32:
		fmt.Fprintf(b, "f:%08x", math.Float32bits(float32(x)))
	case wire.Float64:
		fmt.Fprintf(b, "d:%016x", math.Float64bits(float64(x)))
	case *wire.Complex64:
		fmt.Fprintf(b, "c:%08x,%08x", math.Float32bits(real(*x)), math.Float32bits(imag(*x)))
	case *wire.Complex128:
		fmt.Fprintf(b, "C:%016x,%016x", math.Float64bits(real(*x)), math.Float64bits(imag(*x)))
	case wire.Nil:
		b.WriteString("nil")
	case *wire.String:
		b.WriteString("s:" + hex.EncodeToString([]byte(*x)))
	case *wire.Ref:
		wireDumpRef(b, x)
	case *wire.Slice:
		fmt.Fprintf(b, "slice(%d,%d,", uint64(x.Length), uint64(x.Capacity))
		wireDumpRef(b, &x.Ref)
		b.WriteString(")")
	case *wire.Array:
		b.WriteString("arr[")
		for i, e := range x.Contents {
			if i > 0 {
				b.WriteString(",")
			}
			wireDumpTo(b, e)
		}
		b.WriteString("]")
	case *wire.Map:
		b.WriteString("map[")
		for i := range x.Keys {
			if i > 0 {
				b.WriteString(",")
			}
			wireDumpTo(b, x.Keys[i])
			b.WriteString("=")
			wireDumpTo(b, x.Values[i])
		}
		b.WriteString("]")
	case *wire.Struct:
		fmt.Fprintf(b, "struct(%d,", uint64(x.TypeID))
		wireDumpTo(b, wireStructFields(x))
		b.WriteString(")")
	case *wire.Interface:
		b.WriteString("iface(")
		wireDumpType(b, x.Type)
		b.WriteString(";")
		wireDumpTo(b, x.Value)
		b.WriteString(")")
	case *wire.Type:
		b.WriteString("type(" + hex.EncodeToString([]byte(x.Name)))
		for _, f := range x.Fields {
			b.WriteString(";" + hex.EncodeToString([]byte(f)))
		}
		b.WriteString(")")
	default:
		// noObjects and *multipleObjects are unexported.
		v := reflect.ValueOf(o)
		switch v.Type().String() {
		case "wire.noObjects":
			b.WriteString("none")
		case "*wire.multipleObjects":
			b.WriteString("multi[")
			for i := 0; i < v.Elem().Len(); i++ {
				if i > 0 {
					b.WriteString(",")
				}
				wireDumpTo(b, v.Elem().Index(i).Interface().(wire.Object))
			}
			b.WriteString("]")
		default:
			panic(fmt.Sprintf("wireDump: unknown type %T", o))
		}
	}
}

// wireStructFields returns the unexported fields slot of s.
func wireStructFields(s *wire.Struct) wire.Object {
	f := reflect.ValueOf(s).Elem().FieldByName("fields")
	if f.IsNil() {
		return nil
	}
	switch f.Elem().Type().String() {
	case "wire.noObjects":
		return reflect.Zero(f.Elem().Type()).Interface().(wire.Object)
	case "*wire.multipleObjects":
		// Rebuild the slot through the exported Field accessor.
		n := s.Fields()
		m := reflect.New(f.Elem().Type().Elem())
		m.Elem().Set(reflect.MakeSlice(f.Elem().Type().Elem(), n, n))
		for i := 0; i < n; i++ {
			m.Elem().Index(i).Set(reflect.ValueOf(s.Field(i)).Elem())
		}
		return m.Interface().(wire.Object)
	default:
		return *s.Field(0)
	}
}

func wireDumpRef(b *strings.Builder, r *wire.Ref) {
	fmt.Fprintf(b, "ref(%d;", uint64(r.Root))
	for i, d := range r.Dots {
		if i > 0 {
			b.WriteString(",")
		}
		switch x := d.(type) {
		case wire.Index:
			fmt.Fprintf(b, "#%d", uint32(x))
		case *wire.FieldName:
			b.WriteString("." + hex.EncodeToString([]byte(*x)))
		}
	}
	b.WriteString(";")
	wireDumpType(b, r.Type)
	b.WriteString(")")
}

func wireDumpType(b *strings.Builder, t wire.TypeSpec) {
	switch x := t.(type) {
	case nil:
		b.WriteString("-")
	case wire.TypeID:
		fmt.Fprintf(b, "t%d", uint64(x))
	case *wire.TypeSpecPointer:
		b.WriteString("*")
		wireDumpType(b, x.Type)
	case *wire.TypeSpecArray:
		fmt.Fprintf(b, "[%d]", uint64(x.Count))
		wireDumpType(b, x.Type)
	case *wire.TypeSpecSlice:
		b.WriteString("[]")
		wireDumpType(b, x.Type)
	case *wire.TypeSpecMap:
		b.WriteString("map(")
		wireDumpType(b, x.Key)
		b.WriteString(";")
		wireDumpType(b, x.Value)
		b.WriteString(")")
	case wire.TypeSpecNil:
		b.WriteString("tnil")
	}
}
