package main

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"math"
	"math/rand/v2"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
	_ "unsafe" // for go:linkname

	"google.golang.org/protobuf/encoding/prototext"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
)

// protoGDetrandSeed is the seed that makes prototext and protojson insert
// random whitespace (one fixed choice per Go binary). The oracle zeroes it so
// text encodings are canonical, which is what protobuf's own tests do with
// detrand.Disable.
//
//go:linkname protoGDetrandSeed google.golang.org/protobuf/internal/detrand.randSeed
var protoGDetrandSeed uint64

func init() {
	protoGDetrandSeed = 0
	registerGolden("proto", goldenProto)
}

// protoGIsLocal reports whether a descriptor comes from a .proto file of the
// Go tree (as opposed to a well-known type).
func protoGIsLocal(d protoreflect.Descriptor) bool {
	p := d.ParentFile().Path()
	return strings.HasPrefix(p, "pkg/") || strings.HasPrefix(p, "sandboxexec/")
}

// goldenProto writes the wire compatibility vectors for every message the Go
// tree compiles in.
//
// names.txt:    m <full name> | e <full name>    every local message and enum
// messages.txt: <full name> <hex>                deterministic Go marshalling
// text.txt:     <hex>                            prototext.Marshal of each message
//
// Messages are filled with seeded random values through protoreflect: every
// field kind, nested messages, repeated fields, maps, oneofs, unknown enum
// numbers on open enums, and unknown fields.
func goldenProto(dir string) error {
	var names []string
	protoregistry.GlobalFiles.RangeFiles(func(fd protoreflect.FileDescriptor) bool {
		if !protoGIsLocal(fd) {
			return true
		}
		var walk func(ms protoreflect.MessageDescriptors, es protoreflect.EnumDescriptors)
		walk = func(ms protoreflect.MessageDescriptors, es protoreflect.EnumDescriptors) {
			for i := 0; i < es.Len(); i++ {
				names = append(names, "e "+string(es.Get(i).FullName()))
			}
			for i := 0; i < ms.Len(); i++ {
				m := ms.Get(i)
				if m.IsMapEntry() {
					continue
				}
				names = append(names, "m "+string(m.FullName()))
				walk(m.Messages(), m.Enums())
			}
		}
		walk(fd.Messages(), fd.Enums())
		return true
	})
	sort.Strings(names)
	if err := createText(filepath.Join(dir, "names.txt"), func(w *bufio.Writer) {
		for _, n := range names {
			fmt.Fprintln(w, n)
		}
	}); err != nil {
		return err
	}

	var types []protoreflect.MessageType
	protoregistry.GlobalTypes.RangeMessages(func(mt protoreflect.MessageType) bool {
		if protoGIsLocal(mt.Descriptor()) {
			types = append(types, mt)
		}
		return true
	})
	sort.Slice(types, func(i, j int) bool {
		return types[i].Descriptor().FullName() < types[j].Descriptor().FullName()
	})
	var ferr error
	var texts []string
	err := createText(filepath.Join(dir, "messages.txt"), func(w *bufio.Writer) {
		for ti, mt := range types {
			for k := 0; k < 6; k++ {
				r := rand.New(rand.NewPCG(uint64(ti), uint64(k)))
				m := mt.New()
				if k > 0 {
					protoGFill(m, r, 0, k)
				}
				b, err := proto.MarshalOptions{Deterministic: true}.Marshal(m.Interface())
				if err != nil {
					ferr = fmt.Errorf("%s: %w", mt.Descriptor().FullName(), err)
					return
				}
				fmt.Fprintf(w, "%s %s\n", mt.Descriptor().FullName(), hex.EncodeToString(b))
				t, err := prototext.Marshal(m.Interface())
				if err != nil {
					ferr = fmt.Errorf("%s: %w", mt.Descriptor().FullName(), err)
					return
				}
				texts = append(texts, hex.EncodeToString(t))
			}
		}
	})
	if err != nil {
		return err
	}
	if ferr != nil {
		return ferr
	}
	if err := createText(filepath.Join(dir, "text.txt"), func(w *bufio.Writer) {
		for _, t := range texts {
			fmt.Fprintln(w, t)
		}
	}); err != nil {
		return err
	}
	return protoGFloats(filepath.Join(dir, "floats.txt"))
}

// protoGFloats writes strconv.FormatFloat vectors for the shortest formats
// the text encoders use.
//
//	<bits> <hex of float bits> <'e' form> <'f' form> <'g' form>
func protoGFloats(p string) error {
	r := rand.New(rand.NewPCG(77, 78))
	vals := []float64{0, math.Copysign(0, -1), 1, -1, 0.1, 1e6, 999999, 1e21, 1e20, 1e-4, 1e-5, 0.000123, 123456789, 5e-324, math.MaxFloat64, 1.5, 100, 2.5e-7}
	for i := 0; i < 300; i++ {
		vals = append(vals, math.Float64frombits(r.Uint64()&^(0x7ff<<52)|(uint64(950+r.IntN(150))<<52)))
	}
	return createText(p, func(w *bufio.Writer) {
		for _, v := range vals {
			fmt.Fprintf(w, "64 %016x %s %s %s\n", math.Float64bits(v),
				strconv.FormatFloat(v, 'e', -1, 64), strconv.FormatFloat(v, 'f', -1, 64), strconv.FormatFloat(v, 'g', -1, 64))
			f := float32(v)
			if math.IsInf(float64(f), 0) {
				continue
			}
			fmt.Fprintf(w, "32 %08x %s %s %s\n", math.Float32bits(f),
				strconv.FormatFloat(float64(f), 'e', -1, 32), strconv.FormatFloat(float64(f), 'f', -1, 32), strconv.FormatFloat(float64(f), 'g', -1, 32))
		}
	})
}

// protoGFill sets a random subset of m's fields. Variant k scales how dense
// the message is so the vectors cover sparse and full messages.
func protoGFill(m protoreflect.Message, r *rand.Rand, depth, k int) {
	md := m.Descriptor()
	fields := md.Fields()
	setProb := 0.35 + 0.12*float64(k)
	oneofDone := map[protoreflect.FullName]bool{}
	for i := 0; i < fields.Len(); i++ {
		fd := fields.Get(i)
		if od := fd.ContainingOneof(); od != nil && !od.IsSynthetic() {
			if oneofDone[od.FullName()] {
				continue
			}
			oneofDone[od.FullName()] = true
			// Pick one member, or none.
			n := od.Fields().Len()
			pick := r.IntN(n + 1)
			if pick == n {
				continue
			}
			fd = od.Fields().Get(pick)
		} else if r.Float64() > setProb {
			continue
		}
		switch {
		case fd.IsMap():
			mp := m.Mutable(fd).Map()
			for n := r.IntN(4); n > 0; n-- {
				key := protoGScalar(fd.MapKey(), r).MapKey()
				mp.Set(key, protoGValue(mp.NewValue, fd.MapValue(), r, depth, k))
			}
		case fd.IsList():
			l := m.Mutable(fd).List()
			for n := 1 + r.IntN(4); n > 0; n-- {
				l.Append(protoGValue(l.NewElement, fd, r, depth, k))
			}
		case fd.Message() != nil:
			if depth >= 4 {
				continue
			}
			protoGFill(m.Mutable(fd).Message(), r, depth+1, k)
		default:
			m.Set(fd, protoGScalar(fd, r))
		}
	}
	if r.IntN(4) == 0 {
		m.SetUnknown(protoGUnknown(md, r))
	}
}

// protoGValue returns a list element or map value for fd.
func protoGValue(newValue func() protoreflect.Value, fd protoreflect.FieldDescriptor, r *rand.Rand, depth, k int) protoreflect.Value {
	if fd.Message() != nil {
		v := newValue()
		if depth < 4 {
			protoGFill(v.Message(), r, depth+1, k)
		}
		return v
	}
	return protoGScalar(fd, r)
}

// protoGUnknown returns unknown fields with numbers the message does not
// declare. Each number appears in one run of a single wire type, ascending:
// Google.Protobuf for C# regroups unknown fields by number and wire type, so
// only this canonical layout survives its round trip byte for byte (see
// docs/port/divergences.md).
func protoGUnknown(md protoreflect.MessageDescriptor, r *rand.Rand) protoreflect.RawFields {
	var b []byte
	num := protowire.Number(1000 + r.IntN(50))
	for n := 1 + r.IntN(3); n > 0; n-- {
		for md.Fields().ByNumber(num) != nil {
			num++
		}
		typ := r.IntN(4)
		for rep := 1 + r.IntN(2); rep > 0; rep-- {
			switch typ {
			case 0:
				b = protowire.AppendTag(b, num, protowire.VarintType)
				b = protowire.AppendVarint(b, protoGUint64(r))
			case 1:
				b = protowire.AppendTag(b, num, protowire.Fixed32Type)
				b = protowire.AppendFixed32(b, r.Uint32())
			case 2:
				b = protowire.AppendTag(b, num, protowire.Fixed64Type)
				b = protowire.AppendFixed64(b, r.Uint64())
			default:
				b = protowire.AppendTag(b, num, protowire.BytesType)
				b = protowire.AppendBytes(b, protoGBytes(r))
			}
		}
		num += protowire.Number(1 + r.IntN(100))
	}
	return b
}

// protoGUint64 returns values of every varint length, biased to the edges.
func protoGUint64(r *rand.Rand) uint64 {
	switch r.IntN(6) {
	case 0:
		return 0
	case 1:
		return math.MaxUint64 - uint64(r.IntN(3))
	case 2:
		return uint64(r.IntN(300))
	default:
		return r.Uint64() >> r.IntN(64)
	}
}

func protoGBytes(r *rand.Rand) []byte {
	b := make([]byte, r.IntN(12))
	for i := range b {
		b[i] = byte(r.Uint32())
	}
	return b
}

// protoGString returns valid UTF-8 mixing ASCII, control characters, and
// multi-byte runes, including ones outside the Basic Multilingual Plane.
func protoGString(r *rand.Rand) string {
	pool := []rune{'a', 'Z', '0', ' ', '"', '\\', '\n', '\t', 0x01, 0x7f, 'é', 'ß', '中', 0xfffd, 0xe000, 0x1f600, 0x10ffff}
	var sb strings.Builder
	for n := r.IntN(10); n > 0; n-- {
		c := pool[r.IntN(len(pool))]
		if !utf8.ValidRune(c) {
			c = 'x'
		}
		sb.WriteRune(c)
	}
	return sb.String()
}

func protoGScalar(fd protoreflect.FieldDescriptor, r *rand.Rand) protoreflect.Value {
	u := protoGUint64(r)
	switch fd.Kind() {
	case protoreflect.BoolKind:
		return protoreflect.ValueOfBool(r.IntN(2) == 0)
	case protoreflect.EnumKind:
		ed := fd.Enum()
		vals := ed.Values()
		if !ed.IsClosed() && r.IntN(4) == 0 {
			// An open enum keeps numbers it does not declare.
			return protoreflect.ValueOfEnum(protoreflect.EnumNumber(int32(r.Uint32()) >> r.IntN(31)))
		}
		return protoreflect.ValueOfEnum(vals.Get(r.IntN(vals.Len())).Number())
	case protoreflect.Int32Kind, protoreflect.Sint32Kind, protoreflect.Sfixed32Kind:
		return protoreflect.ValueOfInt32(int32(u))
	case protoreflect.Int64Kind, protoreflect.Sint64Kind, protoreflect.Sfixed64Kind:
		return protoreflect.ValueOfInt64(int64(u))
	case protoreflect.Uint32Kind, protoreflect.Fixed32Kind:
		return protoreflect.ValueOfUint32(uint32(u))
	case protoreflect.Uint64Kind, protoreflect.Fixed64Kind:
		return protoreflect.ValueOfUint64(u)
	case protoreflect.FloatKind:
		switch r.IntN(5) {
		case 0:
			return protoreflect.ValueOfFloat32(float32(math.Copysign(0, -1)))
		case 1:
			return protoreflect.ValueOfFloat32(float32(math.Inf(1 - 2*r.IntN(2))))
		default:
			return protoreflect.ValueOfFloat32(math.Float32frombits(r.Uint32() &^ (0xff << 23) | (uint32(100+r.IntN(56)) << 23)))
		}
	case protoreflect.DoubleKind:
		switch r.IntN(5) {
		case 0:
			return protoreflect.ValueOfFloat64(math.Copysign(0, -1))
		case 1:
			return protoreflect.ValueOfFloat64(math.NaN())
		default:
			return protoreflect.ValueOfFloat64(math.Float64frombits(r.Uint64() &^ (0x7ff << 52) | (uint64(900+r.IntN(250)) << 52)))
		}
	case protoreflect.StringKind:
		return protoreflect.ValueOfString(protoGString(r))
	case protoreflect.BytesKind:
		return protoreflect.ValueOfBytes(protoGBytes(r))
	}
	panic(fmt.Sprintf("unhandled kind %v", fd.Kind()))
}
