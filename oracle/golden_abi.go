package main

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"reflect"
	"unicode"
	"unsafe"
)

func init() { registerGolden("abi", goldenABI) }

// abiPattern is the byte the fill rule stores at absolute struct offset off.
func abiPattern(off uintptr) byte { return byte(off*31 + 7) }

// fillExported writes abiPattern into every exported leaf field of v. Blank
// and unexported fields stay zero; the C# test applies the same rule.
func fillExported(v reflect.Value, base uintptr) {
	t := v.Type()
	for i := range t.NumField() {
		f := t.Field(i)
		if f.Name == "_" || !unicode.IsUpper(rune(f.Name[0])) || f.Type.Size() == 0 {
			continue
		}
		fillValue(v.Field(i), base+f.Offset)
	}
}

func fillValue(v reflect.Value, off uintptr) {
	switch v.Kind() {
	case reflect.Struct:
		fillExported(v, off)
	case reflect.Array:
		es := v.Type().Elem().Size()
		for j := range v.Len() {
			fillValue(v.Index(j), off+uintptr(j)*es)
		}
	default:
		p := unsafe.Pointer(v.UnsafeAddr())
		for k := uintptr(0); k < v.Type().Size(); k++ {
			*(*byte)(unsafe.Add(p, k)) = abiPattern(off + k)
		}
	}
}

// goldenABI writes one line per generated struct:
//
//	<ns> <name> <SizeBytes> <hex of MarshalBytes after fillExported>
func goldenABI(dir string) error {
	return createText(filepath.Join(dir, "structs.txt"), func(w *bufio.Writer) {
		for _, s := range abiStructs {
			m := s.new()
			fillExported(reflect.ValueOf(m).Elem(), 0)
			buf := make([]byte, m.SizeBytes())
			m.MarshalBytes(buf)
			fmt.Fprintf(w, "%s %s %d %s\n", s.ns, s.name, m.SizeBytes(), hex.EncodeToString(buf))
		}
	})
}
