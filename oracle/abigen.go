package main

// abi-cs mode: generate the C# form of pkg/abi/linux from Go's own type
// checker, per architecture, so constant values and struct offsets are exact.
//
// Outputs:
//   <cs>/Linux.Consts.g.cs     constants (static class Gvx.Abi.Linux)
//   <cs>/Linux.Structs.g.cs    explicit-layout structs
//   <cs>/InlineArrays.g.cs     generic fixed-size arrays used by the structs
//   abi_registry_gen.go        Go list of the same struct types (amd64) for golden data

import (
	"bytes"
	"fmt"
	"go/constant"
	"go/types"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/tools/go/packages"
)

const abiPkg = "z.gfire.dev/gvx/pkg/abi/linux"

var arches = []string{"amd64", "arm64"}

// csKeywords lists C# keywords that may appear as Go identifiers.
var csKeywords = map[string]bool{
	"base": true, "event": true, "fixed": true, "lock": true, "object": true, "operator": true,
	"out": true, "params": true, "ref": true, "string": true, "checked": true, "decimal": true,
	"delegate": true, "explicit": true, "implicit": true, "internal": true, "is": true,
	"namespace": true, "new": true, "null": true, "override": true, "private": true,
	"protected": true, "public": true, "readonly": true, "sealed": true, "sizeof": true,
	"stackalloc": true, "static": true, "this": true, "throw": true, "typeof": true,
	"unchecked": true, "unsafe": true, "using": true, "virtual": true, "volatile": true, "in": true,
}

func csIdent(s string) string {
	if csKeywords[s] {
		return "@" + s
	}
	return s
}

func loadABI(arch string) (*types.Package, types.Sizes, error) {
	cfg := &packages.Config{
		Mode: packages.NeedTypes | packages.NeedName | packages.NeedTypesSizes | packages.NeedSyntax | packages.NeedTypesInfo,
		Env:  append(os.Environ(), "GOOS=linux", "GOARCH="+arch, "CGO_ENABLED=0"),
	}
	pkgs, err := packages.Load(cfg, abiPkg)
	if err != nil {
		return nil, nil, err
	}
	if len(pkgs) != 1 || len(pkgs[0].Errors) > 0 {
		return nil, nil, fmt.Errorf("load %s/%s: %v", abiPkg, arch, pkgs[0].Errors)
	}
	return pkgs[0].Types, types.SizesFor("gc", arch), nil
}

// basicCS maps a fixed-size Go basic type to its C# name.
func basicCS(b *types.Basic) (string, bool) {
	switch b.Kind() {
	case types.Int8:
		return "sbyte", true
	case types.Uint8:
		return "byte", true
	case types.Int16:
		return "short", true
	case types.Uint16:
		return "ushort", true
	case types.Int32:
		return "int", true
	case types.Uint32:
		return "uint", true
	case types.Int64, types.Int:
		return "long", true
	case types.Uint64, types.Uint, types.Uintptr:
		return "ulong", true
	case types.Bool:
		return "byte", true
	case types.Float32:
		return "float", true
	case types.Float64:
		return "double", true
	}
	return "", false
}

type abiGen struct {
	arrays map[int]bool // lengths of Array<N><T> needed
}

// fieldType renders t as a C# type. ok is false for types without a fixed layout.
func (g *abiGen) fieldType(t types.Type, local *types.Package) (string, bool) {
	switch t := t.(type) {
	case *types.Basic:
		return basicCS(t)
	case *types.Named:
		if _, isStruct := t.Underlying().(*types.Struct); isStruct {
			if t.Obj().Pkg() != local || !t.Obj().Exported() || t.TypeArgs().Len() > 0 {
				return "", false
			}
			return t.Obj().Name(), true
		}
		return g.fieldType(t.Underlying(), local)
	case *types.Alias:
		return g.fieldType(types.Unalias(t), local)
	case *types.Array:
		elem, ok := g.fieldType(t.Elem(), local)
		if !ok || t.Len() == 0 {
			return "", false
		}
		g.arrays[int(t.Len())] = true
		return fmt.Sprintf("Array%d<%s>", t.Len(), elem), true
	}
	return "", false
}

// structDef renders a C# struct for st, or "" if it has no fixed layout.
// deps receives the names of local struct types it embeds.
//
// packed selects the go_marshal layout: fields back to back with no implicit
// padding, which equals the C layout including __attribute__((packed))
// structs. Otherwise the Go memory layout is used.
func (g *abiGen) structDef(name string, st *types.Struct, sizes types.Sizes, local *types.Package, deps map[string]bool, packed bool) string {
	if st.NumFields() == 0 {
		return ""
	}
	var fields []*types.Var
	for i := range st.NumFields() {
		fields = append(fields, st.Field(i))
	}
	offs := sizes.Offsetsof(fields)
	size := sizes.Sizeof(st)
	if packed {
		var off int64
		for i, f := range fields {
			offs[i] = off
			off += packedSize(f.Type(), sizes)
		}
		size = off
		if size == 0 {
			return ""
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "[StructLayout(LayoutKind.Explicit, Size = %d)]\npublic partial struct %s\n{\n", size, name)
	pad := 0
	for i, f := range fields {
		if sizes.Sizeof(f.Type()) == 0 {
			// Layout markers such as structs.HostLayout occupy no bytes.
			continue
		}
		ft, ok := g.fieldType(f.Type(), local)
		if !ok {
			return ""
		}
		if n, isNamed := types.Unalias(f.Type()).(*types.Named); isNamed {
			if _, isStruct := n.Underlying().(*types.Struct); isStruct {
				deps[n.Obj().Name()] = true
			}
		}
		collectArrayStructDeps(f.Type(), deps)
		fname := f.Name()
		if fname == "_" {
			fname = fmt.Sprintf("_pad%d", pad)
			pad++
		} else if fname == name {
			fname += "_"
		}
		fmt.Fprintf(&b, "    [FieldOffset(%d)] public %s %s;\n", offs[i], ft, csIdent(fname))
	}
	b.WriteString("}\n")
	return b.String()
}

// packedSize is the go_marshal size of t: the sum of its field sizes.
func packedSize(t types.Type, sizes types.Sizes) int64 {
	switch u := t.Underlying().(type) {
	case *types.Struct:
		var n int64
		for i := range u.NumFields() {
			n += packedSize(u.Field(i).Type(), sizes)
		}
		return n
	case *types.Array:
		return u.Len() * packedSize(u.Elem(), sizes)
	}
	return sizes.Sizeof(t)
}

func collectArrayStructDeps(t types.Type, deps map[string]bool) {
	for {
		a, ok := types.Unalias(t).(*types.Array)
		if !ok {
			break
		}
		t = a.Elem()
	}
	if n, ok := types.Unalias(t).(*types.Named); ok {
		if _, isStruct := n.Underlying().(*types.Struct); isStruct {
			deps[n.Obj().Name()] = true
		}
	}
}

// constCS renders the C# type and literal of a Go constant.
func constCS(c *types.Const) (typ, lit string, ok bool) {
	v := c.Val()
	switch v.Kind() {
	case constant.String:
		return "string", strconv.Quote(constant.StringVal(v)), true
	case constant.Bool:
		return "bool", strconv.FormatBool(constant.BoolVal(v)), true
	case constant.Int:
	default:
		return "", "", false
	}
	if b, isBasic := c.Type().Underlying().(*types.Basic); isBasic && b.Info()&types.IsUntyped == 0 {
		cs, ok := basicCS(b)
		if !ok || cs == "float" || cs == "double" {
			return "", "", false
		}
		if b.Kind() == types.Bool {
			return "", "", false
		}
		return cs, intLit(v, cs), true
	}
	// Untyped: the smallest of int, uint, long, ulong that holds the value.
	if i, exact := constant.Int64Val(v); exact {
		switch {
		case i >= math.MinInt32 && i <= math.MaxInt32:
			return "int", intLit(v, "int"), true
		case i >= 0 && i <= math.MaxUint32:
			return "uint", intLit(v, "uint"), true
		default:
			return "long", intLit(v, "long"), true
		}
	}
	if _, exact := constant.Uint64Val(v); exact {
		return "ulong", intLit(v, "ulong"), true
	}
	return "", "", false
}

func intLit(v constant.Value, cs string) string {
	s := v.ExactString()
	switch cs {
	case "uint":
		return s + "U"
	case "long":
		if s == "-9223372036854775808" {
			return "long.MinValue"
		}
		return s + "L"
	case "ulong":
		return s + "UL"
	case "int":
		if s == "-2147483648" {
			return "int.MinValue"
		}
	}
	return s
}

type archDecls struct {
	named   map[string]string    // named integer type -> C# underlying type
	consts  map[string][2]string // name -> {type, literal}
	structs map[string]string    // name -> C# definition
	deps    map[string]map[string]bool
	marsh   map[string]bool // struct implements marshal.Marshallable via pointer
}

func (g *abiGen) collect(arch string) (*archDecls, error) {
	pkg, sizes, err := loadABI(arch)
	if err != nil {
		return nil, err
	}
	d := &archDecls{named: map[string]string{}, consts: map[string][2]string{}, structs: map[string]string{}, deps: map[string]map[string]bool{}, marsh: map[string]bool{}}
	scope := pkg.Scope()
	for _, name := range scope.Names() {
		obj := scope.Lookup(name)
		if !obj.Exported() {
			continue
		}
		switch o := obj.(type) {
		case *types.Const:
			if t, l, ok := constCS(o); ok {
				d.consts[name] = [2]string{t, l}
			}
		case *types.TypeName:
			if o.IsAlias() {
				continue
			}
			n, ok := o.Type().(*types.Named)
			if !ok || n.TypeParams().Len() > 0 {
				continue
			}
			if b, isBasic := n.Underlying().(*types.Basic); isBasic && b.Info()&types.IsInteger != 0 {
				if cs, ok := basicCS(b); ok {
					d.named[name] = cs
				}
				continue
			}
			st, ok := n.Underlying().(*types.Struct)
			if !ok {
				continue
			}
			deps := map[string]bool{}
			ms := types.NewMethodSet(types.NewPointer(n))
			marsh := ms.Lookup(pkg, "MarshalBytes") != nil && ms.Lookup(pkg, "SizeBytes") != nil
			if def := g.structDef(name, st, sizes, pkg, deps, marsh); def != "" {
				d.structs[name] = def
				d.deps[name] = deps
				d.marsh[name] = marsh
			}
		}
	}
	return d, nil
}

func genABICS(outDir, registryPath string) error {
	g := &abiGen{arrays: map[int]bool{}}
	var per [2]*archDecls
	for i, a := range arches {
		d, err := g.collect(a)
		if err != nil {
			return err
		}
		per[i] = d
	}
	amd, arm := per[0], per[1]

	// Structs are shared when both arches render them identically and every
	// struct they embed is shared too (iterate to a fixed point).
	shared := map[string]bool{}
	for n, def := range amd.structs {
		if arm.structs[n] == def {
			shared[n] = true
		}
	}
	for changed := true; changed; {
		changed = false
		for n := range shared {
			for dep := range amd.deps[n] {
				if !shared[dep] {
					delete(shared, n)
					changed = true
				}
			}
		}
	}

	hdr := "// <auto-generated>\n// Generated by oracle/abigen.go from .references/pkg/abi/linux (linux/amd64 and\n// linux/arm64 type checks). Run scripts/gen.sh to regenerate. Do not edit.\n// </auto-generated>\n\n#nullable enable\n\n"

	// Constants.
	var c bytes.Buffer
	c.WriteString(hdr)
	c.WriteString("namespace Gvx.Abi;\n\npublic static partial class Linux\n{\n")
	names := sortedKeys(amd.consts, arm.consts)
	var amdOnly, armOnly, differ []string
	for _, n := range names {
		a, aok := amd.consts[n]
		r, rok := arm.consts[n]
		switch {
		case aok && rok && a == r:
			fmt.Fprintf(&c, "    public const %s %s = %s;\n", a[0], csIdent(n), a[1])
		case aok && rok:
			differ = append(differ, n)
			if a[0] == r[0] {
				fmt.Fprintf(&c, "    public static readonly %s %s = Arch.IsArm64 ? Arm64.%s : Amd64.%s;\n", a[0], csIdent(n), csIdent(n), csIdent(n))
			}
		case aok:
			amdOnly = append(amdOnly, n)
		default:
			armOnly = append(armOnly, n)
		}
	}
	for _, sec := range []struct {
		arch  string
		decls *archDecls
		names []string
	}{{"Amd64", amd, append(append([]string{}, differ...), amdOnly...)}, {"Arm64", arm, append(append([]string{}, differ...), armOnly...)}} {
		sort.Strings(sec.names)
		fmt.Fprintf(&c, "\n    /// <summary>Constants whose value or presence depends on the architecture (%s).</summary>\n    public static class %s\n    {\n", strings.ToLower(sec.arch), sec.arch)
		for _, n := range sec.names {
			v := sec.decls.consts[n]
			fmt.Fprintf(&c, "        public const %s %s = %s;\n", v[0], csIdent(n), v[1])
		}
		c.WriteString("    }\n")
	}
	c.WriteString("}\n")

	// Structs.
	var s bytes.Buffer
	s.WriteString(hdr)
	s.WriteString("using System.Runtime.InteropServices;\n\nnamespace Gvx.Abi\n{\n")
	for _, n := range sortedKeys(amd.structs, nil) {
		if shared[n] {
			s.WriteString(indent(amd.structs[n], "    "))
			s.WriteString("\n")
		}
	}
	s.WriteString("}\n")
	for i, a := range arches {
		ns := strings.ToUpper(a[:1]) + a[1:]
		fmt.Fprintf(&s, "\nnamespace Gvx.Abi.%s\n{\n", ns)
		for _, n := range sortedKeys(per[i].structs, nil) {
			if !shared[n] {
				s.WriteString(indent(per[i].structs[n], "    "))
				s.WriteString("\n")
			}
		}
		s.WriteString("}\n")
	}

	// Named integer types: thin wrappers with implicit conversions, so
	// constants stay plain integers and methods live in partial files.
	var nt bytes.Buffer
	nt.WriteString(hdr)
	nt.WriteString("using System.Runtime.CompilerServices;\n\nnamespace Gvx.Abi;\n")
	for _, n := range sortedKeys(amd.named, nil) {
		u := amd.named[n]
		if arm.named[n] != u {
			return fmt.Errorf("named type %s differs across arches (%s vs %s)", n, u, arm.named[n])
		}
		fmt.Fprintf(&nt, "\n/// <summary>linux.%s (Go: type %s %s).</summary>\npublic readonly partial record struct %s(%s Value)\n{\n", n, n, u, n, u)
		fmt.Fprintf(&nt, "    [MethodImpl(MethodImplOptions.AggressiveInlining)]\n    public static implicit operator %s(%s v) => v.Value;\n\n", u, n)
		fmt.Fprintf(&nt, "    [MethodImpl(MethodImplOptions.AggressiveInlining)]\n    public static implicit operator %s(%s v) => new(v);\n}\n", n, u)
	}

	// Inline arrays.
	var arr bytes.Buffer
	arr.WriteString(hdr)
	arr.WriteString("using System.Runtime.CompilerServices;\n\nnamespace Gvx.Abi;\n")
	var lens []int
	for n := range g.arrays {
		lens = append(lens, n)
	}
	sort.Ints(lens)
	for _, n := range lens {
		fmt.Fprintf(&arr, "\n[InlineArray(%d)]\npublic struct Array%d<T>\n{\n    private T _e0;\n}\n", n, n)
	}

	// Go registry of amd64 marshallable structs, for golden data.
	var r bytes.Buffer
	r.WriteString("// Code generated by oracle/abigen.go. DO NOT EDIT.\n\npackage main\n\nimport (\n\t\"z.gfire.dev/gvx/pkg/abi/linux\"\n\t\"z.gfire.dev/gvx/pkg/marshal\"\n)\n\n")
	r.WriteString("// abiStructs lists the linux/amd64 structs the C# port generates, with the C#\n// namespace that holds each one.\nvar abiStructs = []struct {\n\tname, ns string\n\tnew      func() marshal.Marshallable\n}{\n")
	for _, n := range sortedKeys(amd.structs, nil) {
		if !amd.marsh[n] {
			continue
		}
		ns := "Gvx.Abi"
		if !shared[n] {
			ns = "Gvx.Abi.Amd64"
		}
		fmt.Fprintf(&r, "\t{%q, %q, func() marshal.Marshallable { return &linux.%s{} }},\n", n, ns, n)
	}
	r.WriteString("}\n")

	for p, b := range map[string][]byte{
		filepath.Join(outDir, "Linux.Consts.g.cs"):  c.Bytes(),
		filepath.Join(outDir, "Linux.Structs.g.cs"): s.Bytes(),
		filepath.Join(outDir, "InlineArrays.g.cs"):  arr.Bytes(),
		filepath.Join(outDir, "Linux.Types.g.cs"):   nt.Bytes(),
		registryPath: r.Bytes(),
	} {
		if err := os.WriteFile(p, b, 0o644); err != nil {
			return err
		}
	}
	fmt.Fprintf(os.Stderr, "abi-cs: %d consts (%d arch-dependent), %d structs (%d shared)\n", len(names), len(differ)+len(amdOnly)+len(armOnly), len(amd.structs), len(shared))
	return nil
}

func indent(s, pre string) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	for i, l := range lines {
		lines[i] = pre + l
	}
	return strings.Join(lines, "\n") + "\n"
}

func sortedKeys[V any](a, b map[string]V) []string {
	seen := map[string]bool{}
	var out []string
	for _, m := range []map[string]V{a, b} {
		for k := range m {
			if !seen[k] {
				seen[k] = true
				out = append(out, k)
			}
		}
	}
	sort.Strings(out)
	return out
}
