package main

// abi-cs mode: generate the C# form of the pkg/abi packages listed in
// abiPackages from Go's own type checker, per architecture, so constant values
// and struct offsets are exact.
//
// Outputs, per package, in <cs>/<Dir>/:
//   <Class>.Consts.g.cs    constants (static partial class <Namespace>.<Class>)
//   <Class>.Structs.g.cs   explicit-layout structs
//   <Class>.Types.g.cs     named integer types
//   <Class>.Methods.g.cs   field accessor methods and interface lists (opt-in)
// Shared:
//   <cs>/InlineArrays.g.cs generic fixed-size arrays used by the structs
//   abi_registry_gen.go    Go list of the same struct types (amd64) and of the
//                          hand-ported methods, for golden data

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"io/fs"
	"math"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/tools/go/packages"
)

const abiModule = "z.gfire.dev/gvx/"

// abiPkgSpec describes one generated package.
type abiPkgSpec struct {
	path  string // import path below the module, e.g. "pkg/abi/linux"
	ns    string // C# namespace of the types
	class string // static partial class holding the constants
	dir   string // output subfolder of the Generated directory
	// methods enables generated field accessors and interface lists. The
	// hand-written pkg/abi/linux partial files predate it, so it is off there.
	methods bool
}

// abiPackages lists the generated packages. pkg/abi/linux keeps its types in
// Gvx.Abi itself; other packages get their own namespace (CLAUDE.md 1.2).
var abiPackages = []abiPkgSpec{
	{"pkg/abi/linux", "Gvx.Abi", "Linux", "Linux", false},
	{"pkg/abi/sentry", "Gvx.Abi.Sentry", "Sentry", "Sentry", true},
	{"pkg/abi/gasket", "Gvx.Abi.Gasket", "Gasket", "Gasket", true},
	{"pkg/abi/tpu", "Gvx.Abi.Tpu", "Tpu", "Tpu", true},
	{"pkg/abi/ib", "Gvx.Abi.Ib", "Ib", "Ib", true},
	{"pkg/abi/nvgpu", "Gvx.Abi.Nvgpu", "Nvgpu", "Nvgpu", true},
}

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

// loadABI type-checks every package of abiPackages for arch, keyed by import path.
func loadABI(arch string) (map[string]*packages.Package, error) {
	cfg := &packages.Config{
		Mode: packages.NeedTypes | packages.NeedName | packages.NeedTypesSizes | packages.NeedSyntax | packages.NeedTypesInfo,
		Env:  append(os.Environ(), "GOOS=linux", "GOARCH="+arch, "CGO_ENABLED=0"),
	}
	var paths []string
	for _, s := range abiPackages {
		paths = append(paths, abiModule+s.path)
	}
	pkgs, err := packages.Load(cfg, paths...)
	if err != nil {
		return nil, err
	}
	out := map[string]*packages.Package{}
	for _, p := range pkgs {
		if len(p.Errors) > 0 {
			return nil, fmt.Errorf("load %s/%s: %v", p.PkgPath, arch, p.Errors)
		}
		out[p.PkgPath] = p
	}
	for _, p := range paths {
		if out[p] == nil {
			return nil, fmt.Errorf("load %s/%s: missing", p, arch)
		}
	}
	return out, nil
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

// isLocalStruct reports whether t is a non-generic struct type declared in local.
// Unexported ones are allowed: exported structs may embed them (nvgpu.nv00f8Map).
func isLocalStruct(t *types.Named, local *types.Package) bool {
	_, isStruct := t.Underlying().(*types.Struct)
	return isStruct && t.Obj().Pkg() == local && t.TypeArgs().Len() == 0
}

// fieldType renders t as a C# type. ok is false for types without a fixed layout.
func (g *abiGen) fieldType(t types.Type, local *types.Package) (string, bool) {
	switch t := t.(type) {
	case *types.Basic:
		return basicCS(t)
	case *types.Named:
		if _, isStruct := t.Underlying().(*types.Struct); isStruct {
			if !isLocalStruct(t, local) {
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

// csFieldName is the C# name of field f of struct type owner.
func csFieldName(owner string, f *types.Var) string {
	n := f.Name()
	if n == owner {
		n += "_"
	}
	return csIdent(n)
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
		fname := csFieldName(name, f)
		if f.Name() == "_" {
			fname = fmt.Sprintf("_pad%d", pad)
			pad++
		}
		fmt.Fprintf(&b, "    [FieldOffset(%d)] public %s %s;\n", offs[i], ft, fname)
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

func (g *abiGen) collect(pkg *types.Package, sizes types.Sizes) *archDecls {
	d := &archDecls{named: map[string]string{}, consts: map[string][2]string{}, structs: map[string]string{}, deps: map[string]map[string]bool{}, marsh: map[string]bool{}}
	scope := pkg.Scope()
	for _, name := range scope.Names() {
		obj := scope.Lookup(name)
		switch o := obj.(type) {
		case *types.Const:
			if !o.Exported() {
				continue
			}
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
				if !o.Exported() {
					continue
				}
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
	// Keep unexported structs only where an exported struct embeds them.
	keep := map[string]bool{}
	var visit func(string)
	visit = func(n string) {
		if keep[n] || d.structs[n] == "" {
			return
		}
		keep[n] = true
		for dep := range d.deps[n] {
			visit(dep)
		}
	}
	for n := range d.structs {
		if token.IsExported(n) {
			visit(n)
		}
	}
	for n := range d.structs {
		if !keep[n] {
			delete(d.structs, n)
			delete(d.deps, n)
			delete(d.marsh, n)
		}
	}
	return d
}

// pkgOut holds the rendered outputs of one package.
type pkgOut struct {
	files    map[string][]byte // file name -> content
	registry []string          // Go registry lines for abiStructs
	methods  []string          // Go registry lines for abiMethods
}

func genABICS(outDir, registryPath string) error {
	g := &abiGen{arrays: map[int]bool{}}
	var loaded [2]map[string]*packages.Package
	for i, a := range arches {
		m, err := loadABI(a)
		if err != nil {
			return err
		}
		loaded[i] = m
	}

	// Remove earlier outputs so renamed or dropped files do not linger.
	if err := filepath.WalkDir(outDir, func(p string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() || !strings.HasSuffix(p, ".g.cs") {
			return err
		}
		return os.Remove(p)
	}); err != nil {
		return err
	}

	outs := map[string][]byte{}
	var regLines, methodLines []string
	var imports []string
	for _, spec := range abiPackages {
		ip := abiModule + spec.path
		var per [2]*archDecls
		for i, a := range arches {
			per[i] = g.collect(loaded[i][ip].Types, types.SizesFor("gc", a))
		}
		po, err := g.genPackage(spec, per, loaded[0][ip])
		if err != nil {
			return fmt.Errorf("%s: %w", spec.path, err)
		}
		for name, b := range po.files {
			outs[filepath.Join(outDir, spec.dir, name)] = b
		}
		if len(po.registry) > 0 || len(po.methods) > 0 {
			imports = append(imports, ip)
		}
		regLines = append(regLines, po.registry...)
		methodLines = append(methodLines, po.methods...)
	}

	// Inline arrays, shared by every package.
	var arr bytes.Buffer
	arr.WriteString(genHeader("pkg/abi/*"))
	arr.WriteString("using System.Runtime.CompilerServices;\n\nnamespace Gvx.Abi;\n")
	var lens []int
	for n := range g.arrays {
		lens = append(lens, n)
	}
	sort.Ints(lens)
	for _, n := range lens {
		fmt.Fprintf(&arr, "\n[InlineArray(%d)]\npublic struct Array%d<T>\n{\n    private T _e0;\n}\n", n, n)
	}
	outs[filepath.Join(outDir, "InlineArrays.g.cs")] = arr.Bytes()

	// Go registry of amd64 marshallable structs and hand-ported methods.
	var r bytes.Buffer
	r.WriteString("// Code generated by oracle/abigen.go. DO NOT EDIT.\n\npackage main\n\nimport (\n")
	sort.Strings(imports)
	for _, ip := range imports {
		fmt.Fprintf(&r, "\t%q\n", ip)
	}
	r.WriteString("\t\"z.gfire.dev/gvx/pkg/marshal\"\n)\n\n")
	r.WriteString("// abiStructs lists the linux/amd64 structs the C# port generates, with the C#\n// namespace that holds each one.\nvar abiStructs = []struct {\n\tname, ns string\n\tnew      func() marshal.Marshallable\n}{\n")
	for _, l := range regLines {
		r.WriteString(l)
	}
	r.WriteString("}\n")
	r.WriteString("\n// abiMethods lists the Go methods and functions that the C# port writes by\n// hand (ns, receiver type or empty for functions, name).\nvar abiMethods = [][3]string{\n")
	for _, l := range methodLines {
		r.WriteString(l)
	}
	r.WriteString("}\n")
	outs[registryPath] = r.Bytes()

	var paths []string
	for p := range outs {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(p, outs[p], 0o644); err != nil {
			return err
		}
	}
	return nil
}

func genHeader(src string) string {
	return "// <auto-generated>\n// Generated by oracle/abigen.go from .references/" + src + " (linux/amd64 and\n// linux/arm64 type checks). Run scripts/gen.sh to regenerate. Do not edit.\n// </auto-generated>\n\n#nullable enable\n\n"
}

// genPackage renders the C# files of one package. amdPkg supplies the syntax
// for method generation.
func (g *abiGen) genPackage(spec abiPkgSpec, per [2]*archDecls, amdPkg *packages.Package) (*pkgOut, error) {
	amd, arm := per[0], per[1]
	goName := path.Base(spec.path)
	po := &pkgOut{files: map[string][]byte{}}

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

	hdr := genHeader(spec.path)
	nsDecl := fmt.Sprintf("namespace %s;\n", spec.ns)

	// Constants.
	names := sortedKeys(amd.consts, arm.consts)
	var amdOnly, armOnly, differ []string
	if len(names) > 0 {
		var c bytes.Buffer
		c.WriteString(hdr)
		fmt.Fprintf(&c, "%s\npublic static partial class %s\n{\n", nsDecl, spec.class)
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
		if len(differ)+len(amdOnly)+len(armOnly) > 0 {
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
		}
		c.WriteString("}\n")
		po.files[spec.class+".Consts.g.cs"] = c.Bytes()
	}

	// Structs.
	if len(amd.structs)+len(arm.structs) > 0 {
		var s bytes.Buffer
		s.WriteString(hdr)
		fmt.Fprintf(&s, "using System.Runtime.InteropServices;\n\nnamespace %s\n{\n", spec.ns)
		for _, n := range sortedKeys(amd.structs, nil) {
			if shared[n] {
				s.WriteString(indent(amd.structs[n], "    "))
				s.WriteString("\n")
			}
		}
		s.WriteString("}\n")
		for i, a := range arches {
			own := []string{}
			for _, n := range sortedKeys(per[i].structs, nil) {
				if !shared[n] {
					own = append(own, n)
				}
			}
			if len(own) == 0 {
				continue
			}
			ns := strings.ToUpper(a[:1]) + a[1:]
			fmt.Fprintf(&s, "\nnamespace %s.%s\n{\n", spec.ns, ns)
			for _, n := range own {
				s.WriteString(indent(per[i].structs[n], "    "))
				s.WriteString("\n")
			}
			s.WriteString("}\n")
		}
		po.files[spec.class+".Structs.g.cs"] = s.Bytes()
	}

	// Named integer types: thin wrappers with implicit conversions, so
	// constants stay plain integers and methods live in partial files.
	if len(amd.named) > 0 {
		var nt bytes.Buffer
		nt.WriteString(hdr)
		nt.WriteString("using System.Runtime.CompilerServices;\n\n" + nsDecl)
		for _, n := range sortedKeys(amd.named, nil) {
			u := amd.named[n]
			if arm.named[n] != u {
				return nil, fmt.Errorf("named type %s differs across arches (%s vs %s)", n, u, arm.named[n])
			}
			fmt.Fprintf(&nt, "\n/// <summary>%s.%s (Go: type %s %s).</summary>\npublic readonly partial record struct %s(%s Value)\n{\n", goName, n, n, u, n, u)
			fmt.Fprintf(&nt, "    [MethodImpl(MethodImplOptions.AggressiveInlining)]\n    public static implicit operator %s(%s v) => v.Value;\n\n", u, n)
			fmt.Fprintf(&nt, "    [MethodImpl(MethodImplOptions.AggressiveInlining)]\n    public static implicit operator %s(%s v) => new(v);\n}\n", n, u)
		}
		po.files[spec.class+".Types.g.cs"] = nt.Bytes()
	}

	// Registry lines for amd64 marshallable structs.
	for _, n := range sortedKeys(amd.structs, nil) {
		if !amd.marsh[n] || !token.IsExported(n) {
			continue
		}
		ns := spec.ns
		if !shared[n] {
			ns += ".Amd64"
		}
		po.registry = append(po.registry, fmt.Sprintf("\t{%q, %q, func() marshal.Marshallable { return &%s.%s{} }},\n", n, ns, goName, n))
	}

	accessors, interfaces, hand := 0, 0, 0
	if spec.methods {
		m, err := genMethods(spec, amdPkg, amd, shared)
		if err != nil {
			return nil, err
		}
		if m.src != nil {
			po.files[spec.class+".Methods.g.cs"] = append([]byte(hdr+nsDecl), m.src...)
		}
		po.methods = m.hand
		accessors, interfaces, hand = m.accessors, m.ifaces, len(m.hand)
	}
	fmt.Fprintf(os.Stderr, "abi-cs %s: %d consts (%d arch-dependent), %d named types, %d structs (%d shared), %d accessors, %d interface lists, %d hand-ported methods\n",
		spec.path, len(names), len(differ)+len(amdOnly)+len(armOnly), len(amd.named), len(amd.structs), len(shared), accessors, interfaces, hand)
	return po, nil
}

type methodsOut struct {
	src       []byte
	hand      []string
	accessors int
	ifaces    int
}

// isAutogen reports whether a Go file was produced by go_marshal or stateify.
func isAutogen(file string) bool { return strings.Contains(filepath.Base(file), "autogen") }

// genMethods emits trivial field accessors (return r.F; r.F = p, with
// optional integer conversions) as C# methods, and lists the local
// interfaces that each struct implements. Every other declared function or
// method is recorded in hand: the C# port writes those by hand, and the
// golden test checks that they exist.
func genMethods(spec abiPkgSpec, pkg *packages.Package, amd *archDecls, shared map[string]bool) (*methodsOut, error) {
	out := &methodsOut{}
	local := pkg.Types
	type method struct{ name, src string }
	byType := map[string][]method{}
	getters := map[*types.Func]bool{} // accessors rendered as readonly getters
	for _, f := range pkg.Syntax {
		if isAutogen(pkg.Fset.Position(f.Pos()).Filename) {
			continue
		}
		for _, decl := range f.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok {
				continue
			}
			recv := ""
			if fd.Recv != nil {
				t := pkg.TypesInfo.TypeOf(fd.Recv.List[0].Type)
				if p, isPtr := t.(*types.Pointer); isPtr {
					t = p.Elem()
				}
				recv = t.(*types.Named).Obj().Name()
			}
			if recv != "" && shared[recv] {
				if src, ok := accessor(pkg, fd, recv); ok {
					byType[recv] = append(byType[recv], method{fd.Name.Name, src})
					out.accessors++
					if _, isGet := fd.Body.List[0].(*ast.ReturnStmt); isGet {
						getters[pkg.TypesInfo.Defs[fd.Name].(*types.Func)] = true
					}
					continue
				}
			}
			if fd.Name.IsExported() && (recv == "" || token.IsExported(recv)) {
				out.hand = append(out.hand, fmt.Sprintf("\t{%q, %q, %q},\n", spec.ns, recv, fd.Name.Name))
			}
		}
	}

	// Methods promoted from embedded structs become C# forwarders.
	for _, n := range sortedKeys(amd.structs, nil) {
		if !shared[n] {
			continue
		}
		ms := types.NewMethodSet(types.NewPointer(local.Scope().Lookup(n).Type()))
		for i := range ms.Len() {
			sel := ms.At(i)
			fn := sel.Obj().(*types.Func)
			if len(sel.Index()) < 2 || isAutogen(pkg.Fset.Position(fn.Pos()).Filename) {
				continue
			}
			src, ok := forwarder(n, sel, getters[fn])
			if !ok {
				return nil, fmt.Errorf("cannot forward promoted method %s.%s", n, fn.Name())
			}
			byType[n] = append(byType[n], method{fn.Name(), src})
			out.accessors++
		}
	}

	// Local interfaces implemented by each struct (C# name: I + Go name).
	var ifaces []*types.TypeName
	scope := local.Scope()
	for _, n := range scope.Names() {
		if tn, ok := scope.Lookup(n).(*types.TypeName); ok && tn.Exported() && types.IsInterface(tn.Type()) {
			ifaces = append(ifaces, tn)
		}
	}
	impl := map[string][]string{}
	for _, n := range sortedKeys(amd.structs, nil) {
		if !shared[n] {
			continue
		}
		t := scope.Lookup(n).Type()
		for _, it := range ifaces {
			iface := it.Type().Underlying().(*types.Interface)
			if iface.NumMethods() > 0 && types.Implements(types.NewPointer(t), iface) {
				impl[n] = append(impl[n], "I"+it.Name())
			}
		}
	}

	var b bytes.Buffer
	typeNames := sortedKeys(impl, nil)
	for n := range byType {
		if impl[n] == nil {
			typeNames = append(typeNames, n)
		}
	}
	sort.Strings(typeNames)
	for _, n := range typeNames {
		b.WriteString("\npublic partial struct " + n)
		if len(impl[n]) > 0 {
			b.WriteString(" : " + strings.Join(impl[n], ", "))
			out.ifaces++
		}
		b.WriteString("\n{\n")
		ms := byType[n]
		sort.Slice(ms, func(i, j int) bool { return ms[i].name < ms[j].name })
		for i, m := range ms {
			if i > 0 {
				b.WriteString("\n")
			}
			b.WriteString(m.src)
		}
		b.WriteString("}\n")
	}
	if b.Len() > 0 {
		out.src = b.Bytes()
	}
	return out, nil
}

// accessor renders fd as a C# accessor if it is a pointer-receiver getter
// (return r.F) or setter (r.F = p), else ok is false.
func accessor(pkg *packages.Package, fd *ast.FuncDecl, recvType string) (string, bool) {
	if fd.Body == nil || len(fd.Body.List) != 1 || len(fd.Recv.List[0].Names) != 1 {
		return "", false
	}
	if _, isPtr := fd.Recv.List[0].Type.(*ast.StarExpr); !isPtr {
		return "", false
	}
	recv := pkg.TypesInfo.Defs[fd.Recv.List[0].Names[0]]
	sig := pkg.TypesInfo.Defs[fd.Name].Type().(*types.Signature)
	doc := fmt.Sprintf("    /// <summary>Go: (*%s).%s.</summary>\n", recvType, fd.Name.Name)
	switch st := fd.Body.List[0].(type) {
	case *ast.ReturnStmt:
		if sig.Params().Len() != 0 || sig.Results().Len() != 1 || len(st.Results) != 1 {
			return "", false
		}
		rt, ok := csTypeRef(sig.Results().At(0).Type())
		if !ok {
			return "", false
		}
		expr, ok := fieldExpr(pkg, st.Results[0], recv)
		if !ok {
			return "", false
		}
		return fmt.Sprintf("%s    public readonly %s %s() => %s;\n", doc, rt, fd.Name.Name, expr), true
	case *ast.AssignStmt:
		if sig.Params().Len() != 1 || sig.Results().Len() != 0 || st.Tok != token.ASSIGN || len(st.Lhs) != 1 || len(st.Rhs) != 1 {
			return "", false
		}
		param := sig.Params().At(0)
		pt, ok := csTypeRef(param.Type())
		if !ok || param.Name() == "" || param.Name() == "_" {
			return "", false
		}
		lhs, ok := fieldExpr(pkg, st.Lhs[0], recv)
		if !ok {
			return "", false
		}
		rhs, ok := paramExpr(pkg, st.Rhs[0], param)
		if !ok {
			return "", false
		}
		return fmt.Sprintf("%s    public void %s(%s %s) => %s = %s;\n", doc, fd.Name.Name, pt, csIdent(param.Name()), lhs, rhs), true
	}
	return "", false
}

// forwarder renders a C# method that calls a method promoted from an embedded
// struct field.
func forwarder(owner string, sel *types.Selection, readonly bool) (string, bool) {
	sig := sel.Type().(*types.Signature)
	var path []string
	t := sel.Recv()
	for _, idx := range sel.Index()[:len(sel.Index())-1] {
		if p, isPtr := t.(*types.Pointer); isPtr {
			t = p.Elem()
		}
		named, ok := t.(*types.Named)
		if !ok {
			return "", false
		}
		f := named.Underlying().(*types.Struct).Field(idx)
		if _, isPtr := f.Type().(*types.Pointer); isPtr {
			return "", false
		}
		path = append(path, csFieldName(named.Obj().Name(), f))
		t = f.Type()
	}
	var params, args []string
	for i := range sig.Params().Len() {
		p := sig.Params().At(i)
		pt, ok := csTypeRef(p.Type())
		if !ok {
			return "", false
		}
		params = append(params, pt+" "+csIdent(p.Name()))
		args = append(args, csIdent(p.Name()))
	}
	ret := "void"
	switch sig.Results().Len() {
	case 0:
	case 1:
		rt, ok := csTypeRef(sig.Results().At(0).Type())
		if !ok {
			return "", false
		}
		ret = rt
	default:
		return "", false
	}
	mod := ""
	if readonly {
		mod = "readonly "
	}
	name := sel.Obj().Name()
	return fmt.Sprintf("    /// <summary>Go: (*%s).%s, promoted from %s.</summary>\n    public %s%s %s(%s) => %s.%s(%s);\n",
		owner, name, strings.Join(path, "."), mod, ret, name, strings.Join(params, ", "), strings.Join(path, "."), name, strings.Join(args, ", ")), true
}

// csTypeRef renders a method parameter or result type, or ok is false.
func csTypeRef(t types.Type) (string, bool) {
	switch t := types.Unalias(t).(type) {
	case *types.Basic:
		if t.Kind() == types.Bool {
			return "", false // struct fields store bool as byte
		}
		return basicCS(t)
	case *types.Named:
		if b, ok := t.Underlying().(*types.Basic); ok && b.Info()&types.IsInteger != 0 && t.Obj().Exported() {
			return t.Obj().Name(), true
		}
	}
	return "", false
}

// conversion unwraps an integer conversion T(x), returning the C# cast prefix.
func conversion(pkg *packages.Package, e ast.Expr) (string, ast.Expr) {
	call, ok := e.(*ast.CallExpr)
	if !ok || len(call.Args) != 1 {
		return "", e
	}
	tv, ok := pkg.TypesInfo.Types[call.Fun]
	if !ok || !tv.IsType() {
		return "", e
	}
	b, ok := tv.Type.Underlying().(*types.Basic)
	if !ok || b.Info()&types.IsInteger == 0 {
		return "", e
	}
	cs, _ := basicCS(b)
	return "(" + cs + ")", call.Args[0]
}

// fieldExpr renders [conv](r.F.G...) with promoted fields spelled out.
func fieldExpr(pkg *packages.Package, e ast.Expr, recv types.Object) (string, bool) {
	cast, e := conversion(pkg, e)
	sel, ok := e.(*ast.SelectorExpr)
	if !ok {
		return "", false
	}
	var chain []string
	for {
		s, ok := pkg.TypesInfo.Selections[sel]
		if !ok || s.Kind() != types.FieldVal {
			return "", false
		}
		// Walk the index path, naming embedded fields on the way.
		t := s.Recv()
		var parts []string
		for _, idx := range s.Index() {
			if p, isPtr := t.(*types.Pointer); isPtr {
				t = p.Elem()
			}
			named, ok := t.(*types.Named)
			if !ok {
				return "", false
			}
			f := named.Underlying().(*types.Struct).Field(idx)
			parts = append(parts, csFieldName(named.Obj().Name(), f))
			t = f.Type()
		}
		chain = append(parts, chain...)
		switch x := sel.X.(type) {
		case *ast.Ident:
			if pkg.TypesInfo.Uses[x] != recv {
				return "", false
			}
			expr := strings.Join(chain, ".")
			if cast != "" {
				expr = cast + "(" + expr + ")"
			}
			return expr, true
		case *ast.SelectorExpr:
			sel = x
		default:
			return "", false
		}
	}
}

// paramExpr renders [conv](p) where p is the setter parameter.
func paramExpr(pkg *packages.Package, e ast.Expr, param *types.Var) (string, bool) {
	cast, e := conversion(pkg, e)
	id, ok := e.(*ast.Ident)
	if !ok || pkg.TypesInfo.Uses[id] != param {
		return "", false
	}
	if cast != "" {
		return cast + "(" + csIdent(id.Name) + ")", true
	}
	return csIdent(id.Name), true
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
