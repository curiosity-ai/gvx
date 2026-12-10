package main

// stateify-cs: the C# state model of Sentry checkpoints.
//
// A Go checkpoint is the stateify encoding of the kernel's object graph. The
// C# kernel does not share Go's struct layouts (it uses inheritance where Go
// embeds structs, and its own collections), so the port saves through a
// model: one [Savable] C# type per Go savable type, with exactly the fields
// Go saves, in Go order, under the Go registered name. Gvx.Sentry converts
// its live objects to the model and back (src/Gvx.Sentry/StateModel). This
// generator derives the model from Go's type checker, so the wire encoding
// matches Go's by construction.
//
// The input lists the Go types to model, one per line; a leading '*' marks
// a type that interfaces hold by pointer. The generator adds every named
// struct that a saved field reaches. A field tagged state:".(T)" holds T, the
// result type of its save method. Fields tagged nosave, manual, or zerovalue
// are not modeled: Go never writes them.
//
// Model types are classes when Go points to them and structs otherwise.

import (
	"bufio"
	"bytes"
	"fmt"
	"go/types"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"

	"golang.org/x/tools/go/packages"
)

const stateModule = "z.gfire.dev/gvx/"

type smType struct {
	named *types.Named
	pkg   string // "pkg/sentry/kernel"
	name  string // Go name
	cs    string // C# name
	class bool
	// nonStruct marks a registered named type that is not a struct, such
	// as control.RightsFiles; interfaces hold it by pointer.
	nonStruct bool
}

type smGen struct {
	types   map[*types.Named]*smType
	order   []*smType
	pointed map[*types.Named]bool
	errs    []string
}

func genStateifyCS(outDir, listFile string) error {
	f, err := os.Open(listFile)
	if err != nil {
		return err
	}
	defer f.Close()
	var roots []string
	iface := map[string]bool{}
	pkgSet := map[string]bool{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "*") {
			line = line[1:]
			iface[line] = true
		}
		roots = append(roots, line)
		pkgSet[stateModule+line[:strings.LastIndex(line, ".")]] = true
	}
	if err := sc.Err(); err != nil {
		return err
	}
	var paths []string
	for p := range pkgSet {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	// The model follows linux/amd64. Go saves a few types with other fields
	// on linux/arm64 (the registers, the floating point state, and the
	// CPUID feature set); those types get both forms, and the arm64 form
	// compiles where GVX_ARM64 is defined (Gvx.Sentry.csproj defines it for
	// the arm64 runtime identifiers), as Go selects them by GOARCH.
	g, err := smBuild("amd64", roots, iface, paths)
	if err != nil {
		return err
	}
	ga, err := smBuild("arm64", roots, iface, paths)
	if err != nil {
		return err
	}
	armByName := map[string]*smType{}
	for _, t := range ga.order {
		armByName[t.pkg+"."+t.name] = t
	}
	for _, t := range g.order {
		ta := armByName[t.pkg+"."+t.name]
		if ta == nil || ta.cs != t.cs || ta.class != t.class || ta.nonStruct != t.nonStruct {
			return fmt.Errorf("stateify-cs: %s.%s has no matching arm64 model type", t.pkg, t.name)
		}
		delete(armByName, t.pkg+"."+t.name)
	}
	for n := range armByName {
		return fmt.Errorf("stateify-cs: %s has no amd64 model type", n)
	}
	return smWrite(outDir, g, ga)
}

// smBuild builds the model of the listed types for linux/goarch.
func smBuild(goarch string, roots []string, iface map[string]bool, paths []string) (*smGen, error) {
	cfg := &packages.Config{
		Mode: packages.NeedTypes | packages.NeedName | packages.NeedTypesInfo | packages.NeedImports | packages.NeedDeps,
		Env:  append(os.Environ(), "GOOS=linux", "GOARCH="+goarch, "CGO_ENABLED=0"),
	}
	pkgs, err := packages.Load(cfg, paths...)
	if err != nil {
		return nil, err
	}
	byPath := map[string]*types.Package{}
	for _, p := range pkgs {
		if len(p.Errors) > 0 {
			return nil, fmt.Errorf("load %s: %v", p.PkgPath, p.Errors)
		}
		byPath[p.PkgPath] = p.Types
	}
	g := &smGen{types: map[*types.Named]*smType{}, pointed: map[*types.Named]bool{}}
	var work []*types.Named
	for _, r := range roots {
		i := strings.LastIndex(r, ".")
		p := byPath[stateModule+r[:i]]
		obj := p.Scope().Lookup(r[i+1:])
		if obj == nil {
			return nil, fmt.Errorf("no type %s", r)
		}
		n := obj.Type().(*types.Named)
		if iface[r] {
			g.pointed[n] = true
		}
		work = append(work, n)
	}
	for len(work) > 0 {
		n := work[0]
		work = work[1:]
		if _, ok := g.types[n]; ok {
			continue
		}
		st, ok := n.Underlying().(*types.Struct)
		if !ok {
			if !g.pointed[n] {
				g.errs = append(g.errs, fmt.Sprintf("%s is not a struct and not held by pointer", n))
				continue
			}
			// A registered non-struct (state.Register with no fields):
			// the object encodes as its underlying value.
			t := &smType{named: n, pkg: strings.TrimPrefix(n.Obj().Pkg().Path(), stateModule), name: n.Obj().Name(), class: true, nonStruct: true}
			g.types[n] = t
			g.order = append(g.order, t)
			g.walk(n.Underlying(), &work)
			continue
		}
		t := &smType{named: n, pkg: strings.TrimPrefix(n.Obj().Pkg().Path(), stateModule), name: n.Obj().Name()}
		g.types[n] = t
		g.order = append(g.order, t)
		for i := 0; i < st.NumFields(); i++ {
			ft, ok := g.savedType(n, st, i)
			if !ok {
				continue
			}
			g.walk(ft, &work)
		}
	}
	if len(g.errs) > 0 {
		return nil, fmt.Errorf("stateify-cs:\n%s", strings.Join(g.errs, "\n"))
	}
	for _, t := range g.order {
		t.class = g.pointed[t.named] || t.nonStruct
	}
	// A struct that holds a class by value is a class too: C# structs
	// cannot hold the inline objects that Go pointers address.
	for changed := true; changed; {
		changed = false
		for _, t := range g.order {
			if t.class || t.nonStruct {
				continue
			}
			st := t.named.Underlying().(*types.Struct)
			for i := 0; i < st.NumFields(); i++ {
				ft, ok := g.savedType(t.named, st, i)
				if !ok {
					continue
				}
				if g.holdsClass(ft) {
					t.class = true
					changed = true
					break
				}
			}
		}
	}
	// C# names: the Go name with an upper-case first letter, unique within
	// the package.
	used := map[string]bool{}
	sort.Slice(g.order, func(i, j int) bool {
		if g.order[i].pkg != g.order[j].pkg {
			return g.order[i].pkg < g.order[j].pkg
		}
		return g.order[i].name < g.order[j].name
	})
	for _, t := range g.order {
		cs := strings.ToUpper(t.name[:1]) + t.name[1:]
		for used[t.pkg+"."+cs] {
			cs += "_"
		}
		used[t.pkg+"."+cs] = true
		t.cs = cs
	}
	return g, nil
}

// smWrite writes the model of g, with the arm64 forms of ga where they
// differ.
func smWrite(outDir string, g, ga *smGen) error {
	armByName := map[string]*smType{}
	for _, t := range ga.order {
		armByName[t.pkg+"."+t.name] = t
	}
	// Check that value types are not also pointed to where Go needs values.
	var b bytes.Buffer
	byPkg := map[string][]*smType{}
	var pkgOrder []string
	for _, t := range g.order {
		if byPkg[t.pkg] == nil {
			pkgOrder = append(pkgOrder, t.pkg)
		}
		byPkg[t.pkg] = append(byPkg[t.pkg], t)
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return err
	}
	old, _ := filepath.Glob(filepath.Join(outDir, "*.g.cs"))
	for _, o := range old {
		os.Remove(o)
	}
	// The package map of the model assembly.
	b.Reset()
	b.WriteString("// <auto-generated/> by oracle/stateifycs.go (go run . stateify-cs). Do not edit.\n\n")
	b.WriteString("using Gvx.State;\n\n")
	for _, p := range pkgOrder {
		fmt.Fprintf(&b, "[assembly: GoPackage(%q, %q)]\n", p, stateModule+p)
	}
	if err := os.WriteFile(filepath.Join(outDir, "Packages.g.cs"), b.Bytes(), 0o644); err != nil {
		return err
	}
	// The registration of non-struct types, which Gvx.State.Generators
	// does not see.
	b.Reset()
	b.WriteString("// <auto-generated/> by oracle/stateifycs.go (go run . stateify-cs). Do not edit.\n\n")
	b.WriteString("#pragma warning disable CA2255\n\nnamespace Gvx.Sentry.StateModel;\n\n")
	b.WriteString("/// <summary>Registers the model types of Go named types that are not structs.</summary>\n")
	b.WriteString("internal static class NamedTypeRegistration\n{\n    [global::System.Runtime.CompilerServices.ModuleInitializer]\n    internal static void Register()\n    {\n")
	for _, t := range g.order {
		if t.nonStruct {
			fmt.Fprintf(&b, "        global::Gvx.State.StateRegistry.Register(%s.StateType);\n", g.ref(t))
		}
	}
	b.WriteString("    }\n}\n")
	if err := os.WriteFile(filepath.Join(outDir, "NamedTypes.g.cs"), b.Bytes(), 0o644); err != nil {
		return err
	}
	for _, p := range pkgOrder {
		b.Reset()
		fmt.Fprintf(&b, "// <auto-generated/> by oracle/stateifycs.go (go run . stateify-cs). Do not edit.\n")
		fmt.Fprintf(&b, "// The state model of %s.\n\n", p)
		b.WriteString("#nullable enable\n#pragma warning disable CS1591\n\n")
		b.WriteString("using Gvx.State;\n\n")
		fmt.Fprintf(&b, "namespace %s;\n", smNamespace(p))
		for _, t := range byPkg[p] {
			var amd, arm bytes.Buffer
			if err := g.emitType(&amd, t); err != nil {
				return err
			}
			if err := ga.emitType(&arm, armByName[t.pkg+"."+t.name]); err != nil {
				return err
			}
			if bytes.Equal(amd.Bytes(), arm.Bytes()) {
				b.Write(amd.Bytes())
				continue
			}
			b.WriteString("\n#if GVX_ARM64")
			b.Write(arm.Bytes())
			b.WriteString("#else")
			b.Write(amd.Bytes())
			b.WriteString("#endif\n")
		}
		if len(g.errs) > 0 || len(ga.errs) > 0 {
			return fmt.Errorf("stateify-cs:\n%s", strings.Join(append(g.errs, ga.errs...), "\n"))
		}
		name := strings.ReplaceAll(strings.TrimPrefix(p, "pkg/"), "/", ".")
		if err := os.WriteFile(filepath.Join(outDir, name+".g.cs"), b.Bytes(), 0o644); err != nil {
			return err
		}
	}
	return nil
}

// smNamespace is the C# namespace of the model of Go package p.
func smNamespace(p string) string {
	parts := strings.Split(strings.TrimPrefix(p, "pkg/"), "/")
	for i, s := range parts {
		parts[i] = strings.ToUpper(s[:1]) + s[1:]
	}
	return "Gvx.Sentry.StateModel." + strings.Join(parts, ".")
}

// savedType returns the type that field i of n saves, or false if Go does
// not save it.
func (g *smGen) savedType(n *types.Named, st *types.Struct, i int) (types.Type, bool) {
	fl := st.Field(i)
	tag := reflect.StructTag(st.Tag(i)).Get("state")
	switch {
	case fl.Name() == "_", tag == "nosave", tag == "manual", tag == "zerovalue":
		return nil, false
	case strings.HasPrefix(tag, ".("):
		name := fl.Name()
		m := "save" + strings.ToUpper(name[:1]) + name[1:]
		obj, _, _ := types.LookupFieldOrMethod(types.NewPointer(n), true, n.Obj().Pkg(), m)
		fn, ok := obj.(*types.Func)
		if !ok {
			g.errs = append(g.errs, fmt.Sprintf("%s.%s: no method %s", n, name, m))
			return nil, false
		}
		res := fn.Type().(*types.Signature).Results()
		if res.Len() != 1 {
			g.errs = append(g.errs, fmt.Sprintf("%s.%s: %s has %d results", n, name, m, res.Len()))
			return nil, false
		}
		return res.At(0).Type(), true
	}
	return fl.Type(), true
}

// walk queues the named structs that t reaches and records pointer targets.
// smValueStructs lists struct types that stay C# structs although Go points
// to them. Go holds them by value almost everywhere; the few pointers to
// them address separate objects, which the model boxes (GoBox).
var smValueStructs = map[string]bool{
	"pkg/tcpip.MonotonicTime": true,
}

// smUnsavedEmpty reports whether n is a struct with no fields that is not
// savable (it has no StateTypeName method), such as
// tcpip.DefaultSocketOptionsHandler.
func smUnsavedEmpty(n *types.Named) bool {
	st, ok := n.Underlying().(*types.Struct)
	if !ok || st.NumFields() != 0 {
		return false
	}
	obj, _, _ := types.LookupFieldOrMethod(types.NewPointer(n), true, n.Obj().Pkg(), "StateTypeName")
	return obj == nil
}

func (g *smGen) walk(t types.Type, work *[]*types.Named) {
	switch u := t.(type) {
	case *types.Named:
		if smUnsavedEmpty(u) || smIsTime(u) {
			return
		}
		if _, ok := u.Underlying().(*types.Struct); ok {
			*work = append(*work, u)
			return
		}
		g.walk(u.Underlying(), work)
	case *types.Alias:
		g.walk(types.Unalias(u), work)
	case *types.Pointer:
		if n, ok := types.Unalias(u.Elem()).(*types.Named); ok {
			if _, ok := n.Underlying().(*types.Struct); ok && !smValueStructs[smQualName(n)] {
				g.pointed[n] = true
			}
		}
		g.walk(u.Elem(), work)
	case *types.Slice:
		g.walk(u.Elem(), work)
	case *types.Array:
		g.walk(u.Elem(), work)
	case *types.Map:
		g.walk(u.Key(), work)
		g.walk(u.Elem(), work)
	case *types.Struct:
		if u.NumFields() != 0 {
			g.errs = append(g.errs, fmt.Sprintf("anonymous struct %s", u))
		}
	case *types.Basic, *types.Interface:
	default:
		g.errs = append(g.errs, fmt.Sprintf("unsupported type %s", t))
	}
}

var smKeywords = map[string]bool{
	"abstract": true, "as": true, "base": true, "bool": true, "break": true, "byte": true, "case": true, "catch": true,
	"char": true, "checked": true, "class": true, "const": true, "continue": true, "decimal": true, "default": true,
	"delegate": true, "do": true, "double": true, "else": true, "enum": true, "event": true, "explicit": true,
	"extern": true, "false": true, "finally": true, "fixed": true, "float": true, "for": true, "foreach": true,
	"goto": true, "if": true, "implicit": true, "in": true, "int": true, "interface": true, "internal": true,
	"is": true, "lock": true, "long": true, "namespace": true, "new": true, "null": true, "object": true,
	"operator": true, "out": true, "override": true, "params": true, "private": true, "protected": true,
	"public": true, "readonly": true, "ref": true, "return": true, "sbyte": true, "sealed": true, "short": true,
	"sizeof": true, "stackalloc": true, "static": true, "string": true, "struct": true, "switch": true, "this": true,
	"throw": true, "true": true, "try": true, "typeof": true, "uint": true, "ulong": true, "unchecked": true,
	"unsafe": true, "ushort": true, "using": true, "virtual": true, "void": true, "volatile": true, "while": true,
}

func (g *smGen) emitType(b *bytes.Buffer, t *smType) error {
	if t.nonStruct {
		return g.emitNonStruct(b, t)
	}
	st := t.named.Underlying().(*types.Struct)
	kind := "partial struct"
	if t.class {
		kind = "sealed partial class"
	}
	fmt.Fprintf(b, "\n/// <summary>The saved fields of Go %s.%s.</summary>\n", t.pkg, t.name)
	fmt.Fprintf(b, "[Savable(%q)]\npublic %s %s\n{\n", t.pkg+"."+t.name, kind, t.cs)
	hasInit := false
	for i := 0; i < st.NumFields(); i++ {
		ft, ok := g.savedType(t.named, st, i)
		if !ok {
			continue
		}
		fl := st.Field(i)
		var attrs []string
		cs, goType, err := g.csType(ft, &attrs, true)
		if err != nil {
			g.errs = append(g.errs, fmt.Sprintf("%s.%s.%s: %v", t.pkg, t.name, fl.Name(), err))
			continue
		}
		if goType != "" {
			attrs = append(attrs, fmt.Sprintf("GoType(%q)", goType))
		}
		name := fl.Name()
		if name == t.cs {
			attrs = append(attrs, fmt.Sprintf("StateName(%q)", name))
			name += "_"
		} else if smKeywords[name] {
			name = "@" + name
		}
		for _, a := range attrs {
			fmt.Fprintf(b, "    [%s]\n", a)
		}
		init := ""
		if strings.HasPrefix(cs, "[GoArray]") {
			cs = strings.TrimPrefix(cs, "[GoArray]")
			at := types.Unalias(ft).Underlying().(*types.Array)
			elem := strings.TrimSuffix(cs, "[]")
			init = fmt.Sprintf(" = new %s[%d];", strings.TrimSuffix(elem, "?"), at.Len())
			if strings.HasSuffix(elem, "?") {
				init = fmt.Sprintf(" = new %s?[%d];", strings.TrimSuffix(elem, "?"), at.Len())
			} else if containsAttr(attrs, "InlineElements") {
				// Inline objects exist before the decoder reaches the
				// array, so pointers into it (veth's endpoints) find them.
				news := make([]string, at.Len())
				for i := range news {
					news[i] = "new()"
				}
				init = " = [" + strings.Join(news, ", ") + "];"
			}
		} else if strings.Contains(strings.Join(attrs, ","), "Inline]") || containsAttr(attrs, "Inline") {
			init = " = new();"
		}
		if init == "" {
			init = ";"
		} else {
			hasInit = true
		}
		fmt.Fprintf(b, "    public %s %s%s\n", cs, name, init)
	}
	if hasInit && !t.class {
		// C# runs the field initializers of a struct only in a constructor.
		fmt.Fprintf(b, "\n    public %s()\n    {\n    }\n", t.cs)
	}
	b.WriteString("}\n")
	return nil
}

func containsAttr(attrs []string, a string) bool {
	for _, x := range attrs {
		if x == a {
			return true
		}
	}
	return false
}

// csType maps a saved Go type to the C# model type. It returns the [GoType]
// expression when the C# type does not determine the Go integer kinds, and
// adds the field attributes. top is true for the field type itself.
func (g *smGen) csType(t types.Type, attrs *[]string, top bool) (string, string, error) {
	t = types.Unalias(t)
	switch u := t.(type) {
	case *types.Named:
		if smUnsavedEmpty(u) {
			// The wire engine saves it as an anonymous struct{}.
			return "global::Gvx.State.GoEmpty", "", nil
		}
		if smIsTime(u) {
			// pkg/state saves time.Time as its MarshalBinary form.
			return "global::Gvx.Sentry.StateModel.Time.Time", "", nil
		}
		if _, ok := u.Underlying().(*types.Struct); ok {
			mt := g.types[u]
			if mt == nil {
				return "", "", fmt.Errorf("type %s is not modeled", u)
			}
			if mt.class {
				if top {
					*attrs = append(*attrs, "Inline")
				}
				return g.ref(mt), "", nil
			}
			return g.ref(mt), "", nil
		}
		cs, gt, err := g.csType(u.Underlying(), attrs, top)
		return cs, gt, err
	case *types.Basic:
		switch u.Kind() {
		case types.Bool:
			return "bool", "", nil
		case types.Int8:
			return "sbyte", "", nil
		case types.Int16:
			return "short", "", nil
		case types.Int32:
			return "int", "", nil
		case types.Int64:
			return "long", "", nil
		case types.Int:
			return "long", "int", nil
		case types.Uint8:
			return "byte", "", nil
		case types.Uint16:
			return "ushort", "", nil
		case types.Uint32:
			return "uint", "", nil
		case types.Uint64:
			return "ulong", "", nil
		case types.Uint:
			return "ulong", "uint", nil
		case types.Uintptr:
			return "ulong", "uintptr", nil
		case types.Float32:
			return "float", "", nil
		case types.Float64:
			return "double", "", nil
		case types.String:
			return "global::Gvx.ByteString", "", nil
		}
		return "", "", fmt.Errorf("basic type %s", u)
	case *types.Pointer:
		if bt, ok := types.Unalias(u.Elem()).(*types.Basic); ok && top {
			// A pointer to an unnamed primitive object (tcpip.jobInstance.done).
			var inner []string
			cs, gt, err := g.csType(bt, &inner, false)
			if err != nil || gt != "" {
				return "", "", fmt.Errorf("pointer to %s", bt)
			}
			return "global::Gvx.State.GoBox<" + cs + ">?", "*" + bt.Name(), nil
		}
		n, ok := types.Unalias(u.Elem()).(*types.Named)
		if !ok {
			return "", "", fmt.Errorf("pointer to %s", u.Elem())
		}
		if at, ok := n.Underlying().(*types.Array); ok && top {
			// A pointer to an array object: the C# array is the object.
			var inner []string
			cs, gt, err := g.csType(at.Elem(), &inner, false)
			if err != nil || gt != "" || len(inner) != 0 {
				return "", "", fmt.Errorf("pointer to array %s", n)
			}
			return cs + "[]?", fmt.Sprintf("*[%d]%s", at.Len(), smGoName(at.Elem())), nil
		}
		if bt, ok := n.Underlying().(*types.Basic); ok && top {
			// A pointer to a primitive object.
			var inner []string
			cs, gt, err := g.csType(bt, &inner, false)
			if err != nil || gt != "" {
				return "", "", fmt.Errorf("pointer to %s", n)
			}
			return "global::Gvx.State.GoBox<" + cs + ">?", "*" + bt.Name(), nil
		}
		mt := g.types[n]
		if mt != nil && !mt.class && smValueStructs[smQualName(n)] && top {
			// A pointer to a value struct object (ipv6 validUntil).
			return "global::Gvx.State.GoBox<" + g.ref(mt) + ">?", "", nil
		}
		if mt == nil || !mt.class {
			return "", "", fmt.Errorf("pointer to unmodeled %s", n)
		}
		return g.ref(mt) + "?", "", nil
	case *types.Interface:
		return "object?", "", nil
	case *types.Struct:
		if u.NumFields() == 0 {
			return "global::Gvx.State.GoEmpty", "", nil
		}
		return "", "", fmt.Errorf("anonymous struct")
	case *types.Slice, *types.Array:
		var elem types.Type
		arr := false
		if s, ok := u.(*types.Slice); ok {
			elem = s.Elem()
		} else {
			elem = u.(*types.Array).Elem()
			arr = true
		}
		var inner []string
		cs, gt, err := g.csType(elem, &inner, false)
		if err != nil {
			return "", "", err
		}
		if n, ok := types.Unalias(elem).(*types.Named); ok {
			if mt := g.types[n]; mt != nil && mt.class {
				*attrs = append(*attrs, "InlineElements")
			}
		}
		goType := ""
		if gt != "" {
			if arr {
				goType = fmt.Sprintf("[%d]%s", u.(*types.Array).Len(), gt)
			} else {
				goType = "[]" + gt
			}
		}
		if !top && gt != "" {
			return "", "", fmt.Errorf("nested Go int kinds in %s", u)
		}
		if arr {
			if !top {
				return "", "", fmt.Errorf("nested array %s", u)
			}
			*attrs = append(*attrs, fmt.Sprintf("GoArray(%d)", u.(*types.Array).Len()))
			return "[GoArray]" + cs + "[]", goType, nil
		}
		return "global::Gvx.State.GoSlice<" + cs + ">", goType, nil
	case *types.Map:
		var inner []string
		var kcs, kgt string
		var err error
		if ka, ok := types.Unalias(u.Key()).Underlying().(*types.Array); ok {
			// An array key (wireguard.peerSet.seq): a C# array that the map
			// holds by reference, with its Go length in the map's [GoType].
			ecs, egt, err := g.csType(ka.Elem(), &inner, false)
			if err != nil {
				return "", "", err
			}
			if len(inner) != 0 {
				return "", "", fmt.Errorf("map key %s holds classes", u.Key())
			}
			if egt == "" {
				egt = smGoName(ka.Elem())
			}
			kcs, kgt = ecs+"[]", fmt.Sprintf("[%d]%s", ka.Len(), egt)
		} else if kcs, kgt, err = g.csType(u.Key(), &inner, false); err != nil {
			return "", "", err
		}
		vcs, vgt, err := g.csType(u.Elem(), &inner, false)
		if err != nil {
			return "", "", err
		}
		for _, a := range inner {
			if a == "InlineElements" {
				return "", "", fmt.Errorf("map of class values %s", u)
			}
		}
		if n, ok := types.Unalias(u.Elem()).(*types.Named); ok {
			if mt := g.types[n]; mt != nil && mt.class {
				return "", "", fmt.Errorf("map value %s is a pointed-to struct", n)
			}
		}
		if n, ok := types.Unalias(u.Key()).(*types.Named); ok {
			if mt := g.types[n]; mt != nil && mt.class {
				return "", "", fmt.Errorf("map key %s is a pointed-to struct", n)
			}
		}
		goType := ""
		if kgt != "" || vgt != "" {
			k := kgt
			if k == "" {
				k = smGoName(u.Key())
			}
			v := vgt
			if v == "" {
				v = smGoName(u.Elem())
			}
			goType = fmt.Sprintf("map[%s]%s", k, v)
		}
		return fmt.Sprintf("global::System.Collections.Generic.Dictionary<%s, %s>?", strings.TrimSuffix(kcs, "?"), vcs), goType, nil
	}
	return "", "", fmt.Errorf("unsupported %s", t)
}

// smGoName is a Go type string for [GoType]; only its integer kinds and
// shape are read, so named structs and interfaces print as "any".
func smGoName(t types.Type) string {
	switch u := types.Unalias(t).Underlying().(type) {
	case *types.Basic:
		return u.Name()
	case *types.Slice:
		return "[]" + smGoName(u.Elem())
	case *types.Array:
		return fmt.Sprintf("[%d]%s", u.Len(), smGoName(u.Elem()))
	case *types.Map:
		return fmt.Sprintf("map[%s]%s", smGoName(u.Key()), smGoName(u.Elem()))
	case *types.Pointer:
		return "*" + smGoName(u.Elem())
	}
	return "any"
}

func (g *smGen) ref(t *smType) string {
	return "global::" + smNamespace(t.pkg) + "." + t.cs
}

// holdsClass reports whether a value of t holds a class-modeled struct by
// value (directly or in an array).
func (g *smGen) holdsClass(t types.Type) bool {
	switch u := types.Unalias(t).(type) {
	case *types.Named:
		if _, ok := u.Underlying().(*types.Struct); ok {
			mt := g.types[u]
			return mt != nil && mt.class
		}
		return g.holdsClass(u.Underlying())
	case *types.Array:
		return g.holdsClass(u.Elem())
	}
	return false
}

// emitNonStruct emits the model of a registered named type that is not a
// struct: a GoNamed box of its underlying value with explicit metadata,
// which Gvx.Sentry registers (StateModel/NamedTypes.cs).
func (g *smGen) emitNonStruct(b *bytes.Buffer, t *smType) error {
	var attrs []string
	cs, goType, err := g.csType(t.named.Underlying(), &attrs, false)
	if err != nil || goType != "" || len(attrs) != 0 {
		g.errs = append(g.errs, fmt.Sprintf("%s.%s: unsupported underlying type %s", t.pkg, t.name, t.named.Underlying()))
		return nil
	}
	codec, err := g.codecExpr(t.named.Underlying())
	if err != nil {
		g.errs = append(g.errs, fmt.Sprintf("%s.%s: %v", t.pkg, t.name, err))
		return nil
	}
	fmt.Fprintf(b, "\n/// <summary>The saved value of Go %s.%s, a registered %s.</summary>\n", t.pkg, t.name, types.TypeString(t.named.Underlying(), func(p *types.Package) string { return p.Name() }))
	fmt.Fprintf(b, "public sealed class %s : global::Gvx.State.GoNamed<%s>\n{\n", t.cs, cs)
	fmt.Fprintf(b, "    /// <summary>The type metadata.</summary>\n")
	fmt.Fprintf(b, "    public static readonly global::Gvx.State.NamedStateType<%s, %s> StateType =\n        new(%q, %q, %s);\n", t.cs, cs, t.pkg+"."+t.name, stateModule+t.pkg, codec)
	b.WriteString("}\n")
	return nil
}

// codecExpr is a C# codec expression for a field-free value of Go type t.
func (g *smGen) codecExpr(t types.Type) (string, error) {
	switch u := types.Unalias(t).(type) {
	case *types.Slice:
		var attrs []string
		cs, _, err := g.csType(u.Elem(), &attrs, false)
		if err != nil {
			return "", err
		}
		ec, err := g.codecExpr(u.Elem())
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("new global::Gvx.State.GoSliceCodec<%s>(%s)", cs, ec), nil
	case *types.Pointer:
		n, ok := types.Unalias(u.Elem()).(*types.Named)
		if mt := g.types[n]; ok && mt != nil && mt.class && !mt.nonStruct {
			return fmt.Sprintf("global::Gvx.State.RefCodec<%s>.Instance", g.ref(mt)), nil
		}
	}
	return "", fmt.Errorf("no codec for %s", t)
}

// smQualName is the registered name of n ("pkg/tcpip.MonotonicTime").
func smQualName(n *types.Named) string {
	return strings.TrimPrefix(n.Obj().Pkg().Path(), stateModule) + "." + n.Obj().Name()
}

// smIsTime reports whether n is time.Time, which pkg/state registers as a
// binary type (registerBinary). Its model is hand-written
// (src/Gvx.Sentry/StateModel/TimeModel.cs).
func smIsTime(n *types.Named) bool {
	return n.Obj().Pkg() != nil && n.Obj().Pkg().Path() == "time" && n.Obj().Name() == "Time"
}
