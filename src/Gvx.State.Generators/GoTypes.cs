// Maps C# field types to Go types: the codec that saves the field, the
// expression that builds its Go type at run time, and its Go type string.
// A [GoType] attribute supplies the Go integer kinds that C# types do not
// determine (long is int or int64), and opaque named types.

using System;
using System.Collections.Generic;
using System.Linq;
using Microsoft.CodeAnalysis;

namespace Gvx.State.Generators;

/// <summary>A parsed Go type expression.</summary>
internal sealed class GoNode
{
    public string Kind = ""; // ptr, slice, array, map, iface, name
    public GoNode? Elem;
    public GoNode? Key;
    public long Len;
    public string Name = "";

    /// <summary>Parses a Go type expression, or returns null.</summary>
    public static GoNode? Parse(string s)
    {
        int i = 0;
        GoNode? n = ParseAt(s, ref i);
        SkipSpace(s, ref i);
        return i == s.Length ? n : null;
    }

    private static void SkipSpace(string s, ref int i)
    {
        while (i < s.Length && s[i] == ' ')
        {
            i++;
        }
    }

    private static GoNode? ParseAt(string s, ref int i)
    {
        SkipSpace(s, ref i);
        if (i >= s.Length)
        {
            return null;
        }
        if (s[i] == '*')
        {
            i++;
            GoNode? e = ParseAt(s, ref i);
            return e is null ? null : new GoNode { Kind = "ptr", Elem = e };
        }
        if (s[i] == '[')
        {
            int close = s.IndexOf(']', i);
            if (close < 0)
            {
                return null;
            }
            string inner = s.Substring(i + 1, close - i - 1).Trim();
            i = close + 1;
            GoNode? e = ParseAt(s, ref i);
            if (e is null)
            {
                return null;
            }
            if (inner.Length == 0)
            {
                return new GoNode { Kind = "slice", Elem = e };
            }
            return long.TryParse(inner, out long n) ? new GoNode { Kind = "array", Elem = e, Len = n } : null;
        }
        if (string.CompareOrdinal(s, i, "map[", 0, 4) == 0)
        {
            i += 4;
            GoNode? k = ParseAt(s, ref i);
            SkipSpace(s, ref i);
            if (k is null || i >= s.Length || s[i] != ']')
            {
                return null;
            }
            i++;
            GoNode? v = ParseAt(s, ref i);
            return v is null ? null : new GoNode { Kind = "map", Key = k, Elem = v };
        }
        if (string.CompareOrdinal(s, i, "interface", 0, 9) == 0)
        {
            int open = s.IndexOf('{', i);
            int close = open < 0 ? -1 : s.IndexOf('}', open);
            if (close < 0)
            {
                return null;
            }
            i = close + 1;
            return new GoNode { Kind = "iface" };
        }
        int start = i;
        while (i < s.Length && (char.IsLetterOrDigit(s[i]) || s[i] == '_' || s[i] == '.' || s[i] == '/'))
        {
            i++;
        }
        if (i == start)
        {
            return null;
        }
        string name = s.Substring(start, i - start);
        return name == "any" ? new GoNode { Kind = "iface" } : new GoNode { Kind = "name", Name = name };
    }
}

/// <summary>How the generator sees one Go type.</summary>
/// <param name="Codec">The codec expression, or null if the field cannot be saved.</param>
/// <param name="GoType">The expression that builds the Go type.</param>
/// <param name="GoName">The Go type string, for tags.</param>
internal sealed record Mapped(string? Codec, string GoType, string GoName);

/// <summary>Maps C# types to Go types.</summary>
internal sealed class GoTypeMapper(Dictionary<string, string> packages)
{
    private const string C = "global::Gvx.State.";
    private const string SavableAttribute = "Gvx.State.SavableAttribute";

    /// <summary>The opaque type data of a [GoType] attribute: package, size, align, kind.</summary>
    public (string PkgPath, int Size, int Align, string Kind)? Opaque { get; set; }

    /// <summary>The Go package path of a type name's package part.</summary>
    public string PackageOf(string goName)
    {
        int dot = goName.LastIndexOf('.');
        string prefix = dot < 0 ? "" : goName.Substring(0, dot);
        return packages.TryGetValue(prefix, out string? path) ? path : prefix;
    }

    /// <summary>The reflect String of a savable type name (the part after the last '/').</summary>
    public static string ShortName(string goName)
    {
        int slash = goName.LastIndexOf('/');
        return slash < 0 ? goName : goName.Substring(slash + 1);
    }

    public static bool IsSavable(ITypeSymbol t) =>
        t.GetAttributes().Any(a => a.AttributeClass?.ToDisplayString() == SavableAttribute)
        || t.AllInterfaces.Any(i => i.OriginalDefinition.ToDisplayString() is "Gvx.State.IStateClass<TSelf>" or "Gvx.State.IStateStruct<TSelf>");

    private static string SavableName(ITypeSymbol t) =>
        t.GetAttributes().FirstOrDefault(a => a.AttributeClass?.ToDisplayString() == SavableAttribute)?.ConstructorArguments[0].Value as string ?? t.Name;

    private static string Full(ITypeSymbol t) =>
        t.WithNullableAnnotation(NullableAnnotation.NotAnnotated).ToDisplayString(SymbolDisplayFormat.FullyQualifiedFormat);

    /// <summary>Maps a field type. goArray is the [GoArray] length or -1.</summary>
    public Mapped? Map(ITypeSymbol t, bool inline, bool inlineElements, int goArray, GoNode? ov, out string? why)
    {
        why = null;
        if (t is IArrayTypeSymbol arr)
        {
            if (arr.Rank != 1)
            {
                why = "multidimensional arrays are not supported";
                return null;
            }
            if (ov is { Kind: "ptr", Elem.Kind: "array" })
            {
                // A pointer to an array object (*[N]T).
                Mapped? pe = Map(arr.ElementType, false, false, -1, ov.Elem.Elem, out why);
                if (pe?.Codec is null)
                {
                    why ??= "the element type has no codec";
                    return null;
                }
                string pt = arr.ElementType.ToDisplayString(SymbolDisplayFormat.FullyQualifiedFormat);
                return new Mapped(
                    $"new {C}ArrayRefCodec<{pt}>({pe.Codec}, {ov.Elem.Len})",
                    $"{C}GoType.PointerTo({C}GoType.ArrayOf({ov.Elem.Len}, {pe.GoType}))",
                    $"*[{ov.Elem.Len}]{pe.GoName}");
            }
            if (ov is not null && ov.Kind is not ("slice" or "array"))
            {
                why = $"the Go type is not a slice or an array";
                return null;
            }
            if (goArray < 0 && ov?.Kind == "array")
            {
                goArray = (int)ov.Len;
            }
            Mapped? elem = Map(arr.ElementType, inlineElements, false, -1, ov?.Elem, out why);
            if (elem is null)
            {
                return null;
            }
            string elemType = arr.ElementType.ToDisplayString(SymbolDisplayFormat.FullyQualifiedFormat);
            if (goArray >= 0)
            {
                return new Mapped(
                    elem.Codec is null ? null : $"new {C}FixedArrayCodec<{elemType}>({elem.Codec}, {goArray})",
                    $"{C}GoType.ArrayOf({goArray}, {elem.GoType})",
                    $"[{goArray}]{elem.GoName}");
            }
            return new Mapped(
                elem.Codec is null ? null : $"new {C}SliceCodec<{elemType}>({elem.Codec})",
                $"{C}GoType.SliceOf({elem.GoType})",
                "[]" + elem.GoName);
        }
        string? ovName = ov?.Kind == "name" ? ov.Name : null;
        switch (t.SpecialType)
        {
            case SpecialType.System_Boolean: return Basic("Bool", "Bool", "bool");
            case SpecialType.System_SByte: return Basic("Int8", "Int8", "int8");
            case SpecialType.System_Int16: return Basic("Int16", "Int16", "int16");
            case SpecialType.System_Int32: return Basic("Int32", "Int32", "int32");
            case SpecialType.System_Int64:
                switch (ovName)
                {
                    case null or "int64": return Basic("Int64", "Int64", "int64");
                    case "int": return Basic("Int", "Int", "int");
                    default:
                        why = $"long cannot hold Go {ovName}";
                        return null;
                }
            case SpecialType.System_Byte: return Basic("Uint8", "Uint8", "uint8");
            case SpecialType.System_UInt16: return Basic("Uint16", "Uint16", "uint16");
            case SpecialType.System_UInt32: return Basic("Uint32", "Uint32", "uint32");
            case SpecialType.System_UInt64:
                switch (ovName)
                {
                    case null or "uint64": return Basic("Uint64", "Uint64", "uint64");
                    case "uint": return Basic("Uint", "Uint", "uint");
                    case "uintptr": return Basic("Uintptr", "Uintptr", "uintptr");
                    default:
                        why = $"ulong cannot hold Go {ovName}";
                        return null;
                }
            case SpecialType.System_Single: return Basic("Float32", "Float32", "float32");
            case SpecialType.System_Double: return Basic("Float64", "Float64", "float64");
            case SpecialType.System_Object: return new Mapped($"{C}InterfaceCodec<object>.Instance", C + "GoType.Any", "interface {}");
            case SpecialType.System_String: return new Mapped(null, C + "GoType.String", "string");
        }
        switch (t.ToDisplayString())
        {
            case "Gvx.ByteString": return Basic("String", "String", "string");
            case "System.Numerics.Complex": return Basic("Complex128", "Complex128", "complex128");
            case "Gvx.State.Wire.Complex64": return Basic("Complex64", "Complex64", "complex64");
            case "Gvx.State.GoInt": return Basic("GoInt", "Int", "int");
            case "Gvx.State.GoUint": return Basic("GoUint", "Uint", "uint");
            case "Gvx.State.GoUintptr": return Basic("GoUintptr", "Uintptr", "uintptr");
            case "Gvx.State.GoEmpty": return new Mapped(C + "Codecs.Empty", C + "GoType.EmptyStruct", "struct {}");
        }
        if (t is INamedTypeSymbol gs && gs.IsGenericType && gs.OriginalDefinition.ToDisplayString() == "Gvx.State.GoSlice<T>")
        {
            // A slice that may be shorter than its capacity.
            if (ov is not null && ov.Kind != "slice")
            {
                why = "the Go type is not a slice";
                return null;
            }
            Mapped? se = Map(gs.TypeArguments[0], inlineElements, false, -1, ov?.Elem, out why);
            if (se is null)
            {
                return null;
            }
            string st = gs.TypeArguments[0].ToDisplayString(SymbolDisplayFormat.FullyQualifiedFormat);
            return new Mapped(
                se.Codec is null ? null : $"new {C}GoSliceCodec<{st}>({se.Codec})",
                $"{C}GoType.SliceOf({se.GoType})",
                "[]" + se.GoName);
        }
        if (t is INamedTypeSymbol box && box.IsGenericType && box.OriginalDefinition.ToDisplayString() == "Gvx.State.GoBox<T>")
        {
            // A pointer to a primitive object (*T).
            Mapped? be = Map(box.TypeArguments[0], false, false, -1, ov?.Kind == "ptr" ? ov.Elem : null, out why);
            if (be?.Codec is null)
            {
                why ??= "the boxed type has no codec";
                return null;
            }
            string bt = box.TypeArguments[0].ToDisplayString(SymbolDisplayFormat.FullyQualifiedFormat);
            return new Mapped($"new {C}BoxRefCodec<{bt}>({be.Codec})", $"{C}GoType.PointerTo({be.GoType})", "*" + be.GoName);
        }
        string full = Full(t);
        if (t.TypeKind == TypeKind.Interface)
        {
            AttributeData? gi = t.GetAttributes().FirstOrDefault(a => a.AttributeClass?.ToDisplayString() == "Gvx.State.GoInterfaceAttribute");
            if (gi is not null && gi.ConstructorArguments[0].Value is string name && gi.ConstructorArguments[1].Value is int methods)
            {
                string go = $"{C}GoType.Interface({Lit(PackageOf(name))}, {Lit(name)}, {methods})";
                return new Mapped($"new {C}InterfaceCodec<{full}>({go})", go, name);
            }
            return new Mapped($"{C}InterfaceCodec<{full}>.Instance", C + "GoType.Any", "interface {}");
        }
        if (t is INamedTypeSymbol named && named.IsGenericType
            && named.OriginalDefinition.ToDisplayString() == "System.Collections.Generic.Dictionary<TKey, TValue>")
        {
            Mapped? k = Map(named.TypeArguments[0], false, false, -1, ov?.Key, out why);
            Mapped? v = k is null ? null : Map(named.TypeArguments[1], false, false, -1, ov?.Elem, out why);
            if (k is null || v is null)
            {
                return null;
            }
            string kt = named.TypeArguments[0].ToDisplayString(SymbolDisplayFormat.FullyQualifiedFormat);
            string vt = named.TypeArguments[1].ToDisplayString(SymbolDisplayFormat.FullyQualifiedFormat);
            return new Mapped(
                k.Codec is null || v.Codec is null ? null : $"new {C}MapCodec<{kt}, {vt}>({k.Codec}, {v.Codec})",
                $"{C}GoType.MapOf({k.GoType}, {v.GoType})",
                $"map[{k.GoName}]{v.GoName}");
        }
        if (IsSavable(t))
        {
            string st = $"{full}.StateType.GoType";
            string shortName = ShortName(SavableName(t));
            if (t.TypeKind == TypeKind.Struct)
            {
                return new Mapped($"{C}StructCodec<{full}>.Instance", st, shortName);
            }
            return inline
                ? new Mapped($"{C}InlineCodec<{full}>.Instance", st, shortName)
                : new Mapped($"{C}RefCodec<{full}>.Instance", $"{C}GoType.PointerTo({st})", "*" + shortName);
        }
        if (ovName is not null && Opaque is { } op && op.Size >= 0)
        {
            string kind = KindName(op.Kind);
            return new Mapped(null, $"{C}GoType.Opaque({Lit(op.PkgPath)}, {Lit(ovName)}, {C}GoKind.{kind}, {op.Size}, {op.Align})", ovName);
        }
        why = $"'{t.ToDisplayString()}' is not a savable, predeclared, array, Dictionary, or interface type";
        return null;
    }

    private static Mapped Basic(string codec, string goType, string name) => new(C + "Codecs." + codec, C + "GoType." + goType, name);

    private static string KindName(string kind) => kind switch
    {
        "unsafe.Pointer" => "UnsafePointer",
        "ptr" or "pointer" => "Pointer",
        _ => char.ToUpperInvariant(kind[0]) + kind.Substring(1),
    };

    public static string Lit(string s) => Microsoft.CodeAnalysis.CSharp.SymbolDisplay.FormatLiteral(s, true);
}
