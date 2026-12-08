// The +stateify annotations of tools/gostateify as C# attributes. The
// Gvx.State.Generators source generator reads them and emits the save and
// load code that gostateify writes into *_state_autogen.go.

namespace Gvx.State;

/// <summary>
/// Marks a partial class or struct as savable (+stateify savable). name is
/// the Go registered type name (StateTypeName), such as "pkg/sentry/kernel.Task";
/// it must match Go for checkpoints to interoperate.
/// </summary>
/// <remarks>
/// A class models a Go struct that pointers refer to: a field of the class
/// type is a Go pointer, unless it has <see cref="InlineAttribute"/>. A struct
/// models a Go struct that nothing points to. Every instance field is saved
/// in declaration order unless it has <see cref="NoSaveAttribute"/>.
/// The type may declare <c>void BeforeSave()</c> and <c>void AfterLoad(object? context)</c>.
/// </remarks>
[AttributeUsage(AttributeTargets.Class | AttributeTargets.Struct, Inherited = false)]
public sealed class SavableAttribute(string name) : Attribute
{
    /// <summary>The Go registered type name.</summary>
    public string Name { get; } = name;
}

/// <summary>The field is not saved (state:"nosave", "manual", or "zero").</summary>
[AttributeUsage(AttributeTargets.Field)]
public sealed class NoSaveAttribute : Attribute
{
}

/// <summary>
/// The field's afterLoad dependencies must complete before this object's
/// afterLoad runs (state:"wait").
/// </summary>
[AttributeUsage(AttributeTargets.Field)]
public sealed class WaitAttribute : Attribute
{
}

/// <summary>Save fails unless the field holds its zero value (state:"zerovalue"); the field is not saved.</summary>
[AttributeUsage(AttributeTargets.Field)]
public sealed class ZeroValueAttribute : Attribute
{
}

/// <summary>
/// Saves the field through a value conversion (state:".(T)"). The type
/// declares <c>T Save{Field}()</c> and <c>void Load{Field}(object? context, T value)</c>,
/// where {Field} is the field name with its first letter in upper case.
/// </summary>
[AttributeUsage(AttributeTargets.Field)]
public sealed class SaveAsAttribute(Type type) : Attribute
{
    /// <summary>The saved type.</summary>
    public Type Type { get; } = type;
}

/// <summary>The Go field name, when it differs from the C# field name.</summary>
[AttributeUsage(AttributeTargets.Field)]
public sealed class StateNameAttribute(string name) : Attribute
{
    /// <summary>The Go field name.</summary>
    public string Name { get; } = name;
}

/// <summary>
/// The field of savable class type holds the Go struct by value: the object
/// is part of its container, and Go pointers to it are interior pointers.
/// Load fills the existing instance, creating it if null.
/// </summary>
[AttributeUsage(AttributeTargets.Field)]
public sealed class InlineAttribute : Attribute
{
}

/// <summary>
/// The array field of savable class elements holds the Go structs by value
/// (Go []T or [N]T rather than []*T).
/// </summary>
[AttributeUsage(AttributeTargets.Field)]
public sealed class InlineElementsAttribute : Attribute
{
}

/// <summary>The array field is a Go array [length]T saved by value, not a slice.</summary>
[AttributeUsage(AttributeTargets.Field)]
public sealed class GoArrayAttribute(int length) : Attribute
{
    /// <summary>The Go array length.</summary>
    public int Length { get; } = length;
}

/// <summary>The contract of generated code for a savable class.</summary>
public interface IStateClass<TSelf> where TSelf : class, IStateClass<TSelf>
{
    /// <summary>The type's metadata.</summary>
    static abstract StateType<TSelf> StateType { get; }

    /// <summary>Saves the fields (StateSave).</summary>
    void StateSave(Sink sink);

    /// <summary>Loads the fields (StateLoad).</summary>
    void StateLoad(Source source);
}

/// <summary>The contract of generated code for a savable struct.</summary>
public interface IStateStruct<TSelf> where TSelf : struct, IStateStruct<TSelf>
{
    /// <summary>The type's metadata.</summary>
    static abstract StateType<TSelf> StateType { get; }

    /// <summary>Saves the fields of value (StateSave).</summary>
    static abstract void StateSave(ref TSelf value, Sink sink);

    /// <summary>Loads the fields of value (StateLoad).</summary>
    static abstract void StateLoad(ref TSelf value, Source source);

    /// <summary>Visits the references in value.</summary>
    static abstract void StateWalk(ref TSelf value, Walker walker);
}

/// <summary>Implemented by generated code of types with AfterLoad (state.AfterLoader).</summary>
public interface IAfterLoader
{
    /// <summary>Calls AfterLoad.</summary>
    void StateAfterLoad(object? context);
}

/// <summary>Implemented by generated code of types with value-converted fields (state.ValueLoader).</summary>
public interface IValueLoader
{
    /// <summary>Calls the Load{Field} method of the field in slot.</summary>
    void StateLoadValue(object? context, int slot, object value);
}

/// <summary>
/// The Go type of a field, when the C# type does not determine it: a Go
/// type expression such as "int", "[]uintptr", or "map[uint]*kernel.Task".
/// Only integer kinds are read from it; other parts follow the C# type. For
/// a field of a Go type the port does not model (such as sync.Mutex), give
/// the name with <see cref="PkgPath"/>, <see cref="Size"/>, <see cref="Align"/>,
/// and <see cref="Kind"/>; such fields must not be saved.
/// </summary>
/// <remarks>
/// Without it, long is int64, ulong is uint64, and the other C# types map
/// to the Go type of the same width.
/// </remarks>
[AttributeUsage(AttributeTargets.Field)]
public sealed class GoTypeAttribute(string type) : Attribute
{
    /// <summary>The Go type expression.</summary>
    public string Type { get; } = type;

    /// <summary>The package path of an opaque named type.</summary>
    public string PkgPath { get; set; } = "";

    /// <summary>The size of an opaque named type, in bytes.</summary>
    public int Size { get; set; } = -1;

    /// <summary>The alignment of an opaque named type, in bytes.</summary>
    public int Align { get; set; } = 1;

    /// <summary>The kind of an opaque named type, such as "struct" or "uint32".</summary>
    public string Kind { get; set; } = "struct";
}

/// <summary>The raw Go struct tag of a field, when it is not the one the other attributes imply.</summary>
[AttributeUsage(AttributeTargets.Field)]
public sealed class GoTagAttribute(string tag) : Attribute
{
    /// <summary>The raw tag, such as <c>state:"manual" json:"x"</c>.</summary>
    public string Tag { get; } = tag;
}

/// <summary>
/// Names the Go interface type that a C# interface models, such as
/// "kernel.TaskWorker", with its method count.
/// </summary>
[AttributeUsage(AttributeTargets.Interface)]
public sealed class GoInterfaceAttribute(string name, int methods) : Attribute
{
    /// <summary>The Go type string.</summary>
    public string Name { get; } = name;

    /// <summary>The number of methods.</summary>
    public int Methods { get; } = methods;
}

/// <summary>
/// Maps the package part of Go type names ("statefixture" in
/// "statefixture.Leaf") to its Go package path, which graph streams hash.
/// </summary>
[AttributeUsage(AttributeTargets.Assembly, AllowMultiple = true)]
public sealed class GoPackageAttribute(string prefix, string path) : Attribute
{
    /// <summary>The package part of savable and interface names.</summary>
    public string Prefix { get; } = prefix;

    /// <summary>The Go package path.</summary>
    public string Path { get; } = path;
}
