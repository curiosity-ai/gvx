// C# twins of oracle/statefixture/fixture.go. Gvx.State.Generators emits
// their save and load code; the Go names come from gostateify.

using System.Numerics;
using System.Text;
using Gvx.State;

[assembly: GoPackage("statefixture", "gvx.oracle/statefixture")]

namespace Gvx.Tests.StateFixture;

/// <summary>Appends afterLoad calls to the log passed as the load context.</summary>
internal static class Hooks
{
    public static void Log(object? context, string name) => (context as List<string>)?.Add(name);
}

[Savable("statefixture.Leaf")]
public sealed partial class Leaf
{
    [GoType("int")]
    public long Int;
    public sbyte I8;
    public short I16;
    public int I32;
    public long I64;
    [GoType("uint")]
    public ulong U;
    public byte U8;
    public ushort U16;
    public uint U32;
    public ulong U64;
    [GoType("uintptr")]
    public ulong Uptr;
    public float F32;
    public double F64;
    public bool B;
    public ByteString S;
    public Complex C128;
    [NoSave]
    public bool Ready;
    [ZeroValue]
    [GoType("int")]
    public long ZeroInt;

    public void AfterLoad(object? context)
    {
        Ready = true;
        Hooks.Log(context, "leaf:" + Encoding.Latin1.GetString(S.Span));
    }
}

[Savable("statefixture.Meta")]
public partial struct Meta
{
    public uint A;
    public ByteString B;
}

[Savable("statefixture.Inner")]
public sealed partial class Inner
{
    public long X;
    public Inner? Self;
}

[Savable("statefixture.Empty")]
public sealed partial class Empty
{
}

[GoInterface("statefixture.Shape", 1)]
public interface IShape
{
    long Area();
}

[Savable("statefixture.Circle")]
public partial struct Circle : IShape
{
    public long R;

    public readonly long Area() => 3 * R * R;
}

[Savable("statefixture.Square")]
public sealed partial class Square : IShape
{
    public long Side;

    public long Area() => Side * Side;
}

[Savable("statefixture.Node")]
public sealed partial class Node
{
    public Meta Meta;
    public ByteString Name;
    public Node? Next;
    public Leaf? Leaf;
    public Node?[]? Kids;
    public long[]? Vals;
    [GoArray(3)]
    public uint[] Arr = new uint[3];
    [GoArray(2)]
    public Meta[] Pts = new Meta[2];
    [Inline]
    public Inner Inner = new();
    public Inner? InnerPtr;
    public object? Any;
    public IShape? Shape;
    public Dictionary<ByteString, int>? M;
    public Dictionary<ulong, Leaf?>? MP;
    [NoSave]
    [GoType("int")]
    public long Hidden;
    [Wait]
    public Leaf? WaitLeaf;
    public Empty? Empty;
    [StateName("items")]
    [SaveAs(typeof(ByteString))]
    public string[]? Items;
    [NoSave]
    public bool Ready;

    public void BeforeSave()
    {
    }

    public ByteString SaveItems() => ByteString.FromString(string.Join(",", Items ?? []));

    public void LoadItems(object? context, ByteString v)
    {
        if (!v.IsEmpty)
        {
            Items = v.ToString().Split(',');
        }
    }

    public void AfterLoad(object? context)
    {
        if (WaitLeaf is not null)
        {
            Ready = WaitLeaf.Ready;
        }
        Hooks.Log(context, "node:" + Encoding.Latin1.GetString(Name.Span));
    }
}

[Savable("statefixture.Root")]
public sealed partial class Root
{
    public Inner? First;
    public Node? A;
    public Node? B;
    public Node?[]? Nodes;
    public byte[]? Bytes;
    [InlineElements]
    public Leaf[]? Leaves;
    public long[]? Shared;
    public long[]? Alias;
    public Empty? Empty1;
    public Empty? Empty2;
    public Dictionary<ByteString, int>? Maps;
    public Dictionary<ByteString, int>? Maps2;
    public object?[]? Iface;
    public WaitNode? W1;
    public Extra? X;
}

[Savable("statefixture.Extra")]
public sealed partial class Extra
{
    public Leaf? P;
    [InlineElements]
    public Leaf[]? Arr;
    public IShape?[]? Shapes;
    public Dictionary<ByteString, IShape?>? ByName;
    [GoArray(2)]
    public Circle[] Grid = new Circle[2];
    public Circle[]? Pods;
    [GoType("[]int")]
    public long[]? Ints;
    public ushort[]? U16;
    public Square? Q;
    [Inline]
    public Square Sq = new();
    [GoType("map[[4]uint8]uint64")]
    public Dictionary<byte[], ulong>? Keys;
    public Leaf? TwoP;
    [InlineElements]
    [GoArray(2)]
    public Leaf[] Two = [new(), new()];
}

[Savable("statefixture.Waiter")]
public sealed partial class WaitNode
{
    public ByteString Name;
    [Wait]
    public WaitNode? Other;

    public void AfterLoad(object? context) => Hooks.Log(context, "waiter:" + Encoding.Latin1.GetString(Name.Span));
}

[Savable("statefixture.Offsets")]
public sealed partial class Offsets
{
    public GoSlice<long> A;
    public GoSlice<long> B;
    public GoSlice<long> C;
    public GoSlice<byte> Bytes;
    public GoSlice<Meta> Metas;
}
