// Port of pkg/tcpip/nftables/nftables_set.go and nft_lookup.go: map sets,
// set elements, their netlink dumps, and the lookup expression.
//
// Go keeps elements in a []nftSetElem and hands out pointers into it. The
// port keeps NftSetElem objects in a List; removal moves the last element
// into the hole as Go does.

using System.Runtime.InteropServices;
using Gvx.Abi;
using Gvx.Sentry.Socket.Netlink.Nlmsg;
using Gvx.Tcpip.Stack;
using static Gvx.Syserr;

namespace Gvx.Tcpip.Nftables;

/// <summary>Set element data: a verdict or bytes (nftables.dataOrVerdict).</summary>
internal struct DataOrVerdict
{
    public bool IsVerdict;
    public Verdict Verdict;
    public byte[]? Data;
}

/// <summary>A set element (nftables.nftSetElem).</summary>
internal sealed class NftSetElem
{
    public byte[]? StartKey;
    public byte[]? EndKey;
    public DataOrVerdict Data;
    public List<Operation>? Ops;
    public ulong Timeout;
    public ulong Expiration;
    public byte[]? UserData;

    public bool Conflicts(NftSetElem other) =>
        Data.IsVerdict != other.Data.IsVerdict || Data.Verdict != other.Data.Verdict ||
        !Data.Data.AsSpan().SequenceEqual(other.Data.Data);

    public void Destroy()
    {
        if (Data.IsVerdict && Data.Verdict.Chain is not null)
        {
            Data.Verdict.Chain.DecrementChainUse();
            Data.Verdict.Chain = null;
        }
        if (Ops is not null)
        {
            foreach (Operation op in Ops)
            {
                op.Destroy();
            }
        }
    }

    public NftSetElem DeepCopy()
    {
        var c = new NftSetElem
        {
            StartKey = StartKey?.ToArray(),
            EndKey = EndKey?.ToArray(),
            Data = Data,
            Timeout = Timeout,
            Expiration = Expiration,
            Ops = new List<Operation>(Ops?.Count ?? 0),
            UserData = UserData?.ToArray(),
        };
        c.Data.Data = Data.Data?.ToArray();
        if (Ops is not null)
        {
            foreach (Operation op in Ops)
            {
                c.Ops.Add(op.DeepCopy());
            }
        }
        return c;
    }

    public void UpdateReferences(Table table, Table sourceTable, NftSetElem source)
    {
        if (Data.IsVerdict && Data.Verdict.Chain is not null)
        {
            Data.Verdict.Chain = table.Chains!.GetValueOrDefault(source.Data.Verdict.Chain!.Name);
        }
        if (Ops is not null)
        {
            for (int i = 0; i < Ops.Count; i++)
            {
                Ops[i].UpdateReferences(table, sourceTable, source.Ops![i]);
            }
        }
    }
}

/// <summary>Compares byte-array keys by content and allows span lookups.</summary>
internal sealed class ByteKeyComparer : IEqualityComparer<byte[]>, IAlternateEqualityComparer<ReadOnlySpan<byte>, byte[]>
{
    public static readonly ByteKeyComparer Instance = new();

    public bool Equals(byte[]? x, byte[]? y) => x.AsSpan().SequenceEqual(y);

    public int GetHashCode(byte[] obj) => GetHashCode((ReadOnlySpan<byte>)obj);

    public bool Equals(ReadOnlySpan<byte> alternate, byte[] other) => alternate.SequenceEqual(other);

    public int GetHashCode(ReadOnlySpan<byte> alternate)
    {
        var h = new HashCode();
        h.AddBytes(alternate);
        return h.ToHashCode();
    }

    public byte[] Create(ReadOnlySpan<byte> alternate) => alternate.ToArray();
}

/// <summary>The storage of set elements (nftables.NftSetBackend).</summary>
internal interface INftSetBackend
{
    int Evaluate(ref RegisterSet regs, int keyIdx);

    int Find(ReadOnlySpan<byte> key);

    AnnotatedError? Add(NftSetElem? e, int idx, out int existingIdx);

    AnnotatedError? Remove(NftSetElem? e, out int idx);

    AnnotatedError? Update(NftSetElem? e, int idx);

    AnnotatedError? RemoveAll();

    INftSetBackend Clone();
}

/// <summary>A hash map from key bytes to element index (nftables.setMapBackend).</summary>
internal sealed class SetMapBackend(int keyLen, int dataLen) : INftSetBackend
{
    private readonly int _keyLen = keyLen;
    private readonly int _dataLen = dataLen;
    private Dictionary<byte[], int> _m = new(ByteKeyComparer.Instance);

    public int Evaluate(ref RegisterSet regs, int keyIdx) =>
        _m.GetAlternateLookup<ReadOnlySpan<byte>>().TryGetValue(regs.Bytes.Slice(keyIdx, _keyLen), out int v) ? v : -1;

    public int Find(ReadOnlySpan<byte> key) =>
        key.Length == _keyLen && _m.GetAlternateLookup<ReadOnlySpan<byte>>().TryGetValue(key, out int v) ? v : -1;

    public AnnotatedError? Add(NftSetElem? e, int idx, out int existingIdx)
    {
        existingIdx = -1;
        if (e is null)
        {
            return NewAnnotatedError(ErrInvalidArgument, "element is nil");
        }
        if ((e.StartKey?.Length ?? 0) != _keyLen)
        {
            return NewAnnotatedError(ErrInvalidArgument, "key length does not match set key length");
        }
        if (_m.TryGetValue(e.StartKey!, out int v))
        {
            existingIdx = v;
            return null;
        }
        _m[e.StartKey!] = idx;
        existingIdx = idx;
        return null;
    }

    public AnnotatedError? Remove(NftSetElem? e, out int idx)
    {
        idx = -1;
        if (e is null)
        {
            return NewAnnotatedError(ErrInvalidArgument, "element is nil");
        }
        byte[] key = e.StartKey ?? [];
        if (_m.Remove(key, out int v))
        {
            idx = v;
            return null;
        }
        return NewAnnotatedError(ErrNoFileOrDir, "key not found");
    }

    public AnnotatedError? Update(NftSetElem? e, int idx)
    {
        if (e is null)
        {
            return NewAnnotatedError(ErrInvalidArgument, "element is nil");
        }
        byte[] key = e.StartKey ?? [];
        if (!_m.ContainsKey(key))
        {
            return NewAnnotatedError(ErrNoFileOrDir, "key not found");
        }
        _m[key] = idx;
        return null;
    }

    public AnnotatedError? RemoveAll()
    {
        _m = new Dictionary<byte[], int>(ByteKeyComparer.Instance);
        return null;
    }

    public INftSetBackend Clone() => new SetMapBackend(_keyLen, _dataLen) { _m = new Dictionary<byte[], int>(_m, ByteKeyComparer.Instance) };
}

/// <summary>An nftables set (nftables.nftSet).</summary>
internal sealed class NftSet
{
    public string Name = "";
    public uint KeyType;
    public uint DataType;
    public uint ObjType;
    public uint DescSize;
    public byte[]? FieldLen;
    public byte FieldCount;
    public List<LookupOp> Bindings = [];
    public ulong Timeout;
    public uint GcInterval;
    public uint Policy;
    public byte[]? Udata;
    public List<ExprInfo>? ExprInfos;
    public ushort Flags;
    public byte Dead;
    public ushort Genmask;
    public byte KeyLen;
    public byte DataLen;
    public ulong Handle;
    public List<NftSetElem> Elements = [];
    public NftSetElem? CatchAllElem;
    public INftSetBackend? Backend;

    public bool IsSame(NftSet other)
    {
        if (KeyType != other.KeyType || DataType != other.DataType || Flags != other.Flags || KeyLen != other.KeyLen ||
            DataLen != other.DataLen || FieldCount != other.FieldCount || Timeout != other.Timeout ||
            GcInterval != other.GcInterval || Policy != other.Policy || (ExprInfos?.Count ?? 0) != (other.ExprInfos?.Count ?? 0))
        {
            return false;
        }
        for (int i = 0; i < FieldCount; i++)
        {
            if (FieldLen![i] != other.FieldLen![i])
            {
                return false;
            }
        }
        return true;
    }

    public NftSet DeepCopy()
    {
        var c = new NftSet
        {
            Name = Name,
            KeyType = KeyType,
            DataType = DataType,
            ObjType = ObjType,
            DescSize = DescSize,
            FieldLen = FieldLen?.ToArray(),
            FieldCount = FieldCount,
            Timeout = Timeout,
            GcInterval = GcInterval,
            Policy = Policy,
            Udata = Udata?.ToArray(),
            ExprInfos = ExprInfos is null ? null : [.. ExprInfos],
            Flags = Flags,
            Dead = Dead,
            Genmask = Genmask,
            KeyLen = KeyLen,
            DataLen = DataLen,
            Handle = Handle,
            Backend = Backend!.Clone(),
            CatchAllElem = CatchAllElem?.DeepCopy(),
        };
        c.Elements = new List<NftSetElem>(Elements.Count);
        foreach (NftSetElem e in Elements)
        {
            c.Elements.Add(e.DeepCopy());
        }
        return c;
    }

    public void UpdateReferences(Table table, Table sourceTable, NftSet source)
    {
        CatchAllElem?.UpdateReferences(table, sourceTable, source.CatchAllElem!);
        for (int i = 0; i < Elements.Count; i++)
        {
            Elements[i].UpdateReferences(table, sourceTable, source.Elements[i]);
        }
    }

    private AnnotatedError? ParseElemDataAttr(Table tab, BytesView dataAttrs, out DataOrVerdict dv)
    {
        dv = default;
        if (!NftAttrs.NfParse(new AttrsView(dataAttrs.Memory), out Dictionary<ushort, BytesView> value))
        {
            return NewAnnotatedError(ErrInvalidArgument, "failed to parse set element data attribute");
        }
        byte[]? dataValue = null;
        Verdict verdict = default;
        uint dataType = Linux.NFT_DATA_VALUE;
        if (Nft.ParseDataAttrs(value, out byte[]? b) is null)
        {
            dataValue = b;
        }
        else if (Nft.ParseVerdictAttrs(tab, value, out Verdict v) is null)
        {
            verdict = v;
            dataType = Linux.NFT_DATA_VERDICT;
        }
        else
        {
            return NewAnnotatedError(ErrInvalidArgument, "failed to parse set element data attribute");
        }
        if (dataType == Linux.NFT_DATA_VALUE)
        {
            int lenData = dataValue!.Length;
            if (lenData != DataLen)
            {
                return NewAnnotatedError(ErrInvalidArgument, "data length does not match set data length");
            }
            foreach (LookupOp op in Bindings)
            {
                if (Nft.ValidateDataRegister(op.DregIdx, lenData) is not null)
                {
                    return NewAnnotatedError(ErrInvalidArgument, "Nftables: Data register does not match set data length");
                }
            }
        }
        else
        {
            Log.Warningf($"Unimplemented: verdict data verification is not supported yet; assuming it is valid.");
        }
        dv = new DataOrVerdict { Data = dataValue, Verdict = verdict, IsVerdict = dataType == Linux.NFT_DATA_VERDICT };
        return null;
    }

    private AnnotatedError? AddCatchAllElement(NftSetElem elem, ushort msgFlags)
    {
        if (CatchAllElem is null)
        {
            CatchAllElem = elem;
            return null;
        }
        if ((msgFlags & Linux.NLM_F_EXCL) != 0)
        {
            return NewAnnotatedError(ErrExists, "catchall element already exists");
        }
        return !CatchAllElem.Conflicts(elem) ? null : NewAnnotatedError(ErrInvalidArgument, "catchall element already exists and is not the same");
    }

    private AnnotatedError? CommitElement(NftSetElem elem, ushort msgFlags)
    {
        int newIdx = Elements.Count;
        AnnotatedError? err = Backend!.Add(elem, newIdx, out int existingIdx);
        if (err is not null)
        {
            return err;
        }
        if (existingIdx == newIdx)
        {
            Elements.Add(elem);
            return null;
        }
        if ((msgFlags & Linux.NLM_F_EXCL) != 0)
        {
            // Go returns err here, which is nil (docs/port/divergences.md, upstream defects).
            return null;
        }
        return !Elements[existingIdx].Conflicts(elem) ? null : NewAnnotatedError(ErrExists, "set element already exists");
    }

    private AnnotatedError? RemoveElement(byte[]? startKey, byte[]? endKey)
    {
        AnnotatedError? err = Backend!.Remove(new NftSetElem { StartKey = startKey, EndKey = endKey }, out int idx);
        if (err is not null)
        {
            return err;
        }
        int lastIdx = Elements.Count - 1;
        NftSetElem de = Elements[idx];
        if (idx != lastIdx)
        {
            Elements[idx] = Elements[lastIdx];
            err = Backend.Update(Elements[idx], idx);
            if (err is not null)
            {
                return err;
            }
        }
        Elements.RemoveAt(lastIdx);
        de.Destroy();
        return null;
    }

    public AnnotatedError? RemoveAllElements()
    {
        foreach (NftSetElem e in Elements)
        {
            e.Destroy();
        }
        CatchAllElem?.Destroy();
        Backend?.RemoveAll();
        Elements = [];
        CatchAllElem = null;
        return null;
    }

    public void Destroy()
    {
        if (Bindings.Count != 0)
        {
            Log.BugTraceback($"set: {Name} has bindings count {Bindings.Count} != 0");
        }
        RemoveAllElements();
        Name = "";
        KeyType = DataType = ObjType = DescSize = 0;
        FieldLen = null;
        FieldCount = 0;
        Bindings = [];
        Timeout = 0;
        GcInterval = Policy = 0;
        Udata = null;
        ExprInfos = null;
        Flags = 0;
        Dead = 1;
        Genmask = 0;
        KeyLen = DataLen = 0;
        Handle = 0;
        Backend = null;
    }

    private static AnnotatedError? ValidateSetElemFlags(ushort setFlags, ushort elemFlags)
    {
        if ((elemFlags & ~(Linux.NFT_SET_ELEM_INTERVAL_END | Linux.NFT_SET_ELEM_CATCHALL)) != 0)
        {
            return NewAnnotatedError(SyserrNetstack.ErrNotSupported, "unsupported set element flags");
        }
        if ((setFlags & Linux.NFT_SET_INTERVAL) == 0 && (elemFlags & Linux.NFT_SET_ELEM_INTERVAL_END) != 0)
        {
            return NewAnnotatedError(ErrInvalidArgument, "interval end flag is only supported for interval sets");
        }
        const int both = Linux.NFT_SET_ELEM_INTERVAL_END | Linux.NFT_SET_ELEM_CATCHALL;
        if ((elemFlags & both) == both)
        {
            return NewAnnotatedError(ErrInvalidArgument, "interval end and catchall flags cannot be set at the same time");
        }
        return null;
    }

    private static AnnotatedError? ParseSetElemKeyAttr(BytesView attrs, int setKeyLen, out byte[]? key)
    {
        key = null;
        if (!NftAttrs.NfParse(new AttrsView(attrs.Memory), out Dictionary<ushort, BytesView> keyAttrs))
        {
            return NewAnnotatedError(ErrInvalidArgument, "failed to parse key attributes");
        }
        AnnotatedError? err = Nft.ParseDataAttrs(keyAttrs, out byte[]? keyBytes);
        if (err is not null)
        {
            return err;
        }
        if (keyBytes!.Length != setKeyLen)
        {
            return NewAnnotatedError(ErrInvalidArgument, "key length does not match set key length");
        }
        key = keyBytes;
        return null;
    }

    private static AnnotatedError? ParseSetElemKeys(Dictionary<ushort, BytesView> elemAttrs, int setKeyLen, out byte[]? startKey, out byte[]? endKey)
    {
        startKey = null;
        endKey = null;
        if (elemAttrs.TryGetValue(Linux.NFTA_SET_ELEM_KEY, out BytesView keyAttr))
        {
            AnnotatedError? err = ParseSetElemKeyAttr(keyAttr, setKeyLen, out startKey);
            if (err is not null)
            {
                startKey = null;
                return err;
            }
        }
        if (elemAttrs.TryGetValue(Linux.NFTA_SET_ELEM_KEY_END, out BytesView endAttr))
        {
            AnnotatedError? err = ParseSetElemKeyAttr(endAttr, setKeyLen, out endKey);
            if (err is not null)
            {
                startKey = endKey = null;
                return err;
            }
        }
        return null;
    }

    private AnnotatedError? AddElemToSet(Table tab, Dictionary<ushort, BytesView> elemAttrs, ushort msgFlags)
    {
        if (DescSize > 0 && Elements.Count >= DescSize)
        {
            return NewAnnotatedError(ErrTooManyOpenFiles, "set element limit reached");
        }
        NftAttrs.AttrNetToHostU32(Linux.NFTA_SET_ELEM_FLAGS, elemAttrs, out uint flagU32);
        ushort flag = (ushort)flagU32;
        AnnotatedError? err = ValidateSetElemFlags(Flags, flag);
        if (err is not null)
        {
            return err;
        }
        bool keyExists = elemAttrs.ContainsKey(Linux.NFTA_SET_ELEM_KEY);
        bool catchAll = (flag & Linux.NFT_SET_ELEM_CATCHALL) != 0;
        bool intervalEnd = (flag & Linux.NFT_SET_ELEM_INTERVAL_END) != 0;
        if (keyExists && catchAll)
        {
            return NewAnnotatedError(ErrInvalidArgument, "set element key attribute should not be present for catchall element");
        }
        if (!keyExists && !catchAll)
        {
            return NewAnnotatedError(ErrInvalidArgument, "set element key attribute is missing for non-catchall element");
        }
        bool dataExists = elemAttrs.TryGetValue(Linux.NFTA_SET_ELEM_DATA, out BytesView dataAttr);
        if ((Flags & Linux.NFT_SET_MAP) != 0)
        {
            if (!dataExists && !intervalEnd)
            {
                return NewAnnotatedError(ErrInvalidArgument, "set element data attribute is missing for non-interval element");
            }
        }
        else if (dataExists)
        {
            return NewAnnotatedError(ErrInvalidArgument, "set element data attribute should not be present for non-map set");
        }
        bool objRefExists = elemAttrs.ContainsKey(Linux.NFTA_SET_ELEM_OBJREF);
        if ((Flags & Linux.NFT_SET_OBJECT) != 0)
        {
            if (!objRefExists && !intervalEnd)
            {
                return NewAnnotatedError(ErrInvalidArgument, "set element object reference attribute is missing for non-interval element");
            }
        }
        else if (objRefExists)
        {
            return NewAnnotatedError(ErrInvalidArgument, "set element object reference attribute should not be present for non-object set");
        }
        if (intervalEnd && (dataExists || objRefExists ||
            elemAttrs.ContainsKey(Linux.NFTA_SET_ELEM_TIMEOUT) ||
            elemAttrs.ContainsKey(Linux.NFTA_SET_ELEM_EXPIRATION) ||
            elemAttrs.ContainsKey(Linux.NFTA_SET_ELEM_USERDATA) ||
            elemAttrs.ContainsKey(Linux.NFTA_SET_ELEM_EXPR) ||
            elemAttrs.ContainsKey(Linux.NFTA_SET_ELEM_KEY_END) ||
            elemAttrs.ContainsKey(Linux.NFTA_SET_ELEM_EXPRESSIONS)))
        {
            return NewAnnotatedError(ErrInvalidArgument, "interval end flag is set but interval end attributes are missing");
        }
        if (NftAttrs.AttrNetToHostU64(Linux.NFTA_SET_ELEM_TIMEOUT, elemAttrs, out ulong timeout))
        {
            if ((Flags & Linux.NFT_SET_TIMEOUT) == 0)
            {
                return NewAnnotatedError(ErrInvalidArgument, "timeout flag is not set but timeout attribute is present");
            }
        }
        else if ((Flags & Linux.NFT_SET_TIMEOUT) != 0 && !intervalEnd)
        {
            timeout = Timeout;
        }
        if (NftAttrs.AttrNetToHostU64(Linux.NFTA_SET_ELEM_EXPIRATION, elemAttrs, out ulong expiration))
        {
            if ((Flags & Linux.NFT_SET_TIMEOUT) == 0)
            {
                return NewAnnotatedError(ErrInvalidArgument, "expiration flag is not set but expiration attribute is present");
            }
            if (timeout == 0)
            {
                return NewAnnotatedError(SyserrNetstack.ErrNotSupported, "expiration attribute present but timeout is zero");
            }
            if (expiration > timeout)
            {
                return NewAnnotatedError(ErrInvalidArgument, "expiration time is greater than timeout");
            }
        }
        List<ExprInfo>? exprInfos = null;
        int setExprs = ExprInfos?.Count ?? 0;
        if (elemAttrs.TryGetValue(Linux.NFTA_SET_ELEM_EXPR, out BytesView expr))
        {
            if (setExprs > 0 && setExprs != 1)
            {
                return NewAnnotatedError(SyserrNetstack.ErrNotSupported, "only one expression is supported for set element expression");
            }
            err = NFTables.ParseExpr(new AttrsView(expr.Memory), out ExprInfo info);
            if (err is not null)
            {
                return err;
            }
            exprInfos = [info];
        }
        else if (elemAttrs.TryGetValue(Linux.NFTA_SET_ELEM_EXPRESSIONS, out BytesView exprList))
        {
            err = NFTables.ParseNestedExprs(new AttrsView(exprList.Memory), Linux.NFT_SET_EXPR_MAX, out exprInfos);
            if (err is not null)
            {
                return err;
            }
        }
        int n = exprInfos?.Count ?? 0;
        if (n > 0 && setExprs > 0)
        {
            if (n != setExprs)
            {
                return NewAnnotatedError(SyserrNetstack.ErrNotSupported, "number of set element expressions does not match number of set operations");
            }
            for (int i = 0; i < n; i++)
            {
                if (exprInfos![i].ExprName != ExprInfos![i].ExprName)
                {
                    return NewAnnotatedError(SyserrNetstack.ErrNotSupported, "set element expression operation does not match set operation");
                }
            }
        }
        else if (setExprs != 0 && !intervalEnd)
        {
            exprInfos = ExprInfos;
        }
        List<Operation>? ops = null;
        if ((exprInfos?.Count ?? 0) != 0)
        {
            ops = new List<Operation>(exprInfos!.Count);
            foreach (ExprInfo ei in exprInfos)
            {
                err = ExprInfoToSetOp(ei, out Operation? op);
                if (err is not null)
                {
                    return err;
                }
                ops.Add(op!);
            }
        }
        err = ParseSetElemKeys(elemAttrs, KeyLen, out byte[]? startKey, out byte[]? endKey);
        if (err is not null)
        {
            return err;
        }
        if (objRefExists)
        {
            return NewAnnotatedError(ErrInvalidArgument, "object reference attribute is not supported");
        }
        DataOrVerdict dv = default;
        if (dataExists)
        {
            err = ParseElemDataAttr(tab, dataAttr, out dv);
            if (err is not null)
            {
                return err;
            }
        }
        byte[]? userData = elemAttrs.TryGetValue(Linux.NFTA_SET_ELEM_USERDATA, out BytesView ud) ? ud.Memory.ToArray() : null;
        var elem = new NftSetElem
        {
            StartKey = startKey,
            EndKey = endKey,
            Timeout = timeout,
            Expiration = expiration,
            Ops = ops,
            UserData = userData,
            Data = dv,
        };
        return catchAll ? AddCatchAllElement(elem, msgFlags) : CommitElement(elem, msgFlags);
    }

    private static AnnotatedError? ExprInfoToSetOp(ExprInfo exprInfo, out Operation? op)
    {
        op = null;
        OpType t = Nft.ToOpType(exprInfo.ExprName);
        if (t == OpType.OpTypeUnknown)
        {
            return NewAnnotatedError(ErrInvalidArgument, "invalid set expression name");
        }
        if (t != OpType.OpTypeCounter)
        {
            return NewAnnotatedError(ErrInvalidArgument, "unsupported set expression type");
        }
        AnnotatedError? err = Counter.Init(exprInfo, out Counter? c);
        op = c;
        return err;
    }

    public AnnotatedError? ParseAttrAndAddElements(Table tab, AttrsView attr, ushort msgFlags)
    {
        while (!attr.Empty())
        {
            if (!attr.ParseFirst(out _, out ReadOnlyMemory<byte> elem, out AttrsView rest))
            {
                return NewAnnotatedError(ErrInvalidArgument, "failed to parse set elem list attributes");
            }
            attr = rest;
            AnnotatedError? err = NftAttrs.NfParseWithOpts(new AttrsView(elem), new NfParseOpts { Policy = NftSets.SetElemPolicy }, out Dictionary<ushort, BytesView>? elemAttrs) ??
                AddElemToSet(tab, elemAttrs!, msgFlags);
            if (err is not null)
            {
                return err;
            }
        }
        return null;
    }

    private AnnotatedError? ParseAttrAndRemoveElem(Dictionary<ushort, BytesView> elemAttrs)
    {
        NftAttrs.AttrNetToHostU32(Linux.NFTA_SET_ELEM_FLAGS, elemAttrs, out uint flagU32);
        ushort flag = (ushort)flagU32;
        AnnotatedError? err = ValidateSetElemFlags(Flags, flag);
        if (err is not null)
        {
            return err;
        }
        bool keyExists = elemAttrs.ContainsKey(Linux.NFTA_SET_ELEM_KEY);
        if ((flag & Linux.NFT_SET_ELEM_CATCHALL) != 0)
        {
            if (keyExists)
            {
                return NewAnnotatedError(ErrInvalidArgument, "set element key attribute should not be present for catchall element");
            }
            if (CatchAllElem is null)
            {
                return NewAnnotatedError(ErrNoFileOrDir, "catchall element does not exist");
            }
            CatchAllElem.Destroy();
            CatchAllElem = null;
            return null;
        }
        if (!keyExists)
        {
            return NewAnnotatedError(ErrInvalidArgument, "set element key attribute is missing");
        }
        err = ParseSetElemKeys(elemAttrs, KeyLen, out byte[]? startKey, out byte[]? endKey);
        return err ?? RemoveElement(startKey, endKey);
    }

    public AnnotatedError? ParseAttrAndRemoveElements(AttrsView attr, NfTableMsgType msgType)
    {
        while (!attr.Empty())
        {
            if (!attr.ParseFirst(out _, out ReadOnlyMemory<byte> elem, out AttrsView rest))
            {
                return NewAnnotatedError(ErrInvalidArgument, "failed to parse set elem list attributes");
            }
            attr = rest;
            AnnotatedError? err = NftAttrs.NfParseWithOpts(new AttrsView(elem), new NfParseOpts { Policy = NftSets.SetElemPolicy }, out Dictionary<ushort, BytesView>? elemAttrs);
            if (err is not null)
            {
                return err;
            }
            err = ParseAttrAndRemoveElem(elemAttrs!);
            if (err is not null)
            {
                if (err.GetError() == ErrNoFileOrDir && msgType.Value == Linux.NFT_MSG_DESTROYSETELEM)
                {
                    continue;
                }
                return err;
            }
        }
        return null;
    }
}

/// <summary>Set validation and netlink handlers (nftables_set.go).</summary>
internal static class NftSets
{
    private static readonly NlaPolicy[] s_setConcatPolicy = NftAttrs.Policy((Linux.NFTA_SET_FIELD_LEN, new NlaPolicy((byte)Linux.NLA_U32)));

    private static readonly NlaPolicy[] s_setDescPolicy = NftAttrs.Policy(
        (Linux.NFTA_SET_DESC_SIZE, new NlaPolicy((byte)Linux.NLA_U32)),
        (Linux.NFTA_SET_DESC_CONCAT, new NlaPolicy((byte)Linux.NLA_NESTED, NftAttrs.AttrArrayValidator(s_setConcatPolicy))));

    private static readonly NlaPolicy[] s_nftSetExprPolicy = NftAttrs.Policy(
        (Linux.NFTA_EXPR_NAME, new NlaPolicy((byte)Linux.NLA_STRING)),
        (Linux.NFTA_EXPR_DATA, new NlaPolicy((byte)Linux.NLA_NESTED)));

    internal static readonly NlaPolicy[] SetElemPolicy = NftAttrs.Policy(
        (Linux.NFTA_SET_ELEM_KEY, new NlaPolicy((byte)Linux.NLA_NESTED)),
        (Linux.NFTA_SET_ELEM_DATA, new NlaPolicy((byte)Linux.NLA_NESTED)),
        (Linux.NFTA_SET_ELEM_FLAGS, new NlaPolicy((byte)Linux.NLA_U32)),
        (Linux.NFTA_SET_ELEM_TIMEOUT, new NlaPolicy((byte)Linux.NLA_U64)),
        (Linux.NFTA_SET_ELEM_EXPIRATION, new NlaPolicy((byte)Linux.NLA_U64)),
        (Linux.NFTA_SET_ELEM_USERDATA, new NlaPolicy((byte)Linux.NLA_BINARY, NftAttrs.AttrMaxLenValidator(Linux.NFT_USERDATA_MAXLEN - 1))),
        (Linux.NFTA_SET_ELEM_EXPR, new NlaPolicy((byte)Linux.NLA_NESTED)),
        (Linux.NFTA_SET_ELEM_OBJREF, new NlaPolicy((byte)Linux.NLA_STRING, NftAttrs.AttrMaxLenValidator(Linux.NFT_OBJ_MAXNAMELEN - 1))),
        (Linux.NFTA_SET_ELEM_KEY_END, new NlaPolicy((byte)Linux.NLA_NESTED)),
        (Linux.NFTA_SET_ELEM_EXPRESSIONS, new NlaPolicy((byte)Linux.NLA_NESTED, NftAttrs.AttrArrayValidator(s_nftSetExprPolicy))));

    internal static readonly NlaPolicy[] SetElemListPolicy = NftAttrs.Policy(
        (Linux.NFTA_SET_ELEM_LIST_TABLE, new NlaPolicy((byte)Linux.NLA_STRING, NftAttrs.AttrMaxLenValidator(Linux.NFT_TABLE_MAXNAMELEN - 1))),
        (Linux.NFTA_SET_ELEM_LIST_SET, new NlaPolicy((byte)Linux.NLA_STRING, NftAttrs.AttrMaxLenValidator(Linux.NFT_SET_MAXNAMELEN - 1))),
        (Linux.NFTA_SET_ELEM_LIST_ELEMENTS, new NlaPolicy((byte)Linux.NLA_NESTED, NftAttrs.AttrArrayValidator(SetElemPolicy))),
        (Linux.NFTA_SET_ELEM_LIST_SET_ID, new NlaPolicy((byte)Linux.NLA_U32)));

    internal static AnnotatedError? ValidateSetFlags(ushort flags)
    {
        const int all = Linux.NFT_SET_ANONYMOUS | Linux.NFT_SET_CONSTANT | Linux.NFT_SET_INTERVAL | Linux.NFT_SET_TIMEOUT |
            Linux.NFT_SET_MAP | Linux.NFT_SET_EVAL | Linux.NFT_SET_OBJECT | Linux.NFT_SET_CONCAT | Linux.NFT_SET_EXPR;
        if ((flags & ~all) != 0)
        {
            return NewAnnotatedError(SyserrNetstack.ErrNotSupported, "unsupported set flags");
        }
        if ((flags & (Linux.NFT_SET_MAP | Linux.NFT_SET_OBJECT)) == (Linux.NFT_SET_MAP | Linux.NFT_SET_OBJECT))
        {
            return NewAnnotatedError(SyserrNetstack.ErrNotSupported, "only one of NFT_SET_MAP or NFT_SET_OBJECT is supported");
        }
        if ((flags & (Linux.NFT_SET_EVAL | Linux.NFT_SET_OBJECT)) == (Linux.NFT_SET_EVAL | Linux.NFT_SET_OBJECT))
        {
            return NewAnnotatedError(SyserrNetstack.ErrNotSupported, "only one of NFT_SET_EVAL or NFT_SET_OBJECT is supported");
        }
        if ((flags & (Linux.NFT_SET_ANONYMOUS | Linux.NFT_SET_TIMEOUT | Linux.NFT_SET_EVAL)) == (Linux.NFT_SET_ANONYMOUS | Linux.NFT_SET_TIMEOUT))
        {
            return NewAnnotatedError(SyserrNetstack.ErrNotSupported, "only one of NFT_SET_ANONYMOUS or NFT_SET_TIMEOUT is supported");
        }
        if ((flags & (Linux.NFT_SET_CONSTANT | Linux.NFT_SET_TIMEOUT)) == (Linux.NFT_SET_CONSTANT | Linux.NFT_SET_TIMEOUT))
        {
            return NewAnnotatedError(SyserrNetstack.ErrNotSupported, "only one of NFT_SET_CONSTANT or NFT_SET_TIMEOUT is supported");
        }
        return null;
    }

    internal static AnnotatedError? ParseSetDataAttr(Dictionary<ushort, BytesView> attrs, ushort setFlags, out uint dataType, out uint dataLen)
    {
        dataLen = 0;
        bool isMap = (setFlags & Linux.NFT_SET_MAP) != 0;
        if (!NftAttrs.AttrNetToHostU32(Linux.NFTA_SET_DATA_TYPE, attrs, out dataType))
        {
            dataType = 0;
            return isMap ? NewAnnotatedError(ErrInvalidArgument, "set data type attribute is missing") : null;
        }
        if (!isMap)
        {
            dataType = 0;
            return NewAnnotatedError(ErrInvalidArgument, "set data type attribute should not be present for non-map set");
        }
        if ((dataType & Linux.NFT_DATA_RESERVED_MASK) == Linux.NFT_DATA_RESERVED_MASK && dataType != Linux.NFT_DATA_VERDICT)
        {
            dataType = 0;
            return NewAnnotatedError(ErrInvalidArgument, "unsupported set data type");
        }
        if (dataType == Linux.NFT_DATA_VERDICT)
        {
            dataLen = 16;
            return null;
        }
        if (!NftAttrs.AttrNetToHostU32(Linux.NFTA_SET_DATA_LEN, attrs, out dataLen))
        {
            dataType = 0;
            return NewAnnotatedError(ErrInvalidArgument, "set data length attribute is missing");
        }
        if (dataLen == 0 || dataLen > Linux.NFT_DATA_VALUE_MAXLEN)
        {
            dataType = dataLen = 0;
            return NewAnnotatedError(ErrInvalidArgument, "invalid set data length");
        }
        return null;
    }

    internal static AnnotatedError? ParseSetObjectAttr(Dictionary<ushort, BytesView> attrs, ushort setFlags, out uint objType)
    {
        bool ok = NftAttrs.AttrNetToHostU32(Linux.NFTA_SET_OBJ_TYPE, attrs, out objType);
        bool isObj = (setFlags & Linux.NFT_SET_OBJECT) != 0;
        if (ok && !isObj)
        {
            objType = 0;
            return NewAnnotatedError(ErrInvalidArgument, "set object flag is not set but object type attribute is present");
        }
        if (!ok && isObj)
        {
            objType = 0;
            return NewAnnotatedError(ErrInvalidArgument, "set object flag is set but object type attribute is missing");
        }
        if (!ok)
        {
            objType = Linux.NFT_OBJECT_UNSPEC;
            return null;
        }
        if (objType == Linux.NFT_OBJECT_UNSPEC || objType > Linux.NFT_OBJECT_MAX)
        {
            objType = 0;
            return NewAnnotatedError(SyserrNetstack.ErrNotSupported, "invalid set object type");
        }
        return null;
    }

    private static AnnotatedError? ParseSetConcatAttr(BytesView descConcat, uint keyLen, out byte[]? concat)
    {
        concat = null;
        var list = new AttrsView(descConcat.Memory);
        Span<byte> concatList = stackalloc byte[Linux.NFT_REG32_COUNT];
        int i = 0;
        uint totalLen = 0;
        while (!list.Empty())
        {
            if (i >= concatList.Length)
            {
                return NewAnnotatedError(ErrFileTooBig, "too many set description concat elements");
            }
            if (!list.ParseFirst(out NetlinkAttrHeader hdr, out ReadOnlyMemory<byte> value, out AttrsView rest))
            {
                return NewAnnotatedError(ErrInvalidArgument, "failed to parse set description concat element");
            }
            list = rest;
            if (hdr.Type != Linux.NFTA_LIST_ELEM)
            {
                return NewAnnotatedError(ErrInvalidArgument, "set description concat element is not of type NFTA_LIST_ELEM");
            }
            AnnotatedError? err = NftAttrs.NfParseWithOpts(new AttrsView(value), new NfParseOpts { Policy = s_setConcatPolicy }, out Dictionary<ushort, BytesView>? elem);
            if (err is not null)
            {
                return err;
            }
            if (!NftAttrs.AttrNetToHostU32(Linux.NFTA_SET_FIELD_LEN, elem!, out uint fieldLen))
            {
                return NewAnnotatedError(ErrInvalidArgument, "failed to parse set description field length");
            }
            if (fieldLen == 0 || fieldLen > byte.MaxValue)
            {
                return NewAnnotatedError(ErrInvalidArgument, "invalid set field length");
            }
            concatList[i++] = (byte)fieldLen;
            totalLen += (fieldLen + 3) & ~3u;
        }
        if (totalLen != keyLen)
        {
            return NewAnnotatedError(ErrInvalidArgument, "total set description field length does not match key length");
        }
        if (keyLen > Linux.NFT_REG32_COUNT)
        {
            return NewAnnotatedError(ErrInvalidArgument, "key length is larger than maximum supported register size");
        }
        concat = concatList[..i].ToArray();
        return null;
    }

    internal static AnnotatedError? ParseSetDescAttr(Dictionary<ushort, BytesView> attrs, uint keyLen, ushort setFlags, out byte[]? concat, out uint descSize)
    {
        concat = null;
        descSize = 0;
        bool isConcat = (setFlags & Linux.NFT_SET_CONCAT) != 0;
        if (!attrs.TryGetValue(Linux.NFTA_SET_DESC, out BytesView desc))
        {
            return isConcat ? NewAnnotatedError(ErrInvalidArgument, "set concat flag present but set description attribute is missing") : null;
        }
        AnnotatedError? err = NftAttrs.NfParseWithOpts(new AttrsView(desc.Memory), new NfParseOpts { Policy = s_setDescPolicy }, out Dictionary<ushort, BytesView>? sub);
        if (err is not null)
        {
            return err;
        }
        NftAttrs.AttrNetToHostU32(Linux.NFTA_SET_DESC_SIZE, sub!, out descSize);
        if (sub!.TryGetValue(Linux.NFTA_SET_DESC_CONCAT, out BytesView concatAttrs))
        {
            err = ParseSetConcatAttr(concatAttrs, keyLen, out concat);
            if (err is not null)
            {
                descSize = 0;
                return err;
            }
        }
        if ((concat?.Length ?? 0) > 1)
        {
            if (!isConcat)
            {
                concat = null;
                descSize = 0;
                return NewAnnotatedError(ErrInvalidArgument, "set concat flag missing but multiple concat elements found");
            }
        }
        else if (isConcat)
        {
            concat = null;
            descSize = 0;
            return NewAnnotatedError(ErrInvalidArgument, "set concat flag present but single/no concat elements found");
        }
        return null;
    }

    internal static NestedAttr DumpSetElem(NftSet set, NftSetElem elem, bool isCatchAll, out AnnotatedError? err)
    {
        err = null;
        var a = new NestedAttr();
        if (!isCatchAll)
        {
            if ((elem.StartKey?.Length ?? 0) > 0)
            {
                a.PutAttrBytes(Linux.NFTA_SET_ELEM_KEY, Nft.DumpDataAttr(elem.StartKey));
            }
            if ((elem.EndKey?.Length ?? 0) > 0)
            {
                a.PutAttrBytes(Linux.NFTA_SET_ELEM_KEY_END, Nft.DumpDataAttr(elem.EndKey));
            }
        }
        else
        {
            a.PutAttr(Linux.NFTA_SET_ELEM_FLAGS, Nlmsg.PutU32(Linux.NFT_SET_ELEM_CATCHALL));
        }
        if ((set.Flags & Linux.NFT_SET_MAP) != 0)
        {
            byte[]? dataDump = null;
            if (elem.Data.IsVerdict)
            {
                dataDump = Nft.DumpVerdictDataAttr(elem.Data.Verdict);
            }
            else if ((elem.Data.Data?.Length ?? 0) > 0)
            {
                dataDump = Nft.DumpDataAttr(elem.Data.Data);
            }
            if (dataDump is not null)
            {
                a.PutAttrBytes(Linux.NFTA_SET_ELEM_DATA, dataDump);
            }
        }
        if (elem.Timeout != 0)
        {
            a.PutAttr(Linux.NFTA_SET_ELEM_TIMEOUT, Nlmsg.PutU64(elem.Timeout));
        }
        if (elem.Expiration != 0)
        {
            a.PutAttr(Linux.NFTA_SET_ELEM_EXPIRATION, Nlmsg.PutU64(elem.Expiration));
        }
        if ((elem.UserData?.Length ?? 0) > 0)
        {
            a.PutAttrBytes(Linux.NFTA_SET_ELEM_USERDATA, elem.UserData);
        }
        int nops = elem.Ops?.Count ?? 0;
        if (nops == 1)
        {
            err = elem.Ops![0].Dump(out byte[]? d);
            if (err is not null)
            {
                return a;
            }
            if (d is not null)
            {
                a.PutAttrBytes(Linux.NFTA_SET_ELEM_EXPR, d);
            }
        }
        else if (nops > 1)
        {
            var list = new NestedAttr();
            foreach (Operation op in elem.Ops!)
            {
                err = op.Dump(out byte[]? d);
                if (err is not null)
                {
                    return a;
                }
                if (d is not null)
                {
                    list.PutAttrBytes(Linux.NFTA_LIST_ELEM, d);
                }
            }
            a.PutAttrBytes(Linux.NFTA_SET_ELEM_EXPRESSIONS, list.Span);
        }
        return a;
    }
}

/// <summary>Looks up a register in a set (nftables.lookupOp).</summary>
public sealed class LookupOp : Operation
{
    internal int SregIdx;
    internal NftSet? Set;
    internal bool Invert;
    internal bool FillData;
    internal int DregIdx;

    public override void Evaluate(ref RegisterSet regs, in OpEvalCtx evalCtx)
    {
        NftSet set = Set!;
        int valIdx = set.Backend!.Evaluate(ref regs, SregIdx);
        bool found = valIdx != -1;
        if (Invert)
        {
            found = !found;
        }
        NftSetElem? elem = null;
        if (found && valIdx != -1)
        {
            elem = set.Elements[valIdx];
        }
        else if (!found && set.CatchAllElem is not null)
        {
            found = true;
            elem = set.CatchAllElem;
        }
        if (!found)
        {
            regs.Verdict = new Verdict(NftConsts.VC(Linux.NFT_BREAK));
            return;
        }
        if (elem is null)
        {
            return;
        }
        if (FillData)
        {
            if (elem.Data.IsVerdict)
            {
                regs.Verdict = elem.Data.Verdict;
            }
            else
            {
                elem.Data.Data.AsSpan().CopyTo(regs.Bytes[DregIdx..]);
            }
        }
        if (elem.Ops is { } ops)
        {
            for (int i = 0; i < ops.Count; i++)
            {
                ops[i].Evaluate(ref regs, in evalCtx);
            }
        }
    }

    public override string GetExprName() => OpType.OpTypeLookup.String();

    public override AnnotatedError? Dump(out byte[]? data)
    {
        var m = new NestedAttr();
        m.PutAttrString(Linux.NFTA_LOOKUP_SET, Set!.Name);
        m.PutAttr(Linux.NFTA_LOOKUP_SREG, Nft.FormatRegIdxForDump(SregIdx));
        if (FillData)
        {
            m.PutAttr(Linux.NFTA_LOOKUP_DREG, Nft.FormatRegIdxForDump(DregIdx));
        }
        m.PutAttr(Linux.NFTA_LOOKUP_FLAGS, Nlmsg.PutU32(Invert ? Linux.NFT_LOOKUP_F_INV : 0));
        data = Nft.Buf(m);
        return null;
    }

    internal override Operation DeepCopy() => new LookupOp { Set = Set, SregIdx = SregIdx, FillData = FillData, DregIdx = DregIdx, Invert = Invert };

    internal override void UpdateReferences(Table table, Table sourceTable, Operation sourceOp)
    {
        Set = table.Sets![((LookupOp)sourceOp).Set!.Name];
        Set.Bindings.Add(this);
    }

    internal override void Destroy()
    {
        if (Set is null)
        {
            return;
        }
        Set.Bindings.RemoveAll(b => ReferenceEquals(b, this));
        Set = null;
    }

    private static readonly NlaPolicy[] s_policy = NftAttrs.Policy(
        (Linux.NFTA_LOOKUP_SET, new NlaPolicy((byte)Linux.NLA_STRING, NftAttrs.AttrMaxLenValidator(Linux.NFT_SET_MAXNAMELEN - 1))),
        (Linux.NFTA_LOOKUP_SET_ID, new NlaPolicy((byte)Linux.NLA_U32)),
        (Linux.NFTA_LOOKUP_SREG, new NlaPolicy((byte)Linux.NLA_U32)),
        (Linux.NFTA_LOOKUP_DREG, new NlaPolicy((byte)Linux.NLA_U32)),
        (Linux.NFTA_LOOKUP_FLAGS, new NlaPolicy((byte)Linux.NLA_BE32, NftAttrs.AttrMaskValidator(Linux.NFT_LOOKUP_F_INV))));

    internal static AnnotatedError? Init(Table tab, ExprInfo exprInfo, out LookupOp? op)
    {
        op = null;
        AnnotatedError? err = NftAttrs.NfParseWithOpts(exprInfo.ExprData, new NfParseOpts { Policy = s_policy }, out Dictionary<ushort, BytesView>? attrs);
        if (err is not null)
        {
            return err;
        }
        if (!attrs!.TryGetValue(Linux.NFTA_LOOKUP_SET, out BytesView setAttr))
        {
            return NewAnnotatedError(ErrInvalidArgument, "NFTA_LOOKUP_SET attribute not found");
        }
        if (!NftAttrs.AttrNetToHostU32(Linux.NFTA_LOOKUP_SREG, attrs, out uint sreg))
        {
            return NewAnnotatedError(ErrInvalidArgument, "NFTA_LOOKUP_SREG attribute not found");
        }
        string setName = setAttr.ToString();
        if (!tab.Sets!.TryGetValue(setName, out NftSet? set))
        {
            if (!NftAttrs.AttrNetToHostU32(Linux.NFTA_LOOKUP_SET_ID, attrs, out uint setID))
            {
                return NewAnnotatedError(ErrNoFileOrDir, "NFTA_LOOKUP_SET_ID attribute not found");
            }
            if (!tab.SetHandles!.TryGetValue(setID, out set))
            {
                return NewAnnotatedError(ErrNoFileOrDir, $"set with id {setID} not found");
            }
        }
        err = Nft.RegNumToIdx((byte)sreg, set.KeyLen, out int sregIdx);
        if (err is not null)
        {
            return err;
        }
        bool invert = false;
        if (NftAttrs.AttrNetToHostU32(Linux.NFTA_LOOKUP_FLAGS, attrs, out uint flags))
        {
            if ((flags & ~Linux.NFT_LOOKUP_F_INV) != 0)
            {
                return NewAnnotatedError(ErrInvalidArgument, "invalid lookup flags");
            }
            if ((flags & Linux.NFT_LOOKUP_F_INV) != 0)
            {
                if ((set.Flags & Linux.NFT_SET_MAP) != 0)
                {
                    return NewAnnotatedError(ErrInvalidArgument, "invert flag cannot be set with map set");
                }
                invert = true;
            }
        }
        bool dregExists = NftAttrs.AttrNetToHostU32(Linux.NFTA_LOOKUP_DREG, attrs, out uint dreg);
        if ((set.Flags & Linux.NFT_SET_MAP) != 0 && !dregExists)
        {
            return NewAnnotatedError(ErrInvalidArgument, "map set requires DREG");
        }
        int dregIdx = -1;
        if (dregExists)
        {
            if (invert)
            {
                return NewAnnotatedError(ErrInvalidArgument, "invert flag cannot be set with DREG");
            }
            if ((set.Flags & Linux.NFT_SET_MAP) == 0)
            {
                return NewAnnotatedError(ErrInvalidArgument, "DREG cannot be set with non-map set");
            }
            if (dreg != Linux.NFT_REG_VERDICT)
            {
                err = Nft.RegNumToIdx((byte)dreg, set.DataLen, out dregIdx);
                if (err is not null)
                {
                    return err;
                }
            }
        }
        op = new LookupOp { Set = set, SregIdx = sregIdx, FillData = dregExists, DregIdx = dregIdx, Invert = invert };
        set.Bindings.Add(op);
        return null;
    }
}

public sealed partial class NFTables
{
    private static AnnotatedError? AddSetToTable(Table tab, NftSet set)
    {
        ulong handle = tab.GetNewHandle();
        set.Handle = handle;
        tab.Sets![set.Name] = set;
        tab.SetHandles![handle] = set;
        return null;
    }

    /// <summary>Creates a map set from NFT_MSG_NEWSET attributes (NewSet).</summary>
    public AnnotatedError? NewSet(Dictionary<ushort, BytesView> attrs, AddressFamily family, ushort msgFlags, MessageSet ms)
    {
        if (!attrs.TryGetValue(Linux.NFTA_SET_TABLE, out BytesView tabNameBytes))
        {
            return NewAnnotatedError(ErrInvalidArgument, "set table name attribute is malformed or not found");
        }
        if (!attrs.TryGetValue(Linux.NFTA_SET_NAME, out BytesView setNameBytes))
        {
            return NewAnnotatedError(ErrInvalidArgument, "set name attribute is malformed or not found");
        }
        if (!attrs.ContainsKey(Linux.NFTA_SET_ID))
        {
            return NewAnnotatedError(ErrInvalidArgument, "set id attribute is missing");
        }
        NftAttrs.AttrNetToHostU32(Linux.NFTA_SET_KEY_TYPE, attrs, out uint keyType);
        if (!NftAttrs.AttrNetToHostU32(Linux.NFTA_SET_KEY_LEN, attrs, out uint keyLen))
        {
            return NewAnnotatedError(ErrInvalidArgument, "set key length attribute is missing");
        }
        if (keyLen == 0 || keyLen > Linux.NFT_DATA_VALUE_MAXLEN)
        {
            return NewAnnotatedError(ErrInvalidArgument, "set key length attribute is invalid");
        }
        bool flagsOk = NftAttrs.AttrNetToHostU32(Linux.NFTA_SET_FLAGS, attrs, out uint setFlagsU32);
        ushort setFlags = (ushort)setFlagsU32;
        AnnotatedError? err;
        if (flagsOk)
        {
            err = NftSets.ValidateSetFlags(setFlags);
            if (err is not null)
            {
                return err;
            }
        }
        err = NftSets.ParseSetDataAttr(attrs, setFlags, out uint dataType, out uint dataLen);
        if (err is not null)
        {
            return err;
        }
        err = NftSets.ParseSetObjectAttr(attrs, setFlags, out uint objType);
        if (err is not null)
        {
            return err;
        }
        bool timeoutOk = NftAttrs.AttrNetToHostU64(Linux.NFTA_SET_TIMEOUT, attrs, out ulong timeout);
        if (timeoutOk && (setFlags & Linux.NFT_SET_TIMEOUT) == 0)
        {
            return NewAnnotatedError(ErrInvalidArgument, "set timeout flag is not set but timeout attribute is present");
        }
        if (!timeoutOk)
        {
            timeout = 0;
        }
        else if ((setFlags & Linux.NFT_SET_ANONYMOUS) != 0)
        {
            return NewAnnotatedError(SyserrNetstack.ErrNotSupported, "set timeout flag is not supported for anonymous sets");
        }
        uint gcInterval = 0;
        if (NftAttrs.AttrNetToHostU32(Linux.NFTA_SET_GC_INTERVAL, attrs, out uint gc))
        {
            if ((setFlags & Linux.NFT_SET_TIMEOUT) == 0)
            {
                return NewAnnotatedError(ErrInvalidArgument, "set gc flag is not set but gc attribute is present");
            }
            if ((setFlags & Linux.NFT_SET_ANONYMOUS) != 0)
            {
                return NewAnnotatedError(SyserrNetstack.ErrNotSupported, "set gc flag is not supported for anonymous sets");
            }
            gcInterval = gc;
        }
        uint policy = Linux.NFT_SET_POL_PERFORMANCE;
        if (NftAttrs.AttrNetToHostU32(Linux.NFTA_SET_POLICY, attrs, out uint pol))
        {
            if (pol != Linux.NFT_SET_POL_PERFORMANCE && pol != Linux.NFT_SET_POL_MEMORY)
            {
                return NewAnnotatedError(ErrInvalidArgument, "invalid set policy");
            }
            policy = pol;
        }
        err = NftSets.ParseSetDescAttr(attrs, keyLen, setFlags, out byte[]? descConcat, out uint descSize);
        if (err is not null)
        {
            return err;
        }
        err = GetTable(family, tabNameBytes.ToString(), (uint)ms.PortID, out Table? tab);
        if (err is not null)
        {
            return err;
        }
        byte[]? udata = attrs.TryGetValue(Linux.NFTA_SET_USERDATA, out BytesView ud) ? ud.Memory.ToArray() : null;
        if ((msgFlags & Linux.NLM_F_CREATE) == 0)
        {
            return NewAnnotatedError(SyserrNetstack.ErrNotSupported, "NLM_F_CREATE is required for set creation");
        }
        List<ExprInfo>? exprInfos = null;
        if (attrs.TryGetValue(Linux.NFTA_SET_EXPR, out BytesView single))
        {
            err = ParseExpr(new AttrsView(single.Memory), out ExprInfo info);
            if (err is not null)
            {
                return err;
            }
            exprInfos = [info];
        }
        else if (attrs.TryGetValue(Linux.NFTA_SET_EXPRESSIONS, out BytesView exprBytes))
        {
            err = ParseNestedExprs(new AttrsView(exprBytes.Memory), Linux.NFT_SET_EXPR_MAX, out exprInfos);
            if (err is not null)
            {
                return err;
            }
        }
        string setName = setNameBytes.ToString();
        var newSet = new NftSet
        {
            Name = setName,
            KeyType = keyType,
            DataType = dataType,
            ObjType = objType,
            DescSize = descSize,
            FieldLen = descConcat,
            FieldCount = (byte)(descConcat?.Length ?? 0),
            Timeout = timeout,
            GcInterval = gcInterval,
            Policy = policy,
            Udata = udata,
            ExprInfos = exprInfos,
            Flags = setFlags,
            KeyLen = (byte)keyLen,
            DataLen = (byte)dataLen,
        };
        if (tab!.Sets!.TryGetValue(setName, out NftSet? existing))
        {
            if ((msgFlags & Linux.NLM_F_EXCL) != 0)
            {
                return NewAnnotatedError(ErrExists, "set already exists");
            }
            if ((msgFlags & Linux.NLM_F_REPLACE) != 0)
            {
                return NewAnnotatedError(SyserrNetstack.ErrNotSupported, "replace flag is not supported");
            }
            if ((existing.Flags & Linux.NFT_SET_ANONYMOUS) != 0)
            {
                return NewAnnotatedError(SyserrNetstack.ErrNotSupported, "anonymous set already exists");
            }
            return existing.IsSame(newSet) ? null : NewAnnotatedError(ErrExists, "set already exists with differing attributes");
        }
        if ((setFlags & Linux.NFT_SET_MAP) == 0)
        {
            return NewAnnotatedError(SyserrNetstack.ErrNotSupported, "only map sets are supported yet");
        }
        newSet.Backend = new SetMapBackend((int)keyLen, (int)dataLen);
        return AddSetToTable(tab, newSet);
    }

    /// <summary>Adds elements to a set from NFT_MSG_NEWSETELEM attributes (NewSetElements).</summary>
    public AnnotatedError? NewSetElements(AttrsView atr, AddressFamily family, ushort flags, MessageSet ms)
    {
        AnnotatedError? err = NftAttrs.NfParseWithOpts(atr, new NfParseOpts { Policy = NftSets.SetElemListPolicy }, out Dictionary<ushort, BytesView>? attrs);
        if (err is not null)
        {
            return err;
        }
        if (!attrs!.TryGetValue(Linux.NFTA_SET_ELEM_LIST_ELEMENTS, out BytesView elemList))
        {
            return NewAnnotatedError(ErrInvalidArgument, "set elem list elements attribute is missing");
        }
        if (!attrs.TryGetValue(Linux.NFTA_SET_ELEM_LIST_TABLE, out BytesView tabName))
        {
            return NewAnnotatedError(ErrInvalidArgument, "set elem list table attribute is missing");
        }
        err = GetTable(family, tabName.ToString(), (uint)ms.PortID, out Table? tab);
        if (err is not null)
        {
            return err;
        }
        if (!attrs.TryGetValue(Linux.NFTA_SET_ELEM_LIST_SET, out BytesView setName))
        {
            return NewAnnotatedError(ErrInvalidArgument, "set elem list set attribute is missing");
        }
        if (!tab!.Sets!.TryGetValue(setName.ToString(), out NftSet? set))
        {
            return NewAnnotatedError(ErrInvalidArgument, "set does not exist");
        }
        if (set.Bindings.Count != 0 && ((set.Flags & Linux.NFT_SET_CONSTANT) != 0 || (set.Flags & Linux.NFT_SET_ANONYMOUS) != 0))
        {
            return NewAnnotatedError(ErrBusy, "set is constant or anonymous and cannot be modified");
        }
        return set.ParseAttrAndAddElements(tab, new AttrsView(elemList.Memory), flags);
    }

    /// <summary>Removes set elements, or all of them without a list (DeleteSetElements).</summary>
    public AnnotatedError? DeleteSetElements(AttrsView atr, AddressFamily family, ushort flags, NfTableMsgType msgType, MessageSet ms)
    {
        AnnotatedError? err = NftAttrs.NfParseWithOpts(atr, new NfParseOpts { Policy = NftSets.SetElemListPolicy }, out Dictionary<ushort, BytesView>? attrs);
        if (err is not null)
        {
            return err;
        }
        if (!attrs!.TryGetValue(Linux.NFTA_SET_ELEM_LIST_TABLE, out BytesView tabName))
        {
            return NewAnnotatedError(ErrInvalidArgument, "attribute NFTA_SET_ELEM_LIST_TABLE is missing");
        }
        if (!attrs.TryGetValue(Linux.NFTA_SET_ELEM_LIST_SET, out BytesView setName))
        {
            return NewAnnotatedError(ErrInvalidArgument, "attribute NFTA_SET_ELEM_LIST_SET is missing");
        }
        err = GetTable(family, tabName.ToString(), (uint)ms.PortID, out Table? tab);
        if (err is not null)
        {
            return err;
        }
        if (!tab!.Sets!.TryGetValue(setName.ToString(), out NftSet? set))
        {
            return NewAnnotatedError(ErrInvalidArgument, "set does not exist");
        }
        if ((set.Flags & Linux.NFT_SET_ANONYMOUS) != 0)
        {
            return NewAnnotatedError(SyserrNetstack.ErrNotSupported, "anonymous set modification is not supported");
        }
        if (set.Bindings.Count != 0 && (set.Flags & Linux.NFT_SET_CONSTANT) != 0)
        {
            return NewAnnotatedError(ErrBusy, "set is constant and bound, cannot be modified");
        }
        if (!attrs.TryGetValue(Linux.NFTA_SET_ELEM_LIST_ELEMENTS, out BytesView elemList))
        {
            return set.RemoveAllElements();
        }
        return set.ParseAttrAndRemoveElements(new AttrsView(elemList.Memory), msgType);
    }

    private static byte[]? DumpSetDescInfo(NftSet set)
    {
        var m = new NestedAttr();
        if (set.DescSize != 0)
        {
            m.PutAttr(Linux.NFTA_SET_DESC_SIZE, Nlmsg.PutU32(set.DescSize));
        }
        if (set.FieldCount > 1)
        {
            var concatList = new NestedAttr();
            foreach (byte concat in set.FieldLen!)
            {
                var concatAttrs = new NestedAttr();
                // Go writes the field length as one byte.
                concatAttrs.PutAttrBytes(Linux.NFTA_SET_FIELD_LEN, [concat]);
                concatList.PutAttrBytes(Linux.NFTA_LIST_ELEM, concatAttrs.Span);
            }
            m.PutAttrBytes(Linux.NFTA_SET_DESC_CONCAT, concatList.Span);
        }
        return Nft.Buf(m);
    }

    private static AnnotatedError? FillSetInfo(NftSet set, Table tab, MessageSet ms)
    {
        Message m = ms.AddMessage(new NetlinkMessageHeader { Type = (ushort)((Linux.NFNL_SUBSYS_NFTABLES << 8) | Linux.NFT_MSG_NEWSET) });
        m.Put(new NetFilterGenMsg { Family = Nft.AfProtocol(tab.GetAddressFamily()), Version = (byte)Linux.NFNETLINK_V0, ResourceID = 0 });
        m.PutAttrString(Linux.NFTA_SET_TABLE, tab.GetName());
        m.PutAttrString(Linux.NFTA_SET_NAME, set.Name);
        m.PutAttr(Linux.NFTA_SET_HANDLE, Nlmsg.PutU64(set.Handle));
        if (set.Flags != 0)
        {
            m.PutAttr(Linux.NFTA_SET_FLAGS, Nlmsg.PutU32(set.Flags));
        }
        m.PutAttr(Linux.NFTA_SET_KEY_TYPE, Nlmsg.PutU32(set.KeyType));
        m.PutAttr(Linux.NFTA_SET_KEY_LEN, Nlmsg.PutU32(set.KeyLen));
        if ((set.Flags & Linux.NFT_SET_MAP) != 0)
        {
            m.PutAttr(Linux.NFTA_SET_DATA_TYPE, Nlmsg.PutU32(set.DataType));
            m.PutAttr(Linux.NFTA_SET_DATA_LEN, Nlmsg.PutU32(set.DataLen));
        }
        if ((set.Flags & Linux.NFT_SET_OBJECT) != 0)
        {
            m.PutAttr(Linux.NFTA_SET_OBJ_TYPE, Nlmsg.PutU32(set.ObjType));
        }
        if (set.Timeout != 0)
        {
            m.PutAttr(Linux.NFTA_SET_TIMEOUT, Nlmsg.PutU64(set.Timeout));
        }
        if (set.GcInterval != 0)
        {
            m.PutAttr(Linux.NFTA_SET_GC_INTERVAL, Nlmsg.PutU32(set.GcInterval));
        }
        if (set.Policy != Linux.NFT_SET_POL_PERFORMANCE)
        {
            m.PutAttr(Linux.NFTA_SET_POLICY, Nlmsg.PutU32(set.Policy));
        }
        if (set.Udata is not null)
        {
            m.PutAttrBytes(Linux.NFTA_SET_USERDATA, set.Udata);
        }
        byte[]? desc = DumpSetDescInfo(set);
        if (desc is not null)
        {
            m.PutAttrBytes(Linux.NFTA_SET_DESC, desc);
        }
        int n = set.ExprInfos?.Count ?? 0;
        if (n == 1)
        {
            m.PutAttrBytes(Linux.NFTA_SET_EXPR, DumpExprInfo(set.ExprInfos![0]).Span);
        }
        else if (n > 1)
        {
            var list = new NestedAttr();
            foreach (ExprInfo info in set.ExprInfos!)
            {
                list.PutAttrBytes(Linux.NFTA_LIST_ELEM, DumpExprInfo(info).Span);
            }
            m.PutAttrBytes(Linux.NFTA_SET_EXPRESSIONS, list.Span);
        }
        return null;
    }

    private static NestedAttr DumpExprInfo(ExprInfo info)
    {
        var a = new NestedAttr();
        a.PutAttrString(Linux.NFTA_EXPR_NAME, info.ExprName);
        if (!info.ExprData.Bytes.IsEmpty)
        {
            a.PutAttrBytes(Linux.NFTA_EXPR_DATA, info.ExprData.Bytes.Span);
        }
        return a;
    }

    private AnnotatedError? DumpSets(AddressFamily family, MessageSet ms)
    {
        for (int f = 0; f < (int)AddressFamily.NumAFs; f++)
        {
            if (family != AddressFamily.Unspec && (AddressFamily)f != family)
            {
                continue;
            }
            Dictionary<string, Table>? tables = GetAddressFamilyTables((AddressFamily)f);
            if (tables is null)
            {
                continue;
            }
            foreach (Table tab in tables.Values)
            {
                foreach (NftSet set in tab.Sets!.Values)
                {
                    AnnotatedError? err = FillSetInfo(set, tab, ms);
                    if (err is not null)
                    {
                        return err;
                    }
                }
            }
        }
        return null;
    }

    /// <summary>Dumps one set, or all sets with NLM_F_DUMP (GetSet).</summary>
    public AnnotatedError? GetSet(Dictionary<ushort, BytesView> attrs, AddressFamily family, ushort flags, MessageSet ms)
    {
        if ((flags & Linux.NLM_F_DUMP) != 0)
        {
            ms.Multi = true;
            return DumpSets(family, ms);
        }
        if (!attrs.TryGetValue(Linux.NFTA_SET_TABLE, out BytesView tableName))
        {
            return NewAnnotatedError(ErrInvalidArgument, "set table attribute is missing");
        }
        AnnotatedError? err = GetTable(family, tableName.ToString(), (uint)ms.PortID, out Table? table);
        if (err is not null)
        {
            return err;
        }
        if (!attrs.TryGetValue(Linux.NFTA_SET_NAME, out BytesView setName))
        {
            return NewAnnotatedError(ErrInvalidArgument, "set name attribute is missing");
        }
        if (!table!.Sets!.TryGetValue(setName.ToString(), out NftSet? set))
        {
            return NewAnnotatedError(ErrInvalidArgument, "set does not exist");
        }
        return FillSetInfo(set, table, ms);
    }

    private static void AddElemListMessage(MessageSet ms, Table tab, NftSet set, ushort flags, ReadOnlySpan<byte> list)
    {
        Message m = ms.AddMessage(new NetlinkMessageHeader { Type = (ushort)((Linux.NFNL_SUBSYS_NFTABLES << 8) | Linux.NFT_MSG_NEWSETELEM), Flags = flags });
        m.Put(new NetFilterGenMsg { Family = Nft.AfProtocol(tab.GetAddressFamily()), Version = (byte)Linux.NFNETLINK_V0, ResourceID = 0 });
        m.PutAttrString(Linux.NFTA_SET_ELEM_LIST_TABLE, tab.GetName());
        m.PutAttrString(Linux.NFTA_SET_ELEM_LIST_SET, set.Name);
        m.PutAttrBytes(Linux.NFTA_SET_ELEM_LIST_ELEMENTS, list);
    }

    private static AnnotatedError? FillSetElemListInfo(NftSet set, Table tab, MessageSet ms)
    {
        var list = new NestedAttr();
        void Append(NftSetElem e, bool catchAll, ref NestedAttr list, out AnnotatedError? err)
        {
            NestedAttr a = NftSets.DumpSetElem(set, e, catchAll, out err);
            if (err is not null)
            {
                return;
            }
            int elemSize = Linux.NetlinkAttrHeaderSize + a.Span.Length;
            if (list.Span.Length > 0 && list.Span.Length + elemSize > ushort.MaxValue)
            {
                AddElemListMessage(ms, tab, set, Linux.NLM_F_MULTI, list.Span);
                list = new NestedAttr();
            }
            list.PutAttrBytes(Linux.NFTA_LIST_ELEM, a.Span);
        }
        foreach (NftSetElem e in set.Elements)
        {
            Append(e, false, ref list, out AnnotatedError? err);
            if (err is not null)
            {
                return err;
            }
        }
        if (set.CatchAllElem is not null)
        {
            Append(set.CatchAllElem, true, ref list, out AnnotatedError? err);
            if (err is not null)
            {
                return err;
            }
        }
        if (list.Span.Length > 0)
        {
            AddElemListMessage(ms, tab, set, Linux.NLM_F_MULTI, list.Span);
        }
        return null;
    }

    private static AnnotatedError? GetSetElem(NftSet set, Table table, MessageSet ms, Dictionary<ushort, BytesView> elementsMap)
    {
        NftSetElem? found = null;
        foreach (BytesView elemView in elementsMap.Values)
        {
            if (!NftAttrs.NfParse(new AttrsView(elemView.Memory), out Dictionary<ushort, BytesView> elemMap))
            {
                return NewAnnotatedError(ErrInvalidArgument, "failed to parse inner element contents");
            }
            if (NftAttrs.AttrNetToHostU32(Linux.NFTA_SET_ELEM_FLAGS, elemMap, out uint ef) && (((ushort)ef) & Linux.NFT_SET_ELEM_CATCHALL) != 0)
            {
                if (set.CatchAllElem is null)
                {
                    return NewAnnotatedError(ErrNoFileOrDir, "catchall element does not exist in set");
                }
                found = set.CatchAllElem;
                break;
            }
            if (!elemMap.TryGetValue(Linux.NFTA_SET_ELEM_KEY, out BytesView keyAttr))
            {
                return NewAnnotatedError(ErrInvalidArgument, "missing key to lookup in element");
            }
            if (!NftAttrs.NfParse(new AttrsView(keyAttr.Memory), out Dictionary<ushort, BytesView> keyMap))
            {
                return NewAnnotatedError(ErrInvalidArgument, "failed to parse key data attributes for lookup");
            }
            if (!keyMap.TryGetValue(Linux.NFTA_DATA_VALUE, out BytesView keyData))
            {
                return NewAnnotatedError(ErrInvalidArgument, "missing data value in key for lookup");
            }
            int idx = set.Backend!.Find(keyData.Memory.Span);
            if (idx == -1)
            {
                return NewAnnotatedError(ErrNoFileOrDir, "element does not exist in set");
            }
            found = set.Elements[idx];
            break;
        }
        if (found is null)
        {
            return NewAnnotatedError(ErrInvalidArgument, "no valid element provided in lookup payload");
        }
        NestedAttr a = NftSets.DumpSetElem(set, found, ReferenceEquals(found, set.CatchAllElem), out AnnotatedError? err);
        if (err is not null)
        {
            return err;
        }
        var list = new NestedAttr();
        list.PutAttrBytes(Linux.NFTA_LIST_ELEM, a.Span);
        AddElemListMessage(ms, table, set, 0, list.Span);
        return null;
    }

    /// <summary>Dumps set elements, or looks one up (GetSetElements).</summary>
    public AnnotatedError? GetSetElements(Dictionary<ushort, BytesView> attrs, AddressFamily family, ushort flags, MessageSet ms)
    {
        if (!attrs.TryGetValue(Linux.NFTA_SET_ELEM_LIST_TABLE, out BytesView tableName))
        {
            return NewAnnotatedError(ErrInvalidArgument, "set elem list table attribute is missing");
        }
        AnnotatedError? err = GetTable(family, tableName.ToString(), (uint)ms.PortID, out Table? table);
        if (err is not null)
        {
            return err;
        }
        if (!attrs.TryGetValue(Linux.NFTA_SET_ELEM_LIST_SET, out BytesView setName))
        {
            return NewAnnotatedError(ErrInvalidArgument, "set elem list set attribute is missing");
        }
        if (!table!.Sets!.TryGetValue(setName.ToString(), out NftSet? set))
        {
            return NewAnnotatedError(ErrNoFileOrDir, "set does not exist");
        }
        if ((flags & Linux.NLM_F_DUMP) != 0)
        {
            ms.Multi = true;
            return FillSetElemListInfo(set, table, ms);
        }
        if (!attrs.TryGetValue(Linux.NFTA_SET_ELEM_LIST_ELEMENTS, out BytesView elements))
        {
            return NewAnnotatedError(ErrInvalidArgument, "set elem list elements attribute is missing for lookup");
        }
        if (!NftAttrs.NfParse(new AttrsView(elements.Memory), out Dictionary<ushort, BytesView> elementsMap))
        {
            return NewAnnotatedError(ErrInvalidArgument, "failed to parse elements wrapper for lookup");
        }
        return GetSetElem(set, table, ms, elementsMap);
    }
}
