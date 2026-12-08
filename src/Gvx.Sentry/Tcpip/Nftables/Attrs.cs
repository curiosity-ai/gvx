// Port of pkg/tcpip/nftables/nftables_attrs.go.
//
// Go validators take an any and type-assert it. The port boxes the value
// the same way; validation runs only while parsing netlink requests.

using Gvx.Abi;
using Gvx.Sentry.Socket.Netlink.Nlmsg;
using static Gvx.Syserr;

namespace Gvx.Tcpip.Nftables;

/// <summary>Validates the parsed value of an attribute (nftables.NlaPolicyValidator).</summary>
public delegate AnnotatedError? NlaPolicyValidator(object data);

/// <summary>The type and validator of one attribute (nftables.NlaPolicy).</summary>
public readonly struct NlaPolicy(byte nlaType, NlaPolicyValidator? validator = null)
{
    internal readonly byte NlaType = nlaType;
    internal readonly NlaPolicyValidator? Validator = validator;
}

/// <summary>Options of <see cref="NftAttrs.NfParseWithOpts"/> (nftables.NfParseOpts).</summary>
public sealed class NfParseOpts
{
    public NlaPolicy[]? Policy;
    public int StackDepth;
}

/// <summary>The argument of an array validator (nftables.arrayValidatorRuntimeOpts).</summary>
internal readonly struct ArrayValidatorRuntimeOpts(int stackDepth, AttrsView data)
{
    public readonly int StackDepth = stackDepth;
    public readonly AttrsView Data = data;
}

/// <summary>Netlink attribute parsing and validation (nftables_attrs.go).</summary>
public static class NftAttrs
{
    private const int MaxPolicyRecursionDepth = 10;

    /// <summary>Builds a policy slice the way a Go keyed slice literal does: absent indexes are NLA_UNSPEC.</summary>
    internal static NlaPolicy[] Policy(params (int Index, NlaPolicy Policy)[] entries)
    {
        int n = 0;
        foreach ((int i, _) in entries)
        {
            n = Math.Max(n, i + 1);
        }
        var p = new NlaPolicy[n];
        foreach ((int i, NlaPolicy v) in entries)
        {
            p[i] = v;
        }
        return p;
    }

    private static AnnotatedError? ValidateData(in NlaPolicy policy, BytesView data, int depth)
    {
        NlaPolicyValidator validator = policy.Validator ?? (_ => null);
        switch (policy.NlaType)
        {
            case (byte)Linux.NLA_U8:
                if (data.TryUint8(out byte u8))
                {
                    return validator(u8);
                }
                break;
            case (byte)Linux.NLA_S8:
                if (data.TryInt8(out sbyte s8))
                {
                    return validator(s8);
                }
                break;
            case (byte)Linux.NLA_U16:
                if (data.TryUint16(out ushort u16))
                {
                    return validator(u16);
                }
                break;
            case (byte)Linux.NLA_S16:
                if (data.TryInt16(out short s16))
                {
                    return validator(s16);
                }
                break;
            case (byte)Linux.NLA_BE16:
                if (data.TryUint16(out ushort be16))
                {
                    return validator(Nlmsg.NetToHostU16(be16));
                }
                break;
            case (byte)Linux.NLA_U32:
                if (data.TryUint32(out uint u32))
                {
                    return validator(u32);
                }
                break;
            case (byte)Linux.NLA_S32:
                if (data.TryInt32(out int s32))
                {
                    return validator(s32);
                }
                break;
            case (byte)Linux.NLA_BE32:
                if (data.TryUint32(out uint be32))
                {
                    return validator(Nlmsg.NetToHostU32(be32));
                }
                break;
            case (byte)Linux.NLA_U64:
                if (data.TryUint64(out ulong u64))
                {
                    return validator(u64);
                }
                break;
            case (byte)Linux.NLA_S64:
                if (data.TryInt64(out long s64))
                {
                    return validator(s64);
                }
                break;
            case (byte)Linux.NLA_NESTED_ARRAY:
                return validator(new ArrayValidatorRuntimeOpts(depth + 1, new AttrsView(data.Memory)));
            case (byte)Linux.NLA_STRING:
            case (byte)Linux.NLA_NUL_STRING:
            case (byte)Linux.NLA_BINARY:
            case (byte)Linux.NLA_FLAG:
            case (byte)Linux.NLA_MSECS:
            case (byte)Linux.NLA_NESTED:
            case (byte)Linux.NLA_BITFIELD32:
            case (byte)Linux.NLA_REJECT:
                return null;
        }
        return NewAnnotatedError(ErrInvalidArgument, "failed to parse attribute data");
    }

    /// <summary>Rejects values above maxValue (AttrMaxValidator). T must be the exact parsed type.</summary>
    public static NlaPolicyValidator AttrMaxValidator<T>(T maxValue) where T : struct, IComparable<T> =>
        data => data is not T v
            ? NewAnnotatedError(ErrInvalidArgument, "invalid type of attribute")
            : v.CompareTo(maxValue) > 0 ? NewAnnotatedError(ErrRange, "value too large") : null;

    /// <summary>Rejects values with bits outside mask (AttrMaskValidator).</summary>
    public static NlaPolicyValidator AttrMaskValidator(uint mask) =>
        data => data is not uint v
            ? NewAnnotatedError(ErrInvalidArgument, "attribute of invalid type")
            : (v & ~mask) != 0 ? NewAnnotatedError(ErrInvalidArgument, "attribute masked bit set") : null;

    /// <summary>
    /// Rejects byte slices longer than maxLen (AttrMaxLenValidator). As in Go,
    /// string and binary attributes never reach a validator, so it never runs.
    /// </summary>
    public static NlaPolicyValidator AttrMaxLenValidator(int maxLen) =>
        data => data is not byte[] v
            ? NewAnnotatedError(ErrInvalidArgument, "attribute of invalid type")
            : v.Length > maxLen ? NewAnnotatedError(ErrRange, "attribute length too large") : null;

    /// <summary>Validates every element of a nested array against policy (AttrArrayValidator).</summary>
    public static NlaPolicyValidator AttrArrayValidator(NlaPolicy[] policy) =>
        data =>
        {
            if (data is not ArrayValidatorRuntimeOpts v)
            {
                return NewAnnotatedError(ErrInvalidArgument, "invalid type for validator");
            }
            if (v.StackDepth > MaxPolicyRecursionDepth)
            {
                return NewAnnotatedError(ErrInvalidArgument, "allowed policy recursion depth exceeded");
            }
            AttrsView attrs = v.Data;
            while (!attrs.Empty())
            {
                if (!attrs.ParseFirst(out _, out ReadOnlyMemory<byte> value, out AttrsView rest))
                {
                    return NewAnnotatedError(ErrInvalidArgument, "failed to parse array element");
                }
                attrs = rest;
                if (value.IsEmpty)
                {
                    continue;
                }
                AnnotatedError? err = NfParseWithOpts(new AttrsView(value), new NfParseOpts { Policy = policy, StackDepth = v.StackDepth + 1 }, out _);
                if (err is not null)
                {
                    return err;
                }
            }
            return null;
        };

    /// <summary>
    /// Parses attributes into a map keyed by type without NLA_F_NESTED and
    /// validates those the policy covers (NfParseWithOpts). Go walks its map in
    /// random order, so with several invalid attributes it reports any of
    /// them; the port reports the first in the message.
    /// </summary>
    public static AnnotatedError? NfParseWithOpts(AttrsView data, NfParseOpts? opts, out Dictionary<ushort, BytesView>? result)
    {
        result = null;
        if (!data.Parse(out Dictionary<ushort, BytesView>? attrs))
        {
            return NewAnnotatedError(ErrInvalidArgument, "failed to parse attributes");
        }
        NlaPolicy[] policy = opts?.Policy ?? [];
        int stackDepth = opts?.StackDepth ?? 0;
        ushort policyLen = (ushort)policy.Length;
        var newAttrs = new Dictionary<ushort, BytesView>(attrs!.Count);
        foreach ((ushort attr, BytesView attrData) in attrs)
        {
            ushort unNested = (ushort)(attr & ~Linux.NLA_F_NESTED);
            if (unNested < policyLen)
            {
                AnnotatedError? err = ValidateData(in policy[unNested], attrData, stackDepth);
                if (err is not null)
                {
                    return err;
                }
            }
            newAttrs[unNested] = attrData;
        }
        result = newAttrs;
        return null;
    }

    /// <summary>Parses attributes without a policy (NfParse).</summary>
    public static bool NfParse(AttrsView data, out Dictionary<ushort, BytesView> attrs)
    {
        bool ok = NfParseWithOpts(data, null, out Dictionary<ushort, BytesView>? a) is null;
        attrs = a ?? [];
        return ok;
    }

    /// <summary>Reports whether attrs holds attrName (HasAttr).</summary>
    public static bool HasAttr(ushort attrName, Dictionary<ushort, BytesView> attrs) => attrs.ContainsKey(attrName);

    /// <summary>Reads a uint8 attribute (AttrNetToHost[uint8]; no byte swap).</summary>
    public static bool AttrNetToHostU8(ushort attrName, Dictionary<ushort, BytesView> attrs, out byte v)
    {
        v = 0;
        return attrs.TryGetValue(attrName, out BytesView d) && d.TryUint8(out v);
    }

    /// <summary>Reads a big-endian uint16 attribute (AttrNetToHost[uint16]).</summary>
    public static bool AttrNetToHostU16(ushort attrName, Dictionary<ushort, BytesView> attrs, out ushort v)
    {
        v = 0;
        if (!attrs.TryGetValue(attrName, out BytesView d) || !d.TryUint16(out ushort raw))
        {
            return false;
        }
        v = Nlmsg.NetToHostU16(raw);
        return true;
    }

    /// <summary>Reads a big-endian uint32 attribute (AttrNetToHost[uint32]).</summary>
    public static bool AttrNetToHostU32(ushort attrName, Dictionary<ushort, BytesView> attrs, out uint v)
    {
        v = 0;
        if (!attrs.TryGetValue(attrName, out BytesView d) || !d.TryUint32(out uint raw))
        {
            return false;
        }
        v = Nlmsg.NetToHostU32(raw);
        return true;
    }

    /// <summary>Reads a big-endian uint64 attribute (AttrNetToHost[uint64]).</summary>
    public static bool AttrNetToHostU64(ushort attrName, Dictionary<ushort, BytesView> attrs, out ulong v)
    {
        v = 0;
        if (!attrs.TryGetValue(attrName, out BytesView d) || !d.TryUint64(out ulong raw))
        {
            return false;
        }
        v = Nlmsg.NetToHostU64(raw);
        return true;
    }
}
