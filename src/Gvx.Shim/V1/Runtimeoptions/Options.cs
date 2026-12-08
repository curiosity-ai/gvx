// Port of pkg/shim/v1/runtimeoptions/runtimeoptions_cri.go (gogo-generated
// code for containerd's runtimeoptions.v1.Options).
//
// The Go fields are strings that hold arbitrary bytes, so the port keeps them
// as ByteString. Error values and their texts match the gogo code, including
// its quirks: the illegal-tag message prints the whole key, and field numbers
// are truncated to int32 before matching.

using System.Text;
using Gvx.Errors;

namespace Gvx.Shim.V1.Runtimeoptions;

/// <summary>Runtime options containerd passes to the shim (runtimeoptions.v1.Options).</summary>
public sealed class Options
{
    /// <summary>The registered proto message name.</summary>
    public const string ProtoName = "runtimeoptions.v1.Options";

    /// <summary>ErrInvalidLengthApi.</summary>
    public static readonly GoError ErrInvalidLength = new("proto: negative length found during unmarshaling");

    /// <summary>ErrIntOverflowApi.</summary>
    public static readonly GoError ErrIntOverflow = new("proto: integer overflow");

    /// <summary>ErrUnexpectedEndOfGroupApi.</summary>
    public static readonly GoError ErrUnexpectedEndOfGroup = new("proto: unexpected end of group");

    /// <summary>The type of the content inside the config file.</summary>
    public ByteString TypeUrl { get; set; }

    /// <summary>The filesystem location of the runtime's config file.</summary>
    public ByteString ConfigPath { get; set; }

    /// <summary>Resets every field (Go: Reset).</summary>
    public void Reset()
    {
        TypeUrl = default;
        ConfigPath = default;
    }

    /// <summary>Size returns the encoded size. A null message has size 0.</summary>
    public static long SizeOf(Options? m) => m is null ? 0 : m.Size();

    /// <summary>The encoded size in bytes.</summary>
    public long Size()
    {
        long n = 0;
        int l = TypeUrl.Length;
        if (l > 0)
        {
            n += 1 + l + Sov((ulong)l);
        }
        l = ConfigPath.Length;
        if (l > 0)
        {
            n += 1 + l + Sov((ulong)l);
        }
        return n;
    }

    /// <summary>Encodes the message into a new array.</summary>
    public byte[] Marshal()
    {
        byte[] b = new byte[Size()];
        int n = MarshalToSizedBuffer(b);
        return n == b.Length ? b : b[^n..];
    }

    /// <summary>Encodes into the first Size() bytes of dst and returns the count (Go: MarshalTo).</summary>
    public int MarshalTo(Span<byte> dst) => MarshalToSizedBuffer(dst[..(int)Size()]);

    /// <summary>Encodes backwards from the end of dst and returns the count written.</summary>
    public int MarshalToSizedBuffer(Span<byte> dst)
    {
        int i = dst.Length;
        if (ConfigPath.Length > 0)
        {
            i -= ConfigPath.Length;
            ConfigPath.Span.CopyTo(dst[i..]);
            i = EncodeVarint(dst, i, (ulong)ConfigPath.Length);
            i--;
            dst[i] = 0x12;
        }
        if (TypeUrl.Length > 0)
        {
            i -= TypeUrl.Length;
            TypeUrl.Span.CopyTo(dst[i..]);
            i = EncodeVarint(dst, i, (ulong)TypeUrl.Length);
            i--;
            dst[i] = 0xa;
        }
        return dst.Length - i;
    }

    private static int EncodeVarint(Span<byte> dst, int offset, ulong v)
    {
        offset -= Sov(v);
        int b = offset;
        while (v >= 1 << 7)
        {
            dst[offset] = (byte)((v & 0x7f) | 0x80);
            v >>= 7;
            offset++;
        }
        dst[offset] = (byte)v;
        return b;
    }

    private static int Sov(ulong x) => (64 - System.Numerics.BitOperations.LeadingZeroCount(x | 1) + 6) / 7;

    /// <summary>
    /// Decodes data into this message, keeping fields already set (Go:
    /// Unmarshal). Returns null on success. Fields decoded before an error
    /// stay set, as in Go.
    /// </summary>
    public GoError? Unmarshal(ReadOnlySpan<byte> data)
    {
        long l = data.Length;
        long iNdEx = 0;
        while (iNdEx < l)
        {
            long preIndex = iNdEx;
            ulong wire = 0;
            for (int shift = 0; ; shift += 7)
            {
                if (shift >= 64)
                {
                    return ErrIntOverflow;
                }
                if (iNdEx >= l)
                {
                    return GoError.ErrUnexpectedEOF;
                }
                byte b = data[(int)iNdEx];
                iNdEx++;
                wire |= (ulong)(b & 0x7F) << shift;
                if (b < 0x80)
                {
                    break;
                }
            }
            int fieldNum = (int)(wire >> 3);
            long wireType = (long)(wire & 0x7);
            if (wireType == 4)
            {
                return new GoError("proto: Options: wiretype end group for non-group");
            }
            if (fieldNum <= 0)
            {
                return new GoError($"proto: Options: illegal tag {fieldNum} (wire type {wire})");
            }
            switch (fieldNum)
            {
                case 1:
                case 2:
                {
                    if (wireType != 2)
                    {
                        return new GoError($"proto: wrong wireType = {wireType} for field {(fieldNum == 1 ? "TypeUrl" : "ConfigPath")}");
                    }
                    ulong stringLen = 0;
                    for (int shift = 0; ; shift += 7)
                    {
                        if (shift >= 64)
                        {
                            return ErrIntOverflow;
                        }
                        if (iNdEx >= l)
                        {
                            return GoError.ErrUnexpectedEOF;
                        }
                        byte b = data[(int)iNdEx];
                        iNdEx++;
                        stringLen |= (ulong)(b & 0x7F) << shift;
                        if (b < 0x80)
                        {
                            break;
                        }
                    }
                    long intStringLen = (long)stringLen;
                    if (intStringLen < 0)
                    {
                        return ErrInvalidLength;
                    }
                    long postIndex = iNdEx + intStringLen;
                    if (postIndex < 0)
                    {
                        return ErrInvalidLength;
                    }
                    if (postIndex > l)
                    {
                        return GoError.ErrUnexpectedEOF;
                    }
                    var s = new ByteString(data[(int)iNdEx..(int)postIndex]);
                    if (fieldNum == 1)
                    {
                        TypeUrl = s;
                    }
                    else
                    {
                        ConfigPath = s;
                    }
                    iNdEx = postIndex;
                    break;
                }
                default:
                {
                    iNdEx = preIndex;
                    GoError? err = Skip(data[(int)iNdEx..], out long skippy);
                    if (err is not null)
                    {
                        return err;
                    }
                    if (skippy < 0 || iNdEx + skippy < 0)
                    {
                        return ErrInvalidLength;
                    }
                    if (iNdEx + skippy > l)
                    {
                        return GoError.ErrUnexpectedEOF;
                    }
                    iNdEx += skippy;
                    break;
                }
            }
        }
        if (iNdEx > l)
        {
            return GoError.ErrUnexpectedEOF;
        }
        return null;
    }

    // Port of skipApi.
    private static GoError? Skip(ReadOnlySpan<byte> data, out long n)
    {
        n = 0;
        long l = data.Length;
        long iNdEx = 0;
        long depth = 0;
        while (iNdEx < l)
        {
            ulong wire = 0;
            for (int shift = 0; ; shift += 7)
            {
                if (shift >= 64)
                {
                    return ErrIntOverflow;
                }
                if (iNdEx >= l)
                {
                    return GoError.ErrUnexpectedEOF;
                }
                byte b = data[(int)iNdEx];
                iNdEx++;
                wire |= (ulong)(b & 0x7F) << shift;
                if (b < 0x80)
                {
                    break;
                }
            }
            long wireType = (long)(wire & 0x7);
            switch (wireType)
            {
                case 0:
                    for (int shift = 0; ; shift += 7)
                    {
                        if (shift >= 64)
                        {
                            return ErrIntOverflow;
                        }
                        if (iNdEx >= l)
                        {
                            return GoError.ErrUnexpectedEOF;
                        }
                        iNdEx++;
                        if (data[(int)iNdEx - 1] < 0x80)
                        {
                            break;
                        }
                    }
                    break;
                case 1:
                    iNdEx += 8;
                    break;
                case 2:
                {
                    long length = 0;
                    for (int shift = 0; ; shift += 7)
                    {
                        if (shift >= 64)
                        {
                            return ErrIntOverflow;
                        }
                        if (iNdEx >= l)
                        {
                            return GoError.ErrUnexpectedEOF;
                        }
                        byte b = data[(int)iNdEx];
                        iNdEx++;
                        length |= (long)(b & 0x7F) << shift;
                        if (b < 0x80)
                        {
                            break;
                        }
                    }
                    if (length < 0)
                    {
                        return ErrInvalidLength;
                    }
                    iNdEx += length;
                    break;
                }
                case 3:
                    depth++;
                    break;
                case 4:
                    if (depth == 0)
                    {
                        return ErrUnexpectedEndOfGroup;
                    }
                    depth--;
                    break;
                case 5:
                    iNdEx += 4;
                    break;
                default:
                    return new GoError($"proto: illegal wireType {wireType}");
            }
            if (iNdEx < 0)
            {
                return ErrInvalidLength;
            }
            if (depth == 0)
            {
                n = iNdEx;
                return null;
            }
        }
        return GoError.ErrUnexpectedEOF;
    }

    /// <summary>The Go String() bytes: <c>&amp;Options{TypeUrl:...,ConfigPath:...,}</c>, or "nil" for null.</summary>
    public static ByteString GoString(Options? m)
    {
        if (m is null)
        {
            return ByteString.FromString("nil");
        }
        var b = new List<byte>(32 + m.TypeUrl.Length + m.ConfigPath.Length);
        b.AddRange("&Options{TypeUrl:"u8);
        b.AddRange(m.TypeUrl.Span);
        b.AddRange(",ConfigPath:"u8);
        b.AddRange(m.ConfigPath.Span);
        b.AddRange(",}"u8);
        return ByteString.FromOwned([.. b]);
    }

    /// <summary>The Go String() text, decoded as UTF-8.</summary>
    public override string ToString() => Encoding.UTF8.GetString(GoString(this).Span);
}
