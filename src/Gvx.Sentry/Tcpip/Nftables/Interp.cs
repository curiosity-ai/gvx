// Port of pkg/tcpip/nftables/nftinterp.go: the interpreter for the debug
// text form of nftables operations (as printed by "nft --debug=netlink").

using System.Globalization;
using Gvx.Abi;
using static Gvx.Syserr;

namespace Gvx.Tcpip.Nftables;

/// <summary>A syntax error of the interpreter (nftables.SyntaxError).</summary>
public sealed class SyntaxError(int lnIdx, int tkIdx, string msg)
{
    public override string ToString() => $"syntax error at line {lnIdx + 1}, token {tkIdx + 1}: {msg}";
}

/// <summary>A logic error of the interpreter (nftables.LogicError).</summary>
public sealed class LogicError(int lnIdx, int tkIdx, object err)
{
    public override string ToString() => $"logic error at line {lnIdx + 1}, token {tkIdx + 1}: {err}";
}

/// <summary>The rule interpreter (nftinterp.go).</summary>
public static class NftInterp
{
    private static readonly HashSet<string> s_reservedKeywords =
    [
        "include",
        "define", "undefine", "redefine",
        "ip", "ip6", "inet", "arp", "bridge", "netdev",
        "list", "flush", "ruleset",
        "add", "create", "delete", "destroy", "table", "comment", "flags", "handle",
        "rename", "chain", "type", "hook", "device", "priority", "policy",
        "insert", "reset", "replace", "rule", "index",
    ];

    // ^[a-zA-Z_][a-zA-Z0-9_/.]*$
    private static bool IsIdentifier(string id)
    {
        if (id.Length == 0 || !(char.IsAsciiLetter(id[0]) || id[0] == '_'))
        {
            return false;
        }
        foreach (char c in id.AsSpan(1))
        {
            if (!(char.IsAsciiLetterOrDigit(c) || c is '_' or '/' or '.'))
            {
                return false;
            }
        }
        return true;
    }

    private static AnnotatedError? ValidateIdentifier(string id)
    {
        if (s_reservedKeywords.Contains(id))
        {
            return NewAnnotatedError(ErrInvalidArgument, $"cannot use reserved keyword: {id}");
        }
        return IsIdentifier(id) ? null : NewAnnotatedError(ErrInvalidArgument, $"invalid identifier: {id}");
    }

    // strings.Fields: splits around runs of Unicode white space.
    private static string[] Fields(string s) => s.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);

    /// <summary>Interprets a multi-line rule (InterpretRule).</summary>
    public static AnnotatedError? InterpretRule(string ruleString, out Rule? rule)
    {
        rule = null;
        string[] lines = ruleString.Trim().Split('\n').Where(l => l.Length != 0).ToArray();
        var r = new Rule();
        for (int lnIdx = 0; lnIdx < lines.Length; lnIdx++)
        {
            AnnotatedError? err = InterpretOperation(lines[lnIdx], lnIdx, out Operation? op) ?? r.AddOperation(op);
            if (err is not null)
            {
                return err;
            }
        }
        rule = r;
        return null;
    }

    /// <summary>Interprets one operation line (InterpretOperation).</summary>
    public static AnnotatedError? InterpretOperation(string line, int lnIdx, out Operation? op)
    {
        op = null;
        string[] tokens = Fields(line);
        if (tokens.Length < 2)
        {
            return NewAnnotatedError(ErrInvalidArgument, $"incorrect number of tokens for operation, should be at least 2, got {tokens.Length}");
        }
        switch (tokens[1])
        {
            case "immediate":
                return InterpretImmediate(line, lnIdx, out op);
            case "cmp":
                return InterpretComparison(line, lnIdx, out op);
            case "payload":
                return tokens[2] switch
                {
                    "load" => InterpretPayloadLoad(line, lnIdx, out op),
                    "write" => InterpretPayloadSet(line, lnIdx, out op),
                    _ => NewAnnotatedError(ErrNoFileOrDir, $"invalid payload operation: {tokens[2]}"),
                };
            case "bitwise":
                return InterpretBitwiseBool(line, lnIdx, out op);
            case "counter":
                return InterpretCounter(line, lnIdx, out op);
            case "rt":
                return InterpretRoute(line, lnIdx, out op);
            case "byteorder":
                return InterpretByteorder(line, lnIdx, out op);
            case "meta":
                return tokens[2] switch
                {
                    "load" => InterpretMetaLoad(line, lnIdx, out op),
                    "set" => InterpretMetaSet(line, lnIdx, out op),
                    _ => NewAnnotatedError(ErrNoFileOrDir, $"invalid meta operation: {tokens[2]}"),
                };
            default:
                return NewAnnotatedError(ErrNoFileOrDir, $"invalid operation: {tokens[1]}");
        }
    }

    private static AnnotatedError? Done<T>(AnnotatedError? err, T? value, out Operation? op) where T : Operation
    {
        op = err is null ? value : null;
        return err;
    }

    public static AnnotatedError? InterpretImmediate(string line, int lnIdx, out Operation? op)
    {
        op = null;
        string[] tokens = Fields(line);
        if (tokens.Length < 6)
        {
            return NewAnnotatedError(ErrInvalidArgument, $"incorrect number of tokens for immediate operation, should be at least 6, got {tokens.Length}");
        }
        byte reg = default!;
        Verdict verdict = default!;
        int nextIdx = 0;
            byte[]? data = null;
        AnnotatedError? err = CheckOperationBrackets(tokens) ?? ConsumeToken("immediate", tokens, 1) ?? ConsumeToken("reg", tokens, 2) ??
            ParseRegister(tokens[3], out reg) ?? ParseRegisterData(reg, tokens, 4, out nextIdx, out data, out verdict);
        if (err is not null)
        {
            return err;
        }
        if (nextIdx != tokens.Length - 1)
        {
            return NewAnnotatedError(ErrInvalidArgument, "unexpected token after immediate operation");
        }
        err = Immediate.New(reg, Immediate.ImmRegToType(reg), data, verdict, out Immediate? imm);
        return Done(err, imm, out op);
    }

    public static AnnotatedError? InterpretComparison(string line, int lnIdx, out Operation? op)
    {
        op = null;
        string[] tokens = Fields(line);
        if (tokens.Length < 7)
        {
            return NewAnnotatedError(ErrInvalidArgument, $"incorrect number of tokens for comparison operation, should be at least 7, got {tokens.Length}");
        }
        int cop = default!;
        byte reg = default!;
        byte[] data = default!;
        int nextIdx = 0;
        AnnotatedError? err = CheckOperationBrackets(tokens) ?? ConsumeToken("cmp", tokens, 1) ?? ParseCmpOp(tokens[2], out cop) ??
            ConsumeToken("reg", tokens, 3) ?? ParseRegister(tokens[4], out reg) ?? ParseHexData(tokens, 5, out nextIdx, out data);
        if (err is not null)
        {
            return err;
        }
        if (nextIdx != tokens.Length - 1)
        {
            return NewAnnotatedError(ErrInvalidArgument, "unexpected token after comparison operation");
        }
        err = Comparison.New(reg, cop, data, out Comparison? cmp);
        return Done(err, cmp, out op);
    }

    public static AnnotatedError? InterpretPayloadLoad(string line, int lnIdx, out Operation? op)
    {
        op = null;
        string[] tokens = Fields(line);
        if (tokens.Length != 13)
        {
            return NewAnnotatedError(ErrInvalidArgument, $"incorrect number of tokens for payload load operation, should be 13, got {tokens.Length}");
        }
        byte blen = default!;
        ushort b = default!;
        byte offset = default!;
        byte reg = default!;
        AnnotatedError? err = CheckOperationBrackets(tokens) ?? ConsumeToken("payload", tokens, 1) ?? ConsumeToken("load", tokens, 2) ??
            ParseUint8PlusChar(tokens[3], 'b', out blen) ?? ConsumeToken("@", tokens, 4) ?? ParsePayloadBase(tokens[5], out b) ??
            ConsumeToken("header", tokens, 6) ?? ConsumeToken("+", tokens, 7) ?? ParseUint8(tokens[8], "offset", out offset) ??
            ConsumeToken("=>", tokens, 9) ?? ConsumeToken("reg", tokens, 10) ?? ParseRegister(tokens[11], out reg);
        if (err is not null)
        {
            return err;
        }
        err = PayloadLoad.New(b, offset, blen, reg, out PayloadLoad? pl);
        return Done(err, pl, out op);
    }

    public static AnnotatedError? InterpretPayloadSet(string line, int lnIdx, out Operation? op)
    {
        op = null;
        string[] tokens = Fields(line);
        if (tokens.Length != 19)
        {
            return NewAnnotatedError(ErrInvalidArgument, $"incorrect number of tokens for payload set operation, should be 19, got {tokens.Length}");
        }
        byte reg = default!;
        byte blen = default!;
        ushort b = default!;
        byte offset = default!;
        byte csumType = default!;
        byte csumOff = default!;
        byte csumFlags = default!;
        AnnotatedError? err = CheckOperationBrackets(tokens) ?? ConsumeToken("payload", tokens, 1) ?? ConsumeToken("write", tokens, 2) ??
            ConsumeToken("reg", tokens, 3) ?? ParseRegister(tokens[4], out reg) ?? ConsumeToken("=>", tokens, 5) ??
            ParseUint8PlusChar(tokens[6], 'b', out blen) ?? ConsumeToken("@", tokens, 7) ?? ParsePayloadBase(tokens[8], out b) ??
            ConsumeToken("header", tokens, 9) ?? ConsumeToken("+", tokens, 10) ?? ParseUint8(tokens[11], "offset", out offset) ??
            ConsumeToken("csum_type", tokens, 12) ?? ParseUint8(tokens[13], "checksum type", out csumType) ??
            ConsumeToken("csum_off", tokens, 14) ?? ParseUint8(tokens[15], "checksum offset", out csumOff) ??
            ConsumeToken("csum_flags", tokens, 16) ?? ParseUint8(tokens[17], "checksum flags", out csumFlags);
        if (err is not null)
        {
            return err;
        }
        err = PayloadSet.New(b, offset, blen, reg, csumType, csumOff, csumFlags, out PayloadSet? ps);
        return Done(err, ps, out op);
    }

    public static AnnotatedError? InterpretBitwiseBool(string line, int lnIdx, out Operation? op)
    {
        op = null;
        string[] tokens = Fields(line);
        if (tokens.Length < 14)
        {
            return NewAnnotatedError(ErrInvalidArgument, $"incorrect number of tokens for bitwise operation, should be at least 14, got {tokens.Length}");
        }
        byte dreg = default!;
        byte sreg = default!;
        byte[] mask = default!;
        int tkIdx = 0;
        AnnotatedError? err = CheckOperationBrackets(tokens) ?? ConsumeToken("bitwise", tokens, 1) ?? ConsumeToken("reg", tokens, 2) ??
            ParseRegister(tokens[3], out dreg) ?? ConsumeToken("=", tokens, 4) ?? ConsumeToken("(", tokens, 5) ??
            ConsumeToken("reg", tokens, 6) ?? ParseRegister(tokens[7], out sreg) ?? ConsumeToken("&", tokens, 8) ??
            ParseHexData(tokens, 9, out tkIdx, out mask);
        if (err is not null)
        {
            return err;
        }
        byte[] xor = default!;
        err = ConsumeToken(")", tokens, tkIdx) ?? ConsumeToken("^", tokens, tkIdx + 1) ?? ParseHexData(tokens, tkIdx + 2, out tkIdx, out xor);
        if (err is not null)
        {
            return err;
        }
        if (tkIdx != tokens.Length - 1)
        {
            return NewAnnotatedError(ErrInvalidArgument, "unexpected token after bitwise boolean operation");
        }
        err = Bitwise.NewBool(sreg, dreg, mask, xor, mask.Length, out Bitwise? bw);
        return Done(err, bw, out op);
    }

    public static AnnotatedError? InterpretCounter(string line, int lnIdx, out Operation? op)
    {
        op = null;
        string[] tokens = Fields(line);
        if (tokens.Length != 7)
        {
            return NewAnnotatedError(ErrInvalidArgument, $"incorrect number of tokens for counter operation, should be 7, got {tokens.Length}");
        }
        AnnotatedError? err = CheckOperationBrackets(tokens) ?? ConsumeToken("counter", tokens, 1) ?? ConsumeToken("pkts", tokens, 2);
        if (err is not null)
        {
            return err;
        }
        if (!TryParseUint(tokens[3], 10, ulong.MaxValue, out ulong initialPkts))
        {
            return NewAnnotatedError(ErrInvalidArgument, $"could not parse int64 initial packets: '{tokens[3]}'");
        }
        err = ConsumeToken("bytes", tokens, 4);
        if (err is not null)
        {
            return err;
        }
        if (!TryParseUint(tokens[5], 10, ulong.MaxValue, out ulong initialBytes))
        {
            return NewAnnotatedError(ErrInvalidArgument, $"could not parse int64 initial bytes: '{tokens[5]}'");
        }
        // Go passes (pkts, bytes) to newCounter(startBytes, startPackets).
        op = new Counter(initialPkts, initialBytes);
        return null;
    }

    public static AnnotatedError? InterpretRoute(string line, int lnIdx, out Operation? op)
    {
        op = null;
        string[] tokens = Fields(line);
        if (tokens.Length != 8)
        {
            return NewAnnotatedError(ErrInvalidArgument, $"incorrect number of tokens for route operation, should be 8, got {tokens.Length}");
        }
        int key = default!;
        byte reg = default!;
        AnnotatedError? err = CheckOperationBrackets(tokens) ?? ConsumeToken("rt", tokens, 1) ?? ConsumeToken("load", tokens, 2) ??
            ParseRouteKey(tokens[3], out key) ?? ConsumeToken("=>", tokens, 4) ?? ConsumeToken("reg", tokens, 5) ??
            ParseRegister(tokens[6], out reg);
        if (err is not null)
        {
            return err;
        }
        err = RouteOp.New(key, reg, out RouteOp? rt);
        return Done(err, rt, out op);
    }

    public static AnnotatedError? InterpretByteorder(string line, int lnIdx, out Operation? op)
    {
        op = null;
        string[] tokens = Fields(line);
        if (tokens.Length != 10)
        {
            return NewAnnotatedError(ErrInvalidArgument, $"incorrect number of tokens for byteorder operation, should be 10, got {tokens.Length}");
        }
        byte dreg = default!;
        AnnotatedError? err = CheckOperationBrackets(tokens) ?? ConsumeToken("byteorder", tokens, 1) ?? ConsumeToken("reg", tokens, 2) ??
            ParseRegister(tokens[3], out dreg) ?? ConsumeToken("=", tokens, 4);
        if (err is not null)
        {
            return err;
        }
        int bop;
        switch (tokens[5])
        {
            case "ntoh(reg":
                bop = Linux.NFT_BYTEORDER_NTOH;
                break;
            case "hton(reg":
                bop = Linux.NFT_BYTEORDER_HTON;
                break;
            default:
                return NewAnnotatedError(ErrInvalidArgument, $"expected 'ntoh' or 'hton' keyword followed by '(reg' at token 5, got '{tokens[5]}'");
        }
        byte sreg = default!;
        byte size = default!;
        byte blen = default!;
        err = ParseUint8PlusChar(tokens[6], ',', out sreg) ?? ParseUint8PlusChar(tokens[7], ',', out size) ??
            ParseUint8PlusChar(tokens[8], ')', out blen);
        if (err is not null)
        {
            return err;
        }
        // Go passes the destination register as the source and vice versa.
        err = Byteorder.New(dreg, sreg, bop, blen, size, out Byteorder? bo);
        return Done(err, bo, out op);
    }

    public static AnnotatedError? InterpretMetaLoad(string line, int lnIdx, out Operation? op)
    {
        op = null;
        string[] tokens = Fields(line);
        if (tokens.Length != 8)
        {
            return NewAnnotatedError(ErrInvalidArgument, $"incorrect number of tokens for meta load operation, should be 8, got {tokens.Length}");
        }
        int key = default!;
        byte reg = default!;
        AnnotatedError? err = CheckOperationBrackets(tokens) ?? ConsumeToken("meta", tokens, 1) ?? ConsumeToken("load", tokens, 2) ??
            ParseMetaKey(tokens[3], out key) ?? ConsumeToken("=>", tokens, 4) ?? ConsumeToken("reg", tokens, 5) ??
            ParseRegister(tokens[6], out reg);
        if (err is not null)
        {
            return err;
        }
        err = MetaLoad.New(key, reg, out MetaLoad? ml);
        return Done(err, ml, out op);
    }

    public static AnnotatedError? InterpretMetaSet(string line, int lnIdx, out Operation? op)
    {
        op = null;
        string[] tokens = Fields(line);
        if (tokens.Length != 8)
        {
            return NewAnnotatedError(ErrInvalidArgument, $"incorrect number of tokens for meta set operation, should be 8, got {tokens.Length}");
        }
        int key = default!;
        byte reg = default!;
        AnnotatedError? err = CheckOperationBrackets(tokens) ?? ConsumeToken("meta", tokens, 1) ?? ConsumeToken("set", tokens, 2) ??
            ParseMetaKey(tokens[3], out key) ?? ConsumeToken("with", tokens, 4) ?? ConsumeToken("reg", tokens, 5) ??
            ParseRegister(tokens[6], out reg);
        if (err is not null)
        {
            return err;
        }
        err = MetaSet.New(key, reg, out MetaSet? ms);
        return Done(err, ms, out op);
    }

    private static AnnotatedError? CheckOperationBrackets(string[] tokens)
    {
        if (tokens[0] != "[")
        {
            return NewAnnotatedError(ErrInvalidArgument, $"expected operation to be surrounded by '[]', got '{tokens[0]}'");
        }
        return tokens[^1] != "]" ? NewAnnotatedError(ErrInvalidArgument, "operation missing closing square bracket") : null;
    }

    // strconv.ParseUint for base 10 or 16 without a prefix, sign, or underscores.
    private static bool TryParseUint(string s, int b, ulong max, out ulong v)
    {
        v = 0;
        if (s.Length == 0)
        {
            return false;
        }
        foreach (char c in s)
        {
            int d = c switch
            {
                >= '0' and <= '9' => c - '0',
                >= 'a' and <= 'f' => c - 'a' + 10,
                >= 'A' and <= 'F' => c - 'A' + 10,
                _ => 99,
            };
            if (d >= b)
            {
                return false;
            }
            UInt128 nv = ((UInt128)v * (uint)b) + (uint)d;
            if (nv > max)
            {
                return false;
            }
            v = (ulong)nv;
        }
        return true;
    }

    private static AnnotatedError? ParseUint8(string s, string supposed, out byte v)
    {
        v = 0;
        bool ok = s.Length > 2 && s.StartsWith("0x", StringComparison.Ordinal)
            ? TryParseUint(s[2..], 16, byte.MaxValue, out ulong u)
            : TryParseUint(s, 10, byte.MaxValue, out u);
        if (!ok)
        {
            return NewAnnotatedError(ErrInvalidArgument, $"could not parse uint8 {supposed}: '{s}'");
        }
        v = (byte)u;
        return null;
    }

    private static AnnotatedError? ParseRegister(string s, out byte reg)
    {
        AnnotatedError? err = ParseUint8(s, "register index", out reg);
        if (err is not null)
        {
            return err;
        }
        if (!Nft.IsRegister(reg))
        {
            byte r = reg;
            reg = 0;
            return NewAnnotatedError(ErrInvalidArgument, $"register index {r} is not a valid register index");
        }
        return null;
    }

    private static AnnotatedError? ParseRegisterData(byte reg, string[] tokens, int tkIdx, out int nextIdx, out byte[]? data, out Verdict verdict)
    {
        nextIdx = 0;
        data = null;
        verdict = default;
        if (Nft.IsVerdictRegister(reg))
        {
            return ParseVerdict(tokens, tkIdx, out nextIdx, out verdict);
        }
        if (tokens[tkIdx].Length > 1 && tokens[tkIdx].StartsWith("0x", StringComparison.Ordinal))
        {
            byte[] d = default!;
            int regIdx = default!;
            AnnotatedError? err = ParseHexData(tokens, tkIdx, out int next, out d) ??
                Nft.RegNumToIdx(reg, d.Length, out regIdx) ?? Nft.ValidateDataRegister(regIdx, d.Length);
            if (err is not null)
            {
                return err;
            }
            nextIdx = next;
            data = d;
            return null;
        }
        return NewAnnotatedError(SyserrNetstack.ErrNotSupported, $"unsupported register data type for register {reg}");
    }

    private static AnnotatedError? ParseVerdict(string[] tokens, int tkIdx, out int nextIdx, out Verdict v)
    {
        nextIdx = 0;
        v = default;
        string vc = tokens[tkIdx];
        int? code = vc switch
        {
            "accept" => Linux.NF_ACCEPT,
            "drop" => Linux.NF_DROP,
            "continue" => Linux.NFT_CONTINUE,
            "return" => Linux.NFT_RETURN,
            "jump" => Linux.NFT_JUMP,
            "goto" => Linux.NFT_GOTO,
            _ => null,
        };
        if (code is null)
        {
            return NewAnnotatedError(ErrInvalidArgument, $"unknown verdict code: {vc}");
        }
        v.Code = NftConsts.VC(code.Value);
        tkIdx++;
        if (code.Value is Linux.NFT_JUMP or Linux.NFT_GOTO)
        {
            AnnotatedError? err = ConsumeToken("->", tokens, tkIdx) ?? ValidateIdentifier(tokens[tkIdx + 1]);
            if (err is not null)
            {
                return err;
            }
            v.Chain = new Chain(tokens[tkIdx + 1], null);
            tkIdx += 2;
        }
        nextIdx = tkIdx;
        return null;
    }

    private static AnnotatedError? ParseHexData(string[] tokens, int tkIdx, out int nextIdx, out byte[] bytes)
    {
        nextIdx = 0;
        bytes = [];
        var acc = new List<byte>();
        for (; tkIdx < tokens.Length; tkIdx++)
        {
            string t = tokens[tkIdx];
            if (t.Length <= 2 || !t.StartsWith("0x", StringComparison.Ordinal))
            {
                break;
            }
            if (t.Length % 2 != 0)
            {
                return NewAnnotatedError(ErrInvalidArgument, $"invalid hexadecimal data: '{t}'");
            }
            byte[] b;
            try
            {
                b = Convert.FromHexString(t.AsSpan(2));
            }
            catch (FormatException)
            {
                return NewAnnotatedError(ErrInvalidArgument, $"could not decode hexadecimal data: '{t}'");
            }
            Array.Reverse(b);
            acc.AddRange(b);
        }
        if (acc.Count > Linux.NFT_REG_SIZE)
        {
            return NewAnnotatedError(ErrInvalidArgument, $"cannot have more than {Linux.NFT_REG_SIZE} bytes of hexadecimal data, got {acc.Count}");
        }
        nextIdx = tkIdx;
        bytes = [.. acc];
        return null;
    }

    private static AnnotatedError? ParseCmpOp(string s, out int cop)
    {
        int? c = s switch
        {
            "eq" => Linux.NFT_CMP_EQ,
            "neq" => Linux.NFT_CMP_NEQ,
            "lt" => Linux.NFT_CMP_LT,
            "lte" => Linux.NFT_CMP_LTE,
            "gt" => Linux.NFT_CMP_GT,
            "gte" => Linux.NFT_CMP_GTE,
            _ => null,
        };
        cop = c ?? 0;
        return c is null ? NewAnnotatedError(ErrInvalidArgument, $"unknown cmp operator keyword: {s}") : null;
    }

    private static AnnotatedError? ParseUint8PlusChar(string s, char ch, out byte v)
    {
        v = 0;
        char last = s[^1];
        if (last != ch)
        {
            return NewAnnotatedError(ErrInvalidArgument, $"expected character '{ch}' at the end of the string, got '{last}'");
        }
        string num = s[..^1];
        if (!TryParseUint(num, 10, byte.MaxValue, out ulong u))
        {
            return NewAnnotatedError(ErrInvalidArgument, $"could not parse uint8 {s}: '{num}'");
        }
        v = (byte)u;
        return null;
    }

    private static AnnotatedError? ParsePayloadBase(string s, out ushort b)
    {
        int? v = s switch
        {
            "link" => Linux.NFT_PAYLOAD_LL_HEADER,
            "network" => Linux.NFT_PAYLOAD_NETWORK_HEADER,
            "transport" => Linux.NFT_PAYLOAD_TRANSPORT_HEADER,
            _ => null,
        };
        b = (ushort)(v ?? 0);
        return v is null ? NewAnnotatedError(ErrInvalidArgument, $"unknown payload base keyword: {s}") : null;
    }

    private static AnnotatedError? ParseRouteKey(string s, out int key)
    {
        int? v = s switch
        {
            "nexthop4" => Linux.NFT_RT_NEXTHOP4,
            "nexthop6" => Linux.NFT_RT_NEXTHOP6,
            "tcpmss" => Linux.NFT_RT_TCPMSS,
            "classid" => Linux.NFT_RT_CLASSID,
            "ipsec" => Linux.NFT_RT_XFRM,
            _ => null,
        };
        key = v ?? 0;
        return v is null ? NewAnnotatedError(ErrInvalidArgument, $"unknown route key keyword: {s}") : null;
    }

    private static readonly Dictionary<string, int> s_metaKeys = new()
    {
        ["len"] = Linux.NFT_META_LEN,
        ["protocol"] = Linux.NFT_META_PROTOCOL,
        ["nfproto"] = Linux.NFT_META_NFPROTO,
        ["l4proto"] = Linux.NFT_META_L4PROTO,
        ["skuid"] = Linux.NFT_META_SKUID,
        ["skgid"] = Linux.NFT_META_SKGID,
        ["rtclassid"] = Linux.NFT_META_RTCLASSID,
        ["pkttype"] = Linux.NFT_META_PKTTYPE,
        ["prandom"] = Linux.NFT_META_PRANDOM,
        ["time"] = Linux.NFT_META_TIME_NS,
        ["day"] = Linux.NFT_META_TIME_DAY,
        ["hour"] = Linux.NFT_META_TIME_HOUR,
        ["priority"] = Linux.NFT_META_PRIORITY,
        ["mark"] = Linux.NFT_META_MARK,
        ["iif"] = Linux.NFT_META_IIF,
        ["oif"] = Linux.NFT_META_OIF,
        ["iifname"] = Linux.NFT_META_IIFNAME,
        ["oifname"] = Linux.NFT_META_OIFNAME,
        ["iiftype"] = Linux.NFT_META_IIFTYPE,
        ["oiftype"] = Linux.NFT_META_OIFTYPE,
        ["iifgroup"] = Linux.NFT_META_IIFGROUP,
        ["oifgroup"] = Linux.NFT_META_OIFGROUP,
        ["cgroup"] = Linux.NFT_META_CGROUP,
        ["iifkind"] = Linux.NFT_META_IIFKIND,
        ["oifkind"] = Linux.NFT_META_OIFKIND,
        ["sdif"] = Linux.NFT_META_SDIF,
        ["sdifname"] = Linux.NFT_META_SDIFNAME,
        ["nftrace"] = Linux.NFT_META_NFTRACE,
        ["cpu"] = Linux.NFT_META_CPU,
        ["secmark"] = Linux.NFT_META_SECMARK,
        ["secpath"] = Linux.NFT_META_SECPATH,
        ["broute"] = Linux.NFT_META_BRI_BROUTE,
    };

    private static AnnotatedError? ParseMetaKey(string s, out int key) =>
        s_metaKeys.TryGetValue(s, out key) ? null : NewAnnotatedError(ErrInvalidArgument, $"unknown meta key keyword: {s}");

    private static AnnotatedError? ConsumeToken(string expected, string[] tokens, int tkIdx) =>
        tokens[tkIdx] != expected ? NewAnnotatedError(ErrInvalidArgument, $"unexpected string: {tokens[tkIdx]}") : null;
}
