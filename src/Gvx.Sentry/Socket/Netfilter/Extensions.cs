// Port of pkg/sentry/socket/netfilter/extensions.go and
// zz_extensions_xplat.go: the registries of match and target makers.
//
// Go registers makers from init functions in file order, then wraps every
// match maker so that marshal stamps the matcher's revision into the
// xt_entry_match header. Here Netfilter's static constructor registers the
// makers in the same order, and MarshalMatcher stamps the revision.

using Gvx.Abi;
using Gvx.Marshalling;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Tcpip;
using Gvx.Tcpip.Stack;
using SysErr = Gvx.Syserr.Error;
using TcpipStack = Gvx.Tcpip.Stack.Stack;

namespace Gvx.Sentry.Socket.Netfilter;

/// <summary>Maps user and group IDs to kernel IDs (netfilter.IDMapper).</summary>
public interface IIDMapper
{
    KUID MapToKUID(UID uid);

    KGID MapToKGID(GID gid);
}

/// <summary>An IIDMapper over a user namespace.</summary>
public sealed class UserNamespaceMapper(UserNamespace ns) : IIDMapper
{
    public KUID MapToKUID(UID uid) => ns.MapToKUID(uid);

    public KGID MapToKGID(GID gid) => ns.MapToKGID(gid);
}

/// <summary>A matcher that the extension system can marshal (netfilter.matcher).</summary>
internal interface INfMatcher : IMatcher
{
    string Name { get; }

    byte Revision { get; }
}

/// <summary>Marshals and unmarshals the matcher with a name and revision (netfilter.matchMaker).</summary>
internal interface IMatchMaker
{
    string Name { get; }

    byte Revision { get; }

    /// <summary>Converts a matcher to its xt_entry_match bytes.</summary>
    byte[] Marshal(INfMatcher m);

    /// <summary>Converts the match data to a matcher; on failure returns null and the error text.</summary>
    IMatcher? Unmarshal(IIDMapper mapper, TcpipStack? stk, ReadOnlySpan<byte> buf, in IPHeaderFilter filter, out string? err);
}

/// <summary>Identifies a target (netfilter.targetID).</summary>
public readonly record struct TargetID(string Name, NetworkProtocolNumber NetworkProtocol, byte Revision);

/// <summary>A target that the extension system can marshal (netfilter.target).</summary>
internal interface INfTarget : ITarget
{
    TargetID Id { get; }
}

/// <summary>Marshals and unmarshals a target (netfilter.targetMaker).</summary>
internal interface ITargetMaker
{
    TargetID Id { get; }

    byte[] Marshal(INfTarget t);

    INfTarget? Unmarshal(ReadOnlySpan<byte> buf, in IPHeaderFilter filter, out SysErr? err);
}

/// <summary>A matcher or target that needs the stack of its table (netfilter.stackBinder).</summary>
internal interface IStackBinder
{
    SysErr? BindStack(TcpipStack stk);
}

/// <summary>A matcher or target that holds stack state until its table goes away (netfilter.stackReleaser).</summary>
internal interface IStackReleaser
{
    void ReleaseStack();
}

/// <summary>A matcher that limits the hooks its rule may be reached from (netfilter.hookChecker).</summary>
internal interface IHookChecker
{
    SysErr? CheckHooks(uint hookMask);
}

public static partial class Netfilter
{
    private readonly record struct MatchKey(string Name, byte Revision);

    // Both maps are immutable after the static constructor.
    private static readonly Dictionary<MatchKey, IMatchMaker> s_matchMakers = [];
    private static readonly Dictionary<TargetID, ITargetMaker> s_targetMakers = [];

    /// <summary>The offset of the revision byte in xt_entry_match (revisionOffset).</summary>
    internal const int RevisionOffset = Linux.SizeOfXTEntryMatch - 1;

    private static void RegisterMatchMaker(IMatchMaker mm)
    {
        var key = new MatchKey(mm.Name, mm.Revision);
        if (!s_matchMakers.TryAdd(key, mm))
        {
            throw new InvalidOperationException($"Multiple matches registered with key {{name:{key.Name} revision:{key.Revision}}}.");
        }
    }

    private static void RegisterTargetMaker(ITargetMaker tm)
    {
        if (!s_targetMakers.TryAdd(tm.Id, tm))
        {
            throw new InvalidOperationException($"multiple targets registered with id {tm.Id}.");
        }
    }

    /// <summary>Marshals a matcher and stamps its revision (marshalMatcher with revisionMatchMaker).</summary>
    internal static byte[] MarshalMatcher(IMatcher mr)
    {
        var matcher = (INfMatcher)mr;
        if (!s_matchMakers.TryGetValue(new MatchKey(matcher.Name, matcher.Revision), out IMatchMaker? mm))
        {
            throw new InvalidOperationException($"Unknown matcher of type {matcher.GetType().Name}.");
        }
        byte[] buf = mm.Marshal(matcher);
        if (buf.Length > RevisionOffset)
        {
            buf[RevisionOffset] = matcher.Revision;
        }
        return buf;
    }

    /// <summary>Builds an xt_entry_match with the name and data, padded to 8 bytes (marshalEntryMatch).</summary>
    internal static byte[] MarshalEntryMatch(string name, ReadOnlySpan<byte> data)
    {
        int size = AlignUp8(Linux.SizeOfXTEntryMatch + data.Length);
        var match = new XTEntryMatch { MatchSize = (ushort)size };
        CopyName(match.Name, name);
        var buf = new byte[size];
        Span<byte> rest = Marshaller.MarshalBytes(in match, buf);
        data.CopyTo(rest);
        return buf;
    }

    internal static int AlignUp8(int n) => (n + 7) & ~7;

    /// <summary>Copies the bytes of a Go string into a fixed array, as copy(dst[:], s).</summary>
    internal static void CopyName(Span<byte> dst, string s)
    {
        int n = Math.Min(dst.Length, s.Length);
        for (int i = 0; i < n; i++)
        {
            dst[i] = (byte)s[i];
        }
    }

    /// <summary>A Go string of the bytes before the first NUL, one char per byte.</summary>
    internal static string CString(ReadOnlySpan<byte> b)
    {
        int n = b.IndexOf((byte)0);
        if (n < 0)
        {
            n = b.Length;
        }
        return Latin1(b[..n]);
    }

    /// <summary>A string with one char per byte.</summary>
    internal static string Latin1(ReadOnlySpan<byte> b) => System.Text.Encoding.Latin1.GetString(b);

    private static IMatcher? UnmarshalMatcher(IIDMapper mapper, TcpipStack? stk, in XTEntryMatch match, in IPHeaderFilter filter, ReadOnlySpan<byte> buf, out string? err)
    {
        var key = new MatchKey(CString(match.Name), match.Revision);
        if (!s_matchMakers.TryGetValue(key, out IMatchMaker? mm))
        {
            err = $"unsupported matcher with name {GoText.Quote(key.Name)} and revision {key.Revision}";
            return null;
        }
        return mm.Unmarshal(mapper, stk, buf, filter, out err);
    }

    /// <summary>
    /// The highest revision of the matcher named name, and whether any exists
    /// (matchMakerRevision). The rev argument is unused, as in Go.
    /// </summary>
    internal static bool MatchMakerRevision(string name, byte rev, out byte ret)
    {
        _ = rev;
        bool found = false;
        ret = 0;
        foreach (MatchKey k in s_matchMakers.Keys)
        {
            if (k.Name == name)
            {
                found = true;
                if (k.Revision > ret)
                {
                    ret = k.Revision;
                }
            }
        }
        return found;
    }

    /// <summary>The highest supported revision of the target up to rev, and whether any exists (targetRevision).</summary>
    internal static bool TargetRevisionOf(string name, NetworkProtocolNumber netProto, byte rev, out byte ret)
    {
        if (s_targetMakers.ContainsKey(new TargetID(name, netProto, rev)))
        {
            ret = rev;
            return true;
        }
        bool found = false;
        ret = 0;
        foreach (ITargetMaker cur in s_targetMakers.Values)
        {
            TargetID id = cur.Id;
            if (name == id.Name && netProto == id.NetworkProtocol)
            {
                found = true;
                if (id.Revision > ret)
                {
                    ret = id.Revision;
                }
            }
        }
        return found;
    }

    /// <summary>Marshals a target (marshalTarget). Every target of the sentry is an INfTarget.</summary>
    internal static byte[] MarshalTarget(ITarget tgt)
    {
        var target = (INfTarget)tgt;
        if (!s_targetMakers.TryGetValue(target.Id, out ITargetMaker? tm))
        {
            throw new InvalidOperationException($"unknown target of type {target.GetType().Name} with id {target.Id}.");
        }
        return tm.Marshal(target);
    }

    private static INfTarget? UnmarshalTarget(in XTEntryTarget target, in IPHeaderFilter filter, ReadOnlySpan<byte> buf, out SysErr? err)
    {
        var tid = new TargetID(CString(target.Name), filter.NetworkProtocol(), target.Revision);
        if (!s_targetMakers.TryGetValue(tid, out ITargetMaker? tm))
        {
            Log.Debugf($"netfilter: unsupported target with name {GoText.Quote(tid.Name)}, proto {(ushort)tid.NetworkProtocol}, and revision {tid.Revision}");
            err = Syserr.ErrInvalidArgument;
            return null;
        }
        return tm.Unmarshal(buf, filter, out err);
    }
}
