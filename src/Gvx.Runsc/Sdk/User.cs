// Port of pkg/gvx/user.go (guest user resolution from /etc/passwd and
// /etc/group) and the pure parts of pkg/gvx/identity.go (host identity
// checks, hostExecUser, and hostsWithEntries).

using System.Text;
using NB = Gvx.Netbackend.Netbackend;

namespace Gvx.Sdk;

/// <summary>The guest identity that a user specification resolves to (Go: execUser).</summary>
internal sealed record ExecUser
{
    public uint UID { get; init; }
    public uint GID { get; init; }
    public List<uint>? ExtraGIDs { get; init; }
    public string Home { get; init; } = "";
}

/// <summary>The identity of the host process (Go: hostIdentity).</summary>
internal sealed record HostIdentity(uint UID, uint GID, uint[]? Groups);

public static partial class GvxSdk
{
    /// <summary>The largest valid guest user or group ID; 4294967295 is the invalid ID.</summary>
    internal const ulong MaxGuestID = (1UL << 32) - 2;

    /// <summary>The name of the host identity user in messages.</summary>
    internal const string HostIdentityUser = "host";

    private readonly record struct PasswdEntry(string Name, uint Uid, uint Gid, string Home);

    private readonly record struct GroupEntry(string Name, uint Gid, List<string>? Members);

    // Go strings hold bytes; guest files decode one char per byte so names
    // compare and print as Go's do.
    private static string Latin1(ReadOnlySpan<byte> b) => Encoding.Latin1.GetString(b);

    internal static bool ParseID(string s, out uint id)
    {
        id = 0;
        if (s.Length == 0)
        {
            return false;
        }
        if (!GoText.TryParseUint(s, 10, 32, out ulong n, out _) || n > MaxGuestID)
        {
            return false;
        }
        id = (uint)n;
        return true;
    }

    internal static bool IsDigits(string s)
    {
        if (s.Length == 0)
        {
            return false;
        }
        foreach (char c in s)
        {
            if (c < '0' || c > '9')
            {
                return false;
            }
        }
        return true;
    }

    // bufio.Scanner with ScanLines: lines split at \n with a trailing \r
    // dropped. A line longer than 64 KiB stops the scan (bufio.ErrTooLong).
    private static IEnumerable<string> ScanLines(byte[] data)
    {
        const int maxToken = 64 * 1024;
        int pos = 0;
        while (pos < data.Length)
        {
            int nl = Array.IndexOf(data, (byte)'\n', pos);
            int end = nl < 0 ? data.Length : nl;
            if (end - pos >= maxToken)
            {
                yield break;
            }
            int lend = end > pos && data[end - 1] == '\r' ? end - 1 : end;
            yield return Latin1(data.AsSpan(pos, lend - pos));
            pos = nl < 0 ? data.Length : nl + 1;
        }
    }

    private static List<PasswdEntry> ParsePasswd(byte[]? data)
    {
        var outv = new List<PasswdEntry>();
        foreach (string raw in ScanLines(data ?? []))
        {
            string line = TrimSpaceBytes(raw);
            if (line.Length == 0 || line.StartsWith('#'))
            {
                continue;
            }
            string[] f = line.Split(':');
            if (f.Length < 6)
            {
                continue;
            }
            if (f[0].Length == 0 || !ParseID(f[2], out uint uid) || !ParseID(f[3], out uint gid))
            {
                continue;
            }
            outv.Add(new PasswdEntry(f[0], uid, gid, f[5]));
        }
        return outv;
    }

    private static List<GroupEntry> ParseGroup(byte[]? data)
    {
        var outv = new List<GroupEntry>();
        foreach (string raw in ScanLines(data ?? []))
        {
            string line = TrimSpaceBytes(raw);
            if (line.Length == 0 || line.StartsWith('#'))
            {
                continue;
            }
            string[] f = line.Split(':');
            if (f.Length < 3)
            {
                continue;
            }
            if (f[0].Length == 0 || !ParseID(f[2], out uint gid))
            {
                continue;
            }
            List<string>? members = null;
            if (f.Length > 3 && f[3].Length != 0)
            {
                foreach (string m0 in f[3].Split(','))
                {
                    string m = TrimSpaceBytes(m0);
                    if (m.Length != 0)
                    {
                        (members ??= []).Add(m);
                    }
                }
            }
            outv.Add(new GroupEntry(f[0], gid, members));
        }
        return outv;
    }

    /// <summary>splitUserSpec splits "user:group"; an empty spec means the default user.</summary>
    internal static void SplitUserSpec(string spec, out string user, out string group, out bool hasGroup)
    {
        int c = spec.IndexOf(':');
        hasGroup = c >= 0;
        user = hasGroup ? spec[..c] : spec;
        group = hasGroup ? spec[(c + 1)..] : "";
        if (spec.Length != 0 && (user.Length == 0 || (hasGroup && group.Length == 0) || group.Contains(':')))
        {
            user = group = "";
            hasGroup = false;
            throw new GvxException($"invalid user specification {GoText.Quote(spec)}: want user, user:group, uid, or uid:gid");
        }
    }

    /// <summary>resolveExecUser resolves a Docker user specification against the guest files.</summary>
    internal static ExecUser ResolveExecUser(string spec, byte[]? passwd, byte[]? group)
    {
        SplitUserSpec(spec, out string userPart, out string groupPart, out bool hasGroup);
        List<PasswdEntry> pw = ParsePasswd(passwd);
        List<GroupEntry> gr = ParseGroup(group);
        if (spec.Length == 0)
        {
            string home = "/root";
            foreach (PasswdEntry e in pw)
            {
                if (e.Uid == 0)
                {
                    home = e.Home;
                    break;
                }
            }
            return new ExecUser { Home = home };
        }

        uint uid, gid = 0;
        string userHome, name = "";
        if (ParseID(userPart, out uint puid) && IsDigits(userPart))
        {
            uid = puid;
            userHome = "/";
            foreach (PasswdEntry e in pw)
            {
                if (e.Uid == puid)
                {
                    gid = e.Gid;
                    userHome = e.Home;
                    name = e.Name;
                    break;
                }
            }
        }
        else
        {
            if (IsDigits(userPart))
            {
                throw new GvxException($"user ID {GoText.Quote(userPart)} is out of range");
            }
            bool found = false;
            uid = 0;
            userHome = "";
            foreach (PasswdEntry e in pw)
            {
                if (e.Name == userPart)
                {
                    uid = e.Uid;
                    gid = e.Gid;
                    userHome = e.Home;
                    name = e.Name;
                    found = true;
                    break;
                }
            }
            if (!found)
            {
                throw GvxErrors.Errorf($"{GvxErrors.ErrUnknownUser.Message} {GoText.Quote(userPart)} in the guest /etc/passwd", GvxErrors.ErrUnknownUser);
            }
        }

        if (hasGroup)
        {
            if (IsDigits(groupPart))
            {
                if (!ParseID(groupPart, out uint g))
                {
                    throw new GvxException($"group ID {GoText.Quote(groupPart)} is out of range");
                }
                gid = g;
            }
            else
            {
                bool found = false;
                foreach (GroupEntry e in gr)
                {
                    if (e.Name == groupPart)
                    {
                        gid = e.Gid;
                        found = true;
                        break;
                    }
                }
                if (!found)
                {
                    throw GvxErrors.Errorf($"{GvxErrors.ErrUnknownGroup.Message} {GoText.Quote(groupPart)} in the guest /etc/group", GvxErrors.ErrUnknownGroup);
                }
            }
            return new ExecUser { UID = uid, GID = gid, Home = userHome };
        }

        if (name.Length == 0)
        {
            return new ExecUser { UID = uid, GID = gid, Home = userHome };
        }
        var seen = new HashSet<uint> { gid };
        List<uint>? extra = null;
        foreach (GroupEntry e in gr)
        {
            if (seen.Contains(e.Gid))
            {
                continue;
            }
            foreach (string m in e.Members ?? [])
            {
                if (m == name)
                {
                    seen.Add(e.Gid);
                    (extra ??= []).Add(e.Gid);
                    break;
                }
            }
        }
        return new ExecUser { UID = uid, GID = gid, Home = userHome, ExtraGIDs = extra };
    }

    /// <summary>validateHostID: a valid guest uint32 ID, rejecting negatives and auth.NoID.</summary>
    internal static uint ValidateHostID(string kind, long id)
    {
        if (id < 0 || (ulong)id > MaxGuestID)
        {
            throw new GvxException($"host {kind} {id} is outside valid guest ID range [0, {MaxGuestID}]");
        }
        return (uint)id;
    }

    /// <summary>buildHostIdentity validates a host process identity tuple.</summary>
    internal static HostIdentity BuildHostIdentity(long euid, long egid, IReadOnlyList<long>? groups, Exception? groupsErr)
    {
        uint uid = ValidateHostID("uid", euid);
        uint gid = ValidateHostID("gid", egid);
        if (groupsErr is not null)
        {
            throw GvxErrors.Errorf($"read host supplementary groups: {groupsErr.Message}", groupsErr);
        }
        uint[]? gs = null;
        if (groups is { Count: > 0 })
        {
            gs = new uint[groups.Count];
            for (int i = 0; i < groups.Count; i++)
            {
                gs[i] = ValidateHostID("supplementary gid", groups[i]);
            }
        }
        return new HostIdentity(uid, gid, gs);
    }

    /// <summary>hostExecUser: the guest user for the host identity.</summary>
    internal static ExecUser HostExecUser(HostIdentity id, byte[]? passwd)
    {
        string home = "/";
        foreach (PasswdEntry e in ParsePasswd(passwd))
        {
            if (e.Uid == id.UID)
            {
                if (e.Home.Length != 0)
                {
                    home = e.Home;
                }
                break;
            }
        }
        List<uint>? extra = null;
        var seen = new HashSet<uint>();
        foreach (uint g in id.Groups ?? [])
        {
            if (seen.Add(g))
            {
                (extra ??= []).Add(g);
            }
        }
        return new ExecUser { UID = id.UID, GID = id.GID, Home = home, ExtraGIDs = extra };
    }

    /// <summary>
    /// hostsWithEntries: hosts with lines for the guest hostname and for
    /// host.docker.internal unless a line already names them.
    /// </summary>
    internal static byte[] HostsWithEntries(byte[] hosts, string hostname)
    {
        string text = Latin1(hosts);
        var named = new HashSet<string>(StringComparer.Ordinal);
        foreach (string line0 in text.Split('\n'))
        {
            string line = line0;
            int hash = line.IndexOf('#');
            if (hash >= 0)
            {
                line = line[..hash];
            }
            List<string> fields = GoFields(line);
            for (int i = Math.Min(1, fields.Count); i < fields.Count; i++)
            {
                named.Add(GoLower(fields[i]));
            }
        }
        var sb = new StringBuilder(text);
        if (text.Length != 0 && !text.EndsWith('\n'))
        {
            sb.Append('\n');
        }
        string host = Latin1(Encoding.UTF8.GetBytes(hostname));
        if (!named.Contains(GoLower(host)))
        {
            sb.Append(NB.DefaultGuestIPv4).Append('\t').Append(host).Append('\n');
        }
        if (!named.Contains("host.docker.internal"))
        {
            sb.Append(NB.HostGatewayIPv4).Append("\thost.docker.internal\n");
        }
        return Encoding.Latin1.GetBytes(sb.ToString());
    }

    // strings.Fields of the bytes that a one-char-per-byte string holds:
    // splits at Unicode white space runes, decoding UTF-8 as Go does.
    private static List<string> GoFields(string s)
    {
        byte[] b = Encoding.Latin1.GetBytes(s);
        var outv = new List<string>();
        int i = 0, start = -1;
        while (i < b.Length)
        {
            (int r, int size) = GoText.DecodeRune(b.AsSpan(i));
            bool space = GoText.IsSpace(r);
            if (space && start >= 0)
            {
                outv.Add(Latin1(b.AsSpan(start, i - start)));
                start = -1;
            }
            else if (!space && start < 0)
            {
                start = i;
            }
            i += size;
        }
        if (start >= 0)
        {
            outv.Add(Latin1(b.AsSpan(start)));
        }
        return outv;
    }

    // strings.TrimSpace of the bytes that a one-char-per-byte string holds.
    private static string TrimSpaceBytes(string s)
    {
        byte[] b = Encoding.Latin1.GetBytes(s);
        int start = 0;
        while (start < b.Length)
        {
            (int r, int size) = GoText.DecodeRune(b.AsSpan(start));
            if (!GoText.IsSpace(r))
            {
                break;
            }
            start += size;
        }
        int end = b.Length;
        while (end > start)
        {
            int k = end - 1;
            while (k > start && (b[k] & 0xC0) == 0x80 && end - k < 4)
            {
                k--;
            }
            (int r, int size) = GoText.DecodeRune(b.AsSpan(k, end - k));
            if (size != end - k)
            {
                // Not one rune: the last byte alone is RuneError, not space.
                break;
            }
            if (!GoText.IsSpace(r))
            {
                break;
            }
            end = k;
        }
        return Latin1(b.AsSpan(start, end - start));
    }

    // strings.ToLower of the bytes that a one-char-per-byte string holds.
    private static string GoLower(string s) => Encoding.UTF8.GetString(Encoding.Latin1.GetBytes(s)).ToLowerInvariant();
}
