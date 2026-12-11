using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel.Auth;
using AuthPkg = Gvx.Sentry.Kernel.Auth.Auth;

namespace Gvx.Tests;

/// <summary>Replays tests/golden/auth/scripts.txt (oracle/golden_auth.go).</summary>
public sealed class AuthGoldenTests
{
    private static uint U(string s) => uint.Parse(s, CultureInfo.InvariantCulture);

    private static int I(string s) => int.Parse(s, CultureInfo.InvariantCulture);

    private static ulong X(string s) => ulong.Parse(s, NumberStyles.HexNumber, CultureInfo.InvariantCulture);

    private static bool B(string s) => s switch
    {
        "true" => true,
        "false" => false,
        _ => throw new FormatException(s),
    };

    private static string T(bool b) => b ? "true" : "false";

    private static string Err(Errno e) => e == Errno.NOERRNO ? "ok" : "err " + e.Message();

    private sealed class World
    {
        public readonly List<UserNamespace> Ns = [];
        public readonly List<Credentials> Creds = [];

        public int NsIndex(UserNamespace ns) => Ns.IndexOf(ns);

        public string CredText(Credentials c) =>
            $"{c.RealKUID},{c.EffectiveKUID},{c.SavedKUID},{c.RealKGID},{c.EffectiveKGID},{c.SavedKGID},{c.FilesystemKUID},{c.FilesystemKGID} " +
            $"{c.PermittedCaps.Value:x} {c.InheritableCaps.Value:x} {c.EffectiveCaps.Value:x} {c.BoundingCaps.Value:x} {c.AmbientCaps.Value:x} " +
            $"{T(c.KeepCaps)} ns={NsIndex(c.UserNamespace)} groups=[{string.Join(' ', c.ExtraKGIDs)}]";
    }

    private static string Entries(IDMapEntry[] es) =>
        es.Length == 0 ? "-" : string.Join(',', es.Select(e => $"{e.FirstID}:{e.FirstParentID}:{e.Length}"));

    private static IDMapEntry[] ParseEntries(string s) =>
        s == "-" ? [] : [.. s.Split(',').Select(p => p.Split(':')).Select(f => new IDMapEntry(U(f[0]), U(f[1]), U(f[2])))];

    private static string Vfs(Credentials c, byte[] b)
    {
        var parts = new List<string>();
        Errno e = AuthPkg.VfsCapDataOf(b, out VfsNsCapData d);
        parts.Add(e != Errno.NOERRNO ? Err(e) : Convert.ToHexStringLower(MemoryMarshal.AsBytes(new ReadOnlySpan<VfsNsCapData>(in d))));
        e = AuthPkg.FixupVfsCapDataOnSet(c, b, new KUID(0), new KGID(0), out byte[] set);
        parts.Add(e != Errno.NOERRNO ? Err(e) : "ok " + Convert.ToHexStringLower(set));
        e = AuthPkg.FixupVfsCapDataOnGet(c, b, out byte[] get);
        parts.Add(e != Errno.NOERRNO ? Err(e) : "ok " + Convert.ToHexStringLower(get));
        return string.Join(" | ", parts);
    }

    private static string Run(World w, string[] f)
    {
        IContext Ctx(int c) => AuthPkg.ContextWithCredentials(Context.Background(), w.Creds[c]);
        string Add(Credentials c)
        {
            w.Creds.Add(c);
            return w.CredText(c);
        }
        switch (f[0])
        {
            case "ns":
            {
                Errno e = w.Creds[I(f[1])].NewChildUserNamespace(out UserNamespace? child);
                if (e != Errno.NOERRNO)
                {
                    return Err(e);
                }
                w.Ns.Add(child!);
                return $"ns {w.Ns.Count - 1}";
            }
            case "root":
                return Add(Credentials.NewRootCredentials(w.Ns[I(f[1])]));
            case "user":
            {
                TaskCapabilities? tc = null;
                if (f[4] != "-")
                {
                    ulong[] c = [.. f[4].Split(',').Select(X)];
                    tc = new TaskCapabilities
                    {
                        PermittedCaps = new(c[0]), InheritableCaps = new(c[1]), EffectiveCaps = new(c[2]),
                        BoundingCaps = new(c[3]), AmbientCaps = new(c[4]),
                    };
                }
                KGID[] extra = f[5] == "-" ? [] : [.. f[5].Split(',').Select(s => new KGID(U(s)))];
                return Add(Credentials.NewUserCredentials(new KUID(U(f[1])), new KGID(U(f[2])), extra, tc, w.Ns[I(f[3])]));
            }
            case "forkin":
                return Add(w.Creds[I(f[1])].ForkIntoUserNamespace(w.Ns[I(f[2])]));
            case "uidmap":
                return Err(w.Ns[I(f[1])].SetUIDMap(Ctx(I(f[2])), ParseEntries(f[3])));
            case "gidmap":
                return Err(w.Ns[I(f[1])].SetGIDMap(Ctx(I(f[2])), ParseEntries(f[3])));
            case "setgroups":
                return Err(w.Ns[I(f[1])].SetSetgroupsAllowed(Ctx(I(f[2])), B(f[3])));
            case "map":
            {
                UserNamespace ns = w.Ns[I(f[1])];
                uint id = U(f[2]);
                return $"{ns.MapToKUID(new UID(id))} {ns.MapFromKUID(new KUID(id))} {ns.MapToKGID(new GID(id))} {ns.MapFromKGID(new KGID(id))} " +
                    $"{T(ns.MaySetgroups())} {T(ns.SetgroupsAllowed())}";
            }
            case "maps":
                return Entries(w.Ns[I(f[1])].UIDMap()) + " " + Entries(w.Ns[I(f[1])].GIDMap());
            case "cap":
            {
                Credentials c = w.Creds[I(f[1])];
                long cp = I(f[2]);
                return $"{T(c.HasCapabilityIn(cp, w.Ns[I(f[3])]))} {T(c.HasSelfCapability(cp))} {T(c.HasRootCapability(cp))}";
            }
            case "file":
                return T(w.Creds[I(f[1])].HasCapabilityOnFile(I(f[2]), new KUID(U(f[3])), new KGID(U(f[4]))));
            case "use":
            {
                Credentials c = w.Creds[I(f[1])];
                Errno e1 = c.UseUID(new UID(U(f[2])), out KUID ku);
                Errno e2 = c.UseGID(new GID(U(f[3])), out KGID kg);
                return $"{ku} {Err(e1)} {kg} {Err(e2)}";
            }
            case "anc":
                return w.NsIndex(w.Ns[I(f[1])].AncestorPrivilegedWrtIDs(new KUID(U(f[2])), new KGID(U(f[3]))))
                    .ToString(CultureInfo.InvariantCulture);
            case "group":
                return T(w.Creds[I(f[1])].InGroup(new KGID(U(f[2]))));
            case "exec":
            {
                var fp = new FilePrivileges
                {
                    SetUserID = new KUID(U(f[2])), SetGroupID = new KGID(U(f[3])), HasCaps = B(f[4]),
                    CapRootID = new KUID(U(f[5])), PermittedCaps = new(X(f[6])), InheritableCaps = new(X(f[7])), Effective = B(f[8]),
                };
                Errno e = AuthPkg.ComputeCredsForExec(w.Creds[I(f[1])], fp, "file", B(f[9]), B(f[10]), B(f[11]), out Credentials? nc, out bool secure);
                if (e != Errno.NOERRNO)
                {
                    return Err(e);
                }
                return T(secure) + " " + Add(nc!);
            }
            case "vfs":
                return Vfs(w.Creds[I(f[1])], Convert.FromHexString(f.Length > 2 ? f[2] : ""));
            case "keyperm":
            {
                var perms = new KeyPermissions(ulong.Parse(f[3], CultureInfo.InvariantCulture));
                var ks = new KeySet();
                Assert.Equal(Errno.NOERRNO, ks.Add("k"u8, w.Creds[I(f[2])], perms, 10, out Key? k));
                Credentials c = w.Creds[I(f[1])];
                PossessedKeys pk = B(f[4]) ? c.PossessedKeys(k, null, null) : c.PossessedKeys(null, null, null);
                return $"{T(c.HasKeyPermission(k!, pk, (KeyPermission)I(f[5])))} {perms}";
            }
            default:
                throw new FormatException(f[0]);
        }
    }

    [Fact]
    public void ScriptsMatchGo()
    {
        World? w = null;
        int n = 0;
        foreach (string line in Golden.Lines("auth", "scripts.txt"))
        {
            if (line == "new")
            {
                w = new World();
                UserNamespace root = UserNamespace.NewRootUserNamespace();
                w.Ns.Add(root);
                w.Creds.Add(Credentials.NewRootCredentials(root));
                continue;
            }
            int sep = line.IndexOf(" => ", StringComparison.Ordinal);
            string want = line[(sep + 4)..];
            string got = Run(w!, line[..sep].Split(' '));
            if (got != want)
            {
                Assert.Fail($"line {n}: {line[..sep]}\n got: {got}\nwant: {want}");
            }
            n++;
        }
        Assert.True(n > 7000);
    }

    [Fact]
    public void KeyStrings()
    {
        Assert.Equal("3f030000[possessor=vrwsla,owner=vr----,group=------,other=------]", Key.DefaultUnnamedSessionKeyringPermissions.ToString());
        var ks = new KeySet();
        Assert.Equal(Errno.NOERRNO, ks.Add("_ses"u8, Credentials.NewRootCredentials(UserNamespace.NewRootUserNamespace()), Key.DefaultNamedSessionKeyringPermissions, 1, out Key? k));
        Assert.True(k!.ID.Value > 0);
        Assert.Equal(Errno.EDQUOT, ks.Add("x"u8, Credentials.NewAnonymousCredentials(), default, 1, out _));
        Assert.Equal(Errno.NOERRNO, ks.Lookup(k.ID, out Key? found));
        Assert.Same(k, found);
        Assert.StartsWith($"id={k.ID.Value},perms=0x3366313330303030", k.ToString(), StringComparison.Ordinal);
        Assert.EndsWith(",desc=\"_ses\"", k.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public void MapAndCapabilityChecksDoNotAllocate()
    {
        UserNamespace root = UserNamespace.NewRootUserNamespace();
        Credentials rc = Credentials.NewRootCredentials(root);
        IContext ctx = AuthPkg.ContextWithCredentials(Context.Background(), rc);
        Assert.Equal(Errno.NOERRNO, rc.NewChildUserNamespace(out UserNamespace? child));
        Assert.Equal(Errno.NOERRNO, child!.SetUIDMap(ctx, [new IDMapEntry(0, 1000, 10), new IDMapEntry(100, 5000, 100)]));
        Credentials cc = rc.ForkIntoUserNamespace(child);
        uint sum = 0;
        bool any = false;
        for (int i = 0; i < 100; i++)
        {
            sum += child.MapToKUID(new UID(150)).Value + child.MapFromKUID(new KUID(1005)).Value;
            any |= cc.HasCapabilityIn(Linux.CAP_SYS_ADMIN, root);
        }
        uint calls = 0;
        long allocated = Alloc.Min(() =>
        {
            calls++;
            for (int i = 0; i < 1000; i++)
            {
                sum += child.MapToKUID(new UID(150)).Value + child.MapFromKUID(new KUID(1005)).Value;
                any |= cc.HasCapabilityIn(Linux.CAP_SYS_ADMIN, root);
            }
        });
        Assert.Equal(0, allocated);
        Assert.Equal((100u + (1000u * calls)) * (5050 + 5), sum);
        Assert.False(any);
    }
}
