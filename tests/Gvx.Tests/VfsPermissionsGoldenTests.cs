using System.Globalization;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using FileMode = Gvx.Abi.FileMode;

namespace Gvx.Tests;

/// <summary>
/// Differential tests for pkg/sentry/vfs permissions.go and posix_acl.go
/// (oracle/golden_vfsperm.go). The tables mirror the oracle's.
/// </summary>
public class VfsPermissionsGoldenTests
{
    internal static Credentials[] CredsTable()
    {
        UserNamespace ns = UserNamespace.NewRootUserNamespace();
        static TaskCapabilities Caps(params long[] cs)
        {
            CapabilitySet set = CapabilitySet.OfMany([.. cs.Select(c => new Capability(c))]);
            return new TaskCapabilities { PermittedCaps = set, EffectiveCaps = set, BoundingCaps = set };
        }
        return
        [
            Credentials.NewRootCredentials(ns),
            Credentials.NewUserCredentials(new KUID(1000), new KGID(1000), [], null, ns),
            Credentials.NewUserCredentials(new KUID(1000), new KGID(1000), [new KGID(2000), new KGID(3000)], null, ns),
            Credentials.NewUserCredentials(new KUID(1001), new KGID(1001), [], Caps(Linux.CAP_DAC_READ_SEARCH), ns),
            Credentials.NewUserCredentials(new KUID(1001), new KGID(1001), [], Caps(Linux.CAP_DAC_OVERRIDE), ns),
            Credentials.NewUserCredentials(new KUID(1001), new KGID(2000), [], Caps(Linux.CAP_FOWNER, Linux.CAP_CHOWN, Linux.CAP_FSETID), ns),
            Credentials.NewUserCredentials(new KUID(1001), new KGID(1001), [], Caps(Linux.CAP_SYS_ADMIN), ns),
        ];
    }

    internal static readonly FileMode[] s_modes =
    [
        M(Linux.ModeRegular | 0x1a4), M(Linux.ModeRegular | 0x1ed), M(Linux.ModeRegular | 0x180), M(Linux.ModeRegular | 0x38),
        M(Linux.ModeRegular | 0x7), M(Linux.ModeRegular), M(Linux.ModeRegular | 0x9ed | Linux.S_ISGID), M(Linux.ModeRegular | 0x5c8),
        M(Linux.ModeDirectory | 0x1ed), M(Linux.ModeDirectory | 0x3ff), M(Linux.ModeDirectory | 0x1c0), M(Linux.ModeDirectory),
        M(Linux.ModeSymlink | 0x1ff), M(Linux.ModeCharacterDevice | 0x1b6), M(Linux.ModeNamedPipe | 0x190),
    ];

    private static FileMode M(int v) => new((ushort)v);

    internal static readonly (uint Uid, uint Gid)[] s_owners = [(0, 0), (1000, 1000), (1001, 2000), (4000, 3000)];

    private static PosixACL?[] Acls() =>
    [
        null,
        new PosixACL { UGOPerms = 0x1a0 },
        new PosixACL { UGOPerms = 0x1e8, Mask = (AccessTypes)5, Users = [new ACLUser(new KUID(1000), (AccessTypes)7)], Groups = [new ACLGroup(new KGID(3000), (AccessTypes)6)] },
        new PosixACL { UGOPerms = 0x1c5, Mask = (AccessTypes)2, Users = [new ACLUser(new KUID(1001), (AccessTypes)6)], Groups = [new ACLGroup(new KGID(2000), (AccessTypes)4), new ACLGroup(new KGID(1001), (AccessTypes)1)] },
        new PosixACL { UGOPerms = 0x7, Mask = (AccessTypes)7, Groups = [new ACLGroup(new KGID(1000), (AccessTypes)2)] },
    ];

    private static string E(Errno e) => e == Errno.NOERRNO ? "ok" : e.Message();

    private static string B(bool b) => b ? "true" : "false";

    private static string O(long v) => Convert.ToString(v, 8);

    private static string AclString(PosixACL? a)
    {
        if (a is null)
        {
            return "nil";
        }
        ushort mode = a.Mode(out bool equiv);
        return $"{a} mode={O(mode)} equiv={B(equiv)}";
    }

    private static string Hex(ReadOnlySpan<byte> b) => Convert.ToHexStringLower(b);

    private static IEnumerable<string> Generate()
    {
        Credentials[] creds = CredsTable();
        PosixACL?[] acls = Acls();
        IContext ctx = Context.Background();
        string[] xattrNames = ["trusted.x", "user.x", "security.selinux", "security.capability", "system.posix_acl_access", "other"];
        uint[] masks = [Linux.STATX_MODE, Linux.STATX_UID, Linux.STATX_GID, Linux.STATX_ATIME, Linux.STATX_MTIME | Linux.STATX_CTIME];
        for (int ci = 0; ci < creds.Length; ci++)
        {
            Credentials c = creds[ci];
            for (int mi = 0; mi < s_modes.Length; mi++)
            {
                FileMode m = s_modes[mi];
                for (int oi = 0; oi < s_owners.Length; oi++)
                {
                    var kuid = new KUID(s_owners[oi].Uid);
                    var kgid = new KGID(s_owners[oi].Gid);
                    for (int ai = 0; ai < acls.Length; ai++)
                    {
                        PosixACL? a = acls[ai];
                        var res = new char[8];
                        for (int ats = 0; ats <= 7; ats++)
                        {
                            res[ats] = Vfs.GenericCheckPermissions(c, (AccessTypes)ats, m, a, kuid, kgid) == Errno.NOERRNO ? '1' : '0';
                        }
                        yield return $"check {ci} {mi} {oi} {ai} => {new string(res)} link={E(Vfs.MayLink(c, m, a, kuid, kgid))}";
                    }
                    yield return $"owner {ci} {mi} {oi} => act={B(Vfs.CanActAsOwner(c, kuid))} sgid={B(Vfs.ShouldClearSGID(c, m, kuid, kgid))} sticky={E(Vfs.CheckDeleteSticky(c, m, kuid, new KUID(1000), new KGID(1000)))}";
                    foreach (string name in xattrNames)
                    {
                        yield return $"xattr {ci} {mi} {oi} {name} => r={E(Vfs.CheckXattrPermissions(c, AccessTypes.MayRead, m, kuid, name))} w={E(Vfs.CheckXattrPermissions(c, AccessTypes.MayWrite, m, kuid, name))}";
                    }
                    foreach (uint mask in masks)
                    {
                        foreach (uint nsec in new uint[] { 0, Linux.UTIME_NOW })
                        {
                            var opts = new SetStatOptions();
                            opts.Stat.Mask = mask;
                            opts.Stat.Mode = (ushort)(m.Value | Linux.S_ISGID);
                            opts.Stat.UID = 1000;
                            opts.Stat.GID = 2000;
                            opts.Stat.Atime.Nsec = nsec;
                            opts.Stat.Mtime.Nsec = nsec;
                            opts.Stat.Ctime.Nsec = nsec;
                            opts.NeedWritePerm = nsec == 0 && mask == Linux.STATX_UID;
                            Errno err = Vfs.CheckSetStat(ctx, c, ref opts, m, null, kuid, kgid);
                            yield return string.Create(CultureInfo.InvariantCulture, $"setstat {ci} {mi} {oi} {mask} {nsec} => {E(err)} mode={O(opts.Stat.Mode)}");
                        }
                    }
                }
            }
        }
        for (uint flags = 0; flags < 4; flags++)
        {
            foreach (uint extra in new uint[] { 0, Linux.O_TRUNC })
            {
                foreach (bool exec in new[] { false, true })
                {
                    var opts = new OpenOptions { Flags = flags | extra, FileExec = exec };
                    yield return string.Create(CultureInfo.InvariantCulture,
                        $"open {flags | extra} {B(exec)} => {(ushort)Vfs.AccessTypesForOpenFlags(opts)} r={B(Vfs.MayReadFileWithOpenFlags(flags | extra))} w={B(Vfs.MayWriteFileWithOpenFlags(flags | extra))}");
                }
            }
        }
        foreach (uint mode in new uint[] { 0, 0x9ed, 0x5ed, 0x5e5, 0xdff, Linux.ModeDirectory | 0xdff, 0x81a4 })
        {
            yield return $"clear {O(mode)} => {O(Vfs.ClearSUIDAndSGID(mode))}";
        }
        foreach (string name in new[] { "user.a", "security.a", "system.a", "trusted.a", "x" })
        {
            yield return $"needsperm {name} => {B(Vfs.XattrReadNeedsFilePermission(name))}";
        }
        UserNamespace ns = creds[0].UserNamespace;
        for (int ai = 0; ai < acls.Length; ai++)
        {
            PosixACL? a = acls[ai];
            if (a is null)
            {
                continue;
            }
            byte[] ser = a.Serialize(ns);
            Errno err = PosixACL.Parse(ser, ns, out PosixACL? p);
            yield return $"acl {ai} => {AclString(a)} ser={Hex(ser)} parsed={AclString(p)} {E(err)}";
            foreach (ushort mode in new ushort[] { 0x1ff, 0x1a0, 0, 0x1e9 })
            {
                yield return string.Create(CultureInfo.InvariantCulture,
                    $"aclmode {ai} {O(mode)} => chmod={AclString(a.Chmod(mode))} mask={AclString(a.MaskNewFileMode(mode))} u={(ushort)a.UserPerms()} g={(ushort)a.GroupPerms()} o={(ushort)a.OtherPerms()}");
            }
        }
    }

    [Fact]
    public void PermissionsMatchGo()
    {
        string[] want = Golden.Lines("vfsperm", "perm.txt");
        int i = 0;
        foreach (string got in Generate())
        {
            Assert.True(want[i] == got, $"line {i + 1}\n want: {want[i]}\n  got: {got}");
            i++;
        }
        // The remaining lines are parse and xattr cases.
        Credentials[] creds = CredsTable();
        PosixACL?[] acls = Acls();
        UserNamespace ns = creds[0].UserNamespace;
        for (; i < want.Length; i++)
        {
            string line = want[i];
            int arrow = line.IndexOf(" => ", StringComparison.Ordinal);
            string[] f = line[..arrow].Split(' ');
            string got;
            switch (f[0])
            {
                case "parse":
                {
                    byte[] b = Convert.FromHexString(f.Length > 2 ? f[2] : "");
                    Errno err = PosixACL.Parse(b, ns, out PosixACL? p);
                    got = $"{AclString(p)} {E(err)}";
                    break;
                }
                case "aclget":
                {
                    Credentials c = creds[int.Parse(f[1], CultureInfo.InvariantCulture)];
                    FileMode m = s_modes[int.Parse(f[2], CultureInfo.InvariantCulture)];
                    Errno err = Vfs.ACLGetXattr(c, new GetXattrOptions { Name = f[3] }, m, acls[2], null, out byte[] v);
                    got = $"{Hex(v)} {E(err)}";
                    break;
                }
                case "aclset":
                {
                    Credentials c = creds[int.Parse(f[1], CultureInfo.InvariantCulture)];
                    FileMode m = s_modes[int.Parse(f[2], CultureInfo.InvariantCulture)];
                    byte[] value = f[4] == "0" ? [] : acls[3]!.Serialize(ns);
                    Errno err = Vfs.ACLSetXattr(c, new SetXattrOptions { Name = f[3], Value = value }, m, new KUID(1000), out PosixACL? a, out ACLType t);
                    got = $"{AclString(a)} type={(ulong)t} {E(err)}";
                    break;
                }
                case "aclrm":
                {
                    Credentials c = creds[int.Parse(f[1], CultureInfo.InvariantCulture)];
                    FileMode m = s_modes[int.Parse(f[2], CultureInfo.InvariantCulture)];
                    Errno err = Vfs.ACLRemoveXattr(c, f[3], m, new KUID(1000), out ACLType t);
                    got = $"type={(ulong)t} {E(err)}";
                    break;
                }
                default:
                    throw new InvalidOperationException(line);
            }
            Assert.True(line[(arrow + 4)..] == got, $"line {i + 1}\n want: {line}\n  got: {got}");
        }
    }
}
