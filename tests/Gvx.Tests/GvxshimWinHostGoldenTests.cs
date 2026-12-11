// Compares the Windows platform layer of internal/gvxshim with Go on the same
// host. The data comes from the gvxshimwin step of oracle/hostgolden, which
// runs oracle/gvxshimwinhostshadow/emit.go next to platform_windows.go,
// lifecycle_io_windows.go, and go-winio. This test builds the same lines
// through WinShimPlatform, WinPipeListener, and WinBoundedStream.

using System.Runtime.Versioning;
using System.Text;
using Gvx.Internal.Gvxshim;
using Gvx.Interop;
using Gvx.Runsc;

namespace Gvx.Tests;

[Trait("Category", HostGolden.Category)]
public sealed partial class GvxshimWinHostGoldenTests
{
    [Fact]
    public void GvxshimWindowsMatchesHostGo()
    {
        string[] golden = HostGolden.Lines("gvxshimwin");
        if (!OperatingSystem.IsWindows())
        {
            Assert.Empty(golden);
            Assert.Skip("the shim's Windows platform layer exists only on Windows");
        }
        List<string> got = OperatingSystem.IsWindows() ? Emit() : [];
        for (int i = 0; i < Math.Min(golden.Length, got.Count); i++)
        {
            Assert.Equal(golden[i], got[i]);
        }
        Assert.Equal(golden.Length, got.Count);
    }

    private static IEnumerable<Exception> Flatten(Exception? e)
    {
        for (; e is not null; e = e.InnerException)
        {
            yield return e;
            if (e is JoinError j)
            {
                foreach (Exception x in j.Errors.SelectMany(Flatten))
                {
                    yield return x;
                }
                yield break;
            }
        }
    }

    // Go: winClass, in the same order of errors.Is checks.
    private static string Class(Exception? e)
    {
        if (e is null)
        {
            return "ok";
        }
        Exception[] all = [.. Flatten(e)];
        if (all.Any(x => ReferenceEquals(x, ShimErrors.UnsafeEntry)))
        {
            return "unsafe";
        }
        if (all.Any(x => ReferenceEquals(x, ShimErrors.PathChanged)))
        {
            return "changed";
        }
        if (all.Any(x => ReferenceEquals(x, ShimErrors.LockBusy)))
        {
            return "busy";
        }
        if (all.Any(x => ReferenceEquals(x, ShimContext.Canceled) || x is OperationCanceledException))
        {
            return "canceled";
        }
        if (all.Any(x => x is WinPathError { IsNotExist: true }))
        {
            return "notexist";
        }
        return all.Any(x => x is WinPathError { IsExist: true }) ? "exist" : "err";
    }

    private static Exception? Try(Action a)
    {
        try
        {
            a();
            return null;
        }
        catch (Exception e)
        {
            return e;
        }
    }

    private static string T(bool b) => b ? "true" : "false";

    private static readonly (string Name, string Dacl, bool Dir)[] SecurityCases =
    [
        ("protected", "D:P(A;;GA;;;<me>)(A;;GA;;;SY)", false),
        ("unprotected", "D:(A;;GA;;;<me>)(A;;GA;;;SY)", false),
        ("adminsread", "D:P(A;;GA;;;<me>)(A;;GA;;;SY)(A;;GR;;;BA)", false),
        ("everyonewrite", "D:P(A;;GA;;;<me>)(A;;GA;;;SY)(A;;GW;;;WD)", false),
        ("everyoneread", "D:P(A;;GA;;;<me>)(A;;GA;;;SY)(A;;GR;;;WD)", false),
        ("denied", "D:P(D;;GW;;;WD)(A;;GA;;;<me>)(A;;GA;;;SY)", false),
        ("fileall", "D:P(A;;FA;;;<me>)(A;;FA;;;SY)", false),
        ("nosystem", "D:P(A;;GA;;;<me>)", false),
        ("twice", "D:P(A;;GA;;;<me>)(A;;GA;;;<me>)", false),
        ("readonly", "D:P(A;;GR;;;<me>)(A;;GA;;;SY)", false),
        ("dirprotected", "D:P(A;OICI;GA;;;<me>)(A;OICI;GA;;;SY)", true),
        ("dirplain", "D:P(A;;GA;;;<me>)(A;;GA;;;SY)", true),
        ("dirinheritonly", "D:P(A;OICIIO;GA;;;<me>)(A;;GA;;;SY)", true),
    ];

    // Go: winCreateWithSDDL, through a handle-relative create with the same descriptor.
    [SupportedOSPlatform("windows")]
    private static Exception? Create(nint parent, string name, string sddl, bool dir)
    {
        uint st = Win32Shim.NtCreateFile(parent, name, 0x40, sddl, dir ? 0x120089u : 0x40000000u | 0x100000, 0x80, 7, 2 /* FILE_CREATE */,
            dir ? 0x1u : 0x40u | 0x20, out nint h, out int sddlErr);
        if (sddlErr != 0)
        {
            return new RunscException(Win32.ErrorText((uint)sddlErr));
        }
        if (st != 0)
        {
            return new WinPathError("create", name, (uint)Win32Lockdown.NtStatusToDosError(st));
        }
        Win32.Close(h);
        return null;
    }

    [SupportedOSPlatform("windows")]
    private static List<string> Emit()
    {
        var got = new List<string>();
        string me = WinShimPlatform.CurrentOwner();
        string dacl = WinShimPlatform.ProtectedDACL(me);
        got.Add($"dacl {dacl.Replace(me, "<me>", StringComparison.Ordinal)}");
        string root = Path.Combine(Path.GetTempPath(), "gvxshimwin" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        nint rootHandle = WinShimPlatform.OpenInitial(root);
        try
        {
            Security(got, me, root, rootHandle);
            Relative(got, me, dacl, root, rootHandle);
            Locks(got, root);
            Pipes(got);
            Bounded(got, root);
            got.Add($"child flags 0x{WinShimPlatform.ChildCreationFlags:x}");
            Proc(got);
        }
        finally
        {
            Win32.Close(rootHandle);
            Directory.Delete(root, recursive: true);
        }
        return got;
    }

    [SupportedOSPlatform("windows")]
    private static void Security(List<string> got, string me, string root, nint rootHandle)
    {
        foreach ((string name, string d, bool dir) in SecurityCases)
        {
            Exception? err = Create(rootHandle, name, "O:" + me + d.Replace("<me>", me, StringComparison.Ordinal), dir);
            if (err is not null)
            {
                got.Add($"security {name} create {Class(err)}");
                continue;
            }
            nint h = 0;
            err = Try(() => h = WinShimPlatform.OpenInitial(Path.Combine(root, name)));
            if (err is not null)
            {
                got.Add($"security {name} open {Class(err)}");
                continue;
            }
            byte kind = dir ? EntryKind.Directory : EntryKind.Regular;
            Exception? priv = Try(() => WinShimPlatform.ValidateFile(h, kind, true));
            Exception? plain = Try(() => WinShimPlatform.ValidateFile(h, kind, false));
            Exception? wrong = Try(() => WinShimPlatform.ValidateFile(h, (byte)(kind ^ 3), false));
            Exception? bundle = Try(() => WinShimPlatform.ValidateBundle(h));
            got.Add($"security {name} private={Class(priv)} shared={Class(plain)} bundle={Class(bundle)} wrongkind={Class(wrong)}");
            Win32.Close(h);
        }
        string linked = Path.Combine(root, "protected-link");
        int linkErr = Win32Shim.CreateHardLink(linked, Path.Combine(root, "protected"));
        if (linkErr == 0)
        {
            nint h = 0;
            Exception? err = Try(() => h = WinShimPlatform.OpenInitial(linked));
            if (err is null)
            {
                err = Try(() => WinShimPlatform.ValidateFile(h, EntryKind.Regular, false));
                Win32.Close(h);
            }
            got.Add($"hardlink {Class(err)}");
        }
        else
        {
            got.Add($"hardlink link {Class(new WinPathError("link", linked, (uint)linkErr))}");
        }
    }

    [SupportedOSPlatform("windows")]
    private static void Relative(List<string> got, string me, string dacl, string root, nint rootHandle)
    {
        string pinned = Path.Combine(root, "pinned");
        Exception? cerr = Create(rootHandle, "pinned", "O:" + me + dacl, true);
        Assert.Null(cerr);
        nint dir = WinShimPlatform.OpenInitial(pinned);
        try
        {
            int rdwr = Platform.ORdwr | Platform.OCreate | Platform.OExcl;
            nint created = 0;
            Exception? err = Try(() => created = WinShimPlatform.OpenRelative(dir, "file", rdwr, false));
            got.Add($"relative create {Class(err)}");
            FileIdentity createdID = new();
            if (err is null)
            {
                err = Try(() => createdID = WinShimPlatform.Identity(created));
                got.Add($"relative identity {Class(err)} nonzero={T(!createdID.IsZero)}");
                int werr = Win32.Write(created, "data"u8, out _);
                got.Add($"relative write {Class(werr == 0 ? null : new WinPathError("write", "file", (uint)werr))}");
                Win32.Close(created);
            }
            got.Add($"relative again {Class(Try(() => WinShimPlatform.OpenRelative(dir, "file", rdwr, false)))}");
            got.Add($"relative missing {Class(Try(() => WinShimPlatform.OpenRelative(dir, "missing", Platform.ORdonly, false)))}");
            got.Add($"relative dotdot {Class(Try(() => WinShimPlatform.OpenRelative(dir, "..", Platform.ORdonly, true)))}");
            got.Add($"relative filedir {Class(Try(() => WinShimPlatform.OpenRelative(dir, "file", Platform.ORdonly, true)))}");
            nint opened = 0;
            err = Try(() => opened = WinShimPlatform.OpenRelative(dir, "file", Platform.ORdonly, false));
            if (err is null)
            {
                FileIdentity id = new();
                Exception? idErr = Try(() => id = WinShimPlatform.Identity(opened));
                got.Add($"relative reopen {Class(idErr)} same={T(Platform.Same(id, createdID))}");
                Win32.Close(opened);
            }
            else
            {
                got.Add($"relative reopen {Class(err)}");
            }
            nint app = 0;
            err = Try(() => app = WinShimPlatform.OpenRelative(dir, "file", Platform.OWronly | Platform.OAppend, false));
            if (err is null)
            {
                int werr = Win32.Write(app, "more"u8, out _);
                err = werr == 0 ? null : new WinPathError("write", "file", (uint)werr);
                Win32.Close(app);
            }
            got.Add($"relative append {Class(err)}");
            byte[] content = [];
            err = Try(() => content = File.ReadAllBytes(Path.Combine(pinned, "file")));
            got.Add($"relative content {Class(err)} {GoText.Quote(Encoding.Latin1.GetString(content))}");
            got.Add($"mkdir {Class(Try(() => WinShimPlatform.Mkdir(dir, "sub")))}");
            got.Add($"mkdir again {Class(Try(() => WinShimPlatform.Mkdir(dir, "sub")))}");
            FileIdentity subID = new(), fileID = new();
            got.Add($"entry sub {Class(Try(() => subID = WinShimPlatform.EntryIdentity(dir, "sub", EntryKind.Directory)))}");
            err = Try(() => fileID = WinShimPlatform.EntryIdentity(dir, "file", EntryKind.Regular));
            got.Add($"entry file {Class(err)} same={T(Platform.Same(fileID, createdID))}");
            got.Add($"entry wrongkind {Class(Try(() => WinShimPlatform.EntryIdentity(dir, "sub", EntryKind.Regular)))}");
            got.Add($"remove changed {Class(Try(() => WinShimPlatform.Remove(dir, new OwnedEntry { Name = "file", Kind = EntryKind.Regular, Identity = subID })))}");
            got.Add($"remove file {Class(Try(() => WinShimPlatform.Remove(dir, new OwnedEntry { Name = "file", Kind = EntryKind.Regular, Identity = fileID })))}");
            got.Add($"remove gone {(File.Exists(Path.Combine(pinned, "file")) ? "ok" : "notexist")}");
            got.Add($"remove missing {Class(Try(() => WinShimPlatform.Remove(dir, new OwnedEntry { Name = "file", Kind = EntryKind.Regular, Identity = fileID })))}");
            got.Add($"remove dir {Class(Try(() => WinShimPlatform.Remove(dir, new OwnedEntry { Name = "sub", Kind = EntryKind.Directory, Identity = subID })))}");
        }
        finally
        {
            Win32.Close(dir);
        }
    }

    [SupportedOSPlatform("windows")]
    private static void Locks(List<string> got, string root)
    {
        string path = Path.Combine(root, "lock");
        File.WriteAllBytes(path, []);
        Assert.Equal(0, Win32.CreateFile(path, 0xC0000000, 3, 3, 0x80, out nint a));
        Assert.Equal(0, Win32.CreateFile(path, 0xC0000000, 3, 3, 0x80, out nint b));
        try
        {
            got.Add($"lock a {Class(Try(() => WinShimPlatform.TryLock(a)))}");
            got.Add($"lock b {Class(Try(() => WinShimPlatform.TryLock(b)))}");
            got.Add($"lock a again {Class(Try(() => WinShimPlatform.TryLock(a)))}");
            got.Add($"unlock a {Class(WinShimPlatform.Unlock(a))}");
            got.Add($"lock b after {Class(Try(() => WinShimPlatform.TryLock(b)))}");
            got.Add($"unlock b {Class(WinShimPlatform.Unlock(b))}");
            got.Add($"unlock b again {Class(WinShimPlatform.Unlock(b))}");
        }
        finally
        {
            Win32.Close(a);
            Win32.Close(b);
        }
    }

    [SupportedOSPlatform("windows")]
    private static void Pipes(List<string> got)
    {
        string key = $"gvxhostgolden-{Environment.ProcessId}";
        string task = @"\\.\pipe\" + key + "-task", stop = @"\\.\pipe\" + key + "-stop";
        got.Add($"absent before {Class(Try(() => WinShimPlatform.AbsentEndpoints(task, stop)))}");
        got.Add($"listen unnormalized {Class(Try(() => WinShimPlatform.ListenProtectedPipe("npipe://" + task.Replace('\\', '/'))))}");
        got.Add($"listen nested {Class(Try(() => WinShimPlatform.ListenProtectedPipe(@"\\.\pipe\a\b")))}");
        WinPipeListener? ln = null;
        Exception? err = Try(() => ln = WinShimPlatform.ListenProtectedPipe(task));
        got.Add($"listen {Class(err)}");
        if (err is not null)
        {
            return;
        }
        WinPipeListener? second = null;
        got.Add($"listen twice {Class(Try(() => second = WinShimPlatform.ListenProtectedPipe(task)))}");
        second?.Close();
        got.Add($"absent listening {Class(Try(() => WinShimPlatform.AbsentEndpoints(task, stop)))}");
        Exception? served = null;
        var server = new Thread(() => served = Try(() =>
        {
            using ShimConn conn = ln!.AcceptConn();
            byte[] buf = new byte[4];
            int n = 0;
            while (n < buf.Length)
            {
                int r = conn.Receive(buf.AsSpan(n));
                if (r == 0)
                {
                    throw new RunscException("unexpected EOF");
                }
                n += r;
            }
            conn.Send([.. "echo:"u8, .. buf]);
        }));
        server.Start();
        using ShimContext ctx = ShimContext.WithTimeout(ShimContext.Background, TimeSpan.FromSeconds(10));
        got.Add($"dial unnormalized {Class(Try(() => WinShimPlatform.DialLocal(ctx, "npipe://" + task)))}");
        ShimConn? client = null;
        err = Try(() => client = WinShimPlatform.DialLocal(ctx, task));
        got.Add($"dial {Class(err)}");
        if (err is null)
        {
            byte[] reply = new byte[9];
            err = Try(() =>
            {
                client!.Send("ping"u8);
                int n = 0;
                while (n < reply.Length)
                {
                    int r = client.Receive(reply.AsSpan(n));
                    if (r == 0)
                    {
                        throw new RunscException("unexpected EOF");
                    }
                    n += r;
                }
            });
            got.Add($"echo {Class(err)} {GoText.Quote(Encoding.Latin1.GetString(reply))}");
            server.Join();
            got.Add($"served {Class(served)}");
            byte[] one = new byte[1];
            int eof = -1;
            Try(() => eof = client!.Receive(one));
            got.Add($"eof {T(eof == 0)}");
            client!.Close();
        }
        got.Add($"close {Class(Try(ln!.Close))}");
        got.Add($"accept closed {T(Try(() => ln!.AcceptConn()) is not null)}");
        got.Add($"absent after {Class(Try(() => WinShimPlatform.AbsentEndpoints(task, stop)))}");
        using ShimContext shortCtx = ShimContext.WithTimeout(ShimContext.Background, TimeSpan.FromMilliseconds(50));
        got.Add($"dial closed {Class(Try(() => WinShimPlatform.DialLocal(shortCtx, task)))}");
    }

    [SupportedOSPlatform("windows")]
    private static void Bounded(List<string> got, string root)
    {
        Assert.Equal(0, Win32Shim.CreatePipe(out nint reader, out nint writer));
        Win32.Write(writer, "pipe-complete"u8, out _);
        byte[] buf13 = new byte[13];
        Exception? err = Try(() => WinBoundedStream.Run(ShimContext.Background, reader, s => s.ReadExactly(buf13)));
        got.Add($"bounded pipe {Class(err)} {GoText.Quote(Encoding.Latin1.GetString(buf13))}");
        Win32.Close(writer);
        err = Try(() => WinBoundedStream.Run(ShimContext.Background, reader, s =>
        {
            byte[] one = new byte[1];
            int n = s.Read(one);
            got.Add($"bounded pipeeof {n} {T(n == 0)}");
        }));
        got.Add($"bounded pipeeofresult {Class(err)}");
        Win32.Close(reader);
        string path = Path.Combine(root, "disk");
        Assert.Equal(0, Win32.CreateFile(path, 0xC0000000, 3, 2 /* CREATE_ALWAYS */, 0x80, out nint disk));
        try
        {
            err = Try(() => WinBoundedStream.Run(ShimContext.Background, disk, s => s.Write("disk-payload"u8)));
            got.Add($"bounded disk {Class(err)}");
            Win32Shim.Seek(disk, 0, 1, out long pos);
            got.Add($"bounded offset {pos}");
            Win32Shim.Seek(disk, 4, 0, out _);
            err = Try(() => WinBoundedStream.Run(ShimContext.Background, disk, s =>
            {
                byte[] buf = new byte[32];
                int n = s.Read(buf);
                got.Add($"bounded diskread {n} {GoText.Quote(Encoding.Latin1.GetString(buf, 0, n))}");
                n = s.Read(buf);
                got.Add($"bounded diskeof {n} {T(n == 0)}");
            }));
            got.Add($"bounded diskreadresult {Class(err)}");
            using ShimContext cancelled = ShimContext.WithCancel(ShimContext.Background);
            err = Try(() => WinBoundedStream.Run(cancelled, disk, s =>
            {
                cancelled.Cancel();
                s.ReadExactly(new byte[1]);
            }));
            got.Add($"bounded cancelled {Class(err)}");
            got.Add($"bounded done {Class(Try(() => WinBoundedStream.Run(cancelled, disk, _ => { })))}");
        }
        finally
        {
            Win32.Close(disk);
        }
    }
}
