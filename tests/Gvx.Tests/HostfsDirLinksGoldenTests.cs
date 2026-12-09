// Replays tests/golden/hostfsdirlinks/dirlinks.txt, written by
// oracle/golden_hostfsdirlinks.go: the directory link counts that hostfs
// counts on NTFS (dirlinks.go), turned on here with
// WorkspaceOptions.CountDirLinks, through StatAt and a directory FD.

using System.Globalization;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Fsimpl.Hostfs;
using Gvx.Sentry.Vfs;
using FileMode = Gvx.Abi.FileMode;
using HostfsType = Gvx.Sentry.Fsimpl.Hostfs.FilesystemType;
using Workspace = Gvx.Sentry.Fsimpl.Hostfs.Workspace;

namespace Gvx.Tests;

public sealed class HostfsDirLinksGoldenTests
{
    [Fact]
    public void DirLinksMatchGo()
    {
        if (!OperatingSystem.IsLinux())
        {
            Assert.Skip("the golden tree uses Linux directory semantics");
        }
        string baseDir = Directory.CreateTempSubdirectory("hostfs-dirlinks-").FullName;
        var lines = new List<string>();
        var vt = new VtState();
        Workspace? ws = null;
        try
        {
            string dir = Path.Combine(baseDir, "ws");
            foreach (string d in new[] { "", "a", "a/b", "a/c", "d" })
            {
                Directory.CreateDirectory(Path.Combine(dir, d));
            }
            File.WriteAllBytes(Path.Combine(dir, "a", "f"), "x"u8.ToArray());
            Assert.Null(Workspace.OpenWorkspaceInternal(dir, false, new WorkspaceOptions { CountDirLinks = true, NoOrphanGC = true }, out ws));

            vt.Run("newvfs");
            vt.VfsObj.MustRegisterFilesystemType("hostfs", new HostfsType(), new RegisterFilesystemTypeOptions { AllowUserMount = true });
            Assert.Equal("ok", vt.Run("mkdir /h 0755"));
            var mopts = new MountOptions();
            mopts.GetFilesystemOptions.InternalData = new InternalFilesystemOptions { Workspace = ws };
            PathOperation mpop = vt.Pop(VtState.Bytes("/h"), true, []);
            Assert.Equal(Errno.NOERRNO, vt.VfsObj.MountAt(vt.Ctx, vt.Creds, "none", ref mpop, "hostfs", mopts, out _));

            PathOperation Pop(string p) => vt.Pop(VtState.Bytes(p == "." ? "/h" : "/h/" + p), false, []);
            const uint full = Linux.STATX_BASIC_STATS;
            const uint noNlink = Linux.STATX_BASIC_STATS & ~(uint)Linux.STATX_NLINK;
            static string Show(Errno err, in Statx st) => err != Errno.NOERRNO
                ? $"err {err}"
                : $"nlink={st.Nlink.ToString(CultureInfo.InvariantCulture)} hasnlink={((st.Mask & Linux.STATX_NLINK) != 0 ? "true" : "false")}";
            void Stat(string p, uint mask)
            {
                PathOperation pop = Pop(p);
                Errno err = vt.VfsObj.StatAt(vt.Ctx, vt.Creds, ref pop, new StatOptions { Mask = mask }, out Statx st);
                lines.Add($"stat {p} 0x{mask & Linux.STATX_NLINK:x} {Show(err, st)}");
            }
            static string ErrText(Errno e) => e == Errno.NOERRNO ? "ok" : e.ToString();
            Errno Mkdir(string p)
            {
                PathOperation pop = Pop(p);
                var o = new MkdirOptions { Mode = new FileMode(0x1ED /* 0755 */) };
                return vt.VfsObj.MkdirAt(vt.Ctx, vt.Creds, ref pop, ref o);
            }
            Errno Rmdir(string p)
            {
                PathOperation pop = Pop(p);
                return vt.VfsObj.RmdirAt(vt.Ctx, vt.Creds, ref pop);
            }
            FileDescription OpenDir(string p)
            {
                PathOperation pop = Pop(p);
                var oo = new OpenOptions { Flags = (uint)(Linux.O_RDONLY | Linux.O_DIRECTORY) };
                Assert.Equal(Errno.NOERRNO, vt.VfsObj.OpenAt(vt.Ctx, vt.Creds, ref pop, ref oo, out FileDescription? fd));
                return fd!;
            }

            foreach (string p in new[] { ".", "a", "a/b", "a/c", "a/f", "d" })
            {
                Stat(p, full);
            }
            Stat(".", noNlink);
            Stat("a", noNlink);

            lines.Add($"mkdir a/e {ErrText(Mkdir("a/e"))}");
            Stat("a", full);
            Stat("a/e", full);
            lines.Add($"mkdir a/e/g {ErrText(Mkdir("a/e/g"))}");
            Stat("a/e", full);
            Stat("a", full);

            Directory.CreateDirectory(Path.Combine(dir, "d", "h"));
            Stat("d", full);
            Stat("d/h", full);

            lines.Add($"rmdir a/b {ErrText(Rmdir("a/b"))}");
            Stat("a", full);

            FileDescription fd = OpenDir("a");
            Errno serr = fd.Stat(vt.Ctx, new StatOptions { Mask = full }, out Statx st);
            lines.Add($"fdstat a full {Show(serr, st)}");
            serr = fd.Stat(vt.Ctx, new StatOptions { Mask = noNlink }, out st);
            lines.Add($"fdstat a nonlink {Show(serr, st)}");
            fd.DecRef(vt.Ctx);

            FileDescription gone = OpenDir("a/c");
            lines.Add($"rmdir a/c {ErrText(Rmdir("a/c"))}");
            serr = gone.Stat(vt.Ctx, new StatOptions { Mask = full }, out st);
            lines.Add($"fdstat removed {Show(serr, st)}");
            gone.DecRef(vt.Ctx);
            Stat("a", full);
            Stat(".", full);
        }
        finally
        {
            vt.Run("newvfs");
            ws?.Close();
            Directory.Delete(baseDir, recursive: true);
        }
        Assert.Equal(Golden.Lines("hostfsdirlinks", "dirlinks.txt"), lines);
    }
}
