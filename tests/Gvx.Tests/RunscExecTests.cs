using System.Text;
using Gvx.Interop;
using Gvx.Runsc;
using Gvx.Runsc.Donation;
using RunscConsole = Gvx.Runsc.Console.Console;

namespace Gvx.Tests;

/// <summary>
/// Tests of Gvx.Interop.ForkExec through ExecCmd (Go: os/exec and
/// syscall.ForkExec), and of runsc/console.
/// </summary>
public sealed class RunscExecTests
{
    private static (int Status, string Out) Run(ExecCmd cmd)
    {
        string outPath = Path.GetTempFileName();
        try
        {
            using (var stdout = new GoFile(GoOs.Open(outPath, Gvx.Abi.Linux.O_WRONLY | Gvx.Abi.Linux.O_TRUNC, 0), outPath, FileAccess.Write))
            {
                cmd.Stdout = stdout;
                cmd.Stderr = stdout;
                cmd.Start();
            }
            int status = cmd.Wait();
            return (status, File.ReadAllText(outPath));
        }
        finally
        {
            File.Delete(outPath);
        }
    }

    [Fact]
    public void StartPassesArgsEnvFilesAndSession()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux() && File.Exists("/bin/sh"), "Linux fork and exec");
        string data = Path.GetTempFileName();
        try
        {
            File.WriteAllText(data, "donated\n");
            using var f3 = new GoFile(GoOs.Open(data, Gvx.Abi.Linux.O_RDONLY, 0), data, FileAccess.Read);
            // The fourth field of /proc/self/stat is the parent pid, the
            // sixth the session id.
            var cmd = ExecCmd.Command("/bin/sh", "-c", "echo \"$0 $FOO\"; cat <&3; read -r _ _ _ ppid _ sid _ < /proc/self/stat; [ \"$sid\" = \"$$\" ] && echo setsid", "zero");
            cmd.Args[0] = "custom-argv0";
            cmd.Env = ["FOO=bar baz"];
            cmd.ExtraFiles.Add(f3);
            cmd.SysProcAttr = new SysProcAttr { Setsid = true };
            (int status, string output) = Run(cmd);
            Assert.Equal(0, status);
            Assert.Equal("zero bar baz\ndonated\nsetsid\n", output);
        }
        finally
        {
            File.Delete(data);
        }
    }

    [Fact]
    public void StartReportsExecErrorsAndExitStatus()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux() && File.Exists("/bin/sh"), "Linux fork and exec");
        var missing = ExecCmd.Command("/nonexistent/binary");
        ExecException e = Assert.Throws<ExecException>(missing.Start);
        Assert.Equal("fork/exec /nonexistent/binary: no such file or directory", e.Message);
        Assert.Equal(0, missing.Pid);

        (int status, _) = Run(ExecCmd.Command("/bin/sh", "-c", "exit 7"));
        Assert.Equal(7 << 8, status);
    }

    [Fact]
    public void StartMapsIdsInANewUserNamespace()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux() && File.Exists("/bin/sh"), "Linux fork and exec");
        var cmd = ExecCmd.Command("/bin/sh", "-c", "cat /proc/self/uid_map /proc/self/setgroups; id -u");
        cmd.Env = ["PATH=/usr/bin:/bin"];
        uint uid = (uint)Gvx.Interop.Posix.RawSyscall6(System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture == System.Runtime.InteropServices.Architecture.X64 ? 107 : 175, 0, 0, 0, 0, 0, 0);
        uint gid = (uint)Gvx.Interop.Posix.RawSyscall6(System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture == System.Runtime.InteropServices.Architecture.X64 ? 108 : 177, 0, 0, 0, 0, 0, 0);
        cmd.SysProcAttr = new SysProcAttr
        {
            Cloneflags = 0x10000000, // CLONE_NEWUSER
            UidMappings = [new IdMap(0, uid, 1)],
            GidMappings = [new IdMap(0, gid, 1)],
        };
        int status;
        string output;
        try
        {
            (status, output) = Run(cmd);
        }
        catch (ExecException e) when (e.Errno is Gvx.Errors.Errno.EPERM or Gvx.Errors.Errno.ENOSPC or Gvx.Errors.Errno.EINVAL)
        {
            Assert.Skip("user namespaces unavailable: " + e.Message);
            return;
        }
        Assert.Equal(0, status);
        string[] lines = output.Split('\n', StringSplitOptions.RemoveEmptyEntries);
        Assert.Equal(["0", uid.ToString(System.Globalization.CultureInfo.InvariantCulture), "1"], lines[0].Split(' ', StringSplitOptions.RemoveEmptyEntries));
        Assert.Equal("deny", lines[1]);
        Assert.Equal("0", lines[2]);
    }

    [Fact]
    public void ConsoleSendsPtyMaster()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux() && File.Exists("/dev/ptmx"), "Linux pty");
        string dir = Path.Combine(Path.GetTempPath(), "gvx-console-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(dir);
        string sockPath = Path.Combine(dir, "s");
        Assert.Equal(0, UnixSocket.Socket(packet: false, out int lfd));
        try
        {
            Assert.Equal(0, UnixSocket.Bind(lfd, sockPath));
            Assert.Equal(0, UnixSocket.Listen(lfd, 1));
            using FileStream replica = RunscConsole.NewWithSocket(sockPath);
            Assert.Equal(0, UnixSocket.Accept(lfd, out int cfd));
            try
            {
                byte[] buf = new byte[64];
                byte[] control = new byte[64];
                Assert.Equal(0, UnixSocket.RecvMsg(cfd, buf, control, out long n, out int controlLen));
                Assert.Equal("pty-master", Encoding.ASCII.GetString(buf, 0, (int)n));
                var fds = new List<int>();
                Assert.Equal(0, UnixSocket.ParseUnixRights(control.AsSpan(0, controlLen), fds));
                int master = Assert.Single(fds);
                try
                {
                    // Data written to the master reaches the replica.
                    Assert.Equal(3, Posix.Write(master, "hi\n"u8));
                    byte[] got = new byte[3];
                    Assert.Equal(3, replica.Read(got));
                    Assert.Equal("hi\n", Encoding.ASCII.GetString(got));
                }
                finally
                {
                    Posix.Close(master);
                }
            }
            finally
            {
                UnixSocket.Close(cfd);
            }
        }
        finally
        {
            UnixSocket.Close(lfd);
            Directory.Delete(dir, recursive: true);
        }
        Assert.Throws<RunscException>(() => RunscConsole.NewWithSocket(Path.Combine(dir, "missing")));
    }

    // Linux sends the parent death signal when the forking thread exits.
    // Before the fix, StartInNS's thread exited right after Start, and the
    // kernel killed the gofer and the sandbox.
    [Fact]
    public void PdeathsigChildOutlivesTheStartingThread()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux() && File.Exists("/bin/sleep"), "Linux fork and exec");
        ExecCmd viaNS = ExecCmd.Command("/bin/sleep", "30");
        viaNS.SysProcAttr = new SysProcAttr { Pdeathsig = 9 };
        Gvx.Runsc.Specutils.Specutils.StartInNS(viaNS, []);

        ExecCmd viaThread = ExecCmd.Command("/bin/sleep", "30");
        viaThread.SysProcAttr = new SysProcAttr { Pdeathsig = 9 };
        var t = new Thread(viaThread.Start);
        t.Start();
        t.Join();

        Thread.Sleep(300);
        foreach (ExecCmd cmd in new[] { viaNS, viaThread })
        {
            Assert.Equal(0L, Posix.Wait4(cmd.Pid, out int _, 1 /* WNOHANG */));
            Assert.Equal(0, Posix.Kill(cmd.Pid, 9));
            int status = cmd.Wait();
            Assert.Equal(9, status & 0x7f);
        }
    }
}
