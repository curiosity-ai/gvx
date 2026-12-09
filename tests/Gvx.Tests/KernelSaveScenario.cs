// The scenarios of oracle/kernelgolden/kernel_save_test.go: the kernel
// fixture of tasks.txt in a fake-clock bubble, with the fixed feature set of
// the procfs goldens and a random source of zeros.

namespace Gvx.Tests;

/// <summary>Builds and saves the kernels of the kernelsave goldens.</summary>
internal static class KernelSaveScenario
{
    public static bool Supported() =>
        OperatingSystem.IsLinux() && System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture ==
        System.Runtime.InteropServices.Architecture.X64 && Environment.SystemPageSize == 4096;

    /// <summary>The operations of each scenario (Go kernelSaveScenarios).</summary>
    public static string[] Script(string name) => name switch
    {
        "init" => [],
        "procs" => ["fork 1", "fork 2", "clone 1 0x50f00 1", "setsid 2", "setpgid 1 3 0", "sigaction 1 10 h 0x0 0x200", "sigmask 1 0x200"],
        "signals" =>
        [
            "sigaction 1 10 h 0x0 0x0", "sigaction 1 12 h 0x0 0x0", "sigaction 1 14 h 0x0 0x0", "sigaction 1 34 h 0x0 0x0",
            "sigmask 1 0x200000a00", "kill 1 1 10", "tkill 1 1 34", "tkill 1 1 34", "setitimer 1 0 50000 0",
            "tcreate 1 1 0 12 0 7", "tset 1 0 0 30000000 0", "fork 1", "kill 1 2 19",
        ],
        "seccomp" => ["sigaction 1 31 h 0x0 0x0", "fork 1", "seccomp 2 0 1", "seccomp 2 0 11", "clone 2 0x50f00 1"],
        "pipes" => ["pipe 1", "dup 1 1 10", "cloexec 1 10 1", "fork 1", "close 2 0", "pipe 2"],
        "sockets" =>
        [
            "sock pair 1 1 0", "sock send 0 0 616263", "sock send 0 0 646566", "sock recv 1 0 2", "sock send 1 0 7879",
            "sock pair 1 5 0", "sock send 2 0 01020304", "sock send 2 0 05", "sock setopt 3 1 16 01000000", "sock shutdown 2 1",
            "sock pair 1 2 0", "sock send 4 0 aabb", "sock setopt 5 1 7 00400000", "sock socket 1 2 0", "fork 1",
        ],
        "cputimers" =>
        [
            "setitimer 1 1 50000 0", "setitimer 1 2 70000 10000", "tcreate 1 2 0 12 0 7", "tset 1 0 0 30000000 0",
            "tcreate 1 3 0 14 0 8", "tset 1 1 0 20000000 5000000", "tcreate 1 3 0 14 0 9", "tset 1 2 0 20000000 0",
        ],
        "pidfd" => ["fork 1", "clone 2 0x50f00 1", "pidfd 1 2 0", "pidfd 1 2 0", "pidfd 1 3 0x80"],
        _ => throw new ArgumentException(name),
    };

    /// <summary>
    /// The restore script of a scenario whose output lines do not name
    /// their operation kind, or null to replay the golden lines.
    /// </summary>
    public static string[]? RestoreScript(string name) => name switch
    {
        "sockets" =>
        [
            "sock recv 1 0 16", "sock recv 1 0 16", "sock recv 0 0 16", "sock recv 3 0 16", "sock recv 3 0 16",
            "sock recv 3 0 16", "sock send 3 0 01", "sock recv 2 0 16", "sock send 2 0 99", "sock getopt 3 1 16 4",
            "sock recv 5 0 16", "sock getopt 5 1 7 4", "sock send 4 0 cc", "sock recv 5 0 16", "sock type 6",
            "sock name 6", "sock send 0 0 0102", "close 2 1", "sock recv 1 0 16", "sock close 1", "sock ready 0",
            "sock recv 0 0 16",
        ],
        _ => null,
    };

    /// <summary>
    /// Runs one script line (Go: kernelSaveOp). "sock op" lines run a socket
    /// operation on task 1; the first one maps the scratch buffer.
    /// </summary>
    public static void Op(KernelTestFixture f, ref SockTestFixture? sf, string line)
    {
        if (!line.StartsWith("sock ", StringComparison.Ordinal))
        {
            f.Op(line);
            return;
        }
        sf ??= new SockTestFixture(f);
        sf.Op(line[5..]);
    }

    /// <summary>A random source of zeros (Go kernelZeroReader).</summary>
    private sealed class ZeroStream : Stream
    {
        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length => throw new NotSupportedException();

        public override long Position { get => 0; set => throw new NotSupportedException(); }

        public override void Flush()
        {
        }

        public override int Read(byte[] buffer, int offset, int count)
        {
            Array.Clear(buffer, offset, count);
            return count;
        }

        public override int Read(Span<byte> buffer)
        {
            buffer.Clear();
            return buffer.Length;
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    /// <summary>Builds the fixture of a scenario and runs its script; dispose the scope after use.</summary>
    public static KernelTestFixture Build(string name, out IDisposable randomScope)
    {
        randomScope = Rand.UseLocalReader(new ZeroStream());
        var f = new KernelTestFixture { Sched = new KernelFakeScheduler() };
        f.Init(new KernelTestOptions { FeatureSet = ProcfsScenario.FeatureSet() });
        SockTestFixture? sf = null;
        foreach (string line in Script(name))
        {
            Op(f, ref sf, line);
        }
        f.Quiesce();
        return f;
    }

    /// <summary>Pauses the kernel and returns its SaveTo output.</summary>
    public static byte[] Save(KernelTestFixture f, bool graphEngine)
    {
        f.K.Pause();
        try
        {
            var w = new MemoryStream();
            f.K.SaveTo(f.K.SupervisorContext(), w, graphEngine);
            return w.ToArray();
        }
        finally
        {
            f.K.Unpause();
        }
    }

    /// <summary>Builds the fixture of a scenario and returns its SaveTo output.</summary>
    public static byte[] Save(string name, bool graphEngine)
    {
        KernelTestFixture f = Build(name, out IDisposable scope);
        using (scope)
        {
            return Save(f, graphEngine);
        }
    }
}
