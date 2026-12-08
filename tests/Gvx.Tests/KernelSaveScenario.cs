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
        "pidfd" => ["fork 1", "clone 2 0x50f00 1", "pidfd 1 2 0", "pidfd 1 2 0", "pidfd 1 3 0x80"],
        _ => throw new ArgumentException(name),
    };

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
        foreach (string line in Script(name))
        {
            f.Op(line);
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
