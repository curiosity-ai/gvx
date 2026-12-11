// Replays the filesystem checkpoint golden data of
// oracle/kernelgolden/kernel_savezfsckpt_test.go (tests/golden/kernelsave/
// fsckpt.*): Kernel.FSSave of the scenario's kernel writes Go's four
// bundle files byte for byte, and a fresh kernel mounts Go's checkpoint as
// runsc's restore does and reads it as Go's did.

using Gvx.Sentry.Kernel;
using Gvx.Sentry.State.Stateio;

namespace Gvx.Tests;

[Collection(KernelFixtureCollection.Name)]
public sealed class KernelFSCheckpointGoldenTests : IDisposable
{
    // The checkpoints hold the recording host's floating point state.
    private readonly FpuHostPin _fpu = FpuHostPin.Recorded("kernelsave");

    public void Dispose() => _fpu.Dispose();

    private static readonly string[] Exts = ["manifest", "multitar", "pagesmeta", "pages"];

    [Fact]
    public void FSSaveWritesGoBundle()
    {
        if (!KernelSaveScenario.Supported())
        {
            return;
        }
        KernelTestFixture f = KernelSaveScenario.Build("fsckpt", out IDisposable scope);
        using (scope)
        {
            var files = new MemoryStream[3];
            for (int i = 0; i < files.Length; i++)
            {
                files[i] = new MemoryStream();
            }
            var pages = new PagesSink();
            var opts = new FSSaveOpts { RunscVersion = "golden" };
            opts.Bundles.Add(new FSSaveBundle
            {
                ManifestFile = new KeepOpen(files[0]),
                MultiTarFile = new KeepOpen(files[1]),
                PagesMetadataFile = new KeepOpen(files[2]),
                PagesFile = new IOWriter(pages, 1 << 20, 16, 4),
                Paths = [new Gvx.Sentry.Checkpoint.ResourceID("", "/")],
            });
            f.K.FSSave(f.K.SupervisorContext(), opts);
            for (int i = 0; i < Exts.Length; i++)
            {
                byte[] want = Golden.Bytes("kernelsave", "fsckpt." + Exts[i]);
                byte[] got = i < files.Length ? files[i].ToArray() : [.. pages.Data];
                Assert.True(want.AsSpan().SequenceEqual(got), $"fsckpt.{Exts[i]} differs\nwant {Convert.ToHexStringLower(want)}\n got {Convert.ToHexStringLower(got)}");
            }
        }
    }

    [Fact]
    public void RestoresGoBundle()
    {
        if (!KernelSaveScenario.Supported())
        {
            return;
        }
        string[] golden = Golden.Lines("kernelsave", "fsckpt.restore.txt");
        KernelSaveFs.FSCkptBundle = (Golden.Bytes("kernelsave", "fsckpt.manifest"), Golden.Bytes("kernelsave", "fsckpt.multitar"), Golden.Bytes("kernelsave", "fsckpt.pagesmeta"), Golden.Bytes("kernelsave", "fsckpt.pages"));
        KernelTestFixture f = KernelSaveScenario.Build("empty", out IDisposable scope);
        using (scope)
        {
            int start = f.Out.Count;
            SockTestFixture? sf = null;
            foreach (string line in golden)
            {
                if (line.StartsWith("> ", StringComparison.Ordinal))
                {
                    KernelSaveScenario.Op(f, ref sf, line[2..].StartsWith("fs ", StringComparison.Ordinal) ? line[2..] : "sock " + line[2..]);
                }
            }
            Assert.Equal(golden, f.Out.Skip(start).ToArray());
        }
    }

    private static readonly string[] SplitRestore = ["fs openat 2 a 0x2", "sock fread 4 16", "fs openat 3 b 0", "sock fread 5 16", "sock fwrite 4 21", "fs stat 2 a"];

    /// <summary>
    /// A split checkpoint (SaveTo with FSSaveOpts) saves Go's state graph,
    /// without the private MemoryFile of c1:/, and Go's bundle of c1:/.
    /// </summary>
    [Fact]
    public void SplitSaveMatchesGo()
    {
        if (!KernelSaveScenario.Supported())
        {
            return;
        }
        KernelTestFixture f = KernelSaveScenario.Build("fssplit", out IDisposable scope);
        using (scope)
        {
            var files = new MemoryStream[3];
            for (int i = 0; i < files.Length; i++)
            {
                files[i] = new MemoryStream();
            }
            var pages = new PagesSink();
            var opts = new FSSaveOpts { RunscVersion = "golden" };
            opts.Bundles.Add(new FSSaveBundle
            {
                ManifestFile = new KeepOpen(files[0]),
                MultiTarFile = new KeepOpen(files[1]),
                PagesMetadataFile = new KeepOpen(files[2]),
                PagesFile = new IOWriter(pages, 1 << 20, 16, 4),
                Paths = [new Gvx.Sentry.Checkpoint.ResourceID("", "/")],
            });
            var state = new MemoryStream();
            f.K.Pause();
            try
            {
                f.K.SaveTo(f.K.SupervisorContext(), new KeepOpen(state), null, null, false, true, false, opts);
            }
            finally
            {
                f.K.Unpause();
            }
            for (int i = 0; i < Exts.Length; i++)
            {
                byte[] want = Golden.Bytes("kernelsave", "fssplit." + Exts[i]);
                byte[] got = i < files.Length ? files[i].ToArray() : [.. pages.Data];
                Assert.True(want.AsSpan().SequenceEqual(got), $"fssplit.{Exts[i]} differs\nwant {Convert.ToHexStringLower(want)}\n got {Convert.ToHexStringLower(got)}");
            }
            string wantText = StateCanon.KernelText(new MemoryStream(Golden.Bytes("kernelsave", "fssplit.state")), KernelSaveGoldenTests.MaskOf("fssplit"));
            string gotText = StateCanon.KernelText(new MemoryStream(state.ToArray()), KernelSaveGoldenTests.MaskOf("fssplit"));
            KernelSaveGoldenTests.AssertCanon(wantText, gotText);
        }
    }

    /// <summary>
    /// Go's split checkpoint restores: c1:/ from the filesystem checkpoint,
    /// c1:/data from the state (Kernel.WithFSRestore).
    /// </summary>
    [Fact]
    public void SplitRestoresGoCheckpoint()
    {
        if (!KernelSaveScenario.Supported())
        {
            return;
        }
        string[] golden = Golden.Lines("kernelsave", "fssplit.restore.txt");
        KernelSaveFs.FSCkptBundle = (Golden.Bytes("kernelsave", "fssplit.manifest"), Golden.Bytes("kernelsave", "fssplit.multitar"), Golden.Bytes("kernelsave", "fssplit.pagesmeta"), Golden.Bytes("kernelsave", "fssplit.pages"));
        KernelTestFixture orig = KernelSaveScenario.Build("fssplit", out IDisposable scope);
        using (scope)
        {
            KernelSaveFs.FSCkptSplit = true;
            KernelTestFixture r;
            try
            {
                r = KernelTestFixture.Restore(Golden.Bytes("kernelsave", "fssplit.state"), orig, KernelSaveScenario.RestoreContext("fssplit"));
            }
            finally
            {
                KernelSaveFs.FSCkptSplit = false;
            }
            Assert.Null(r.K.Start());
            r.Dump();
            KernelSaveGoldenTests.ReplayAfterDump(r, golden, SplitRestore);
        }
    }

    private sealed class PagesSink : Gvx.Io.IWriter
    {
        public readonly List<byte> Data = [];

        public Gvx.Errors.Errno Write(ReadOnlySpan<byte> p, out int n)
        {
            Data.AddRange(p.ToArray());
            n = p.Length;
            return Gvx.Errors.Errno.NOERRNO;
        }
    }

    // A stream that ignores Dispose, so the test can read what FSSave wrote
    // after it closes its files.
    private sealed class KeepOpen(MemoryStream inner) : Stream
    {
        public override bool CanRead => false;

        public override bool CanSeek => false;

        public override bool CanWrite => true;

        public override long Length => inner.Length;

        public override long Position
        {
            get => inner.Position;
            set => throw new NotSupportedException();
        }

        public override void Flush()
        {
        }

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => inner.Write(buffer, offset, count);

        public override void Write(ReadOnlySpan<byte> buffer) => inner.Write(buffer);
    }
}
