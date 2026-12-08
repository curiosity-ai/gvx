// The devices.txt section of the devpts golden: memory devices and /dev/tty
// (Go setupDevices in oracle/kernelgolden/devpts_golden_test.go).

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Vfs;
using FileMode = Gvx.Abi.FileMode;
using MemdevPkg = Gvx.Sentry.Devices.Memdev.Memdev;
using TtydevPkg = Gvx.Sentry.Devices.Ttydev.Ttydev;

namespace Gvx.Tests;

/// <summary>
/// The seeded random source of the golden (Go devptsRandReader): byte i is
/// (i*167 + 13 + (i>>8)*7) mod 256. Only the owner thread draws from it;
/// other threads, such as kernels of tests running in parallel, get the
/// previous reader, so they cannot shift the stream.
/// </summary>
internal sealed class DevptsRandStream(Stream prev, Thread owner) : Stream
{
    private ulong _off;

    public Stream Prev => prev;

    public override bool CanRead => true;

    public override bool CanSeek => false;

    public override bool CanWrite => false;

    public override long Length => throw new NotSupportedException();

    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

    public override void Flush()
    {
    }

    public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

    public override int Read(Span<byte> buffer)
    {
        if (Thread.CurrentThread != owner)
        {
            return prev.Read(buffer);
        }
        for (int i = 0; i < buffer.Length; i++)
        {
            ulong o = _off + (ulong)i;
            buffer[i] = (byte)(o * 167 + 13 + (o >> 8) * 7);
        }
        _off += (ulong)buffer.Length;
        return buffer.Length;
    }

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
}

internal sealed partial class DevptsGoldenDriver
{
    partial void SetupSection(string file, ref bool done)
    {
        switch (file)
        {
            case "devices.txt":
                SetupDevices();
                done = true;
                break;
            case "fasync.txt":
                done = true;
                break;
            default:
                SetupHostSection(file, ref done);
                break;
        }
    }

    partial void SetupHostSection(string file, ref bool done);

    partial void CleanupHostSection();

    partial void CleanupSections()
    {
        RestoreRand();
        CleanupHostSection();
    }

    /// <summary>Restores the random source that SetupDevices replaced.</summary>
    private static void RestoreRand()
    {
        if (Gvx.Rand.Reader is DevptsRandStream s)
        {
            Gvx.Rand.Reader = s.Prev;
        }
    }

    /// <summary>Registers the devices and creates their nodes in the tmpfs root (Go setupDevices).</summary>
    private void SetupDevices()
    {
        var sctx = F.K.SupervisorContext();
        var vfsObj = F.K.VFS();
        // The seeded random source starts here, after every exec. Task 1
        // reads the random devices.
        Thread? owner = null;
        F.Run(1, _ => owner = Thread.CurrentThread);
        Gvx.Rand.Reader = new DevptsRandStream(Gvx.Rand.Reader, owner!);
        MemdevPkg.Register(vfsObj);
        TtydevPkg.Register(vfsObj);
        var root = F.Task(1).FSContext().RootDirectory();
        try
        {
            foreach (var (path, major, minor) in new (string, uint, uint)[]
            {
                ("/null", Linux.MEM_MAJOR, 3),
                ("/zero", Linux.MEM_MAJOR, 5),
                ("/full", Linux.MEM_MAJOR, 7),
                ("/random", Linux.MEM_MAJOR, 8),
                ("/urandom", Linux.MEM_MAJOR, 9),
                ("/tty", Linux.TTYAUX_MAJOR, 0),
            })
            {
                var pop = new PathOperation { Root = root, Start = root, Path = Fspath.Path.Parse(System.Text.Encoding.ASCII.GetBytes(path)) };
                Errno err = vfsObj.MknodAt(sctx, F._creds, ref pop, new MknodOptions
                {
                    Mode = new FileMode((ushort)(Linux.ModeCharacterDevice | 0x1B6)),
                    DevMajor = major,
                    DevMinor = minor,
                });
                if (err != Errno.NOERRNO)
                {
                    throw new InvalidOperationException($"MknodAt({path}): {err}");
                }
            }
        }
        finally
        {
            root.DecRef(sctx);
        }
    }
}
