// Port of pkg/shim/v1/proc/proc.go, types.go, utils.go, and io.go.

using System.Buffers;
using System.Threading.Channels;
using Gvx.Containerd;
using Gvx.Errors;
using Gvx.Internal.Gvxshim;
using Gvx.Runsc;
using Gvx.Shim.GoRunc;
using Gvx.Shim.V1.Runsccmd;
using Gvx.Specs;
using Gvx.Time;
using RuncExit = Gvx.Shim.GoRunc.Exit;
using RunscCmd = Gvx.Shim.V1.Runsccmd.Runsc;

namespace Gvx.Shim.V1.Proc;

/// <summary>A rootfs mount (Go: Mount).</summary>
public sealed record Mount(string Type, string Source, string Target, IReadOnlyList<string>? Options);

/// <summary>Configuration of the init process (Go: CreateConfig).</summary>
public sealed class CreateConfig
{
    public string ID = "";
    public string Bundle = "";
    public string Runtime = "";
    public List<Mount>? Rootfs;
    public bool Terminal;
    public string Stdin = "";
    public string Stdout = "";
    public string Stderr = "";

    /// <summary>FS checkpoint configuration.</summary>
    public string FSRestoreImagePath = "";
    public bool FSRestoreDirect;
}

/// <summary>Configuration of an exec'd process (Go: ExecConfig).</summary>
public sealed class ExecConfig
{
    public string ID = "";
    public bool Terminal;
    public string Stdin = "";
    public string Stdout = "";
    public string Stderr = "";

    /// <summary>The process spec as JSON in an Any (Go: *types.Any).</summary>
    public Google.Protobuf.WellKnownTypes.Any? Spec;
}

/// <summary>A process exit (Go: Exit).</summary>
public readonly record struct Exit(GoTime Timestamp, string ID, long Status);

/// <summary>Reports process exits to subscribers (Go: ProcessMonitor).</summary>
public interface IProcessMonitor
{
    /// <summary>Subscribes to process exits.</summary>
    Channel<RuncExit> Subscribe();

    /// <summary>Unsubscribes and closes c.</summary>
    void Unsubscribe(Channel<RuncExit> c);
}

/// <summary>Package-level members of proc.</summary>
public static class Proc
{
    /// <summary>The runsc root under the containerd state directory (Go: RunscRoot).</summary>
    public const string RunscRoot = "/run/containerd/runsc";

    /// <summary>The exit status of a process that could not be started or waited for (Go: InternalErrorCode).</summary>
    public const long InternalErrorCode = 128;

    private const int BufferSize = 32;

    /// <summary>Exits of init and exec'd processes (Go: ExitCh).</summary>
    public static Channel<Exit> ExitCh { get; set; } = Channel.CreateBounded<Exit>(BufferSize);

    /// <summary>Sends e on ExitCh, blocking while it is full (Go: ExitCh &lt;- e).</summary>
    internal static void SendExit(Exit e) => ExitCh.Writer.WriteAsync(e).AsTask().GetAwaiter().GetResult();

    // Go: getLastRuntimeError. Returns the message of the last "error"
    // record of the runsc JSON log, "" if there is none or no log.
    internal static string GetLastRuntimeError(RunscCmd r)
    {
        if (r.Log.Length == 0)
        {
            return "";
        }
        using GoFile f = GoOs.OpenFile(r.Log, 0, 0x100 /* 0400 */);
        var dec = new StreamDecoder(f);
        var log = new RuntimeLogRecord();
        string errMsg = "";
        string? err = null;
        while (err is null)
        {
            err = dec.Decode(log).GetAwaiter().GetResult();
            if (err is not null && err != "EOF")
            {
                throw new RunscException(err);
            }
            if (log.Level == "error")
            {
                errMsg = log.Msg.Trim();
            }
        }
        return errMsg;
    }

    // strings.TrimSpace and string.Trim strip the same Unicode white space.

    // Go: hasNoIO.
    internal static bool HasNoIO(CreateConfig r) => r.Stdin.Length == 0 && r.Stdout.Length == 0 && r.Stderr.Length == 0;

    // Go: withConditionalIO.
    internal static Action<IOOption> WithConditionalIO(Gvx.Shim.V1.Extension.Stdio c) => o =>
    {
        o.OpenStdin = c.Stdin.Length != 0;
        o.OpenStdout = c.Stdout.Length != 0;
        o.OpenStderr = c.Stderr.Length != 0;
    };

    // Go: isFifo.
    internal static bool IsFifo(string path)
    {
        Errno e = GoOs.TryStat(path, out GoFileInfo st);
        if (e == Errno.ENOENT)
        {
            return false;
        }
        if (e != Errno.NOERRNO)
        {
            throw new GoPathError("stat", path, e);
        }
        return (st.Mode & 0xF000) == 0x1000; // S_IFIFO
    }

    // Go: copyPipes. Starts the copy threads; wg counts the output copies.
    internal static void CopyPipes(IIO rio, string stdin, string stdout, string stderr, WaitGroup wg, List<IDisposable> closers)
    {
        CountingWriteCloser? sameFile = null;
        (string Name, Func<Stream?> Src, string What)[] outs = [(stdout, rio.Stdout, "stdout"), (stderr, rio.Stderr, "stderr")];
        foreach ((string name, Func<Stream?> src, string what) in outs)
        {
            void Dest(Stream wc, IDisposable? rc)
            {
                wg.Add(1);
                var t = new Thread(() =>
                {
                    byte[] p = ArrayPool<byte>.Shared.Rent(32 << 10);
                    try
                    {
                        CopyBuffer(wc, src(), p);
                    }
                    catch (Exception e) when (e is IOException or RunscException or ObjectDisposedException)
                    {
                        Gvx.Log.Warningf($"error copying {what}");
                    }
                    finally
                    {
                        ArrayPool<byte>.Shared.Return(p);
                    }
                    wg.Done();
                    wc.Dispose();
                    rc?.Dispose();
                })
                { IsBackground = true, Name = "proc-copy-" + what };
                t.Start();
            }

            bool ok = IsFifo(name);
            Stream fw;
            IDisposable? fr = null;
            if (ok)
            {
                fw = OpenOrWrap(ShimContext.Background, name, 0x1 /* O_WRONLY */);
                fr = OpenOrWrap(ShimContext.Background, name, 0 /* O_RDONLY */);
            }
            else
            {
                if (sameFile is not null)
                {
                    sameFile.Add();
                    Dest(sameFile, null);
                    continue;
                }
                try
                {
                    fw = GoOs.OpenFile(name, 0x1 | 0x400 /* O_WRONLY|O_APPEND */, 0);
                }
                catch (Exception e) when (e is IOException or RunscException)
                {
                    throw new RunscException($"gvisor-containerd-shim: opening {name} failed: {e.Message}", e);
                }
                if (stdout == stderr)
                {
                    // Go hands the stdout copy the file itself, not the counter.
                    sameFile = new CountingWriteCloser(fw);
                }
            }
            closers.Add(fw);
            if (fr is not null)
            {
                closers.Add(fr);
            }
            Dest(fw, fr);
        }
        if (stdin.Length == 0)
        {
            return;
        }
        Fifo f = OpenOrWrap(ShimContext.Background, stdin, 0x800 /* O_RDONLY|O_NONBLOCK */);
        closers.Add(f);
        var tin = new Thread(() =>
        {
            byte[] p = ArrayPool<byte>.Shared.Rent(32 << 10);
            try
            {
                CopyBuffer(rio.Stdin()!, f, p);
            }
            catch (Exception e) when (e is IOException or RunscException or ObjectDisposedException)
            {
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(p);
            }
            rio.Stdin()!.Dispose();
            f.Dispose();
        })
        { IsBackground = true, Name = "proc-copy-stdin" };
        tin.Start();
    }

    private static Fifo OpenOrWrap(ShimContext ctx, string name, int flag)
    {
        try
        {
            return Fifo.OpenFifo(ctx, name, flag, 0);
        }
        catch (Exception e) when (e is IOException or RunscException)
        {
            throw new RunscException($"gvisor-containerd-shim: opening {name} failed: {e.Message}", e);
        }
    }

    /// <summary>Go: io.CopyBuffer. A null source panics in Go; here it throws.</summary>
    internal static long CopyBuffer(Stream dst, Stream? src, byte[] buf)
    {
        ArgumentNullException.ThrowIfNull(src);
        long written = 0;
        while (true)
        {
            int n = src.Read(buf, 0, 32 << 10);
            if (n == 0)
            {
                return written;
            }
            dst.Write(buf, 0, n);
            written += n;
        }
    }
}

// Go: countingWriteCloser. Close closes the file when the last user closes it.
internal sealed class CountingWriteCloser(Stream inner) : Stream
{
    private long _count = 1;

    public void Add() => Interlocked.Increment(ref _count);

    public override bool CanRead => false;

    public override bool CanSeek => false;

    public override bool CanWrite => true;

    public override long Length => throw new NotSupportedException();

    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

    public override void Flush() => inner.Flush();

    public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    public override void Write(byte[] buffer, int offset, int count) => inner.Write(buffer, offset, count);

    public override void Write(ReadOnlySpan<byte> buffer) => inner.Write(buffer);

    protected override void Dispose(bool disposing)
    {
        if (disposing && Interlocked.Decrement(ref _count) <= 0)
        {
            inner.Dispose();
        }
    }
}

// Go: the anonymous struct getLastRuntimeError decodes each log record into.
[GoName("")]
internal sealed class RuntimeLogRecord : GoStruct
{
    [Json("Level")] public string Level = "";
    [Json("Msg")] public string Msg = "";
    [Json("Time")] public GoTime Time;
}
