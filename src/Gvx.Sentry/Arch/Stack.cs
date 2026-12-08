// Port of pkg/sentry/arch/stack.go and stack_unsafe.go.

using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Gvx.Errors;
using Gvx.Marshalling;
using Gvx.Usermem;

namespace Gvx.Sentry.Arch;

/// <summary>Where the argument and environment vectors are on a new stack (Go <c>arch.StackLayout</c>).</summary>
public record struct StackLayout(Addr ArgvStart, Addr ArgvEnd, Addr EnvvStart, Addr EnvvEnd);

/// <summary>
/// A downward-growing user stack over an <see cref="IIO"/>. Values are pushed
/// and popped through the marshalling helpers with the sentinel address
/// <see cref="StackBottomMagic"/>. Not thread-safe.
/// </summary>
public sealed class Stack(IArchContext arch, IIO io, Addr bottom) : ICopyContext
{
    /// <summary>
    /// The address callers pass to every marshalling call on a stack, so the
    /// real address comes from the current bottom.
    /// </summary>
    public static readonly Addr StackBottomMagic = new(ulong.MaxValue);

    /// <summary>The default scratch buffer size: the larger of SignalInfo and the amd64 UContext64.</summary>
    internal static readonly int ScratchBufLen = Marshaller.SizeBytes<Amd64.UContext64>();

    private byte[]? _scratchBuf;

    /// <summary>The architecture, for native widths.</summary>
    public IArchContext Arch { get; set; } = arch;

    /// <summary>The memory the stack lives in.</summary>
    public IIO IO { get; set; } = io;

    /// <summary>The current stack bottom.</summary>
    public Addr Bottom { get; set; } = bottom;

    /// <inheritdoc/>
    public Span<byte> CopyScratchBuffer(int size)
    {
        if (_scratchBuf is null || _scratchBuf.Length < size)
        {
            _scratchBuf = new byte[size];
        }
        return _scratchBuf.AsSpan(0, size);
    }

    /// <summary>
    /// Copies src to just below the bottom and moves the bottom down by its
    /// length if the whole copy succeeds. sentinel must be StackBottomMagic.
    /// </summary>
    public Errno CopyOutBytes(Addr sentinel, ReadOnlySpan<byte> src, out int n)
    {
        if (sentinel != StackBottomMagic)
        {
            ThrowAbsolute("out to");
        }
        int c = src.Length;
        Errno err = IO.CopyOut(Context.Background(), Bottom - (ulong)c, src, default, out n);
        if (err == Errno.NOERRNO && n == c)
        {
            Bottom -= (ulong)n;
        }
        return err;
    }

    /// <summary>
    /// Copies bytes at the bottom into dst and moves the bottom up by the
    /// count copied if there is no error. sentinel must be StackBottomMagic.
    /// </summary>
    public Errno CopyInBytes(Addr sentinel, Span<byte> dst, out int n)
    {
        if (sentinel != StackBottomMagic)
        {
            ThrowAbsolute("in from");
        }
        Errno err = IO.CopyIn(Context.Background(), Bottom, dst, default, out n);
        if (err == Errno.NOERRNO)
        {
            Bottom += (ulong)n;
        }
        return err;
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ThrowAbsolute(string dir) =>
        throw new InvalidOperationException($"Attempted to copy {dir} stack with absolute address");

    /// <summary>Aligns the bottom down to a multiple of offset.</summary>
    public void Align(int offset)
    {
        ulong rem = Bottom.Value % (ulong)offset;
        if (rem != 0)
        {
            Bottom -= rem;
        }
    }

    /// <summary>
    /// Pushes bs followed by a NUL byte. On error the stack contents and the
    /// bottom are undefined.
    /// </summary>
    public Errno PushNullTerminatedByteSlice(ReadOnlySpan<byte> bs, out int n)
    {
        n = 0;
        // The stack grows down, so write the terminating NUL first.
        Errno err = this.CopyOut(StackBottomMagic, (byte)0, out int nNull);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = CopyOutBytes(StackBottomMagic, bs, out int nb);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        n = nb + nNull;
        return Errno.NOERRNO;
    }

    /// <summary>
    /// Pushes src and then a zero word below it, so the zero terminates the
    /// array. On error the stack contents and the bottom are undefined.
    /// </summary>
    private Errno PushAddrSliceAndTerminator(ReadOnlySpan<Addr> src, out int n)
    {
        n = 0;
        switch (Arch.Width())
        {
            case 8:
            {
                Errno err = this.CopyOut(StackBottomMagic, 0UL, out int nNull);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                err = this.CopyOutSpan(StackBottomMagic, MemoryMarshal.Cast<Addr, ulong>(src), out int ns);
                n = ns + nNull;
                return err;
            }
            case 4:
            {
                Errno err = this.CopyOut(StackBottomMagic, 0u, out int nNull);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                Span<uint> narrow = src.Length <= 64 ? stackalloc uint[src.Length] : new uint[src.Length];
                for (int i = 0; i < src.Length; i++)
                {
                    narrow[i] = (uint)src[i].Value;
                }
                err = this.CopyOutSpan(StackBottomMagic, (ReadOnlySpan<uint>)narrow, out int ns);
                n = ns + nNull;
                return err;
            }
            default:
                throw new InvalidOperationException("Unsupported arch width");
        }
    }

    /// <summary>
    /// Pushes args, env, and aux in the format of a new executable and
    /// returns where the argument and environment vectors are.
    /// </summary>
    public Errno Load(ReadOnlySpan<ByteString> args, ReadOnlySpan<ByteString> env, ReadOnlySpan<AuxEntry> aux, out StackLayout layout)
    {
        layout = default;
        StackLayout l = default;

        // Start with a 16-byte alignment.
        Align(16);

        // Push the environment strings first, so the end of the argument
        // strings is next to the start of the environment strings, as
        // setproctitle(3) expects.
        l.EnvvEnd = Bottom;
        var envAddrs = new Addr[env.Length];
        for (int i = env.Length - 1; i >= 0; i--)
        {
            Errno err = PushNullTerminatedByteSlice(env[i], out _);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            envAddrs[i] = Bottom;
        }
        l.EnvvStart = Bottom;

        l.ArgvEnd = Bottom;
        var argAddrs = new Addr[args.Length];
        for (int i = args.Length - 1; i >= 0; i--)
        {
            Errno err = PushNullTerminatedByteSlice(args[i], out _);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            argAddrs[i] = Bottom;
        }
        l.ArgvStart = Bottom;

        // Finish on a 32-byte alignment once the variable sized arrays are
        // pushed; compute the padding from their sizes.
        ulong width = Arch.Width();
        ulong argvSize = width * (ulong)(args.Length + 1);
        ulong envvSize = width * (ulong)(env.Length + 1);
        ulong auxvSize = width * 2 * (ulong)(aux.Length + 1);
        ulong total = argvSize + envvSize + auxvSize + width;
        Addr expectedBottom = Bottom - total;
        if (expectedBottom.Value % 32 != 0)
        {
            Bottom -= expectedBottom.Value % 32;
        }

        // Push the aux vector, with the extra zero the spec requires; the
        // push adds the terminating zero.
        var auxv = new Addr[aux.Length * 2 + 1];
        for (int i = 0; i < aux.Length; i++)
        {
            auxv[2 * i] = new Addr(aux[i].Key);
            auxv[2 * i + 1] = aux[i].Value;
        }
        Errno e = PushAddrSliceAndTerminator(auxv, out _);
        if (e != Errno.NOERRNO)
        {
            return e;
        }

        e = PushAddrSliceAndTerminator(envAddrs, out _);
        if (e != Errno.NOERRNO)
        {
            return e;
        }

        e = PushAddrSliceAndTerminator(argAddrs, out _);
        if (e != Errno.NOERRNO)
        {
            return e;
        }

        // Push the argument count as a native word.
        e = width == 8
            ? this.CopyOut(StackBottomMagic, (ulong)args.Length, out _)
            : this.CopyOut(StackBottomMagic, (uint)args.Length, out _);
        if (e != Errno.NOERRNO)
        {
            return e;
        }

        layout = l;
        return Errno.NOERRNO;
    }

    /// <summary>Load with .NET strings, encoded as UTF-8.</summary>
    public Errno Load(string[] args, string[] env, ReadOnlySpan<AuxEntry> aux, out StackLayout layout) =>
        Load(Array.ConvertAll(args, ByteString.FromString), Array.ConvertAll(env, ByteString.FromString), aux, out layout);
}
