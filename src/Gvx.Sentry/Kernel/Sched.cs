// Port of pkg/sentry/kernel/sched/cpuset.go.

using System.Numerics;

namespace Gvx.Sentry.Kernel.Sched;

/// <summary>
/// A CPU affinity mask in the Linux sched_setaffinity byte layout (Go:
/// sched.CPUSet). It wraps an array, so copies share bits as Go slices do.
/// </summary>
public readonly struct CPUSet(byte[] bytes)
{
    private const uint BitsPerByte = 8;
    private const uint BytesPerLong = 8;

    private readonly byte[] _bytes = bytes ?? [];

    /// <summary>The mask bytes.</summary>
    public Span<byte> Bytes => _bytes;

    /// <summary>Bytes needed for num CPUs, rounded up to a whole long (Go: CPUSetSize).</summary>
    public static ulong Size(ulong num)
    {
        ulong bytes = (num + BitsPerByte - 1) / BitsPerByte;
        ulong longs = (bytes + BytesPerLong - 1) / BytesPerLong;
        return longs * BytesPerLong;
    }

    /// <summary>An empty set sized for num CPUs (Go: NewCPUSet).</summary>
    public static CPUSet New(ulong num) => new(new byte[Size(num)]);

    /// <summary>A set holding CPUs 0 to num-1 (Go: NewFullCPUSet).</summary>
    public static CPUSet NewFull(ulong num)
    {
        var c = New(num);
        ulong i = 0;
        for (; i < num / BitsPerByte; i++)
        {
            c._bytes[i] = 0xff;
        }
        ulong rem = num % BitsPerByte;
        if (rem != 0)
        {
            c._bytes[i] = (byte)((1 << (int)rem) - 1);
        }
        return c;
    }

    /// <summary>Length in bytes (Go: CPUSet.Size).</summary>
    public ulong SizeBytes => (ulong)_bytes.Length;

    /// <summary>Number of CPUs in the set.</summary>
    public ulong NumCPUs()
    {
        ulong n = 0;
        foreach (byte b in _bytes)
        {
            n += (ulong)BitOperations.PopCount(b);
        }
        return n;
    }

    public CPUSet Copy() => new((byte[])_bytes.Clone());

    /// <summary>The mask bytes (Go: the CPUSet byte slice).</summary>
    public Span<byte> AsSpan() => _bytes;

    /// <summary>Adds cpu. Out of range indexes throw, as Go panics.</summary>
    public void Set(ulong cpu) => _bytes[cpu / BitsPerByte] |= (byte)(1 << (int)(cpu % BitsPerByte));

    /// <summary>Removes every CPU at or above cpu.</summary>
    public void ClearAbove(ulong cpu)
    {
        ulong i = cpu / BitsPerByte;
        if (i >= SizeBytes)
        {
            return;
        }
        _bytes[i] &= (byte)~(0xff << (int)(cpu % BitsPerByte));
        _bytes.AsSpan((int)i + 1).Clear();
    }

    /// <summary>Calls visitor.Visit for each CPU in ascending order.</summary>
    public void ForEachCPU<TVisitor>(ref TVisitor visitor)
        where TVisitor : ICpuVisitor, allows ref struct
    {
        for (ulong i = 0; i < SizeBytes * BitsPerByte; i++)
        {
            if ((_bytes[i / BitsPerByte] & (1 << (int)(i & (BitsPerByte - 1)))) != 0)
            {
                visitor.Visit(i);
            }
        }
    }

    /// <summary>Delegate form of <see cref="ForEachCPU{TVisitor}(ref TVisitor)"/> for cold callers.</summary>
    public void ForEachCPU(Action<ulong> fn)
    {
        var v = new ActionVisitor(fn);
        ForEachCPU(ref v);
    }

    private readonly struct ActionVisitor(Action<ulong> fn) : ICpuVisitor
    {
        public void Visit(ulong cpu) => fn(cpu);
    }
}

/// <summary>Receives CPUs from <see cref="CPUSet.ForEachCPU{TVisitor}(ref TVisitor)"/>.</summary>
public interface ICpuVisitor
{
    void Visit(ulong cpu);
}
