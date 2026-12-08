// Port of pkg/tcpip/hash/jenkins/jenkins.go.
//
// Jenkins's one_at_a_time hash. Go's Sum32 is a uint32 with hash.Hash32
// methods; the port is a 4-byte struct with the same methods. C# forbids a
// member named like its type, so Go's Sum32() method is Hash() here.

using System.Buffers.Binary;
using System.Runtime.CompilerServices;

namespace Gvx.Tcpip.Hash.Jenkins;

/// <summary>Running state of Jenkins's one_at_a_time hash. The zero value is ready to use.</summary>
public struct Sum32
{
    /// <summary>Number of bytes Sum appends.</summary>
    public const int Size = 4;

    /// <summary>The hash's underlying block size.</summary>
    public const int BlockSize = 1;

    private uint _state;

    /// <summary>Creates a hash whose state starts at seed (Go: jenkins.Sum32(seed)).</summary>
    public Sum32(uint seed) => _state = seed;

    /// <summary>Resets the hash to its initial state.</summary>
    public void Reset() => _state = 0;

    /// <summary>Returns the hash value (Go <c>Sum32</c>). Does not change the state.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public readonly uint Hash()
    {
        uint s = _state;
        s += s << 3;
        s ^= s >> 11;
        s += s << 15;
        return s;
    }

    /// <summary>Adds data to the running hash. Returns data.Length, as Go's Write never fails.</summary>
    public int Write(ReadOnlySpan<byte> data)
    {
        uint s = _state;
        foreach (byte b in data)
        {
            s += b;
            s += s << 10;
            s ^= s >> 6;
        }
        _state = s;
        return data.Length;
    }

    /// <summary>
    /// Writes the hash in big-endian order to the first four bytes of dst
    /// (Go <c>Sum</c> appends them to a slice). Does not change the state.
    /// </summary>
    public readonly void Sum(Span<byte> dst) => BinaryPrimitives.WriteUInt32BigEndian(dst, Hash());
}
