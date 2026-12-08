// Helpers that rebuild data the oracle draws or hashes: patternBytes
// (oracle/golden.go) and FNV-1a hashes printed as 16 hex digits.

using System.Globalization;

namespace Gvx.Tests;

internal static class OracleData
{
    private static readonly CultureInfo s_inv = CultureInfo.InvariantCulture;

    /// <summary>FNV-1a 64 as 16 hex digits (Go hash/fnv New64a).</summary>
    internal static string Fnv(ReadOnlySpan<byte> b)
    {
        ulong h = 14695981039346656037;
        foreach (byte x in b)
        {
            h ^= x;
            h *= 1099511628211;
        }
        return h.ToString("x16", s_inv);
    }

    /// <summary>Go's PCG source (math/rand/v2), DXSM output.</summary>
    private sealed class Pcg(ulong hi, ulong lo)
    {
        private ulong _hi = hi;
        private ulong _lo = lo;

        public ulong Uint64()
        {
            const ulong mulHi = 2549297995355413924, mulLo = 4865540595714422341;
            const ulong incHi = 6364136223846793005, incLo = 1442695040888963407;
            ulong hi = Math.BigMul(_lo, mulLo, out ulong lo);
            hi += (_hi * mulLo) + (_lo * mulHi);
            ulong newLo = lo + incLo;
            hi += incHi + (newLo < lo ? 1UL : 0UL);
            _lo = newLo;
            _hi = hi;
            const ulong cheapMul = 0xda942042e4dd58b5;
            hi ^= hi >> 32;
            hi *= cheapMul;
            hi ^= hi >> 48;
            hi *= _lo | 1;
            return hi;
        }
    }

    /// <summary>The oracle's patternBytes: n bytes from PCG(seed, seed^0x9e3779b97f4a7c15).</summary>
    internal static byte[] PatternBytes(int n, ulong seed)
    {
        var r = new Pcg(seed, seed ^ 0x9e3779b97f4a7c15);
        byte[] b = new byte[n];
        for (int i = 0; i < n; i++)
        {
            b[i] = (byte)(r.Uint64() >> 32);
        }
        return b;
    }
}
