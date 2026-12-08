// Differential tests for Gvx.Memutil (Go: pkg/memutil) against tests/golden/memutil.

using System.Globalization;
using System.Text;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Memutil;
using MU = Gvx.Memutil.Memutil;

namespace Gvx.Tests;

public sealed class MemutilGoldenTests
{
    private sealed class Mapping(HostSlice s) : IDisposable
    {
        public HostSlice S => s;

        public void Dispose() => MU.UnmapSlice(s);
    }

    private static string Name(string s) => s.StartsWith('@') ? new string('x', HostScript.Atoi(s[1..])) : s;

    internal static readonly Dictionary<string, HostOp> Ops = new()
    {
        ["memfd"] = (s, a) =>
        {
            Errno e = MU.CreateMemFD(Name(a[1]), HostScript.Atoi(a[2]), out long fd);
            if (e != Errno.NOERRNO)
            {
                return HostScript.Err(e);
            }
            s.Put(a[0], fd);
            return "0";
        },
        ["fdlink"] = (s, a) =>
        {
            byte[] buf = new byte[4096];
            long n = Posix.Readlink(Encoding.UTF8.GetBytes($"/proc/self/fd/{s.Raw(a[0])}\0"), buf);
            return n < 0 ? HostScript.ErrOf(n) : Encoding.UTF8.GetString(buf, 0, (int)n);
        },
        ["ftruncate"] = (s, a) => HostScript.ErrOf(Posix.Ftruncate(s.Raw(a[0]), HostScript.Atoi(a[1]))),
        ["mapslice"] = (s, a) =>
        {
            ulong fd = a[1] == "-" ? ulong.MaxValue : (ulong)s.Raw(a[1]);
            Errno e = MU.MapSlice(0, (ulong)HostScript.Atoi(a[2]), (ulong)HostScript.Atoi(a[3]), (ulong)HostScript.Atoi(a[4]), fd,
                (ulong)HostScript.Atoi(a[5]), out HostSlice m);
            if (e != Errno.NOERRNO)
            {
                return HostScript.Err(e);
            }
            s.Extra[a[0]] = new Mapping(m);
            return m.Length.ToString(CultureInfo.InvariantCulture);
        },
        ["mapread"] = (s, a) => HostScript.Digest(((Mapping)s.Extra[a[0]]).S.Slice((ulong)HostScript.Atoi(a[1]), HostScript.Atoi(a[2]))),
        ["mapwrite"] = (s, a) =>
        {
            HostSlice m = ((Mapping)s.Extra[a[0]]).S;
            ulong off = (ulong)HostScript.Atoi(a[1]);
            byte[] p = HostScript.Pattern(HostScript.Atoi(a[3]), HostScript.Atoi(a[2]));
            int n = (int)Math.Min((ulong)p.Length, m.Length - off);
            p.AsSpan(0, n).CopyTo(m.Slice(off, n));
            return n.ToString(CultureInfo.InvariantCulture);
        },
        ["unmap"] = (s, a) =>
        {
            var m = (Mapping)s.Extra[a[0]];
            s.Extra.Remove(a[0]);
            return HostScript.Err(MU.UnmapSlice(m.S));
        },
        ["verifyexec"] = (s, a) =>
        {
            try
            {
                MU.VerifyExecMapping(s.Raw(a[0]));
                return "0";
            }
            catch (MemutilException e)
            {
                return $"{HostScript.Err(e.Errno)} {e.Message[..e.Message.LastIndexOf(": ", StringComparison.Ordinal)]}";
            }
        },
    };

    [Fact]
    public void Script() => HostScript.Run("memutil", "script.txt", Ops);

    [Fact]
    public void MapReadDoesNotAllocate()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "memfd");
        Assert.Equal(Errno.NOERRNO, MU.CreateMemFD("alloc", 1, out long fd));
        try
        {
            Assert.Equal(0, Posix.Ftruncate((int)fd, 4096));
            long bytes = Alloc.Min(() =>
            {
                for (int i = 0; i < 20; i++)
                {
                    if (MU.MapSlice(0, 4096, 3, 1, (ulong)fd, 0, out HostSlice m) != Errno.NOERRNO)
                    {
                        throw new InvalidOperationException();
                    }
                    m.Span[0]++;
                    MU.UnmapSlice(m);
                }
            });
            Assert.Equal(0, bytes);
        }
        finally
        {
            Posix.Close((int)fd);
        }
    }
}
