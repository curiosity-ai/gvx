// Probe for Gvx.Interop.SafecopyHost, run by tests/Gvx.Tests/SafecopyProbeTests.cs
// under the JIT and as a Native AOT binary. Modes:
//
//	check     install, then interleave recovered faults and managed null
//	          dereferences; print one line per step and exit 0.
//	bus       read a page past the end of a truncated memfd from managed code.
//	segv      read a PROT_NONE page from managed code.
//	overflow  recurse until the stack overflows.
//
// The crash modes must end the same way with and without the handler
// (GVX_SAFECOPY_DISABLE=1 keeps it out).

using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Gvx.Interop;

const int ProtRead = 1, ProtWrite = 2, MapShared = 1, MapPrivate = 2, MapAnonymous = 0x20, Page = 4096;

string mode = args.Length > 0 ? args[0] : "check";
SafecopyHost.EnsureInstalled();
Console.Out.WriteLine($"enabled {SafecopyHost.Enabled}");
Console.Out.Flush();

nint none = (nint)Posix.Mmap(0, 2 * Page, ProtRead | ProtWrite, MapPrivate | MapAnonymous, -1, 0);
Posix.Mprotect(none + Page, Page, 0);
int fd = Posix.MemfdCreate("safecopy-probe\0"u8, 0);
Posix.Ftruncate(fd, 2 * Page);
nint file = (nint)Posix.Mmap(0, 2 * Page, ProtRead | ProtWrite, MapShared, fd, 0);
Posix.Ftruncate(fd, 100);

switch (mode)
{
    case "check":
    {
        byte[] buf = new byte[2 * Page];
        for (int round = 0; round < 3; round++)
        {
            Console.Out.WriteLine($"nre-object {NullObject()}");
            Console.Out.WriteLine($"nre-ref {NullRef()}");
            if (SafecopyHost.Enabled)
            {
                ulong n = SafecopyHost.CopyIn(buf, none + 10, out SafecopyResult f);
                Console.Out.WriteLine($"segv n={n} sig={f.Signal} off={(long)f.Value - none}");
                n = SafecopyHost.CopyIn(buf, file, out f);
                Console.Out.WriteLine($"bus n={n} sig={f.Signal} off={(long)f.Value - file}");
                n = SafecopyHost.ZeroOut(file + 50, 2 * Page - 50, out f);
                Console.Out.WriteLine($"zero n={n} sig={f.Signal} off={(long)f.Value - file}");
            }
        }
        Console.Out.WriteLine("done");
        return 0;
    }
    case "bus":
        Console.Out.WriteLine($"read {Marshal.ReadByte(file + Page)}");
        return 0;
    case "segv":
        Console.Out.WriteLine($"read {Marshal.ReadByte(none + Page)}");
        return 0;
    case "overflow":
        Console.Out.WriteLine($"depth {Recurse(0)}");
        return 0;
    default:
        Console.Error.WriteLine($"unknown mode {mode}");
        return 2;
}

[MethodImpl(MethodImplOptions.NoInlining)]
static string NullObject()
{
    try
    {
        object? o = Environment.TickCount64 == long.MinValue ? new object() : null;
        return o!.GetHashCode().ToString(System.Globalization.CultureInfo.InvariantCulture);
    }
    catch (NullReferenceException)
    {
        return "caught";
    }
}

[MethodImpl(MethodImplOptions.NoInlining)]
static string NullRef()
{
    try
    {
        return Unsafe.NullRef<long>().ToString(System.Globalization.CultureInfo.InvariantCulture);
    }
    catch (NullReferenceException)
    {
        return "caught";
    }
}

[MethodImpl(MethodImplOptions.NoInlining)]
static long Recurse(long depth)
{
    Span<byte> pad = stackalloc byte[256];
    pad[(int)(depth & 0xff)] = 1;
    return depth > long.MaxValue - 1 ? depth : Recurse(depth + 1) + pad[0];
}
