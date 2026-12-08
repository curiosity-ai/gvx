// Port of the TaskSize probe of pkg/abi/linux: the initializer in mm.go and
// the search of mm_tasksize_xplat.go. Gvx.Abi has no host access, so the
// probe lives with the platform that needs it. Linux only.

using System.Runtime.InteropServices;
using Gvx.Interop;
using LinuxAbi = Gvx.Abi.Linux;
using Sysno = Gvx.Host.Sysno;

namespace Gvx.Sentry.Platform.Ptrace;

/// <summary>The size of the host user address space (Go: linux.TaskSize).</summary>
public static class TaskSize
{
    private const long EINVAL = 22;
    private const long ENOMEM = 12;
    private const long EEXIST = 17;
    private const ulong MapFixedNoReplace = 0x100000;

    private static readonly Lazy<ulong> s_value = new(Probe);

    /// <summary>The address space sizes that real hosts have, from the largest.</summary>
    public static ulong[] FeasibleTaskSizes => RuntimeInformation.ProcessArchitecture == Architecture.Arm64
        ? [1UL << 52, 1UL << 48, 1UL << 39]
        : [0xfffffffffff000, 0x7ffffffff000];

    /// <summary>The host address space size.</summary>
    public static ulong Value => s_value.Value;

    private static ulong Probe()
    {
        ulong pageSize = (ulong)Environment.SystemPageSize;
        return Search(pageSize, FeasibleTaskSizes, size =>
        {
            // mmap returns ENOMEM if addr is greater than TASK_SIZE,
            // otherwise it returns EINVAL, because addr isn't aligned to
            // the page size.
            long r = Posix.RawSyscall6(Sysno.Mmap, size - pageSize - 1, 512, 0,
                (ulong)(LinuxAbi.MAP_ANONYMOUS | LinuxAbi.MAP_PRIVATE | LinuxAbi.MAP_FIXED), 0, 0);
            if (r == -EINVAL)
            {
                // A Sentry as host kernel reports EINVAL for the unaligned
                // address before it checks the range. Map the last page.
                return PageFits(size - pageSize, pageSize);
            }
            if (r != -ENOMEM)
            {
                throw new InvalidOperationException($"mmap returned unexpected error: {-r}");
            }
            return false;
        });
    }

    private static bool PageFits(ulong addr, ulong pageSize)
    {
        long r = Posix.RawSyscall6(Sysno.Mmap, addr, pageSize, 0,
            (ulong)(LinuxAbi.MAP_ANONYMOUS | LinuxAbi.MAP_PRIVATE) | MapFixedNoReplace, 0, 0);
        if (r >= 0)
        {
            Posix.RawSyscall6(Sysno.Munmap, (ulong)r, pageSize, 0, 0, 0, 0);
            return true;
        }
        return -r switch
        {
            EEXIST => true,
            ENOMEM => false,
            _ => throw new InvalidOperationException($"mmap of the last page returned unexpected error: {-r}"),
        };
    }

    /// <summary>
    /// Returns the host address space size (Go: searchTaskSize). fits
    /// reports whether the host maps a range that ends at size; it holds for
    /// every size up to the real one. sizes runs from the largest down.
    /// </summary>
    public static ulong Search(ulong pageSize, ReadOnlySpan<ulong> sizes, Func<ulong, bool> fits)
    {
        ulong notFit = 0; // The smallest size that does not fit, or 0 if none.
        foreach (ulong s in sizes)
        {
            if (fits(s))
            {
                return Narrow(pageSize, s, notFit, fits);
            }
            notFit = s;
        }
        // The host has less space than the smallest listed size. A host
        // kernel keeps the lowest pages for itself, so start above 4 GiB.
        ulong lo = 1UL << 32;
        if (!fits(lo))
        {
            throw new InvalidOperationException("None of the address space sizes could be successfully mmaped");
        }
        return Narrow(pageSize, lo, notFit, fits);
    }

    /// <summary>Returns the largest page multiple in [fit, notFit) that fits (Go: narrowTaskSize).</summary>
    private static ulong Narrow(ulong pageSize, ulong fit, ulong notFit, Func<ulong, bool> fits)
    {
        if (notFit == 0 || !fits(fit + pageSize))
        {
            return fit;
        }
        while (notFit - fit > pageSize)
        {
            ulong mid = fit + ((notFit - fit) / 2);
            mid -= mid % pageSize;
            if (fits(mid))
            {
                fit = mid;
            }
            else
            {
                notFit = mid;
            }
        }
        return fit;
    }
}
