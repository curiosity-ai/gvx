using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Gvx.Aio;
using Gvx.Errors;
using Gvx.Interop;
using Microsoft.Win32.SafeHandles;
using AioFuncs = Gvx.Aio.Aio;

namespace Gvx.Tests;

/// <summary>Replays pkg/aio vectors from tests/golden/aio.</summary>
public sealed class AioGoldenTests
{
    private const int Slot = 4096;
    private const int Slots = 18;

    private static string Err(Errno e) => e == Errno.NOERRNO ? "nil" : ((int)e).ToString(CultureInfo.InvariantCulture);

    private static string List(List<Completion> cs) =>
        string.Join(',', cs.OrderBy(c => c.ID).Select(c => $"{c.ID}:{c.Result}"));

    [Fact]
    public void MatchesGoVectors()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "golden data comes from Linux AIO");
        string dir = Directory.CreateTempSubdirectory("gvx-aio-").FullName;
        using HostBuffer hb = HostBuffer.Allocate(Slots * Slot);
        Span<byte> buf = hb.Span(0, Slots * Slot);
        try
        {
            string path = Path.Combine(dir, "data");
            var init = new byte[16 * Slot];
            for (int i = 0; i < init.Length; i++)
            {
                init[i] = (byte)(i * 17 + 3);
            }
            File.WriteAllBytes(path, init);
            using SafeFileHandle h = File.OpenHandle(path, FileMode.Open, FileAccess.ReadWrite);
            int fd = (int)h.DangerousGetHandle();
            IQueue? q = null;
            var cs = new List<Completion>();
            var keep = new List<Iovec[]>();
            int count = 0;
            foreach (string line in Golden.Lines("aio", "vectors.txt"))
            {
                string[] f = line.Split(' ');
                string got;
                switch (f[0])
                {
                    case "new":
                    {
                        long cap = long.Parse(f[2], CultureInfo.InvariantCulture);
                        Errno e = Errno.NOERRNO;
                        switch (f[1])
                        {
                            case "go":
                                q = GoQueue.New(cap);
                                break;
                            case "serial":
                                q = GoQueue.NewSerial(cap);
                                break;
                            default:
                                e = AioFuncs.NewLinuxQueue(cap, out q);
                                Assert.IsType<LinuxQueue>(q);
                                break;
                        }
                        got = $"new {f[1]} {cap} {Err(e)}";
                        break;
                    }
                    case "cap":
                        got = $"cap {q!.Cap()}";
                        break;
                    case "req":
                    {
                        ulong id = ulong.Parse(f[1], CultureInfo.InvariantCulture);
                        string op = f[2];
                        long fileOff = long.Parse(f[4], CultureInfo.InvariantCulture);
                        int bufOff = int.Parse(f[5], CultureInfo.InvariantCulture);
                        int[] lens = [.. f[6].Split(',').Select(s => int.Parse(s, CultureInfo.InvariantCulture))];
                        Iovec[] iovs = GC.AllocateArray<Iovec>(lens.Length, pinned: true);
                        int p = bufOff;
                        for (int v = 0; v < lens.Length; v++)
                        {
                            iovs[v] = new Iovec { Base = lens[v] > 0 ? hb.Address + p : 0, Len = (ulong)lens[v] };
                            p += lens[v];
                        }
                        if (op is "w" or "wv")
                        {
                            for (int j = bufOff; j < p; j++)
                            {
                                buf[j] = (byte)((int)id + j * 5);
                            }
                        }
                        nint at = hb.Address + bufOff;
                        int fdArg = fd;
                        switch (op)
                        {
                            case "r":
                                AioFuncs.Read(q!, id, fdArg, fileOff, at, lens[0]);
                                break;
                            case "w":
                                AioFuncs.Write(q!, id, fdArg, fileOff, at, lens[0]);
                                break;
                            case "rv":
                                AioFuncs.Readv(q!, id, fdArg, fileOff, Marshal.UnsafeAddrOfPinnedArrayElement(iovs, 0), iovs.Length);
                                break;
                            default:
                                AioFuncs.Writev(q!, id, fdArg, fileOff, Marshal.UnsafeAddrOfPinnedArrayElement(iovs, 0), iovs.Length);
                                break;
                        }
                        keep.Add(iovs);
                        got = line;
                        break;
                    }
                    case "wait":
                    {
                        long k = long.Parse(f[1], CultureInfo.InvariantCulture);
                        cs.Clear();
                        Errno e = q!.Wait(cs, k);
                        keep.Clear();
                        got = $"wait {k} {Err(e)} {List(cs)}";
                        break;
                    }
                    case "state":
                    {
                        byte[] content = File.ReadAllBytes(path);
                        got = $"state {Convert.ToHexStringLower(SHA256.HashData(buf))} {content.Length}:{Convert.ToHexStringLower(SHA256.HashData(content))}";
                        break;
                    }
                    case "badfd":
                    {
                        AioFuncs.Read(q!, 999, -1, 0, hb.Address, 8);
                        cs.Clear();
                        Errno e = q!.Wait(cs, 1);
                        q.Destroy();
                        got = $"badfd {Err(e)} {List(cs)}";
                        break;
                    }
                    case "newlinux":
                    {
                        long cap = (long)ulong.Parse(f[1], CultureInfo.InvariantCulture);
                        string res;
                        try
                        {
                            Errno e = AioFuncs.NewLinuxQueue(cap, out IQueue? lq);
                            lq?.Destroy();
                            res = Err(e);
                        }
                        catch (AioException ex)
                        {
                            res = "other:" + ex.Message.Replace(' ', '_');
                        }
                        got = $"newlinux {f[1]} {res}";
                        break;
                    }
                    default:
                    {
                        long res = long.Parse(f[1], CultureInfo.InvariantCulture);
                        got = $"cerr {res} {Err(new Completion(1, res).Err())}";
                        break;
                    }
                }
                Assert.Equal(line, got);
                count++;
            }
            Assert.True(count > 300, $"only {count} vectors");
        }
        finally
        {
            Directory.Delete(dir, true);
        }
    }

    [Fact]
    public void LinuxQueueWaitDoesNotAllocate()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "Linux AIO");
        string dir = Directory.CreateTempSubdirectory("gvx-aio-").FullName;
        using HostBuffer hb = HostBuffer.Allocate(4 * Slot);
        try
        {
            string path = Path.Combine(dir, "data");
            File.WriteAllBytes(path, new byte[16 * Slot]);
            using SafeFileHandle h = File.OpenHandle(path, FileMode.Open, FileAccess.ReadWrite);
            int fd = (int)h.DangerousGetHandle();
            Assert.Equal(Errno.NOERRNO, AioFuncs.NewLinuxQueue(4, out IQueue? q));
            var cs = new List<Completion>(16);
            try
            {
                long bytes = Alloc.Min(() =>
                {
                    for (int i = 0; i < 50; i++)
                    {
                        for (int j = 0; j < 4; j++)
                        {
                            AioFuncs.Read(q!, (ulong)j, fd, j * Slot, hb.Address + j * Slot, Slot);
                        }
                        cs.Clear();
                        q!.Wait(cs, 4);
                    }
                });
                Assert.Equal(0, bytes);
                Assert.Equal(4, cs.Count);
            }
            finally
            {
                q!.Destroy();
            }
        }
        finally
        {
            Directory.Delete(dir, true);
        }
    }

    [Fact]
    public void LinuxQueueRejectsUnknownOps()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "Linux AIO");
        Assert.Equal(Errno.NOERRNO, AioFuncs.NewLinuxQueue(1, out IQueue? q));
        try
        {
            Assert.Throws<InvalidOperationException>(() => q!.Add(new Request { Op = (Op)9 }));
        }
        finally
        {
            q!.Destroy();
        }
    }

    // Wait runs requests inline while workers may take them too; a lost
    // wakeup between the two shows up as a hang within a few thousand batches.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void GoQueueSurvivesManyBatches(bool serial)
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "Linux host I/O");
        string dir = Directory.CreateTempSubdirectory("gvx-aio-").FullName;
        using HostBuffer hb = HostBuffer.Allocate(4 * Slot);
        try
        {
            string path = Path.Combine(dir, "data");
            File.WriteAllBytes(path, new byte[16 * Slot]);
            using SafeFileHandle h = File.OpenHandle(path, FileMode.Open, FileAccess.ReadWrite);
            int fd = (int)h.DangerousGetHandle();
            GoQueue q = serial ? GoQueue.NewSerial(4) : GoQueue.New(4);
            var cs = new List<Completion>(8);
            bool ok = true;
            var t = new Thread(() =>
            {
                for (int iter = 0; iter < 50000 && ok; iter++)
                {
                    for (int j = 0; j < 4; j++)
                    {
                        AioFuncs.Read(q, (ulong)j, fd, j * Slot, hb.Address + j * Slot, Slot);
                    }
                    cs.Clear();
                    q.Wait(cs, 4);
                    ok = cs.Count == 4 && cs.All(c => c.Result == Slot);
                }
            });
            t.Start();
            Assert.True(t.Join(TimeSpan.FromMinutes(2)), "GoQueue.Wait hung");
            Assert.True(ok);
            q.Destroy();
        }
        finally
        {
            Directory.Delete(dir, true);
        }
    }
}
