using System.Globalization;
using Gvx.Errors;
using Gvx.Sentry.Kernel.Futex;
using Gvx.Sentry.Memmap;
using FxWaiter = Gvx.Sentry.Kernel.Futex.Waiter;

namespace Gvx.Tests;

/// <summary>Replays tests/golden/futex/scripts.txt (oracle/golden_futex.go).</summary>
public sealed class FutexGoldenTests
{
    private const ulong Fault = 0xf0000000;

    internal sealed class StubMappable : IMappable
    {
        public Errno AddMapping(IContext ctx, IMappingSpace ms, AddrRange ar, ulong offset, bool writable) => Errno.NOERRNO;

        public void RemoveMapping(IContext ctx, IMappingSpace ms, AddrRange ar, ulong offset, bool writable)
        {
        }

        public Errno CopyMapping(IContext ctx, IMappingSpace ms, AddrRange srcAR, AddrRange dstAR, ulong offset, bool writable) => Errno.NOERRNO;

        public Errno Translate(IContext ctx, MappableRange required, MappableRange optional, AccessType at, out Translation[] ts, out bool busError)
        {
            ts = [];
            busError = false;
            return Errno.NOERRNO;
        }

        public bool MayUseHugepages() => false;

        public Errno InvalidateUnsavable(IContext ctx) => Errno.NOERRNO;
    }

    internal sealed class CountingIdentity : IMappingIdentity
    {
        public int Refs;

        public void IncRef() => Refs++;

        public void DecRef(IContext ctx) => Refs--;

        public string MappedName(IContext ctx) => "";

        public ulong DeviceID() => 0;

        public ulong InodeID() => 0;

        public Errno Msync(IContext ctx, MappableRange mr) => Errno.NOERRNO;
    }

    /// <summary>A futex target over a sparse word memory, matching fxTarget.</summary>
    internal sealed class FakeTarget : NoTask, ITarget
    {
        private readonly IContext _ctx = Context.Background();
        public readonly Dictionary<ulong, uint> Mem = [];
        public readonly IMappable[] Maps = [new StubMappable(), new StubMappable()];
        internal readonly CountingIdentity[] Ids = [new(), new()];

        public object? Value(object key) => _ctx.Value(key);

        public uint Get(ulong a) => Mem.TryGetValue(a, out uint v) ? v : 0;

        public Errno SwapUint32(Addr addr, uint value, out uint old)
        {
            old = 0;
            if (addr.Value >= Fault)
            {
                return Errno.EFAULT;
            }
            old = Get(addr.Value);
            Mem[addr.Value] = value;
            return Errno.NOERRNO;
        }

        public Errno CompareAndSwapUint32(Addr addr, uint old, uint value, out uint prev)
        {
            prev = 0;
            if (addr.Value >= Fault)
            {
                return Errno.EFAULT;
            }
            prev = Get(addr.Value);
            if (prev == old)
            {
                Mem[addr.Value] = value;
            }
            return Errno.NOERRNO;
        }

        public Errno LoadUint32(Addr addr, out uint value)
        {
            value = 0;
            if (addr.Value >= Fault)
            {
                return Errno.EFAULT;
            }
            value = Get(addr.Value);
            return Errno.NOERRNO;
        }

        public Errno GetSharedKey(Addr addr, out Key key)
        {
            key = default;
            ulong a = addr.Value;
            if (a >= Fault)
            {
                return Errno.EFAULT;
            }
            if (a is >= 0x10000 and < 0x30000)
            {
                int i = (int)(a - 0x10000) >> 16;
                Ids[i].IncRef();
                key = new Key { Kind = KeyKind.KindSharedMappable, Mappable = Maps[i], MappingIdentity = Ids[i], Offset = a & 0xffff };
                return Errno.NOERRNO;
            }
            key = new Key { Kind = KeyKind.KindSharedPrivate, Offset = a };
            return Errno.NOERRNO;
        }
    }

    private static string Err(Errno e) => e == Errno.NOERRNO ? "ok" : e.Message();

    private static string T(bool b) => b ? "true" : "false";

    private static string Hex(uint v) => "0x" + v.ToString("x", CultureInfo.InvariantCulture);

    [Fact]
    public void ScriptsMatchGo()
    {
        FakeTarget? t = null;
        Manager? m = null;
        SortedDictionary<int, FxWaiter> waiters = [];
        int n = 0;
        foreach (string line in Golden.Lines("futex", "scripts.txt"))
        {
            if (line == "new")
            {
                t = new FakeTarget();
                m = null;
                waiters.Clear();
                continue;
            }
            int sep = line.IndexOf(" => ", StringComparison.Ordinal);
            string want = line[(sep + 4)..];
            string[] f = line[..sep].Split(' ');
            // The oracle forks the manager in half the scripts; both behave the same.
            m ??= Manager.NewManager();
            ulong U(int i) => ulong.Parse(f[i], CultureInfo.InvariantCulture);
            uint W(int i) => uint.Parse(f[i], CultureInfo.InvariantCulture);
            long L(int i) => long.Parse(f[i], CultureInfo.InvariantCulture);
            bool B(int i) => f[i] == "true";
            string res;
            switch (f[0])
            {
                case "wait":
                {
                    var w = FxWaiter.NewWaiter();
                    Errno e = m.WaitPrepare(w, t!, new Addr(U(2)), B(3), W(4), W(5));
                    if (e == Errno.NOERRNO)
                    {
                        waiters[(int)L(1)] = w;
                    }
                    res = Err(e);
                    break;
                }
                case "wake":
                {
                    Errno e = m.Wake(t!, new Addr(U(1)), B(2), W(3), L(4), out long c);
                    res = $"{c} {Err(e)}";
                    break;
                }
                case "requeuecmp":
                {
                    Errno e = m.RequeueCmp(t!, new Addr(U(1)), new Addr(U(2)), B(3), W(4), L(5), L(6), out long c);
                    res = $"{c} {Err(e)}";
                    break;
                }
                case "requeue":
                {
                    Errno e = m.Requeue(t!, new Addr(U(1)), new Addr(U(2)), B(3), L(4), L(5), out long c);
                    res = $"{c} {Err(e)}";
                    break;
                }
                case "wakeop":
                {
                    Errno e = m.WakeOp(t!, new Addr(U(1)), new Addr(U(2)), B(3), L(4), L(5), W(6), out long c);
                    res = $"{c} {Err(e)} {t!.Get(U(2))}";
                    break;
                }
                case "lockpi":
                {
                    var w = FxWaiter.NewWaiter();
                    bool tryLock = B(5);
                    Errno e = m.LockPI(w, t!, new Addr(U(2)), W(3), B(4), tryLock, out bool ok);
                    if (e == Errno.NOERRNO && !ok && !tryLock)
                    {
                        waiters[(int)L(1)] = w;
                    }
                    res = $"{T(ok)} {Err(e)} {Hex(t!.Get(U(2)))}";
                    break;
                }
                case "unlockpi":
                {
                    Errno e = m.UnlockPI(t!, new Addr(U(1)), W(2), B(3));
                    res = $"{Err(e)} {Hex(t!.Get(U(1)))}";
                    break;
                }
                case "store":
                    if (U(1) < Fault)
                    {
                        t!.Mem[U(1)] = W(2);
                    }
                    res = "ok";
                    break;
                case "complete":
                {
                    int k = (int)L(1);
                    if (k < 0)
                    {
                        res = "ok";
                        break;
                    }
                    FxWaiter w = waiters[k];
                    bool woken = w.C.Pending;
                    m.WaitComplete(w, t!);
                    waiters.Remove(k);
                    res = T(woken);
                    break;
                }
                default:
                    throw new FormatException(f[0]);
            }
            string st = string.Join(' ', waiters.Select(kv => $"{kv.Key}{(kv.Value.C.Pending ? "w" : "-")}"));
            string got = $"{res} | [{st}] {t!.Ids[0].Refs} {t.Ids[1].Refs}";
            if (got != want)
            {
                Assert.Fail($"line {n}: {line[..sep]}\n got: {got}\nwant: {want}");
            }
            n++;
        }
        Assert.True(n > 7000);
    }

    [Fact]
    public void BucketIndexMatchesHash()
    {
        // (0x400 + 0x1 + 0) % 1024.
        Assert.Equal(1UL, Manager.BucketIndexForAddr(new Addr(0x1000)));
    }

    [Fact]
    public void WaitWakeCompleteDoesNotAllocate()
    {
        var t = new FakeTarget();
        t.Mem[0x1000] = 0;
        Manager m = Manager.NewManager();
        FxWaiter w = FxWaiter.NewWaiter();
        long woken = 0;
        for (int round = 0; round < 2; round++)
        {
            long before = GC.GetAllocatedBytesForCurrentThread();
            for (int i = 0; i < 1000; i++)
            {
                m.WaitPrepare(w, t, new Addr(0x1000), true, 0, ~0u);
                m.Wake(t, new Addr(0x1000), true, ~0u, 1, out long c);
                woken += c;
                m.WaitComplete(w, t);
            }
            long allocated = GC.GetAllocatedBytesForCurrentThread() - before;
            if (round == 1)
            {
                Assert.Equal(0, allocated);
            }
        }
        Assert.Equal(2000, woken);
    }
}
