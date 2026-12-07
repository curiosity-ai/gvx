// Tests for pkg/refs, internal/weakmap, and pkg/tcpip/transport/tcpconntrack
// (golden data: tests/golden/stackdeps, from oracle/golden_tcpip_stackdeps.go).

using System.Runtime.CompilerServices;
using Gvx.Internal.Weakmap;
using Gvx.Refs;
using Gvx.Tcpip.Header;
using Gvx.Tcpip.Transport.Tcpconntrack;
using static Gvx.Tests.TcpipGolden;
using RefsPkg = Gvx.Refs.Refs;

namespace Gvx.Tests;

/// <summary>Tests that change the global refs leak mode run alone.</summary>
[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class RefsLeakModeCollection
{
    public const string Name = "refs leak mode";
}

[Collection(RefsLeakModeCollection.Name)]
public class StackDepsTests
{
    private static string TcbOut(Result r, in TCB t) =>
        $"{(long)r}/{(long)t.State()}/{B(t.IsAlive())}/{t.OriginalSendSequenceNumber().Raw}/{t.ReplySendSequenceNumber().Raw}/{B(t.IsEmpty())}";

    [Fact]
    public void Golden()
    {
        Replay("stackdeps", "stackdeps.txt", 400, new()
        {
            ["leakset"] = f =>
            {
                string v = f[1].Trim('"');
                return RefsPkg.TrySetLeakMode(v, out LeakMode m)
                    ? $"{(uint)m} {m.String()}"
                    : $"err {Q($"invalid ref leak mode \"{v}\"")}";
            },
            ["leakstr"] = f =>
            {
                try
                {
                    return ((LeakMode)L(f[1])).String();
                }
                catch (InvalidOperationException e)
                {
                    return "panic " + e.Message;
                }
            },
            ["tcb"] = f =>
            {
                TCB tcb = default;
                var outs = new List<string>();
                foreach (string seg in f[1].Split(','))
                {
                    string[] p = seg.Split(':');
                    byte[] b = Unhex(p[1]);
                    long dl = L(p[2]);
                    Result r = p[0] switch
                    {
                        "i" => tcb.Init(new TCP(b), dl),
                        "r" => tcb.UpdateStateReply(new TCP(b), dl),
                        _ => tcb.UpdateStateOriginal(new TCP(b), dl),
                    };
                    outs.Add(TcbOut(r, tcb));
                }
                return string.Join(",", outs);
            },
            ["empty"] = f =>
            {
                TCB t = default;
                return $"{B(t.IsEmpty())} {B(t.IsAlive())} {(long)t.State()}";
            },
        });
    }

    private sealed class Owner(int id)
    {
        public int Id = id;
    }

    [Fact]
    public void WeakMapStoreLoadDelete()
    {
        var m = new Map<Owner, int>();
        Assert.False(m.Load(null, out _));
        m.Store(null, 42);
        Assert.Equal(0, m.Len());

        Owner k1 = new(1), k2 = new(2);
        m.Store(k1, 10);
        m.Store(k1, 11);
        m.Store(k2, 20);
        Assert.Equal(2, m.Len());
        Assert.True(m.Load(k1, out int v) && v == 11);
        Assert.True(m.Load(k2, out v) && v == 20);
        Assert.True(m.Delete(k1, out v) && v == 11);
        Assert.False(m.Delete(k1, out _));
        Assert.Equal(1, m.Len());
        GC.KeepAlive(k1);
        GC.KeepAlive(k2);
    }

    [Fact]
    public void WeakMapLoadOrStoreAndUpdate()
    {
        var m = new Map<Owner, string>();
        var k = new Owner(7);
        int calls = 0;
        Assert.Equal("first", m.LoadOrStore(k, () => { calls++; return "first"; }, out bool loaded));
        Assert.False(loaded);
        Assert.Equal("first", m.LoadOrStore(k, () => { calls++; return "second"; }, out loaded));
        Assert.True(loaded);
        Assert.Equal(1, calls);

        m.Update(k, (old, exists) =>
        {
            Assert.True(exists);
            Assert.Equal("first", old);
            return ("updated", true);
        });
        Assert.True(m.Load(k, out string? s) && s == "updated");
        m.Update(k, (_, _) => (string.Empty, false));
        Assert.False(m.Load(k, out _));
        Assert.Equal(0, m.Len());
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void StoreTemporaryKeys(Map<Owner, int> m, int n)
    {
        for (int i = 0; i < n; i++)
        {
            m.Store(new Owner(i), i);
        }
    }

    [Fact]
    public void WeakMapDropsCollectedKeys()
    {
        var m = new Map<Owner, int>();
        var live = new Owner(-1);
        m.Store(live, -1);
        StoreTemporaryKeys(m, 100);
        for (int i = 0; i < 50 && m.Len() > 1; i++)
        {
            GC.Collect();
            GC.WaitForPendingFinalizers();
        }
        Assert.Equal(1, m.Len());
        Assert.True(m.Load(live, out int v) && v == -1);
    }

    private sealed class Counted : ICheckedObject
    {
        public AtomicRefCount Refs;
        public int Destroyed;

        public string RefType() => "tests.Counted";

        public string LeakMessage() => AtomicRefCount.LeakMessage(this, Refs.ReadRefs());

        public bool LogRefs() => false;

        public void DecRef()
        {
            if (Refs.DecRef(this))
            {
                Destroyed++;
            }
        }
    }

    [Fact]
    public void RefCountTemplateAndLeakCheck()
    {
        LeakMode saved = RefsPkg.GetLeakMode();
        RefsPkg.SetLeakMode(LeakMode.LeaksPanic);
        try
        {
            int baseline = RefsPkg.LiveObjects();
            var c = new Counted();
            c.Refs.InitRefs(c);
            Assert.Equal(baseline + 1, RefsPkg.LiveObjects());
            c.Refs.IncRef(c);
            Assert.True(c.Refs.TryIncRef(c));
            Assert.Equal(3, c.Refs.ReadRefs());
            c.DecRef();
            c.DecRef();
            Assert.Equal(0, c.Destroyed);
            c.DecRef();
            Assert.Equal(1, c.Destroyed);
            Assert.Equal(baseline, RefsPkg.LiveObjects());
            Assert.False(c.Refs.TryIncRef(c));
            Assert.Throws<InvalidOperationException>(() => c.Refs.IncRef(c));

            var leaked = new Counted();
            leaked.Refs.InitRefs(leaked);
            var e = Assert.Throws<InvalidOperationException>(RefsPkg.DoRepeatedLeakCheck);
            Assert.Contains("reference count of 1 instead of 0", e.Message);
            leaked.DecRef();
        }
        finally
        {
            RefsPkg.SetLeakMode(saved);
        }
    }
}
