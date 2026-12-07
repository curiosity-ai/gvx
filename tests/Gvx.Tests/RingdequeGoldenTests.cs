using Gvx.Ringdeque;

namespace Gvx.Tests;

/// <summary>Replays tests/golden/ringdeque (pkg/ringdeque).</summary>
public sealed class RingdequeGoldenTests
{
    [Fact]
    public void ReplaysGoTrace()
    {
        Deque<ulong> d = default;
        string[] lines = Golden.Lines("ringdeque", "trace.txt");
        for (int i = 0; i < lines.Length; i += 2)
        {
            string[] f = lines[i].Split(' ');
            switch (f[0])
            {
                case "pf": d.PushFront(ulong.Parse(f[1])); break;
                case "pb": d.PushBack(ulong.Parse(f[1])); break;
                case "clear": d.Clear(); break;
                case "nop": break;
                case "popf": Assert.Equal(ulong.Parse(f[1]), d.PopFront()); break;
                case "popb": Assert.Equal(ulong.Parse(f[1]), d.PopBack()); break;
                case "rf":
                    d.PeekFrontRef() += 1;
                    d.RemoveFront();
                    break;
                case "rb":
                    d.PeekBackRef() += 1;
                    d.RemoveBack();
                    break;
                default: Assert.Fail($"unknown line {lines[i]}"); break;
            }
            string got = d.Empty()
                ? $"= {d.Len()} true - -"
                : $"= {d.Len()} false {d.PeekFront()} {d.PeekBack()}";
            Assert.True(lines[i + 1] == got, $"line {i + 2}: want {lines[i + 1]}\n got {got}");
        }
        Assert.Equal(40000, lines.Length);
    }

    [Fact]
    public void PeekOfEmptyThrowsLikeGoPanics()
    {
        Deque<int> d = default;
        Assert.Equal("peek of empty Deque", Assert.Throws<InvalidOperationException>(() => d.PeekFront()).Message);
        d.PushBack(1);
        d.PopBack();
        Assert.Throws<InvalidOperationException>(() => d.PopBack());
    }

    [Fact]
    public void SteadyStateDoesNotAllocate()
    {
        Deque<long> d = default;
        for (int i = 0; i < 64; i++)
        {
            d.PushBack(i);
        }
        // Grow once to 128 slots; the loop below then never expands.
        d.PushBack(64);
        d.PopFront();
        long before = GC.GetAllocatedBytesForCurrentThread();
        long sum = 0;
        for (int i = 0; i < 10000; i++)
        {
            d.PushBack(i);
            sum += d.PopFront();
        }
        Assert.Equal(0, GC.GetAllocatedBytesForCurrentThread() - before);
        Assert.True(sum > 0);
    }
}
