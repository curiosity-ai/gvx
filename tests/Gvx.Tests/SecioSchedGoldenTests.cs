// Replays tests/golden/secio and tests/golden/sched, produced by
// oracle/golden_small2.go, and tests the interrupt forwarder.

using System.Text;
using Gvx.Errors;
using Gvx.Secio;
using Version = Gvx.Sentry.Kernel.Version;
using Gvx.Sentry.Kernel.Sched;
using Gvx.Sentry.Platform.Interrupt;

namespace Gvx.Tests;

public sealed class SecioSchedGoldenTests
{
    private static string Err(Errno e) => e switch
    {
        Errno.NOERRNO => "nil",
        GoErr.ReachedLimit => "limit",
        GoErr.EOF => "eof",
        GoErr.UnexpectedEOF => "unexpected",
        GoErr.ShortWrite => "short",
        _ => e.ToString(),
    };

    private static string Hex(ReadOnlySpan<byte> b) => Convert.ToHexStringLower(b);

    /// <summary>Same as the oracle's memWriterAt.</summary>
    private sealed class MemWriterAt(byte[] b) : IWriterAt
    {
        public Errno WriteAt(ReadOnlySpan<byte> src, long off, out int n)
        {
            n = 0;
            if (off >= b.Length)
            {
                return GoErr.ShortWrite;
            }
            n = Math.Min(src.Length, b.Length - (int)off);
            src[..n].CopyTo(b.AsSpan((int)off));
            return n < src.Length ? GoErr.ShortWrite : Errno.NOERRNO;
        }
    }

    /// <summary>Same as the oracle's chunkReader.</summary>
    private sealed class ChunkStream(byte[] data, int chunk) : MemoryStream(data)
    {
        public override int Read(Span<byte> buffer) => base.Read(buffer[..Math.Min(buffer.Length, chunk)]);
    }

    [Fact]
    public void SecioMatchesGo()
    {
        var src = new byte[64];
        for (int i = 0; i < src.Length; i++)
        {
            src[i] = (byte)i;
        }
        int count = 0;
        foreach (var line in Golden.Lines("secio", "vectors.txt"))
        {
            var f = line.Split(' ');
            var sb = new StringBuilder($"{f[0]} {f[1]}");
            switch (f[0])
            {
                case "sr":
                {
                    long off = long.Parse(f[1]), limit = long.Parse(f[2]);
                    var r = limit < 0 ? SectionReader.Offset(new BytesReaderAt(src), off) : SectionReader.Section(new BytesReaderAt(src), off, limit);
                    sb.Append($" {f[2]}");
                    foreach (var op in f[3..])
                    {
                        var buf = new byte[int.Parse(op.Split(':')[0])];
                        var e = r.Read(buf, out int n);
                        sb.Append($" {buf.Length}:{Hex(buf.AsSpan(0, n))}:{Err(e)}");
                    }
                    break;
                }
                case "sw":
                {
                    var dst = new byte[64];
                    long off = long.Parse(f[1]), limit = long.Parse(f[2]);
                    var w = limit < 0 ? SectionWriter.Offset(new MemWriterAt(dst), off) : SectionWriter.Section(new MemWriterAt(dst), off, limit);
                    sb.Append($" {f[2]}");
                    foreach (var op in f[3..^2])
                    {
                        int len = int.Parse(op.Split(':')[0]);
                        var e = w.Write(src.AsSpan(0, len), out int n);
                        sb.Append($" {len}:{n}:{Err(e)}");
                    }
                    sb.Append($" = {Hex(dst)}");
                    break;
                }
                case "fr":
                {
                    // The chunk size is not recorded; FullReader output does not depend on it.
                    var data = src[..int.Parse(f[1])];
                    var r = new FullReader(new ChunkStream(data, 3));
                    foreach (var op in f[2..])
                    {
                        var buf = new byte[int.Parse(op.Split(':')[0])];
                        var e = r.Read(buf, out int n);
                        sb.Append($" {buf.Length}:{Hex(buf.AsSpan(0, n))}:{Err(e)}");
                    }
                    break;
                }
                default:
                    throw new InvalidDataException(line);
            }
            Assert.Equal(line, sb.ToString());
            count++;
        }
        Assert.Equal(200, count);
    }

    private struct ListVisitor(StringBuilder sb) : ICpuVisitor
    {
        public void Visit(ulong cpu) => sb.Append($" {cpu}");
    }

    [Fact]
    public void SchedMatchesGo()
    {
        var lines = Golden.Lines("sched", "vectors.txt");
        Assert.Equal($"version \"{Version.LinuxSysname}\" \"{Version.LinuxRelease()}\" \"{Version.LinuxVersion}\"", lines[0]);
        for (int k = 1; k < lines.Length; k += 2)
        {
            var full = lines[k].Split(' ');
            ulong num = ulong.Parse(full[1]);
            var fs = CPUSet.NewFull(num);
            Assert.Equal($"full {num} {CPUSet.Size(num)} {fs.NumCPUs()} {Hex(fs.Bytes)}", lines[k]);

            var f = lines[k + 1].Split(' ');
            var c = CPUSet.New(num);
            var sb = new StringBuilder($"ops {num}");
            int i = 2;
            for (; f[i][0] == 's'; i++)
            {
                ulong cpu = ulong.Parse(f[i][1..]);
                c.Set(cpu);
                sb.Append($" s{cpu}");
            }
            var cp = c.Copy();
            ulong above = ulong.Parse(f[i][1..]);
            cp.ClearAbove(above);
            sb.Append($" c{above} = {Hex(c.Bytes)} {Hex(cp.Bytes)} {c.NumCPUs()} {cp.NumCPUs()}");
            var v = new ListVisitor(sb);
            c.ForEachCPU(ref v);
            Assert.Equal(lines[k + 1], sb.ToString());
        }
    }

    private sealed class Counter : IReceiver
    {
        public int Count;

        public void NotifyInterrupt() => Count++;
    }

    [Fact]
    public void ForwarderFollowsGoStateMachine()
    {
        var dst = new Counter();
        var f = new Forwarder { Dst = dst };
        f.Preempt();
        Assert.Equal(0, dst.Count);
        Assert.True(f.Enable());
        f.NotifyInterrupt();
        f.Preempt();
        Assert.Equal(2, dst.Count);
        Assert.Equal("already forwarding interrupts", Assert.Throws<InvalidOperationException>(() => f.Enable()).Message);
        f.Disable();
        f.NotifyInterrupt();
        f.NotifyInterrupt();
        f.Preempt();
        Assert.Equal(2, dst.Count);
        Assert.False(f.Enable());
        Assert.True(f.Enable());
    }
}
