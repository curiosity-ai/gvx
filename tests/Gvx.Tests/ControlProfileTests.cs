// Tests the profile data that Gvx.Sentry.Control.Profile writes in place of
// Go's runtime/pprof output (docs/port/divergences.md): gzipped
// profile.proto files with Go's sample types, and a stack dump for the
// goroutine profile.

using System.IO.Compression;
using Google.Protobuf;
using Gvx.Sentry.Control;
using Gvx.Sentry.Control.Controlapi;
using Microsoft.Win32.SafeHandles;

namespace Gvx.Tests;

public sealed class ControlProfileTests
{
    // A writable temporary file and a function that reads what it holds.
    private static (SafeFileHandle Handle, Func<byte[]> Read) Tmp()
    {
        string path = Path.Combine(Path.GetTempPath(), $"ctl-profile-{Guid.NewGuid():N}");
        SafeFileHandle h = File.OpenHandle(path, FileMode.CreateNew, FileAccess.Write);
        return (h, () =>
        {
            byte[] b = File.ReadAllBytes(path);
            File.Delete(path);
            return b;
        });
    }

    // Decodes a gzipped profile.proto: its sample types as "type/unit", the
    // values of its samples, its period type, and its period.
    private static (List<string> Types, List<List<long>> Samples, string PeriodType, long Period) Decode(byte[] gz)
    {
        using var z = new GZipStream(new MemoryStream(gz), CompressionMode.Decompress);
        using var raw = new MemoryStream();
        z.CopyTo(raw);
        var strings = new List<string>();
        var types = new List<(long, long)>();
        var samples = new List<List<long>>();
        (long, long) periodType = default;
        long period = 0;
        static (long, long) ValueType(Google.Protobuf.ByteString b)
        {
            var i = new CodedInputStream(b.ToByteArray());
            long t = 0, u = 0;
            for (uint tag; (tag = i.ReadTag()) != 0;)
            {
                switch (WireFormat.GetTagFieldNumber(tag))
                {
                    case 1:
                        t = i.ReadInt64();
                        break;
                    case 2:
                        u = i.ReadInt64();
                        break;
                    default:
                        i.SkipLastField();
                        break;
                }
            }
            return (t, u);
        }
        var input = new CodedInputStream(raw.ToArray());
        for (uint tag; (tag = input.ReadTag()) != 0;)
        {
            switch (WireFormat.GetTagFieldNumber(tag))
            {
                case 1:
                    types.Add(ValueType(input.ReadBytes()));
                    break;
                case 2:
                    {
                        var si = new CodedInputStream(input.ReadBytes().ToByteArray());
                        var values = new List<long>();
                        for (uint st; (st = si.ReadTag()) != 0;)
                        {
                            Assert.Equal(2, WireFormat.GetTagFieldNumber(st));
                            var pi = new CodedInputStream(si.ReadBytes().ToByteArray());
                            while (!pi.IsAtEnd)
                            {
                                values.Add(pi.ReadInt64());
                            }
                        }
                        samples.Add(values);
                        break;
                    }
                case 6:
                    strings.Add(input.ReadString());
                    break;
                case 11:
                    periodType = ValueType(input.ReadBytes());
                    break;
                case 12:
                    period = input.ReadInt64();
                    break;
                default:
                    input.SkipLastField();
                    break;
            }
        }
        Assert.Equal("", strings[0]);
        return (
            types.Select(t => strings[(int)t.Item1] + "/" + strings[(int)t.Item2]).ToList(),
            samples,
            strings[(int)periodType.Item1] + "/" + strings[(int)periodType.Item2],
            period);
    }

    [Fact]
    public void WritesPprofProfiles()
    {
        Profile p = Profile.NewProfile(null!);
        {
            var (h, read) = Tmp();
            p.CPU(new CPUProfileOpts { Files = [h], Duration = 20_000_000 }, new());
            var d = Decode(read());
            Assert.Equal(["samples/count", "cpu/nanoseconds"], d.Types);
            Assert.Single(d.Samples);
            Assert.Equal(2, d.Samples[0].Count);
            Assert.True(d.Samples[0][1] >= 0);
            Assert.Equal(("cpu/nanoseconds", 10_000_000L), (d.PeriodType, d.Period));
        }
        {
            var (h, read) = Tmp();
            p.Heap(new HeapProfileOpts { Files = [h] }, new());
            var d = Decode(read());
            Assert.Equal(["alloc_objects/count", "alloc_space/bytes", "inuse_objects/count", "inuse_space/bytes"], d.Types);
            Assert.True(d.Samples[0][1] > 0 && d.Samples[0][3] > 0);
            Assert.Equal(("space/bytes", 524288L), (d.PeriodType, d.Period));
        }
        {
            var (h, read) = Tmp();
            p.Block(new BlockProfileOpts { Files = [h], Duration = 1_000_000 }, new());
            var d = Decode(read());
            Assert.Equal(["contentions/count", "delay/nanoseconds"], d.Types);
            Assert.Equal(("contentions/count", 10L), (d.PeriodType, d.Period));
        }
        {
            var (h, read) = Tmp();
            p.Mutex(new MutexProfileOpts { Files = [h], Duration = 1_000_000, Fraction = 5 }, new());
            var d = Decode(read());
            Assert.Equal(["contentions/count", "delay/nanoseconds"], d.Types);
            Assert.Equal(("contentions/count", 5L), (d.PeriodType, d.Period));
        }
        {
            var (h, read) = Tmp();
            p.Goroutine(new GoroutineProfileOpts { Files = [h] }, new());
            string text = System.Text.Encoding.UTF8.GetString(read());
            Assert.StartsWith("goroutine ", text, StringComparison.Ordinal);
            Assert.Contains("WritesPprofProfiles", text, StringComparison.Ordinal);
        }
        // Stop ends a profile at once.
        p.Stop();
        {
            var (h, read) = Tmp();
            var sw = System.Diagnostics.Stopwatch.StartNew();
            p.CPU(new CPUProfileOpts { Files = [h], Duration = 60_000_000_000 }, new());
            Assert.True(sw.Elapsed < TimeSpan.FromSeconds(30));
            Assert.NotEmpty(read());
        }
    }
}
