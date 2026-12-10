// The closest .NET equivalent of the runtime/pprof output that
// pkg/sentry/control/pprof.go writes: gzipped profile.proto files with Go's
// sample types, whose one sample holds .NET runtime totals without stacks
// (see docs/port/divergences.md).

using System.Diagnostics;
using System.IO.Compression;
using Google.Protobuf;
using Microsoft.Win32.SafeHandles;
using PbByteString = Google.Protobuf.ByteString;

namespace Gvx.Sentry.Control;

/// <summary>Writes pprof profile.proto files (github.com/google/pprof/proto/profile.proto).</summary>
internal static class PprofWriter
{
    /// <summary>A pprof value type: a type and a unit.</summary>
    internal readonly record struct ValueType(string Type, string Unit);

    /// <summary>
    /// Encodes a profile with one sample (no locations) of values, which
    /// match sampleTypes, and gzips it, as pprof files are.
    /// </summary>
    internal static byte[] Encode(ValueType[] sampleTypes, long[] values, ValueType periodType, long period, long timeNanos, long durationNanos)
    {
        // String 0 is always "".
        var strings = new List<string> { "" };
        long Str(string s)
        {
            int i = strings.IndexOf(s);
            if (i < 0)
            {
                strings.Add(s);
                i = strings.Count - 1;
            }
            return i;
        }
        using var raw = new MemoryStream();
        var o = new CodedOutputStream(raw, leaveOpen: true);
        void WriteValueType(int field, ValueType v)
        {
            using var b = new MemoryStream();
            var bo = new CodedOutputStream(b, leaveOpen: true);
            bo.WriteTag(1, WireFormat.WireType.Varint);
            bo.WriteInt64(Str(v.Type));
            bo.WriteTag(2, WireFormat.WireType.Varint);
            bo.WriteInt64(Str(v.Unit));
            bo.Flush();
            o.WriteTag(field, WireFormat.WireType.LengthDelimited);
            o.WriteBytes(PbByteString.CopyFrom(b.ToArray()));
        }
        foreach (ValueType t in sampleTypes)
        {
            WriteValueType(1, t);
        }
        {
            // Sample: field 2 holds the packed values.
            using var packed = new MemoryStream();
            var po = new CodedOutputStream(packed, leaveOpen: true);
            foreach (long v in values)
            {
                po.WriteInt64(v);
            }
            po.Flush();
            using var sample = new MemoryStream();
            var so = new CodedOutputStream(sample, leaveOpen: true);
            so.WriteTag(2, WireFormat.WireType.LengthDelimited);
            so.WriteBytes(PbByteString.CopyFrom(packed.ToArray()));
            so.Flush();
            o.WriteTag(2, WireFormat.WireType.LengthDelimited);
            o.WriteBytes(PbByteString.CopyFrom(sample.ToArray()));
        }
        long periodTypeType = Str(periodType.Type);
        long periodTypeUnit = Str(periodType.Unit);
        foreach (string s in strings)
        {
            o.WriteTag(6, WireFormat.WireType.LengthDelimited);
            o.WriteString(s);
        }
        o.WriteTag(9, WireFormat.WireType.Varint);
        o.WriteInt64(timeNanos);
        o.WriteTag(10, WireFormat.WireType.Varint);
        o.WriteInt64(durationNanos);
        {
            using var b = new MemoryStream();
            var bo = new CodedOutputStream(b, leaveOpen: true);
            bo.WriteTag(1, WireFormat.WireType.Varint);
            bo.WriteInt64(periodTypeType);
            bo.WriteTag(2, WireFormat.WireType.Varint);
            bo.WriteInt64(periodTypeUnit);
            bo.Flush();
            o.WriteTag(11, WireFormat.WireType.LengthDelimited);
            o.WriteBytes(PbByteString.CopyFrom(b.ToArray()));
        }
        o.WriteTag(12, WireFormat.WireType.Varint);
        o.WriteInt64(period);
        o.Flush();
        using var gz = new MemoryStream();
        using (var z = new GZipStream(gz, CompressionLevel.Optimal, leaveOpen: true))
        {
            z.Write(raw.ToArray());
        }
        return gz.ToArray();
    }

    /// <summary>Writes data to output; the caller closes it.</summary>
    internal static void WriteTo(SafeFileHandle output, ReadOnlySpan<byte> data)
    {
        using var s = new FileStream(output, FileAccess.Write, 1);
        s.Write(data);
        s.Flush();
    }

    /// <summary>The CPU time this process has used, in nanoseconds.</summary>
    internal static long ProcessCpuNanos()
    {
        using Process p = Process.GetCurrentProcess();
        return p.TotalProcessorTime.Ticks * 100;
    }

    /// <summary>The number of threads of this process.</summary>
    internal static long ThreadCount()
    {
        using Process p = Process.GetCurrentProcess();
        return p.Threads.Count;
    }

    /// <summary>The wall clock in Unix nanoseconds.</summary>
    internal static long NowNanos() => (DateTime.UtcNow.Ticks - DateTime.UnixEpoch.Ticks) * 100;
}
