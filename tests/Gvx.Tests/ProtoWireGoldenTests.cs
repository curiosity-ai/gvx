using System.Collections;
using System.Reflection;
using Google.Protobuf;
using Google.Protobuf.Reflection;
using Gvx.Proto;

namespace Gvx.Tests;

/// <summary>
/// Wire compatibility of every generated message with Go's deterministic
/// marshalling (oracle/golden_proto.go).
/// </summary>
public class ProtoWireGoldenTests
{
    /// <summary>The file descriptors of every generated .proto file.</summary>
    internal static readonly FileDescriptor[] Files = LoadFiles();

    internal static readonly TypeRegistry Registry = TypeRegistry.FromFiles(Files);

    private static FileDescriptor[] LoadFiles()
    {
        var asm = typeof(Gvx.Metric.Proto.MetricReflection).Assembly;
        return asm.GetTypes()
            .Where(t => t.Name.EndsWith("Reflection", StringComparison.Ordinal) && t.IsAbstract && t.IsSealed)
            .Select(t => (FileDescriptor)t.GetProperty("Descriptor", BindingFlags.Public | BindingFlags.Static)!.GetValue(null)!)
            .Where(f => f.Name.StartsWith("pkg/", StringComparison.Ordinal) || f.Name.StartsWith("sandboxexec/", StringComparison.Ordinal))
            .ToArray();
    }

    [Fact]
    public void FullNamesMatchGo()
    {
        var cs = new List<string>();
        void Walk(IEnumerable<MessageDescriptor> ms, IEnumerable<EnumDescriptor> es)
        {
            cs.AddRange(es.Select(e => "e " + e.FullName));
            foreach (var m in ms)
            {
                if (m.GetOptions()?.MapEntry == true)
                {
                    continue;
                }
                cs.Add("m " + m.FullName);
                Walk(m.NestedTypes, m.EnumTypes);
            }
        }
        foreach (var f in Files)
        {
            Walk(f.MessageTypes, f.EnumTypes);
        }
        cs.Sort(StringComparer.Ordinal);
        Assert.Equal(Golden.Lines("proto", "names.txt"), cs);
    }

    [Fact]
    public void RoundTripMatchesGoBytes()
    {
        int n = 0;
        foreach (var line in Golden.Lines("proto", "messages.txt"))
        {
            var (name, wire) = Split(line);
            var md = Registry.Find(name);
            Assert.NotNull(md);
            Assert.NotNull(md.ClrType);
            var msg = md.Parser.ParseFrom(wire);
            byte[] cs = msg.ToDeterministicByteArray();
            Assert.True(wire.AsSpan().SequenceEqual(cs), $"{name}:\n go {line[(name.Length + 1)..]}\n cs {Convert.ToHexStringLower(cs)}");
            // Plain ToByteArray may order oneofs differently but encodes the same message.
            Assert.Equal(msg, md.Parser.ParseFrom(msg.ToByteArray()));
            n++;
        }
        Assert.True(n > 500);
    }

    /// <summary>
    /// Maps built in any insertion order serialize in Go's deterministic
    /// order after <see cref="ProtoDeterministic.SortMaps"/>.
    /// </summary>
    [Fact]
    public void SortMapsRestoresGoOrder()
    {
        int maps = 0;
        foreach (var line in Golden.Lines("proto", "messages.txt"))
        {
            var (name, wire) = Split(line);
            var msg = Registry.Find(name)!.Parser.ParseFrom(wire);
            if (ReverseMaps(msg) == 0)
            {
                continue;
            }
            maps++;
            Assert.True(wire.AsSpan().SequenceEqual(msg.ToDeterministicByteArray()), name);
        }
        Assert.True(maps > 0);
    }

    [Fact]
    public void CompareKeysUsesUtf8Order()
    {
        // U+FFFD sorts before U+1F600 in UTF-8, after it in UTF-16.
        Assert.True(ProtoDeterministic.CompareKeys("\uFFFD", "\U0001F600") < 0);
        Assert.True(string.CompareOrdinal("\uFFFD", "\U0001F600") > 0);
        Assert.True(ProtoDeterministic.CompareKeys(false, true) < 0);
        Assert.True(ProtoDeterministic.CompareKeys(-1L, 1L) < 0);
        Assert.True(ProtoDeterministic.CompareKeys(1UL, ulong.MaxValue) < 0);
    }

    /// <summary>
    /// prototext.Marshal output, with Go's per-binary random spacing disabled
    /// in the oracle.
    /// </summary>
    [Fact]
    public void TextMatchesGo()
    {
        var msgs = Golden.Lines("proto", "messages.txt");
        var texts = Golden.Lines("proto", "text.txt");
        Assert.Equal(msgs.Length, texts.Length);
        for (int i = 0; i < msgs.Length; i++)
        {
            var (name, wire) = Split(msgs[i]);
            var msg = Registry.Find(name)!.Parser.ParseFrom(wire);
            string want = System.Text.Encoding.UTF8.GetString(Convert.FromHexString(texts[i]));
            Assert.Equal(want, ProtoText.Marshal(msg));
        }
    }

    [Fact]
    public void FloatFormatMatchesGo()
    {
        foreach (var line in Golden.Lines("proto", "floats.txt"))
        {
            var f = line.Split(' ');
            int bits = int.Parse(f[0], System.Globalization.CultureInfo.InvariantCulture);
            ulong raw = ulong.Parse(f[1], System.Globalization.NumberStyles.HexNumber, System.Globalization.CultureInfo.InvariantCulture);
            double v = bits == 64 ? BitConverter.UInt64BitsToDouble(raw) : BitConverter.UInt32BitsToSingle((uint)raw);
            Assert.Equal(f[2], GoText.FormatFloat(v, 'e', bits));
            Assert.Equal(f[3], GoText.FormatFloat(v, 'f', bits));
            Assert.Equal(f[4], GoText.FormatFloat(v, 'g', bits));
        }
    }

    /// <summary>Reverses the insertion order of every multi-entry map; returns how many.</summary>
    private static int ReverseMaps(IMessage m)
    {
        int count = 0;
        foreach (var fd in m.Descriptor.Fields.InFieldNumberOrder())
        {
            if (fd.IsMap)
            {
                var map = (IDictionary)fd.Accessor.GetValue(m);
                var entries = new DictionaryEntry[map.Count];
                map.CopyTo(entries, 0);
                if (entries.Length > 1)
                {
                    count++;
                }
                map.Clear();
                foreach (var e in entries.Reverse())
                {
                    map.Add(e.Key, e.Value);
                }
            }
            else if (fd.FieldType == FieldType.Message)
            {
                if (fd.IsRepeated)
                {
                    foreach (var o in (IList)fd.Accessor.GetValue(m))
                    {
                        count += ReverseMaps((IMessage)o);
                    }
                }
                else if (fd.Accessor.GetValue(m) is IMessage sub)
                {
                    count += ReverseMaps(sub);
                }
            }
        }
        return count;
    }

    private static (string Name, byte[] Wire) Split(string line)
    {
        int sp = line.IndexOf(' ', StringComparison.Ordinal);
        return (line[..sp], Convert.FromHexString(line.AsSpan(sp + 1)));
    }
}
