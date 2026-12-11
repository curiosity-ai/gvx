using Google.Protobuf;
using Gvx.Proto;

namespace Gvx.Tests;

/// <summary>
/// Go prototext.Unmarshal (oracle/golden_prototextdecode.go), and a round
/// trip of every Go prototext encoding in the proto golden.
/// </summary>
public class ProtoTextDecoderGoldenTests
{
    [Fact]
    public void DecodeMatchesGo()
    {
        foreach (string line in Golden.Lines("prototextdecode", "decode.txt"))
        {
            string[] f = line.Split(' ');
            var md = ProtoWireGoldenTests.Registry.Find(f[0]);
            Assert.NotNull(md);
            IMessage m = md.Parser.ParseFrom(ByteString.Empty);
            byte[] input = Convert.FromHexString(f[1]);
            string? err = ProtoTextDecoder.Unmarshal(input, m);
            string what = $"{f[0]} {System.Text.Encoding.UTF8.GetString(input)}";
            if (f[2] == "ok")
            {
                Assert.True(err is null, $"{what}: {err}");
                Assert.Equal(f[3], Convert.ToHexStringLower(m.ToDeterministicByteArray()));
            }
            else
            {
                Assert.Equal(System.Text.Encoding.UTF8.GetString(Convert.FromHexString(f[3])), err);
            }
        }
    }

    [Fact]
    public void GoTextRoundTrips()
    {
        var msgs = Golden.Lines("proto", "messages.txt");
        var texts = Golden.Lines("proto", "text.txt");
        Assert.Equal(msgs.Length, texts.Length);
        for (int i = 0; i < msgs.Length; i++)
        {
            string name = msgs[i][..msgs[i].IndexOf(' ')];
            var md = ProtoWireGoldenTests.Registry.Find(name)!;
            byte[] text = Convert.FromHexString(texts[i]);
            IMessage m = md.Parser.ParseFrom(ByteString.Empty);
            string? err = ProtoTextDecoder.Unmarshal(text, m);
            Assert.True(err is null, $"{name}: {err}");
            Assert.Equal(System.Text.Encoding.UTF8.GetString(text), ProtoText.Marshal(m));
        }
    }
}
