using System.Runtime.InteropServices;
using Gvx.Abi;
using Gvx.Marshalling;

namespace Gvx.Tests;

/// <summary>
/// Replays the FUSE and netfilter dynamic marshal types from tests/golden/abidyn.
/// Byte fields carry an "x" prefix so empty values stay a field.
/// </summary>
public sealed class AbiDynamicGoldenTests
{
    private static string Hx(ReadOnlySpan<byte> b) => "x" + Convert.ToHexStringLower(b);

    private static byte[] Un(string s) => Convert.FromHexString(s.AsSpan(1));

    private static string B(bool b) => b ? "true" : "false";

    private static T Read<T>(string hx) where T : unmanaged => MemoryMarshal.Read<T>(Un(hx));

    private static CString C(string hx) => new ByteString(Un(hx));

    private static byte[] Filled(int n, byte v)
    {
        var b = new byte[n];
        b.AsSpan().Fill(v);
        return b;
    }

    [Fact]
    public void MatchesGoVectors()
    {
        int n = 0;
        foreach (string line in Golden.Lines("abidyn", "vectors.txt"))
        {
            Assert.Equal(line, Replay(line));
            n++;
        }
        Assert.True(n > 700);
    }

    private static string Replay(string line)
    {
        string[] f = line.Split(' ');
        switch (f[0])
        {
            case "cs":
            {
                CString s = C(f[1]);
                int len = int.Parse(f[2]);
                byte[] dst = Filled(len, 0xee);
                int rem;
                try
                {
                    rem = s.MarshalBytes(dst).Length;
                }
                catch (IndexOutOfRangeException)
                {
                    rem = -1;
                }
                return $"cs {f[1]} {len} {s.SizeBytes()} {rem} {Hx(dst)}";
            }
            case "fr":
            {
                IMarshallable m = Request(f[1], f[2], f[3], f[4]);
                int len = int.Parse(f[5]);
                byte[] dst = new byte[len];
                int rem = m.MarshalBytes(dst).Length;
                return $"fr {f[1]} {f[2]} {f[3]} {f[4]} {len} {m.SizeBytes()} {rem} {Hx(dst)}";
            }
            case "fx":
            {
                var m = new FUSESetXattrIn { Hdr = Read<FUSESetXattrHdr>(f[1]), Name = C(f[2]), Value = Un(f[3]) };
                int len = int.Parse(f[4]);
                byte[] dst = Filled(len, 0xee);
                bool threw = false;
                try
                {
                    m.MarshalBytes(dst);
                }
                catch (ArgumentOutOfRangeException)
                {
                    threw = true;
                }
                return $"fx {f[1]} {f[2]} {f[3]} {len} {B(threw)} {Hx(dst)}";
            }
            case "fw":
            {
                var m = new FUSEWritePayloadIn { Header = Read<FUSEWriteIn>(f[1]), Payload = Un(f[2]) };
                int len = int.Parse(f[3]);
                byte[] dst = Filled(len, 0xee);
                int rem = m.MarshalBytes(dst).Length;
                return $"fw {f[1]} {f[2]} {len} {rem} {Hx(dst)}";
            }
            case "fn":
                return $"fn {default(FUSEWritePayloadIn).SizeBytes()}";
            case "up":
                return $"up {f[1]} {Unimplemented(f[1])}";
            case "fa":
            {
                var a = new FUSEAttr
                {
                    Atime = ulong.Parse(f[1]), AtimeNsec = uint.Parse(f[2]),
                    Mtime = ulong.Parse(f[3]), MtimeNsec = uint.Parse(f[4]),
                    Ctime = ulong.Parse(f[5]), CtimeNsec = uint.Parse(f[6]),
                };
                return $"fa {a.Atime} {a.AtimeNsec} {a.Mtime} {a.MtimeNsec} {a.Ctime} {a.CtimeNsec} {a.ATimeNsec()} {a.MTimeNsec()} {a.CTimeNsec()}";
            }
            case "fd":
            {
                var d = new FUSEDirent();
                int rem = d.UnmarshalBytes(Un(f[1])).Length;
                return $"fd {f[1]} {rem} {d.Meta.Ino} {d.Meta.Off} {d.Meta.NameLen} {d.Meta.Type} {d.SizeBytes()} {Hx(d.Name)}";
            }
            case "fs":
            {
                var ds = new FUSEDirents();
                int rem = ds.UnmarshalBytes(Un(f[1])).Length;
                string got = $"fs {f[1]} {rem} {ds.Dirents.Count} {ds.SizeBytes()}";
                foreach (var e in ds.Dirents)
                {
                    got += $" {e.Meta.Ino} {e.Meta.Off} {e.Meta.NameLen} {e.Meta.Type} {Hx(e.Name)}";
                }
                return got;
            }
            case "k4m":
            case "k6m":
            {
                IMarshallable e = f[0] == "k4m"
                    ? new KernelIPTEntry { Entry = Read<IPTEntry>(f[1]), Elems = Un(f[2]) }
                    : new KernelIP6TEntry { Entry = Read<IP6TEntry>(f[1]), Elems = Un(f[2]) };
                int len = int.Parse(f[3]);
                byte[] dst = Filled(len, 0xee);
                int rem = e.MarshalBytes(dst).Length;
                return $"{f[0]} {f[1]} {f[2]} {len} {e.SizeBytes()} {rem} {Hx(dst)}";
            }
            case "k4u":
            case "k6u":
            {
                int el = int.Parse(f[2]);
                IMarshallable e = f[0] == "k4u"
                    ? new KernelIPTEntry { Elems = new byte[el] }
                    : new KernelIP6TEntry { Elems = new byte[el] };
                int rem = e.UnmarshalBytes(Un(f[1])).Length;
                return $"{f[0]} {f[1]} {el} {rem} {Hx(e.Marshal())}";
            }
            case "g4m":
            case "g6m":
            {
                // Rebuild the value from Go's marshalled bytes, then marshal it again.
                byte[] src = Un(f[2]);
                IMarshallable g = GetEntries(f[0][1], f.AsSpan(3));
                int rem = g.UnmarshalBytes(src).Length;
                Assert.Equal(0, rem);
                return $"{f[0]} {g.SizeBytes()} {Hx(g.Marshal())}" + string.Concat(f[3..].Select(s => " " + s));
            }
            case "g4u":
            case "g6u":
            {
                IMarshallable g = GetEntries(f[0][1], f.AsSpan(4));
                int rem = g.UnmarshalBytes(Un(f[1])).Length;
                return $"{f[0]} {f[1]} {rem} {Hx(g.Marshal())}" + string.Concat(f[4..].Select(s => " " + s));
            }
            case "nx":
            {
                var a = MemoryMarshal.Read<Array29<byte>>(Un(f[1]));
                return $"nx {f[1]} {Hx(Linux.ExtensionNameString(a))}";
            }
            case "nt":
            {
                var a = MemoryMarshal.Read<Array32<byte>>(Un(f[1]));
                return $"nt {f[1]} {Hx(Linux.TableNameString(a))}";
            }
            case "ne":
            {
                var a = MemoryMarshal.Read<Array30<byte>>(Un(f[1]));
                return $"ne {f[1]} {Hx(Linux.ErrorNameString(a))}";
            }
            default:
                throw new InvalidDataException(line);
        }
    }

    private static IMarshallable Request(string kind, string hdr, string a, string b) => kind switch
    {
        "lookup" => new FUSELookupIn { Name = C(a) },
        "rmdir" => new FUSERmDirIn { Name = C(a) },
        "unlink" => new FUSEUnlinkIn { Name = C(a) },
        "symlink" => new FUSESymlinkIn { Name = C(a), Target = C(b) },
        "empty" => new FUSEEmptyIn(),
        "rename" => new FUSERenameIn { Newdir = Read<ulong>(hdr), Oldname = C(a), Newname = C(b) },
        "link" => new FUSELinkIn { OldNodeID = Read<ulong>(hdr), Name = C(a) },
        "create" => new FUSECreateIn { CreateMeta = Read<FUSECreateMeta>(hdr), Name = C(a) },
        "mknod" => new FUSEMknodIn { MknodMeta = Read<FUSEMknodMeta>(hdr), Name = C(a) },
        "mkdir" => new FUSEMkdirIn { MkdirMeta = Read<FUSEMkdirMeta>(hdr), Name = C(a) },
        "getxattr" => new FUSEGetXattrIn { Hdr = Read<FUSEGetXattrHdr>(hdr), Name = C(a) },
        "setxattr" => new FUSESetXattrIn { Hdr = Read<FUSESetXattrHdr>(hdr), Name = C(a), Value = Un(b) },
        "write" => new FUSEWritePayloadIn { Header = Read<FUSEWriteIn>(hdr), Payload = Un(a) },
        _ => throw new InvalidDataException(kind),
    };

    private static string Unimplemented(string kind)
    {
        byte[] buf = new byte[64];
        Action act = kind switch
        {
            "cstring" => () => default(CString).UnmarshalBytes(buf),
            "lookup" => () => default(FUSELookupIn).UnmarshalBytes(buf),
            "write" => () => default(FUSEWritePayloadIn).UnmarshalBytes(buf),
            "rename" => () => default(FUSERenameIn).UnmarshalBytes(buf),
            "create" => () => default(FUSECreateIn).UnmarshalBytes(buf),
            "mknod" => () => default(FUSEMknodIn).UnmarshalBytes(buf),
            "symlink" => () => default(FUSESymlinkIn).UnmarshalBytes(buf),
            "link" => () => default(FUSELinkIn).UnmarshalBytes(buf),
            "empty" => () => default(FUSEEmptyIn).UnmarshalBytes(buf),
            "mkdir" => () => default(FUSEMkdirIn).UnmarshalBytes(buf),
            "rmdir" => () => default(FUSERmDirIn).UnmarshalBytes(buf),
            "getxattr" => () => default(FUSEGetXattrIn).UnmarshalBytes(buf),
            "setxattr" => () => default(FUSESetXattrIn).UnmarshalBytes(buf),
            "unlink" => () => default(FUSEUnlinkIn).UnmarshalBytes(buf),
            "dirents" => () => new FUSEDirents().MarshalBytes(buf),
            "dirent" => () => new FUSEDirent().MarshalBytes(buf),
            _ => throw new InvalidDataException(kind),
        };
        return Assert.Throws<NotSupportedException>(act).Message;
    }

    private static IMarshallable GetEntries(char family, ReadOnlySpan<string> elemLens)
    {
        if (family == '4')
        {
            var g = new KernelIPTGetEntries();
            foreach (string l in elemLens)
            {
                g.Entrytable.Add(new KernelIPTEntry { Elems = new byte[int.Parse(l)] });
            }
            return g;
        }
        var g6 = new KernelIP6TGetEntries();
        foreach (string l in elemLens)
        {
            g6.Entrytable.Add(new KernelIP6TEntry { Elems = new byte[int.Parse(l)] });
        }
        return g6;
    }

    [Fact]
    public void EmptyInHasNoBytes()
    {
        Assert.Equal(0, default(FUSEEmptyIn).SizeBytes());
        Assert.Empty(default(FUSEEmptyIn).Marshal());
    }

    [Fact]
    public void FuseRequestMarshalDoesNotAllocate()
    {
        var req = new FUSEMkdirIn { MkdirMeta = new FUSEMkdirMeta { Mode = 493, Umask = 18 }, Name = new ByteString("dir"u8) };
        Span<byte> buf = stackalloc byte[64];
        req.MarshalBytes(buf);
        long before = GC.GetAllocatedBytesForCurrentThread();
        for (int i = 0; i < 1000; i++)
        {
            req.MarshalBytes(buf);
        }
        long after = GC.GetAllocatedBytesForCurrentThread();
        Assert.Equal(0L, after - before);
        Assert.True(buf[..12].SequenceEqual(new byte[] { 0xed, 1, 0, 0, 0x12, 0, 0, 0, (byte)'d', (byte)'i', (byte)'r', 0 }));
    }
}
