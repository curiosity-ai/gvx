// Replays tests/golden/idmapmount, produced by oracle/golden_idmapmount.go:
// the gofer to host RPC of runsc/container opens ID-mapped mounts through a
// helper process in a new user namespace (openIDMappedMount). The test
// opens the same mounts of a directory with the same file owners and
// compares the owners seen through them, and the errors.

using System.Text;
using System.Text.Json;
using Gvx.Interop;
using Gvx.Specs;
using RunscContainer = Gvx.Runsc.Container.Container;

namespace Gvx.Tests;

public sealed class IdmapMountGoldenTests
{
    private static List<LinuxIDMapping>? Maps(JsonElement m, string name) =>
        m.TryGetProperty(name, out JsonElement a) && a.ValueKind == JsonValueKind.Array
            ? [.. a.EnumerateArray().Select(x => new LinuxIDMapping { ContainerID = x.GetProperty("containerID").GetUInt32(), HostID = x.GetProperty("hostID").GetUInt32(), Size = x.GetProperty("size").GetUInt32() })]
            : null;

    /// <summary>ID-mapped mounts show the owners Go's show, and fail as Go's do.</summary>
    [Fact]
    public void OwnersMatchGo()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux() && Posix.Geteuid() == 0, "ID-mapped mounts need root on Linux");
        string[] lines = Golden.Lines("idmapmount", "idmap.txt");
        string tmp = Directory.CreateTempSubdirectory("gvx-idmap-").FullName;
        if (OperatingSystem.IsLinux())
        {
            File.SetUnixFileMode(tmp, (UnixFileMode)0x1ED /* 0755 */);
        }
        var files = new List<string>();
        var got = new List<string>();
        try
        {
            foreach (string line in lines)
            {
                string[] f = line.Split(' ', 3);
                switch (f[0])
                {
                    case "file":
                    {
                        string[] g = line.Split(' ');
                        string p = Path.Combine(tmp, g[1]);
                        if (g[1].EndsWith('/'))
                        {
                            Directory.CreateDirectory(p);
                        }
                        else
                        {
                            File.WriteAllBytes(p, []);
                        }
                        Assert.Equal(0, Posix.Fchownat(-100 /* AT_FDCWD */, Encoding.UTF8.GetBytes(p.TrimEnd('/') + "\0"), int.Parse(g[2]), int.Parse(g[3]), 0x100 /* AT_SYMLINK_NOFOLLOW */));
                        files.Add(g[1]);
                        got.Add(line);
                        break;
                    }
                    case "case":
                    {
                        got.Add(line);
                        using JsonDocument doc = JsonDocument.Parse(f[2]);
                        JsonElement m = doc.RootElement.GetProperty("Mount");
                        string source = m.GetProperty("source").GetString()!.Replace("$TMP", tmp, StringComparison.Ordinal);
                        var mount = new Mount
                        {
                            Source = source,
                            Options = m.TryGetProperty("options", out JsonElement o) ? [.. o.EnumerateArray().Select(x => x.GetString()!)] : null,
                            UIDMappings = Maps(m, "uidMappings"),
                            GIDMappings = Maps(m, "gidMappings"),
                        };
                        var args = new RunscContainer.OpenMountArgs { Mount = mount, Flags = doc.RootElement.GetProperty("Flags").GetUInt32() };
                        Microsoft.Win32.SafeHandles.SafeFileHandle fd;
                        try
                        {
                            fd = RunscContainer.GoferToHostRPC.OpenIDMappedMount(args);
                        }
                        catch (Gvx.Runsc.RunscException e)
                        {
                            got.Add("err " + e.Message.Replace(tmp, "$TMP", StringComparison.Ordinal));
                            break;
                        }
                        byte[] st = new byte[256];
                        using (fd)
                        {
                            foreach (string name in files)
                            {
                                bool fileSource = source.EndsWith("/a", StringComparison.Ordinal);
                                if (fileSource && name != "a")
                                {
                                    continue;
                                }
                                byte[] rel = Encoding.UTF8.GetBytes((fileSource ? "" : name.TrimEnd('/')) + "\0");
                                int flags = 0x100 /* AT_SYMLINK_NOFOLLOW */ | (fileSource ? 0x1000 /* AT_EMPTY_PATH */ : 0);
                                int r = Posix.Fstatat((int)fd.DangerousGetHandle(), rel, st, flags);
                                if (r < 0)
                                {
                                    got.Add($"stat {name} errno {-r}");
                                    continue;
                                }
                                // st_uid and st_gid: offsets 28 and 32 on amd64, 24 and 28 on arm64.
                                int off = System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture == System.Runtime.InteropServices.Architecture.X64 ? 28 : 24;
                                uint uid = BitConverter.ToUInt32(st, off);
                                uint gid = BitConverter.ToUInt32(st, off + 4);
                                got.Add($"stat {name} {uid} {gid}");
                            }
                        }
                        break;
                    }
                }
            }
            Assert.Equal(lines, got);
        }
        finally
        {
            Directory.Delete(tmp, recursive: true);
        }
    }
}
