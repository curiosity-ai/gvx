// Replays tests/golden/bwrap, produced by oracle/golden_bwrap.go: the
// bubblewrap personality of runsc (runsc/cmd/alias/bwrap) parses command
// lines, prepares a sandbox up to its launch, and applies capability
// operations. The test runs the same inputs in the same scratch layout.

using System.Text;
using System.Text.Json;
using Gvx.Runsc.Cmd.Alias.Bwrap;
using SU = Gvx.Runsc.Specutils.Specutils;

namespace Gvx.Tests;

public sealed class BwrapGoldenTests
{
    /// <summary>Parsing, preparation, and capability operations match Go.</summary>
    [Fact]
    public void MatchesGo()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "the golden runs on Linux");
        Assert.SkipUnless(Gvx.Interop.Posix.Geteuid() == 0, "the golden data was recorded as root: the prepared directories belong to root");
        string[] lines = Golden.Lines("bwrap", "bwrap.txt");
        string tmp = Directory.CreateTempSubdirectory("gvx-bwrap-").FullName;
        // The oracle runs with a cleared environment: no SUDO_UID or SUDO_GID.
        string? sudoUID = Environment.GetEnvironmentVariable("SUDO_UID");
        string? sudoGID = Environment.GetEnvironmentVariable("SUDO_GID");
        Environment.SetEnvironmentVariable("SUDO_UID", null);
        Environment.SetEnvironmentVariable("SUDO_GID", null);
        try
        {
            foreach (string d in (string[])["host/usr", "host/data", "ro", "cwd/sub"])
            {
                Directory.CreateDirectory(Path.Combine(tmp, d));
            }
            File.WriteAllBytes(Path.Combine(tmp, "host", "file"), []);
            string cwd = Path.Combine(tmp, "cwd", "sub");
            List<string> Env() => ["A=1", "B=two=2", "HOME=/home/u", "PATH=/usr/bin:/bin"];
            string Norm(string s) => s.Replace(tmp, "$TMP", StringComparison.Ordinal);
            string[] Args(string json) => [.. JsonSerializer.Deserialize<string[]>(json)!.Select(a => a.Replace("$TMP", tmp, StringComparison.Ordinal))];
            var got = new StringBuilder();
            string Dirs()
            {
                var o = new List<string>();
                void Walk(string d)
                {
                    o.Add(Stat(d));
                    foreach (string e in Directory.GetDirectories(d).Order(StringComparer.Ordinal))
                    {
                        Walk(e);
                    }
                }
                Walk(Path.Combine(tmp, "host"));
                return string.Join(' ', o);
            }
            string Stat(string p)
            {
                byte[] st = new byte[256];
                Assert.Equal(0, Gvx.Interop.Posix.Fstatat(-100, Encoding.UTF8.GetBytes(p + "\0"), st, 0));
                bool x64 = System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture == System.Runtime.InteropServices.Architecture.X64;
                uint mode = BitConverter.ToUInt32(st, x64 ? 24 : 16);
                uint uid = BitConverter.ToUInt32(st, x64 ? 28 : 24);
                uint gid = BitConverter.ToUInt32(st, x64 ? 32 : 28);
                return $"{Norm(p)}:{Convert.ToString(mode & 0xFFF, 8)}:{uid}:{gid}";
            }
            int i = 0;
            while (i < lines.Length)
            {
                string line = lines[i++];
                if (!line.StartsWith("norm ", StringComparison.Ordinal))
                {
                    got.Append(line).Append('\n');
                }
                if (line.StartsWith("parse ", StringComparison.Ordinal))
                {
                    try
                    {
                        BwrapConfig c = BwrapConfig.Parse(Args(line[6..]), Env(), cwd);
                        got.Append(Norm(c.ToString()).Replace("\n", "\n ", StringComparison.Ordinal)).Append('\n');
                    }
                    catch (BwrapException e)
                    {
                        got.Append("err ").Append(Norm(e.Message)).Append('\n');
                    }
                    // Skip the Go result lines.
                    while (i < lines.Length && !lines[i].StartsWith("parse ", StringComparison.Ordinal) && !lines[i].StartsWith("prepare ", StringComparison.Ordinal))
                    {
                        i++;
                    }
                }
                else if (line.StartsWith("prepare ", StringComparison.Ordinal))
                {
                    try
                    {
                        BwrapConfig c = BwrapConfig.Parse(Args(line[8..]), Env(), cwd);
                        c.RunscConfig = new Gvx.Runsc.Config { RootDir = Path.Combine(tmp, "root") };
                        c.PrepareSandbox();
                        got.Append("ok\n");
                    }
                    catch (BwrapException e)
                    {
                        got.Append("err ").Append(Norm(e.Message)).Append('\n');
                    }
                    got.Append("dirs ").Append(Dirs()).Append('\n');
                    i += 2;
                }
                else if (line.StartsWith("cap ", StringComparison.Ordinal))
                {
                    string[] ops = JsonSerializer.Deserialize<string[]>(line[4..])!;
                    Gvx.Specs.LinuxCapabilities caps = SU.AllCapabilities();
                    for (int k = 0; k + 1 < ops.Length; k += 2)
                    {
                        if (ops[k] == "add")
                        {
                            BwrapConfig.AddCapability(caps, ops[k + 1]);
                        }
                        else
                        {
                            BwrapConfig.DropCapability(caps, ops[k + 1]);
                        }
                    }
                    foreach (List<string>? set in (List<string>?[])[caps.Bounding, caps.Effective, caps.Inheritable, caps.Permitted, caps.Ambient])
                    {
                        string[] s = [.. (set ?? []).Order(StringComparer.Ordinal)];
                        got.Append($" {s.Length} {string.Join(',', s)}\n");
                    }
                    i += 5;
                }
                else if (line.StartsWith("euid ", StringComparison.Ordinal))
                {
                    // The specs follow the effective uid; on another uid,
                    // only the lines before them are compared.
                    if (line != $"euid {Gvx.Interop.Posix.Geteuid()}")
                    {
                        while (i < lines.Length)
                        {
                            got.Append(lines[i++]).Append('\n');
                        }
                    }
                }
                else if (line.StartsWith("spec ", StringComparison.Ordinal))
                {
                    try
                    {
                        BwrapConfig c = BwrapConfig.Parse(Args(line[5..]), Env(), cwd);
                        c.RunscConfig = new Gvx.Runsc.Config { RootDir = Path.Combine(tmp, "root") };
                        var opts = c.PrepareSandbox();
                        Gvx.Specs.Spec spec = Gvx.Sandboxexec.Sandbox.Sandbox.DebugSpec([.. opts]);
                        // AllCapabilities lists names in Go map order; the oracle sorts them.
                        if (spec.Process?.Capabilities is { } caps)
                        {
                            foreach (List<string>? set in (List<string>?[])[caps.Bounding, caps.Effective, caps.Inheritable, caps.Permitted, caps.Ambient])
                            {
                                set?.Sort(StringComparer.Ordinal);
                            }
                        }
                        string json = Encoding.UTF8.GetString(Gvx.Specs.SpecJson.MarshalIndent(spec, "", "  "));
                        foreach (string l in Norm(json).Split('\n'))
                        {
                            got.Append(' ').Append(l).Append('\n');
                        }
                    }
                    catch (Gvx.Runsc.RunscException e)
                    {
                        got.Append("err ").Append(Norm(e.Message)).Append('\n');
                    }
                    while (i < lines.Length && (lines[i].StartsWith(' ') || lines[i].StartsWith("err ", StringComparison.Ordinal)))
                    {
                        i++;
                    }
                }
                else if (line.StartsWith("norm ", StringComparison.Ordinal))
                {
                    // norm "NAME" RESULT
                    int end = line.IndexOf('"', 6);
                    string name = JsonSerializer.Deserialize<string>(line[5..(end + 1)])!;
                    try
                    {
                        // Normalize first: an interpolated Append writes as it goes.
                        string norm = BwrapConfig.NormalizeCap(name);
                        got.Append($"norm {Gvx.GoText.Quote(name)} {norm}\n");
                    }
                    catch (BwrapException e)
                    {
                        got.Append($"norm {Gvx.GoText.Quote(name)} err {e.Message}\n");
                    }
                }
            }
            Assert.Equal(string.Join('\n', lines) + "\n", got.ToString());
        }
        finally
        {
            Environment.SetEnvironmentVariable("SUDO_UID", sudoUID);
            Environment.SetEnvironmentVariable("SUDO_GID", sudoGID);
            Directory.Delete(tmp, recursive: true);
        }
    }
}
