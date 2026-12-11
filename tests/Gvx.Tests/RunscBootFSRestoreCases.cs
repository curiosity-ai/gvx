// Replays the filesystem restore cases of oracle/bootshadow/emit_fsrestore.go
// (startFSRestore, memoryFileLoadArgs, tmpfsSourceTar, wait, and the file
// count checks of makeFSRestoreOptsForLocalCheckpoint and
// convertToKernelFSSaveOpts) for RunscBootGoldenTests.

using System.Text.Json;
using Gvx.Runsc.Boot;
using Gvx.Runsc.Boot.Sentryapi;
using Gvx.Sentry.State.Stateio;
using Fspb = Gvx.Sentry.Fscheckpoint.Proto;
using HostFD = Gvx.Fd.FD;
using ResourceID = Gvx.Sentry.Checkpoint.ResourceID;

namespace Gvx.Tests;

public sealed partial class RunscBootGoldenTests
{
    private static byte[] FsrPattern(int n)
    {
        var b = new byte[n];
        for (int i = 0; i < n; i++)
        {
            b[i] = (byte)(i % 251);
        }
        return b;
    }

    // Go: fsrErr, which hides the entries of an ambiguous match.
    private static string FsrErr(Exception? e)
    {
        if (e is null)
        {
            return "";
        }
        string s = e.Message;
        int i = s.IndexOf(" (matches both ", StringComparison.Ordinal);
        return i >= 0 ? s[..i] + " (matches both ...)" : s;
    }

    private static List<HostFD> OpenDevNull(int n)
    {
        var fds = new List<HostFD>();
        for (int k = 0; k < n; k++)
        {
            Assert.Equal(Gvx.Errors.Errno.NOERRNO, HostFD.Open("/dev/null", 0, 0, out HostFD? f));
            fds.Add(f!);
        }
        return fds;
    }

    private static string? FSRestoreCase(string c)
    {
        if (c.StartsWith("fsr ", StringComparison.Ordinal))
        {
            return "fsr " + FsrScenario(JsonDocument.Parse(c[4..]).RootElement);
        }
        if (c.StartsWith("fsropts ", StringComparison.Ordinal))
        {
            int n = int.Parse(c[8..], System.Globalization.CultureInfo.InvariantCulture);
            List<FsRestoreOpts> opts = [];
            string err = "";
            try
            {
                opts = Loader.MakeFSRestoreOptsForLocalCheckpoint([.. OpenDevNull(n)], 2);
            }
            catch (InvalidOperationException e)
            {
                err = e.Message;
            }
            foreach (FsRestoreOpts o in opts)
            {
                o.ManifestFile!.Dispose();
                o.MultiTarFile!.Dispose();
                o.PagesMetadataFile!.Dispose();
                o.PagesFile!.Close();
            }
            return $"fsropts n={opts.Count} err={Q(err)}";
        }
        if (c.StartsWith("fssaveopts ", StringComparison.Ordinal))
        {
            // fssaveopts <paths> <files> <gofer>
            string rest = c["fssaveopts ".Length..];
            int sp = rest.LastIndexOf(' ');
            bool gofer = rest[(sp + 1)..] == "true";
            rest = rest[..sp];
            sp = rest.LastIndexOf(' ');
            int files = int.Parse(rest[(sp + 1)..], System.Globalization.CultureInfo.InvariantCulture);
            string[]? paths = JsonSerializer.Deserialize<string[]>(rest[..sp]);
            List<Gvx.Sentry.Fscheckpoint.Bundle>? bundles = Gvx.Sentry.Fscheckpoint.Fscheckpoint.ParseBundles(paths);
            var args = new FSSaveArgs { Paths = bundles?.ToArray(), ExitAfterSaving = files == 8, UseCheckpointGofer = gofer };
            args.Files = [.. OpenDevNull(files).Select(f => new Microsoft.Win32.SafeHandles.SafeFileHandle((nint)f.Release(), ownsHandle: true))];
            try
            {
                using Gvx.Sentry.Kernel.FSSaveOpts opts = Loader.ConvertToKernelFSSaveOpts(args);
                string ps = string.Join(';', opts.Bundles.Select(b => b.Paths.Count == 0 ? "null" :
                    "[" + string.Join(',', b.Paths.Select(Gvx.Sentry.Fscheckpoint.Fscheckpoint.ToGoJson)) + "]"));
                return $"fssaveopts n={opts.Bundles.Count} exit={B(opts.ExitAfterSaving)} version={B(opts.RunscVersion.Length != 0)} paths={ps}";
            }
            catch (InvalidOperationException e)
            {
                return $"fssaveopts err={Q(e.Message)}";
            }
            finally
            {
                args.Close();
            }
        }
        return null;
    }

    private static string FsrScenario(JsonElement js)
    {
        var optsList = new List<FsRestoreOpts>();
        foreach (JsonElement b in js.GetProperty("b").EnumerateArray())
        {
            var pb = new Fspb.Manifest
            {
                Version = b.GetProperty("v").GetUInt64(),
                RunscVersion = "rv",
                PageSize = b.GetProperty("ps").GetUInt64(),
                Endian = b.GetProperty("e").GetString()!,
            };
            if (b.TryGetProperty("mfs", out JsonElement mfs))
            {
                foreach (JsonElement m in mfs.EnumerateArray())
                {
                    pb.MemoryFiles.Add(new Fspb.MemoryFile
                    {
                        ResourceId = new Fspb.ResourceID { ContainerName = m[0].GetString()!, Path = m[1].GetString()! },
                        PagesMetadataStart = m[2].GetUInt64(),
                        PagesMetadataEnd = m[3].GetUInt64(),
                        PagesStart = m[4].GetUInt64(),
                    });
                }
            }
            if (b.TryGetProperty("tmpfs", out JsonElement tmpfs))
            {
                foreach (JsonElement t in tmpfs.EnumerateArray())
                {
                    pb.Tmpfs.Add(new Fspb.Tmpfs
                    {
                        ResourceId = new Fspb.ResourceID { ContainerName = t[0].GetString()!, Path = t[1].GetString()! },
                        TarStart = t[2].GetUInt64(),
                        TarEnd = t[3].GetUInt64(),
                    });
                }
            }
            HostFD pf = OpenDevNull(1)[0];
            optsList.Add(new FsRestoreOpts
            {
                ManifestFile = new MemoryStream(Gvx.Proto.ProtoDeterministic.ToDeterministicByteArray(pb)),
                MultiTarFile = new MemoryStream(FsrPattern(b.GetProperty("tar").GetInt32())),
                PagesMetadataFile = new MemoryStream(FsrPattern(b.GetProperty("pm").GetInt32())),
                PagesFile = PagesFile.NewFDReaderDefault((int)pf.Release(), 2),
            });
        }
        FsRestore fsr = FsRestore.Start(optsList);
        var res = new List<string>();
        var done = new Dictionary<string, Queue<Action<Exception?>>>();
        foreach (JsonElement opEl in js.GetProperty("ops").EnumerateArray())
        {
            string[] op = [.. opEl.EnumerateArray().Select(e => e.GetString()!)];
            switch (op[0])
            {
                case "mf":
                    try
                    {
                        (Stream? r, Gvx.Sentry.Pgalloc.LoadOpts? lo) = fsr.MemoryFileLoadArgs(new ResourceID(op[1], op[2]), op[3]);
                        if (r is null)
                        {
                            res.Add("mf none");
                            break;
                        }
                        var ms = new MemoryStream();
                        r.CopyTo(ms);
                        byte[] bytes = ms.ToArray();
                        res.Add($"mf n={bytes.Length} first={(bytes.Length > 0 ? bytes[0] : -1)} off={lo!.PagesFileOffset} pf={B(lo.PagesFile is not null)}");
                        if (!done.TryGetValue(op[3], out Queue<Action<Exception?>>? q))
                        {
                            done[op[3]] = q = new();
                        }
                        q.Enqueue(lo.DoneCallback!);
                    }
                    catch (InvalidOperationException e)
                    {
                        res.Add($"mf err={Q(FsrErr(e))}");
                    }
                    break;
                case "tar":
                    try
                    {
                        Stream? r = fsr.TmpfsSourceTar(new ResourceID(op[1], op[2]), op[3]);
                        if (r is null)
                        {
                            res.Add("tar none");
                            break;
                        }
                        var ms = new MemoryStream();
                        r.CopyTo(ms);
                        byte[] bytes = ms.ToArray();
                        res.Add($"tar n={bytes.Length} first={(bytes.Length > 0 ? bytes[0] : -1)}");
                    }
                    catch (InvalidOperationException e)
                    {
                        res.Add($"tar err={Q(FsrErr(e))}");
                    }
                    break;
                case "done":
                    done[op[1]].Dequeue()(op[2].Length == 0 ? null : new InvalidOperationException(op[2]));
                    res.Add("done");
                    break;
                case "wait":
                    string err = "";
                    try
                    {
                        fsr.Wait(op[1]);
                    }
                    catch (InvalidOperationException e)
                    {
                        err = FsrErr(e);
                    }
                    res.Add($"wait err={Q(err)}");
                    break;
            }
        }
        return string.Join(" | ", res);
    }
}
