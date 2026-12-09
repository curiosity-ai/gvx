// Port of runsc/container/state_file.go and status.go: container state files
// under the runtime root directory, their locks, and lookup by id.

using System.Text.RegularExpressions;
using Gvx.Errors;
using Gvx.Interop;
using LinuxAbi = Gvx.Abi.Linux;

namespace Gvx.Runsc.Container;

/// <summary>Container statuses (Go: container.Status, which is specs.ContainerState).</summary>
public static class Status
{
    /// <summary>The create operation finished; the user program has not run.</summary>
    public const string Created = Gvx.Specs.SpecsGo.StateCreated;

    /// <summary>The container is being created.</summary>
    public const string Creating = Gvx.Specs.SpecsGo.StateCreating;

    /// <summary>The user program runs.</summary>
    public const string Running = Gvx.Specs.SpecsGo.StateRunning;

    /// <summary>The container process exited.</summary>
    public const string Stopped = Gvx.Specs.SpecsGo.StateStopped;

    /// <summary>The container's processes are suspended. Not part of the OCI spec.</summary>
    public const string Paused = "paused";
}

/// <summary>Options for loading a container (Go: container.LoadOpts).</summary>
public struct LoadOpts
{
    /// <summary>Requires an exact id; otherwise an unambiguous prefix matches.</summary>
    public bool Exact;

    /// <summary>Skips checking whether the container is still running.</summary>
    public bool SkipCheck;

    /// <summary>Loads without the lock; the container cannot be saved or destroyed.</summary>
    public bool ReadOnly;

    /// <summary>Requires the container to be the sandbox's root container.</summary>
    public bool RootContainer;
}

/// <summary>A container's sandbox and container ids (Go: container.FullID).</summary>
public sealed class FullID
{
    public string SandboxID { get; set; } = "";

    public string ContainerID { get; set; } = "";

    /// <summary>"sandbox/container".</summary>
    public override string ToString() => SandboxID + "/" + ContainerID;

    /// <summary>Go's %v of the value: {sandbox container}.</summary>
    public string V() => "{" + SandboxID + " " + ContainerID + "}";

    /// <summary>Go's %q of the value (not a pointer, so fmt quotes each field).</summary>
    public string QuotedV() => "{" + GoText.Quote(SandboxID) + " " + GoText.Quote(ContainerID) + "}";

    /// <summary>Go's %+v of the value.</summary>
    public string PlusV() => "{SandboxID:" + SandboxID + " ContainerID:" + ContainerID + "}";

    internal void Validate()
    {
        Container.ValidateID(SandboxID);
        Container.ValidateID(ContainerID);
    }

    public FullID Copy() => new() { SandboxID = SandboxID, ContainerID = ContainerID };
}

/// <summary>
/// Saves and loads a container's state file safely across processes
/// (Go: container.StateFile). Only RootDir and ID are saved.
/// </summary>
public sealed class StateFile
{
    private const string StateFileExtension = "state";

    public string RootDir { get; set; } = "";

    public FullID ID { get; set; } = new();

    private int _lockFd = -1;
    private bool _locked;
    private GoFile? _loaded;

    private static string BuildPath(string rootDir, FullID id, string extension) =>
        GoPath.Join(rootDir, $"{id.ContainerID}_sandbox:{id.SandboxID}.{extension}");

    internal string StatePath() => BuildPath(RootDir, ID, StateFileExtension);

    internal string TmpStatePath() => BuildPath(RootDir, ID, StateFileExtension + ".tmp");

    internal string LockPath() => BuildPath(RootDir, ID, "lock");

    /// <summary>Takes the exclusive lock (gofrs/flock on the lock file).</summary>
    internal void Lock()
    {
        string path = LockPath();
        if (_locked)
        {
            return;
        }
        if (_lockFd < 0)
        {
            try
            {
                // gofrs/flock: O_CREATE|O_RDONLY, mode 0600.
                _lockFd = GoOs.Open(path, LinuxAbi.O_CREAT | LinuxAbi.O_RDONLY, 0x180);
            }
            catch (GoPathError e)
            {
                throw new RunscException($"acquiring lock on {GoText.Quote(path)}: {e.Message}", e);
            }
        }
        while (true)
        {
            int r = Posix.Flock(_lockFd, 2 /* LOCK_EX */);
            if (r == 0)
            {
                break;
            }
            Errno e = Gvx.Host.HostErrno.FromResult(r);
            if (e == Errno.EINTR)
            {
                continue;
            }
            Posix.Close(_lockFd);
            _lockFd = -1;
            throw new RunscException($"acquiring lock on {GoText.Quote(path)}: {e.HostMessage()}");
        }
        _locked = true;
    }

    /// <summary>Whether the lock is held.</summary>
    public bool Locked => _locked;

    /// <summary>Locks the file for a new container. Throws if the container already exists.</summary>
    public void LockForNew()
    {
        Lock();
        Errno e = GoOs.TryStat(StatePath(), out _);
        if (e == Errno.NOERRNO)
        {
            UnlockOrDie();
            throw new RunscException("container already exists");
        }
        if (e != Errno.ENOENT)
        {
            UnlockOrDie();
            throw new RunscException($"looking for existing container: stat {StatePath()}: {e.HostMessage()}");
        }
    }

    /// <summary>Releases the lock; throws (Go: panics) when it is not held or cannot be released.</summary>
    public void UnlockOrDie()
    {
        if (!_locked)
        {
            throw new InvalidOperationException("unlock called without lock held");
        }
        int r = Posix.Flock(_lockFd, 8 /* LOCK_UN */);
        if (r < 0)
        {
            throw new InvalidOperationException($"Error releasing lock on {GoText.Quote(LockPath())}: {Gvx.Host.HostErrno.FromResult(r).HostMessage()}");
        }
        Posix.Close(_lockFd);
        _lockFd = -1;
        _locked = false;
    }

    /// <summary>Writes json to the state file atomically. The lock must be held.</summary>
    public void SaveLocked(ReadOnlySpan<byte> meta)
    {
        if (!_locked)
        {
            throw new InvalidOperationException("saveLocked called without lock held");
        }
        string tmpPath = TmpStatePath();
        GoFile f;
        try
        {
            f = GoOs.OpenFile(tmpPath, LinuxAbi.O_WRONLY | LinuxAbi.O_CREAT | LinuxAbi.O_TRUNC, 0x1a0 /* 0o640 */);
        }
        catch (GoPathError e)
        {
            throw new RunscException($"writing json file: {e.Message}", e);
        }
        try
        {
            GoOs.WriteAll(f.Fd, tmpPath, meta);
        }
        catch (GoPathError e)
        {
            f.Dispose();
            _ = Posix.Unlinkat(LinuxAbi.AT_FDCWD, GoOs.CString(tmpPath), 0);
            throw new RunscException($"writing json file: {e.Message}", e);
        }
        int r = Posix.Rename(GoOs.CString(tmpPath), GoOs.CString(StatePath()));
        if (r < 0)
        {
            f.Dispose();
            _ = Posix.Unlinkat(LinuxAbi.AT_FDCWD, GoOs.CString(tmpPath), 0);
            throw new RunscException($"renaming json file: rename {tmpPath} {StatePath()}: {Gvx.Host.HostErrno.FromResult(r).HostMessage()}");
        }
        SetLoaded(f);
    }

    /// <summary>Loads the state file; takes the lock unless readOnly.</summary>
    internal byte[] Load(bool readOnly)
    {
        if (readOnly)
        {
            return LoadLocked();
        }
        Lock();
        try
        {
            return LoadLocked();
        }
        finally
        {
            UnlockOrDie();
        }
    }

    /// <summary>Reads the state file and remembers it as loaded.</summary>
    internal byte[] LoadLocked()
    {
        string path = StatePath();
        GoFile f;
        try
        {
            f = GoOs.OpenFile(path, LinuxAbi.O_RDONLY, 0);
        }
        catch (GoPathError e)
        {
            Log.Warningf($"Error loading state file {GoText.Quote(path)}: {e.Message}");
            throw;
        }
        byte[] data;
        try
        {
            data = GoOs.ReadAll(f.Fd, path);
        }
        catch (GoPathError e)
        {
            f.Dispose();
            Log.Warningf($"Error loading state file {GoText.Quote(path)}: {e.Message}");
            throw;
        }
        SetLoaded(f);
        return data;
    }

    /// <summary>Reports whether the state file is still the one loaded last (os.SameFile).</summary>
    internal bool UnchangedLocked()
    {
        if (_loaded is null)
        {
            return false;
        }
        Span<byte> st = stackalloc byte[256];
        if (Posix.Fstatat(_loaded.Fd, "\0"u8, st, 0x1000 /* AT_EMPTY_PATH */) < 0)
        {
            return false;
        }
        (ulong dev, ulong ino) = (System.Runtime.InteropServices.MemoryMarshal.Read<ulong>(st), System.Runtime.InteropServices.MemoryMarshal.Read<ulong>(st[8..]));
        if (Posix.Fstatat(LinuxAbi.AT_FDCWD, GoOs.CString(StatePath()), st, 0) < 0)
        {
            return false;
        }
        return dev == System.Runtime.InteropServices.MemoryMarshal.Read<ulong>(st) && ino == System.Runtime.InteropServices.MemoryMarshal.Read<ulong>(st[8..]);
    }

    /// <summary>
    /// Stats the state file (Go: Stat). Returns the error number and, on
    /// success, the fields that the metric server compares.
    /// </summary>
    public Errno Stat(out StateFileStat info)
    {
        Span<byte> st = stackalloc byte[256];
        int r = Posix.Fstatat(LinuxAbi.AT_FDCWD, GoOs.CString(StatePath()), st, 0);
        if (r < 0)
        {
            info = default;
            return Gvx.Host.HostErrno.FromResult(r);
        }
        // struct stat puts these fields at the same offsets on amd64 and arm64.
        info = new StateFileStat(
            System.Runtime.InteropServices.MemoryMarshal.Read<ulong>(st),
            System.Runtime.InteropServices.MemoryMarshal.Read<ulong>(st[8..]),
            System.Runtime.InteropServices.MemoryMarshal.Read<long>(st[48..]),
            System.Runtime.InteropServices.MemoryMarshal.Read<long>(st[88..]),
            System.Runtime.InteropServices.MemoryMarshal.Read<long>(st[96..]));
        return Errno.NOERRNO;
    }

    internal void SetLoaded(GoFile? f)
    {
        _loaded?.Dispose();
        _loaded = f;
    }

    /// <summary>Moves the loaded file from other to this state file.</summary>
    internal void TakeLoaded(StateFile other)
    {
        SetLoaded(other._loaded);
        other._loaded = null;
    }

    /// <summary>Drops the loaded file and closes the lock file. Throws (Go: panics) while locked.</summary>
    internal void Close()
    {
        SetLoaded(null);
        if (_lockFd < 0)
        {
            return;
        }
        if (_locked)
        {
            throw new InvalidOperationException("Closing locked file");
        }
        Posix.Close(_lockFd);
        _lockFd = -1;
    }

    /// <summary>Deletes the state, temporary, and lock files.</summary>
    public void Destroy()
    {
        foreach (string p in (ReadOnlySpan<string>)[StatePath(), TmpStatePath(), LockPath()])
        {
            int r = Posix.Unlinkat(LinuxAbi.AT_FDCWD, GoOs.CString(p), 0);
            if (r < 0 && Gvx.Host.HostErrno.FromResult(r) != Errno.ENOENT)
            {
                Errno e = Gvx.Host.HostErrno.FromResult(r);
                if (e == Errno.EISDIR)
                {
                    // os.Remove retries rmdir for directories.
                    if (GoOs.Rmdir(p) is var re && (re == Errno.NOERRNO || re == Errno.ENOENT))
                    {
                        continue;
                    }
                }
                throw new GoPathError("remove", p, e);
            }
        }
    }

    /// <summary>The JSON form: {"rootDir":...,"id":{...}}.</summary>
    internal void WriteJSON(GoJsonWriter w)
    {
        w.Begin();
        w.Key("rootDir").Str(RootDir);
        w.Key("id").Begin().Key("sandboxId").Str(ID.SandboxID).Key("containerId").Str(ID.ContainerID).End();
        w.End();
    }

    internal void ReadJSON(ReadOnlySpan<byte> v)
    {
        GoJsonReader.Object(v, ["rootDir", "id"], (field, fv) =>
        {
            if (field == "rootDir")
            {
                RootDir = GoJsonReader.String(fv, RootDir);
                return;
            }
            GoJsonReader.Object(fv, ["sandboxId", "containerId"], (f2, x) =>
            {
                if (f2 == "sandboxId")
                {
                    ID.SandboxID = GoJsonReader.String(x, ID.SandboxID);
                }
                else
                {
                    ID.ContainerID = GoJsonReader.String(x, ID.ContainerID);
                }
            });
        });
    }

    // ------------------------------------------------------------- lookups

    // Go: ([\w+-\.]+)_sandbox:([\w+-\.]+)\.state, unanchored. \w is ASCII, and
    // +-\. is the range from '+' to '.', which includes ','.
    private static readonly Regex s_fileName = new(@"([A-Za-z0-9_+,\-.]+)_sandbox:([A-Za-z0-9_+,\-.]+)\.state", RegexOptions.CultureInvariant);

    /// <summary>Parses a state file name into its ids.</summary>
    internal static FullID ParseFileName(string name)
    {
        Match m = s_fileName.Match(name);
        if (!m.Success)
        {
            throw new RunscException($"invalid state file name format: {GoText.Quote(name)}");
        }
        var id = new FullID { SandboxID = m.Groups[2].Value, ContainerID = m.Groups[1].Value };
        try
        {
            id.Validate();
        }
        catch (RunscException e)
        {
            throw new RunscException($"invalid state file name {GoText.Quote(name)}: {e.Message}", e);
        }
        return id;
    }

    internal static List<FullID> ListMatch(string rootDir, FullID id)
    {
        var pattern = new FullID { SandboxID = id.SandboxID + "*", ContainerID = id.ContainerID + "*" };
        var outIds = new List<FullID>();
        foreach (string path in GoGlob.Glob(BuildPath(rootDir, pattern, StateFileExtension)))
        {
            try
            {
                outIds.Add(ParseFileName(GoPath.Base(path)));
            }
            catch (RunscException)
            {
            }
        }
        return outIds;
    }

    internal static FullID FindContainerID(string rootDir, string partialID)
    {
        List<string> list = GoGlob.Glob(BuildPath(rootDir, new FullID { SandboxID = "*", ContainerID = partialID + "*" }, StateFileExtension));
        switch (list.Count)
        {
            case 0:
                throw new GoNotExistException();
            case 1:
                return ParseFileName(GoPath.Base(list[0]));
        }
        FullID? rv = null;
        foreach (FullID id in ListMatch(rootDir, new FullID()))
        {
            if (id.ContainerID.StartsWith(partialID, StringComparison.Ordinal))
            {
                if (rv is not null)
                {
                    throw new RunscException($"id {GoText.Quote(partialID)} is ambiguous and could refer to multiple containers: {GoText.Quote(rv.ToString())}, {id.QuotedV()}");
                }
                rv = id;
            }
        }
        if (rv is null)
        {
            throw new GoNotExistException();
        }
        Log.Debugf($"abbreviated id {GoText.Quote(partialID)} resolves to full id {rv.V()}");
        return rv;
    }
}

/// <summary>os.ErrNotExist.</summary>
public sealed class GoNotExistException() : RunscException("file does not exist");

/// <summary>What <see cref="StateFile.Stat"/> reports: the device, inode, size, and modification time.</summary>
public readonly record struct StateFileStat(ulong Dev, ulong Ino, long Size, long MtimeSec, long MtimeNsec);
