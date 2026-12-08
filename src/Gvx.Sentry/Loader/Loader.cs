// Port of pkg/sentry/loader/loader.go and interpreter.go: loading an
// executable file into a MemoryManager.

using System.Runtime.CompilerServices;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Mm;
using Gvx.Timing;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using ArchKind = Gvx.Sentry.Arch.Arch;
using AuthPkg = Gvx.Sentry.Kernel.Auth.Auth;
using AuxEntry = Gvx.Sentry.Arch.AuxEntry;
using FileMode = Gvx.Abi.FileMode;
using IArchContext = Gvx.Sentry.Arch.IArchContext;
using SysErr = Gvx.Syserr.Error;
using SyserrPkg = Gvx.Syserr;
using VfsFns = Gvx.Sentry.Vfs.Vfs;

namespace Gvx.Sentry.Loader;

/// <summary>What to load and how (Go loader.LoadArgs). It is copied, as Go passes it by value.</summary>
public struct LoadArgs
{
    /// <summary>The memory manager to load the executable into.</summary>
    public MemoryManager MemoryManager;

    /// <summary>
    /// The number of symlinks left to follow while resolving Filename. It is
    /// shared by reference to stay updated throughout the call stack.
    /// </summary>
    public StrongBox<ulong>? RemainingTraversals;

    /// <summary>Whether the final link of Filename is resolved if it is a symlink.</summary>
    public bool ResolveFinal;

    /// <summary>The path of the executable.</summary>
    public ByteString Filename;

    /// <summary>
    /// An open FD of the executable. If set, it is loaded and Filename is
    /// ignored. The caller checks that the user may execute it.
    /// </summary>
    public FileDescription? File;

    /// <summary>The current filesystem root.</summary>
    public VirtualDentry Root;

    /// <summary>The current working directory.</summary>
    public VirtualDentry WorkingDir;

    /// <summary>If set, called after every successful open of a path.</summary>
    public Action<FileDescription>? AfterOpen;

    /// <summary>
    /// Whether the executable or a parent directory was opened with
    /// O_CLOEXEC. An interpreter script then fails with ENOENT, since the
    /// interpreter could not reach it.
    /// </summary>
    public bool CloseOnExec;

    /// <summary>The argument vector of the executable. Interpreter scripts replace its first element in place, as Go does.</summary>
    public ByteString[] Argv;

    /// <summary>The environment of the executable.</summary>
    public ByteString[] Envv;

    /// <summary>
    /// The AT_HWCAP and AT_HWCAP2 values of the CPU feature set of the
    /// executable (Go Features.AllowedHWCap1 and AllowedHWCap2). The port
    /// carries both architectures' feature sets, so callers pass the values.
    /// </summary>
    public ulong AllowedHWCap1;

    /// <inheritdoc cref="AllowedHWCap1"/>
    public ulong AllowedHWCap2;

    /// <summary>The prctl NO_NEW_PRIVS state of the calling task.</summary>
    public bool NoNewPrivs;

    /// <summary>Whether privilege gain is denied for reasons beyond NO_NEW_PRIVS.</summary>
    public bool StopPrivGain;

    /// <summary>Whether execve may elevate IDs.</summary>
    public bool AllowSUID;

    /// <summary>Tracks this load during sandbox startup, for the initial task image only.</summary>
    public Timeline? StartupTimeline;
}

/// <summary>Information about a loaded image (Go loader.ImageInfo).</summary>
public struct ImageInfo
{
    /// <summary>The target operating system of the image.</summary>
    public OS OS;

    /// <summary>The thread context of the image.</summary>
    public IArchContext? Arch;

    /// <summary>The base name of the binary, at most TASK_COMM_LEN-1 bytes.</summary>
    public ByteString Name;

    /// <summary>Whether the task must be made non-dumpable (fs/exec.c:would_dump()).</summary>
    public bool NotDumpable;

    /// <summary>The mm_struct::user_ns of the image (fs/exec.c:would_dump()).</summary>
    public UserNamespace? UserNamespace;
}

/// <summary>
/// The effect of Linux's fs/exec.c:would_dump() over the files opened while
/// loading one image (Go loader.wouldDumpState).
/// </summary>
internal sealed class WouldDumpState(UserNamespace userNS)
{
    /// <summary>Some file of the chain was not readable, so the task must be non-dumpable.</summary>
    public bool NotDumpable;

    /// <summary>The caller's user namespace, lowered to the nearest ancestor privileged over each unreadable file's owner.</summary>
    public UserNamespace UserNS = userNS;
}

/// <summary>Loads executables (Go package loader).</summary>
public static class Loader
{
    // The most attempts to load interpreter scripts, to stop loops. Linux
    // allows 6 (the initial one and 5 changes), see
    // fs/exec.c:search_binary_handler.
    private const int MaxLoaderAttempts = 6;

    // The magic of an interpreter script.
    private static ReadOnlySpan<byte> InterpreterScriptMagic => "#!"u8;

    // The longest first line of an interpreter script. execve(2): "A maximum
    // line length of 127 characters is allowed for the first line in a #!
    // executable shell script."
    private const int InterpMaxLineLength = 127;

    // openPath opens args.Filename and checks that it can be loaded. The
    // caller owns the returned file. The file must be an executable regular
    // file; as on Linux, read permission is not needed.
    internal static Errno OpenPath(IContext ctx, in LoadArgs args, out FileDescription? fd)
    {
        fd = null;
        if (args.Filename.Length == 0)
        {
            Log.Infof($"cannot open empty name");
            return Errno.ENOENT;
        }

        var opts = new OpenOptions { Flags = Linux.O_RDONLY, FileExec = true };
        VirtualFilesystem vfsObj = args.Root.Mount.Filesystem().VirtualFilesystem();
        Credentials creds = AuthPkg.CredentialsFromContext(ctx);
        Fspath.Path path = Fspath.Path.Parse(args.Filename);
        var pop = new PathOperation
        {
            Root = args.Root,
            Start = args.WorkingDir,
            Path = path,
            FollowFinalSymlink = args.ResolveFinal,
        };
        if (path.Absolute)
        {
            pop.Start = args.Root;
        }
        Errno err = vfsObj.OpenAt(ctx, creds, ref pop, ref opts, out fd);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        args.AfterOpen?.Invoke(fd!);
        return Errno.NOERRNO;
    }

    // wouldDump applies Linux's fs/exec.c:would_dump() for fd: if the
    // credentials of ctx may not read fd, the task must be made
    // non-dumpable and wds.UserNS must contain the owner of fd.
    internal static void WouldDump(IContext ctx, FileDescription fd, WouldDumpState wds)
    {
        Errno err = fd.Stat(ctx, new StatOptions { Mask = Linux.STATX_TYPE | Linux.STATX_MODE | Linux.STATX_UID | Linux.STATX_GID }, out Statx stat);
        if (err != Errno.NOERRNO)
        {
            Log.Debugf($"wouldDump: failed to stat executable: {err.Message()}");
            wds.NotDumpable = true;
            wds.UserNS = wds.UserNS.Root();
            return;
        }
        var kuid = new KUID(stat.UID);
        var kgid = new KGID(stat.GID);
        err = fd.GetPosixACL(ctx, ACLType.AccessACL, out PosixACL? acl);
        if (err == Errno.NOERRNO)
        {
            Credentials creds = AuthPkg.CredentialsFromContext(ctx);
            if (VfsFns.GenericCheckPermissions(creds, AccessTypes.MayRead, new FileMode(stat.Mode), acl, kuid, kgid) == Errno.NOERRNO)
            {
                return;
            }
        }
        else
        {
            Log.Debugf($"wouldDump: failed to get POSIX ACL: {err.Message()}");
        }
        wds.NotDumpable = true;
        wds.UserNS = wds.UserNS.AncestorPrivilegedWrtIDs(kuid, kgid);
    }

    // checkIsRegularFile keeps directories, pipes, and others from executing.
    private static Errno CheckIsRegularFile(IContext ctx, FileDescription fd, ByteString filename)
    {
        Errno err = fd.Stat(ctx, default, out Statx stat);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        FileMode t = new FileMode(stat.Mode).FileType();
        if (t.Value != Linux.ModeRegular)
        {
            Log.Infof($"{GoText.Quote(filename.ToString())} is not a regular file: {t.Value:x}");
            return Errno.EACCES;
        }
        return Errno.NOERRNO;
    }

    // allocStack maps a stack into any free part of the address space.
    private static Errno AllocStack(IContext ctx, MemoryManager m, IArchContext a, out Arch.Stack? stack)
    {
        stack = null;
        Errno err = m.MapStack(ctx, out AddrRange ar);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        stack = new Arch.Stack(a, m, ar.End);
        return Errno.NOERRNO;
    }

    // loadExecutable loads the executable args.File, or, if it is null, the
    // one at args.Filename, after checking that the user may execute it.
    // An interpreter script loads its interpreter instead. It returns the
    // loaded ELF, its context, its file (with a reference the caller
    // owns), and the possibly updated argv.
    private static Errno LoadExecutable(IContext ctx, LoadArgs args, WouldDumpState wds, ArchKind host,
        out LoadedELF loaded, out IArchContext? ac, out FileDescription? file, out ByteString[] argv)
    {
        loaded = default;
        ac = null;
        file = null;
        argv = [];
        var opened = new List<FileDescription>();
        try
        {
            for (int i = 0; i < MaxLoaderAttempts; i++)
            {
                Errno err;
                if (args.File is null)
                {
                    err = OpenPath(ctx, args, out FileDescription? f);
                    if (err != Errno.NOERRNO)
                    {
                        // ENOENT is common for runtimes that try many places
                        // on PATH (such as Python); do not log it.
                        if (err != Errno.ENOENT)
                        {
                            Log.Infof($"Error opening {args.Filename}: {err.Message()}");
                        }
                        return err;
                    }
                    args.File = f;
                    // Release the file if the loop continues or fails.
                    opened.Add(f!);
                }
                else
                {
                    err = CheckIsRegularFile(ctx, args.File, args.Filename);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                }

                // Is this an ELF or an interpreter script? Reading a
                // regular file does not block.
                var hdr = new byte[4];
                err = args.File!.ReadFull(ctx, IOSequence.OfBytes(hdr), 0, out _);
                // A valid executable may be three bytes long (#!a).
                if (err != Errno.NOERRNO && err != GoErr.UnexpectedEOF)
                {
                    if (err == GoErr.EOF)
                    {
                        err = Errno.ENOEXEC;
                    }
                    return err;
                }

                if (hdr.AsSpan().SequenceEqual(Elf.ElfMagic))
                {
                    // Linux applies would_dump() to the terminal binprm
                    // file, see fs/exec.c:begin_new_exec().
                    WouldDump(ctx, args.File, wds);
                    err = Elf.LoadELF(ctx, args, wds, host, out loaded, out ac);
                    if (err != Errno.NOERRNO)
                    {
                        Log.Infof($"Error loading ELF: {err.Message()}");
                        loaded = default;
                        ac = null;
                        return err;
                    }
                    // An ELF is always terminal. Keep the file.
                    args.File.IncRef();
                    file = args.File;
                    argv = args.Argv;
                    return Errno.NOERRNO;
                }
                if (hdr.AsSpan(0, 2).SequenceEqual(InterpreterScriptMagic))
                {
                    if (args.CloseOnExec)
                    {
                        return Errno.ENOENT;
                    }
                    err = ParseInterpreterScript(ctx, args.Filename, args.File, args.Argv, out ByteString newpath, out ByteString[] newargv);
                    if (err != Errno.NOERRNO)
                    {
                        Log.Infof($"Error loading interpreter script: {err.Message()}");
                        return err;
                    }
                    args.Filename = newpath;
                    args.Argv = newargv;
                    // Refresh the traversal limit for the interpreter.
                    if (args.RemainingTraversals is not null)
                    {
                        args.RemainingTraversals.Value = Linux.MaxSymlinkTraversals;
                    }
                }
                else
                {
                    Log.Infof($"Unknown magic for {args.Filename}: {Convert.ToHexString(hdr)}");
                    return Errno.ENOEXEC;
                }
                // Clear the file, in case the loop runs for an interpreter script.
                args.File = null;
            }
            return Errno.ELOOP;
        }
        finally
        {
            foreach (FileDescription f in opened)
            {
                f.DecRef(ctx);
            }
        }
    }

    // parseInterpreterScript returns the interpreter path and argv of an
    // interpreter script. It replaces argv[0] with filename in place.
    private static Errno ParseInterpreterScript(IContext ctx, ByteString filename, FileDescription fd, ByteString[] argv, out ByteString newpath, out ByteString[] newargv)
    {
        newpath = default;
        newargv = [];
        var buf = new byte[InterpMaxLineLength];
        Errno err = fd.ReadFull(ctx, IOSequence.OfBytes(buf), 0, out long n);
        // A short read is fine.
        if (err != Errno.NOERRNO && err != GoErr.UnexpectedEOF)
        {
            if (err == GoErr.EOF)
            {
                err = Errno.ENOEXEC;
            }
            return err;
        }
        ReadOnlySpan<byte> line = buf.AsSpan(0, (int)n);

        if (!line[..2].SequenceEqual(InterpreterScriptMagic))
        {
            return Errno.ENOEXEC;
        }
        // Skip "#!".
        line = line[2..];

        // Ignore everything after a newline. Linux silently truncates the
        // rest of a line longer than interpMaxLineLength.
        int i = line.IndexOf((byte)'\n');
        if (i >= 0)
        {
            line = line[..i];
        }

        // Skip whitespace before the interpreter.
        line = line.TrimStart(" \t"u8);

        // Linux looks only for spaces or tabs between the interpreter and
        // its argument. execve(2): "On Linux, the entire string following
        // the interpreter name is passed as a single argument to the
        // interpreter, and this string can include white space."
        ReadOnlySpan<byte> interp = line;
        ReadOnlySpan<byte> arg = default;
        i = line.IndexOfAny(" \t"u8);
        if (i >= 0)
        {
            interp = line[..i];
            arg = line[i..].TrimStart(" \t"u8);
        }

        if (interp.IsEmpty)
        {
            Log.Infof($"Interpreter script contains no interpreter: {Convert.ToHexString(line)}");
            return Errno.ENOEXEC;
        }

        // The new argument list: the interpreter, its optional argument,
        // and the original arguments with argv[0] replaced by the script
        // filename.
        var list = new List<ByteString>(argv.Length + 2) { new(interp.ToArray()) };
        if (!arg.IsEmpty)
        {
            list.Add(new ByteString(arg.ToArray()));
        }
        if (argv.Length > 0)
        {
            argv[0] = filename;
        }
        else
        {
            argv = [filename];
        }
        list.AddRange(argv);

        newpath = new ByteString(interp.ToArray());
        newargv = [.. list];
        return Errno.NOERRNO;
    }

    /// <summary>
    /// Loads args.File, or the file at args.Filename if it is null, into
    /// args.MemoryManager (Go loader.Load). It returns the image, the task's
    /// credentials after execve, and whether the task runs with elevated
    /// privileges. The MemoryManager must be empty, and the caller must be
    /// the task goroutine. extraAuxv is unused, as in Go.
    /// </summary>
    public static SysErr? Load(IContext ctx, LoadArgs args, AuxEntry[]? extraAuxv, VDSO vdso, out ImageInfo info, out Credentials? creds, out bool secureExec) =>
        Load(ctx, args, extraAuxv, vdso, ArchKind.Host, out info, out creds, out secureExec);

    /// <summary>
    /// Load for an image that must target host instead of the native
    /// architecture, so tests can load images of both architectures.
    /// </summary>
    internal static SysErr? Load(IContext ctx, LoadArgs args, AuxEntry[]? extraAuxv, VDSO vdso, ArchKind host, out ImageInfo info, out Credentials? creds, out bool secureExec)
    {
        info = default;
        creds = null;
        secureExec = false;

        // Load the executable itself.
        var wds = new WouldDumpState(AuthPkg.CredentialsFromContext(ctx).UserNamespace);
        Errno err = LoadExecutable(ctx, args, wds, host, out LoadedELF loaded, out IArchContext? ac, out FileDescription? file, out ByteString[] newArgv);
        if (err != Errno.NOERRNO)
        {
            return Fail($"failed to load {args.Filename}: {err.Message()}", err);
        }
        try
        {
            args.StartupTimeline.Reached("executable loaded");

            // Load the VDSO.
            err = Vdso.LoadVDSO(ctx, args.MemoryManager, vdso, loaded, out Addr vdsoAddr);
            if (err != Errno.NOERRNO)
            {
                return Fail($"error loading VDSO: {err.Message()}", err);
            }
            args.StartupTimeline.Reached("VDSO mapped");

            // Set up the heap. brk starts at the page after the end of the
            // executable; userspace may use the rest of the page after end.
            Addr e = loaded.End.RoundUp(out bool ok);
            if (!ok)
            {
                return SyserrPkg.NewDynamic($"brk overflows: {loaded.End}", Errno.ENOEXEC);
            }
            args.MemoryManager.BrkSetup(ctx, e);

            // Allocate the stack.
            err = AllocStack(ctx, args.MemoryManager, ac!, out Arch.Stack? stack);
            if (err != Errno.NOERRNO)
            {
                return Fail($"Failed to allocate stack: {err.Message()}", err);
            }
            args.StartupTimeline.Reached("stack allocated");

            // Push the original filename, for AT_EXECFN.
            err = stack!.PushNullTerminatedByteSlice(args.Filename, out _);
            if (err != Errno.NOERRNO)
            {
                return Fail($"Failed to push exec filename: {err.Message()}", err);
            }
            Addr execfn = stack.Bottom;

            // Push 16 random bytes, for AT_RANDOM.
            Span<byte> b = stackalloc byte[16];
            Rand.Read(b);
            err = stack.PushNullTerminatedByteSlice(b, out _);
            if (err != Errno.NOERRNO)
            {
                return Fail($"Failed to push random bytes: {err.Message()}", err);
            }
            Addr random = stack.Bottom;

            // Push the platform string, for AT_PLATFORM.
            err = stack.PushNullTerminatedByteSlice(System.Text.Encoding.ASCII.GetBytes(loaded.Arch.Platform()), out _);
            if (err != Errno.NOERRNO)
            {
                return Fail($"Failed to push platform string: {err.Message()}", err);
            }
            Addr platform = stack.Bottom;

            err = file!.GetFilePrivileges(ctx, out FilePrivileges filePrivs);
            if (err != Errno.NOERRNO)
            {
                return Fail($"failed to read file privileges of {args.Filename}: {err.Message()}", err);
            }
            err = AuthPkg.ComputeCredsForExec(AuthPkg.CredentialsFromContext(ctx), filePrivs, file.MappedName(ctx),
                args.NoNewPrivs, args.StopPrivGain, args.AllowSUID, out Credentials? c, out bool secure);
            if (err != Errno.NOERRNO)
            {
                return Fail($"failed to update creds with file privileges: {err.Message()}", err);
            }

            // Add the generic auxv entries.
            var auxv = new AuxEntry[loaded.Auxv!.Length + 13];
            loaded.Auxv.CopyTo(auxv, 0);
            int k = loaded.Auxv.Length;
            auxv[k++] = new AuxEntry(Linux.AT_UID, (ulong)c!.RealKUID.In(c.UserNamespace).OrOverflow().Value);
            auxv[k++] = new AuxEntry(Linux.AT_EUID, (ulong)c.EffectiveKUID.In(c.UserNamespace).OrOverflow().Value);
            auxv[k++] = new AuxEntry(Linux.AT_GID, (ulong)c.RealKGID.In(c.UserNamespace).OrOverflow().Value);
            auxv[k++] = new AuxEntry(Linux.AT_EGID, (ulong)c.EffectiveKGID.In(c.UserNamespace).OrOverflow().Value);
            auxv[k++] = new AuxEntry(Linux.AT_SECURE, secure ? 1UL : 0UL);
            auxv[k++] = new AuxEntry(Linux.AT_CLKTCK, (ulong)Linux.CLOCKS_PER_SEC);
            auxv[k++] = new AuxEntry(Linux.AT_EXECFN, execfn);
            auxv[k++] = new AuxEntry(Linux.AT_RANDOM, random);
            auxv[k++] = new AuxEntry(Linux.AT_PLATFORM, platform);
            auxv[k++] = new AuxEntry(Linux.AT_PAGESZ, HostArch.PageSize);
            auxv[k++] = new AuxEntry(Linux.AT_SYSINFO_EHDR, vdsoAddr);
            auxv[k++] = new AuxEntry(Linux.AT_HWCAP, args.AllowedHWCap1);
            auxv[k++] = new AuxEntry(Linux.AT_HWCAP2, args.AllowedHWCap2);

            err = stack.Load(newArgv, args.Envv, auxv, out Arch.StackLayout sl);
            if (err != Errno.NOERRNO)
            {
                return Fail($"Failed to load stack: {err.Message()}", err);
            }
            args.StartupTimeline.Reached("stack contents loaded");

            MemoryManager m = args.MemoryManager;
            m.SetArgvStart(sl.ArgvStart);
            m.SetArgvEnd(sl.ArgvEnd);
            m.SetEnvvStart(sl.EnvvStart);
            m.SetEnvvEnd(sl.EnvvEnd);
            m.SetAuxv(auxv);
            m.SetExecutable(ctx, file);
            m.SetVDSOSigReturn(vdsoAddr.Value + vdso.SigreturnOffset - Vdso.VdsoPrelink);

            ac!.SetIP(loaded.Entry.Value);
            ac.SetStack(stack.Bottom.Value);

            ReadOnlySpan<byte> name = BaseName(args.Filename);
            if (name.Length > Linux.TASK_COMM_LEN - 1)
            {
                name = name[..(Linux.TASK_COMM_LEN - 1)];
            }

            info = new ImageInfo
            {
                OS = loaded.Os,
                Arch = ac,
                Name = new ByteString(name.ToArray()),
                NotDumpable = wds.NotDumpable,
                UserNamespace = wds.UserNS,
            };
            creds = c;
            secureExec = secure;
            return null;
        }
        finally
        {
            file!.DecRef(ctx);
        }
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static SysErr Fail(string message, Errno err) =>
        SyserrPkg.NewDynamic(message, SyserrPkg.FromError(err)!.ToLinux());

    // Returns the last element of path, as Go's path.Base does.
    private static ReadOnlySpan<byte> BaseName(ReadOnlySpan<byte> path)
    {
        if (path.IsEmpty)
        {
            return "."u8;
        }
        // Strip trailing slashes.
        while (path.Length > 0 && path[^1] == '/')
        {
            path = path[..^1];
        }
        // Find the last element.
        int i = path.LastIndexOf((byte)'/');
        if (i >= 0)
        {
            path = path[(i + 1)..];
        }
        // If empty now, it had only slashes.
        return path.IsEmpty ? "/"u8 : path;
    }
}
