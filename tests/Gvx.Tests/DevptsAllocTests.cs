// Allocation tests for the hot paths of devpts, /dev/zero, and imported host
// pipes, on the kernel fixture of KernelGoldenTests.cs. The C# twins of
// oracle/bench_devpts_test.go measure the same operations.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using DevptsPkg = Gvx.Sentry.Fsimpl.Devpts.Devpts;
using DevptsType = Gvx.Sentry.Fsimpl.Devpts.FilesystemType;
using FileMode = Gvx.Abi.FileMode;
using HostPkg = Gvx.Sentry.Fsimpl.Host.Host;
using MemdevPkg = Gvx.Sentry.Devices.Memdev.Memdev;
using SyscallArgument = Gvx.Sentry.Arch.SyscallArgument;
using SyscallArguments = Gvx.Sentry.Arch.SyscallArguments;

namespace Gvx.Tests;

public sealed class DevptsAllocTests
{
    private static bool Supported() =>
        OperatingSystem.IsLinux() && System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture ==
        System.Runtime.InteropServices.Architecture.X64 && Environment.SystemPageSize == 4096;

    [Fact]
    public void HotPathsDoNotAllocate()
    {
        if (!Supported())
        {
            return;
        }
        var f = new KernelTestFixture();
        f.Init();
        try
        {
            var k = f.K;
            var sctx = k.SupervisorContext();
            var creds = f._creds;
            var vfsObj = k.VFS();
            vfsObj.MustRegisterFilesystemType(DevptsPkg.Name, new DevptsType(), new RegisterFilesystemTypeOptions { AllowUserMount = true });
            MemdevPkg.Register(vfsObj);
            Assert.Equal(Errno.NOERRNO, vfsObj.MountDisconnected(sctx, creds, "", DevptsPkg.Name, new MountOptions(), out Mount? mnt));
            var pts = new VirtualDentry(mnt!, mnt!.Root());
            var pop = new PathOperation { Root = pts, Start = pts, Path = Fspath.Path.Parse("ptmx"u8) };
            var opts = new OpenOptions { Flags = (uint)(Linux.O_RDWR | Linux.O_NONBLOCK) };
            Assert.Equal(Errno.NOERRNO, vfsObj.OpenAt(sctx, creds, ref pop, ref opts, out var master));
            FileDescription? replica = null;
            Errno ierr = Errno.NOERRNO;
            f.Run(1, t =>
            {
                // Opening the replica and TCSETS need the task.
                var rpop = new PathOperation { Root = pts, Start = pts, Path = Fspath.Path.Parse("0"u8) };
                var ropts = new OpenOptions { Flags = (uint)(Linux.O_RDWR | Linux.O_NONBLOCK | Linux.O_NOCTTY) };
                ierr = vfsObj.OpenAt(t, creds, ref rpop, ref ropts, out replica);
                if (ierr != Errno.NOERRNO)
                {
                    return;
                }
                var mm = t.MemoryManager()!;
                ierr = mm.MMap(t, new MMapOpts { Length = 4096, Private = true, Perms = AccessType.ReadWrite, MaxPerms = AccessType.AnyAccess }, out Addr addr);
                if (ierr != Errno.NOERRNO)
                {
                    return;
                }
                Termios term = Linux.DefaultReplicaTermios.ToTermios();
                term.InputFlags = 0;
                term.OutputFlags = 0;
                term.LocalFlags = 0;
                t.CopyOutBytes(addr, Marshalling.Marshaller.Marshal(term), out _);
                var args = default(SyscallArguments);
                args[1] = new SyscallArgument(Linux.TCSETS);
                args[2] = new SyscallArgument(addr.Value);
                ierr = replica!.Ioctl(t, mm, 16, in args, out _);
            });
            Assert.Equal(Errno.NOERRNO, ierr);

            var root = f.Task(1).FSContext().RootDirectory();
            pop = new PathOperation { Root = root, Start = root, Path = Fspath.Path.Parse("/zero"u8) };
            Assert.Equal(Errno.NOERRNO, vfsObj.MknodAt(sctx, creds, ref pop, new MknodOptions { Mode = new FileMode((ushort)(Linux.ModeCharacterDevice | 0x1B6)), DevMajor = Linux.MEM_MAJOR, DevMinor = 5 }));
            pop = new PathOperation { Root = root, Start = root, Path = Fspath.Path.Parse("/zero"u8) };
            opts = new OpenOptions { Flags = (uint)Linux.O_RDONLY };
            Assert.Equal(Errno.NOERRNO, vfsObj.OpenAt(sctx, creds, ref pop, ref opts, out var zero));
            root.DecRef(sctx);

            Assert.Equal(Errno.NOERRNO, HostPkg.NewFilesystem(vfsObj, out var hostFS));
            k.SetHostMount(vfsObj.NewDisconnectedMount(hostFS!, null, new MountOptions()));
            hostFS!.DecRef(sctx);
            Assert.True(Posix.Pipe2(0x80000, out int r, out int w) >= 0);
            Assert.Equal(Errno.NOERRNO, HostPkg.NewFD(sctx, k.HostMount()!, r, default, out var hr));
            Assert.Equal(Errno.NOERRNO, HostPkg.NewFD(sctx, k.HostMount()!, w, default, out var hw));

            var src = IOSequence.OfBytes(new byte[4096]);
            var dst = IOSequence.OfBytes(new byte[4096]);
            bool ok = true;
            long pty = Alloc.Min(() =>
            {
                for (int i = 0; i < 16; i++)
                {
                    ok &= master!.Write(sctx, src, default, out long n) == Errno.NOERRNO && n == 4096;
                    for (long got = 0; got < 4096 && ok;)
                    {
                        ok &= replica!.Read(sctx, dst.DropFirst(got), default, out long m) == Errno.NOERRNO;
                        got += m;
                    }
                }
            });
            long zeroBytes = Alloc.Min(() =>
            {
                for (int i = 0; i < 16; i++)
                {
                    ok &= zero!.Read(sctx, dst, default, out long n) == Errno.NOERRNO && n == 4096;
                }
            });
            long host = Alloc.Min(() =>
            {
                for (int i = 0; i < 16; i++)
                {
                    ok &= hw!.Write(sctx, src, default, out long n) == Errno.NOERRNO && n == 4096;
                    ok &= hr!.Read(sctx, dst, default, out n) == Errno.NOERRNO && n == 4096;
                }
            });
            Assert.True(ok);
            Assert.Equal(0, pty);
            Assert.Equal(0, zeroBytes);
            Assert.Equal(0, host);
            hr!.DecRef(sctx);
            hw!.DecRef(sctx);
            zero!.DecRef(sctx);
            master!.DecRef(sctx);
            replica!.DecRef(sctx);
        }
        finally
        {
            f.K.Kill(Linux.WaitStatusExit(0));
            f.K.WaitExited();
        }
    }
}
