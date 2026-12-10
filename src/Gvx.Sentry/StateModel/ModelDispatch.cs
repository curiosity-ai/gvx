// The models of live objects that Go holds in interfaces, and of vfs
// objects whose model is a field of their implementation's model.

using Gvx.State;
using Cg2 = Gvx.Sentry.Fsimpl.Cgroup2fs;
using KernelPkg = Gvx.Sentry.Kernel;
using Kernfs = Gvx.Sentry.Fsimpl.Kernfs;
using MK = Gvx.Sentry.StateModel.Sentry.Fsimpl.Kernfs;
using MV = Gvx.Sentry.StateModel.Sentry.Vfs;
using Tmpfs = Gvx.Sentry.Fsimpl.Tmpfs;

namespace Gvx.Sentry.StateModel;

/// <summary>Interface dispatch of <see cref="ModelSaver"/>.</summary>
internal static class ModelDispatch
{

    /// <summary>The model of a live object that a Go interface holds by pointer.</summary>
    internal static object? Iface(this ModelSaver s, object? live)
    {
        if (live is null)
        {
            return null;
        }
        if (s.TryGet(live, out object model))
        {
            return model;
        }
        return live switch
        {
            KernelPkg.Kernel k => k.ToModel(s),
            KernelPkg.Timekeeper tk => tk.ToModel(s),
            KernelPkg.IntervalTimer it => it.ToModel(s),
            Ktime.SampledTimer st => st.ToModel(s),
            Ktime.SyntheticTimer st => st.ToModel(s),
            KernelPkg.Auth.UserNamespace u => u.ToModel(s),
            KernelPkg.UserNamespaceAdapter a => a.UserNamespace().ToModel(s),
            KernelPkg.PIDNamespace p => p.ToModel(s),
            KernelPkg.UTSNamespace u => u.ToModel(s),
            KernelPkg.IPCNamespace i => i.ToModel(s),
            KernelPkg.CgroupNamespace c => c.ToModel(s),
            Inet.Namespace n => n.ToModel(s),
            Inet.McastTable t => t.ToModel(s),
            Vfs.MountNamespace mn => mn.ToModel(s),
            Vfs.FileDescription fd => fd.ToModel(s),
            Vfs.EpollInstance ep => ep.ToModel(s),
            Vfs.EpollInterest epi => epi.ToModel(s),
            Vfs.Inotify i => i.ToModel(s),
            Vfs.OPathFD o => o.ToModel(s),
            Fsimpl.Eventfd.EventFileDescription e => e.ToModel(s),
            KernelPkg.FDTable t => t.ToModel(s),
            KernelPkg.Pipe.VFSPipeFD fd => fd.ToModel(s),
            KernelPkg.PidFD fd => fd.ToModel(s),
            KernelPkg.Pipe.VFSPipe p => p.ToModel(s),
            Fsimpl.Pipefs.PipefsInode i => i.ToModel(s),
            global::Gvx.Sentry.Socket.Unix.Socket u => u.ToModel(s),
            global::Gvx.Sentry.Socket.Unix.Transport.ConnectionedEndpoint e => e.ToModel(s),
            global::Gvx.Sentry.Socket.Unix.Transport.ConnectionlessEndpoint e => e.ToModel(s),
            global::Gvx.Sentry.Socket.Unix.Transport.QueueReceiver r => r.ToModel(s),
            global::Gvx.Sentry.Socket.Unix.Transport.QueueSender q => q.ToModel(s),
            global::Gvx.Sentry.Socket.Control.ScmCredentials c => c.ToModel(s),
            global::Gvx.Sentry.Socket.Control.RightsFiles r => r.ToModel(s),
            Fsimpl.Devpts.FilesystemType t => t.ToModel(s),
            Fsimpl.Devpts.DevptsFilesystem f => f.ToModel(s),
            Fsimpl.Devpts.RootInode i => i.ToModel(s),
            Fsimpl.Devpts.MasterInode i => i.ToModel(s),
            Fsimpl.Devpts.ReplicaInode i => i.ToModel(s),
            Fsimpl.Devpts.ExternalReplica i => i.ToModel(s),
            Fsimpl.Devpts.MasterFileDescription fd => fd.ToModel(s),
            Fsimpl.Devpts.ReplicaFileDescription fd => fd.ToModel(s),
            Fsimpl.Devpts.Terminal t => t.ToModel(s),
            Fsimpl.Sockfs.SockfsInode i => i.ToModel(s),
            Vfs.AnonFilesystemType t => s.Add(t, new MV.AnonFilesystemType()),
            // A registered procfs type; mounted procfs instances are not saved yet.
            Fsimpl.Proc.FilesystemType t => s.Add(t, new StateModel.Sentry.Fsimpl.Proc.FilesystemType()),
            // Go holds these filesystem types by value.
            Fsimpl.Nsfs.NsfsFilesystemType or Fsimpl.Pipefs.PipefsFilesystemType or Fsimpl.Sockfs.SockfsFilesystemType => s.IfaceByValue(live),
            Vfs.AnonFilesystem a => a.ToModel(s),
            Vfs.AnonDentry d => d.ToModel(s),
            Mm.MemoryManager mm => mm.ToModel(s),
            Mm.SpecialMappable sm => sm.ToModel(s),
            global::Gvx.Sentry.Socket.Netstack.Packetmmap.Endpoint pe => pe.ToModel(s),
            global::Gvx.Sentry.Socket.Netlink.Genetlink.Wireguard.LinkEndpoint we => we.ToModel(s),
            Blockdev.Registry r => r.ToModel(s),
            Fsimpl.Nsfs.Inode i => i.ToModel(s),
            Fsimpl.Nsfs.NsfsFilesystem f => f.ToModel(s),
            Fsimpl.Mqfs.MqFilesystem f => f.ToModel(s),
            Fsimpl.Mqfs.FilesystemType t => t.ToModel(s),
            Fsimpl.Mqfs.RegistryImpl r => r.ToModel(s),
            Fsimpl.Mqfs.RootInode i => i.ToModel(s),
            Fsimpl.Pipefs.PipefsFilesystem f => f.ToModel(s),
            Fsimpl.Sockfs.SockfsFilesystem f => f.ToModel(s),
            Kernfs.Dentry d => d.ToModel(s),
            Kernfs.GenericDirectoryFD fd => fd.ToModel(s),
            Cg2.EventFD fd => fd.ToModel(s),
            Cg2.InterfaceFD fd => fd.ToModel(s),
            Kernfs.PollableDynamicBytesFD fd => fd.ToModel(s),
            Kernfs.DynamicBytesFD fd => fd.ToModel(s),
            Fsimpl.Proc.NetConfDir d => d.ToNetModel(s),
            Fsimpl.Proc.NetLinkDir d => d.ToNetModel(s),
            Fsimpl.Proc.LazySysDir d => d.ToModel(s),
            Kernfs.StaticDirectory d => d.ToModel(s),
            Fsimpl.Proc.NamespaceSymlink i => i.ToModel(s),
            Kernfs.StaticSymlink i => i.ToModel(s),
            Tmpfs.FilesystemType t => t.ToModel(s),
            Tmpfs.Filesystem f => f.ToModel(s),
            Tmpfs.Dentry d => d.ToModel(s),
            Tmpfs.RegularFile f => f.ToModel(s),
            Tmpfs.Directory d => d.ToModel(s),
            Tmpfs.SocketFile f => f.ToModel(s),
            Tmpfs.Symlink f => f.ToModel(s),
            Tmpfs.DeviceFile f => f.ToModel(s),
            Tmpfs.NamedPipe f => f.ToModel(s),
            Fsimpl.Devtmpfs.FilesystemType t => t.ToModel(s),
            Fsimpl.Dev.FilesystemType => s.IfaceByValue(live),
            // An EROFS filesystem holds a pointer to its type.
            Fsimpl.Erofs.FilesystemType t => s.FsTypePointer(t),
            Tmpfs.RegularFileFD fd => fd.ToModel(s),
            Tmpfs.DirectoryFD fd => fd.ToModel(s),
            Cg2.FilesystemType t => t.ToModel(s),
            Cg2.Cgroup2Filesystem f => f.ToModel(s),
            Cg2.CgroupNode c => c.ToModel(s),
            Cg2.CgroupInterfaceFile f => f.ToModel(s),
            Cg2.EventFile f => f.ToModel(s),
            Cg2.CgroupType x => x.ToModel(s),
            Cg2.CgroupKill x => x.ToModel(s),
            Cg2.CgroupFreeze x => x.ToModel(s),
            Cg2.CgroupEvents x => x.ToModel(s),
            Cg2.CgroupSourceReadOnly x => x.ToModel(s),
            Cg2.CgroupSourceWritable x => x.ToModel(s),
            Cg2.CgroupProcs x => x.ToModel(s),
            Cg2.CgroupControllers x => x.ToModel(s),
            Cg2.CgroupSubtreeControl x => x.ToModel(s),
            Cg2.CgroupStat x => x.ToModel(s),
            Cg2.CgroupMaxDescendants x => x.ToModel(s),
            Cg2.CgroupMaxDepth x => x.ToModel(s),
            Cg2.Pids x => x.ToModel(s),
            Cg2.CpuCtrl x => x.ToModel(s),
            Cg2.MemoryCtrl x => x.ToModel(s),
            Cg2.CpusetCtrl x => x.ToModel(s),
            Cg2.IoCtrl x => x.ToModel(s),
            Cg2.CpusetCpusEffective x => x.ToModel(s),
            Cg2.CpusetMemsEffective x => x.ToModel(s),
            global::Gvx.Sentry.Socket.Netstack.Stack st => st.ToModel(s),
            global::Gvx.Sentry.Socket.Netstack.Sock so => so.ToModel(s),
            KernelPkg.Task t => t.ToModel(s),
            global::Gvx.Sentry.Socket.Netstack.RestoredStackCreator c => c.ToModel(s),
            _ => KernelPkg.Timekeeper.ClockModel(live, s)
                ?? global::Gvx.Sentry.Socket.Netstack.TcpipSave.Iface(s, live)
                ?? global::Gvx.Sentry.Socket.Netstack.LinkChainState.Iface(s, live)
                ?? global::Gvx.Sentry.Socket.Netstack.TcpipEndpointSave.Iface(s, live)
                ?? Cg2.CpuCtrl.SourceModel(s, live)
                ?? Cg2.MemoryCtrl.SourceModel(s, live)
                ?? Cg2.IoCtrl.SourceModel(s, live)
                ?? Cg2.Pids.SourceModel(s, live)
                ?? Cg2.CpusetCtrl.SourceModel(s, live)
                ?? Fsimpl.Sys.SysModels.Model(s, live)
                ?? Fsimpl.Proc.ProcModels.Model(s, live)
                ?? Fsimpl.Host.HostModels.Model(s, live)
                ?? global::Gvx.Sentry.Socket.Hostinet.HostinetModels.Model(s, live)
                ?? (live is Fsimpl.Signalfd.SignalFileDescription sfd ? sfd.ToModel(s) : null)
                ?? Devices.Memdev.MemdevModels.Model(s, live)
                ?? global::Gvx.Sentry.Kernel.Shm.IpcModels.Model(s, live)
                ?? Fsimpl.Ext4lite.Ext4Models.Model(s, live)
                ?? Fsimpl.Erofs.ErofsModels.Model(s, live)
                ?? Fsimpl.Gofer.GoferModels.Model(s, live)
                ?? Fsimpl.Overlay.OverlayModels.Model(s, live)
                ?? StateModelHooks.ExternalModel?.Invoke(s, live)
                ?? Fsimpl.Cgroupfs.CgroupfsModels.Model(s, live)
                ?? Devices.Tpuproxy.Vfio.VfioModels.Model(s, live)
                ?? Devices.Nvproxy.NvproxyModels.Model(s, live)
                ?? Fsimpl.Rpcfs.RpcfsModels.Model(s, live)
                ?? Fsimpl.Hostfs.HostfsModels.Model(s, live)
                ?? throw new StateException($"{live.GetType().FullName} is not saved by the port"),
        };
    }

    /// <summary>The model of a filesystem type that Go registers by pointer.</summary>
    internal static object FsTypePointer(this ModelSaver s, Vfs.IFilesystemType live) => live switch
    {
        Tmpfs.FilesystemType t => t.ToModel(s),
        Cg2.FilesystemType t => t.ToModel(s),
        Fsimpl.Mqfs.FilesystemType t => t.ToModel(s),
        Fsimpl.Dev.FilesystemType => s.TryGet(live, out StateModel.Sentry.Fsimpl.Dev.FilesystemType d) ? d : s.Add(live, new StateModel.Sentry.Fsimpl.Dev.FilesystemType()),
        Fsimpl.Erofs.FilesystemType => s.TryGet(live, out StateModel.Sentry.Fsimpl.Erofs.FilesystemType e) ? e : s.Add(live, new StateModel.Sentry.Fsimpl.Erofs.FilesystemType()),
        Fsimpl.Fuse.FilesystemType => s.TryGet(live, out StateModel.Sentry.Fsimpl.Fuse.FilesystemType f) ? f : s.Add(live, new StateModel.Sentry.Fsimpl.Fuse.FilesystemType()),
        _ => s.Iface(live)!,
    };

    /// <summary>The model of a live object that a Go interface holds by value.</summary>
    internal static object? IfaceByValue(this ModelSaver s, object? live)
    {
        object? m = live switch
        {
            Fsimpl.Nsfs.NsfsFilesystemType => new StateModel.Sentry.Fsimpl.Nsfs.FilesystemType(),
            Fsimpl.Pipefs.PipefsFilesystemType => new StateModel.Sentry.Fsimpl.Pipefs.FilesystemType(),
            Fsimpl.Sockfs.SockfsFilesystemType => new StateModel.Sentry.Fsimpl.Sockfs.FilesystemType(),
            Tmpfs.FilesystemType => new StateModel.Sentry.Fsimpl.Tmpfs.FilesystemType(),
            Cg2.FilesystemType => new StateModel.Sentry.Fsimpl.Cgroup2fs.FilesystemType(),
            Fsimpl.Mqfs.FilesystemType => new StateModel.Sentry.Fsimpl.Mqfs.FilesystemType(),
            Fsimpl.Dev.FilesystemType => new StateModel.Sentry.Fsimpl.Dev.FilesystemType(),
            Fsimpl.Host.FilesystemType => new StateModel.Sentry.Fsimpl.Host.FilesystemType(),
            global::Gvx.Waiter.NoopListener => new StateModel.Waiter.NoopListener(),
            Fsimpl.Ext4lite.FilesystemType => new StateModel.Sentry.Fsimpl.Ext4lite.FilesystemType(),
            Fsimpl.Erofs.FilesystemType => new StateModel.Sentry.Fsimpl.Erofs.FilesystemType(),
            Fsimpl.Overlay.FilesystemType => new StateModel.Sentry.Fsimpl.Overlay.FilesystemType(),
            Fsimpl.Proc.FilesystemType => new StateModel.Sentry.Fsimpl.Proc.FilesystemType(),
            Fsimpl.Sys.FilesystemType => new StateModel.Sentry.Fsimpl.Sys.FilesystemType(),
            Fsimpl.Sys.BPFFilesystemType => new StateModel.Sentry.Fsimpl.Sys.BPFFilesystemType(),
            Fsimpl.Hostfs.FilesystemType => new StateModel.Sentry.Fsimpl.Hostfs.FilesystemType(),
            Devices.Memdev.NullDevice => new StateModel.Sentry.Devices.Memdev.NullDevice(),
            Devices.Memdev.ZeroDevice => new StateModel.Sentry.Devices.Memdev.ZeroDevice(),
            Devices.Memdev.FullDevice => new StateModel.Sentry.Devices.Memdev.FullDevice(),
            Devices.Memdev.RandomDevice => new StateModel.Sentry.Devices.Memdev.RandomDevice(),
            Devices.Memdev.KmsgDevice => new StateModel.Sentry.Devices.Memdev.KmsgDevice(),
            Devices.Ttydev.TtyDevice => new StateModel.Sentry.Devices.Ttydev.TtyDevice(),
            Devices.Tundev.TunDevice => new StateModel.Sentry.Devices.Tundev.TunDevice(),
            Fsimpl.Fuse.FuseDevice => new StateModel.Sentry.Fsimpl.Fuse.FuseDevice(),
            Fsimpl.Rpcfs.FilesystemType => new StateModel.Sentry.Fsimpl.Rpcfs.FilesystemType(),
            null => null,
            _ => throw new StateException($"{live.GetType().FullName} held by value is not saved by the port"),
        };
        // Structs box as values; classes need the by-value marker.
        return m is null || m.GetType().IsValueType ? m : new GoValue(m);
    }

    /// <summary>The model of a vfs.Filesystem: the vfsfs field of its implementation's model.</summary>
    internal static MV.Filesystem FilesystemImplModel(this ModelSaver s, Vfs.IFilesystemImpl impl) => impl switch
    {
        Tmpfs.Filesystem t => t.ToModel(s).vfsfs,
        Vfs.AnonFilesystem a => a.ToModel(s).vfsfs,
        Kernfs.Filesystem k => s.KernfsFilesystemModel(k).vfsfs,
        Fsimpl.Ext4lite.Ext4Filesystem e => e.ToModel(s).vfsfs,
        Fsimpl.Erofs.Filesystem e => e.ToModel(s).vfsfs,
        Fsimpl.Gofer.Filesystem g => g.ToModel(s).vfsfs,
        Fsimpl.Overlay.Filesystem o => o.ToModel(s).vfsfs,
        Fsimpl.Rpcfs.RpcfsFilesystem r => r.ToModel(s).vfsfs,
        Fsimpl.Hostfs.HostfsFilesystem h => h.ToModel(s).vfsfs,
        _ => throw new StateException($"filesystem {impl.GetType().FullName} is not saved by the port"),
    };

    /// <summary>The model of a kernfs.Filesystem: a field of the derived filesystem's model.</summary>
    internal static MK.Filesystem KernfsFilesystemModel(this ModelSaver s, Kernfs.Filesystem fs) => fs switch
    {
        Fsimpl.Nsfs.NsfsFilesystem n => n.ToModel(s).Filesystem_,
        Fsimpl.Mqfs.MqFilesystem q => q.ToModel(s).Filesystem_,
        Fsimpl.Pipefs.PipefsFilesystem p => p.ToModel(s).Filesystem_,
        Fsimpl.Sockfs.SockfsFilesystem o => o.ToModel(s).Filesystem_,
        Cg2.Cgroup2Filesystem c => c.ToModel(s).Filesystem_,
        Fsimpl.Devpts.DevptsFilesystem d => d.ToModel(s).Filesystem_,
        Fsimpl.Sys.SysFilesystem f => f.ToModel(s).Filesystem_,
        Fsimpl.Proc.ProcFilesystem f => f.ToModel(s).Filesystem_,
        Fsimpl.Host.HostFilesystem f => f.ToModel(s).Filesystem_,
        Fsimpl.Cgroupfs.CgroupfsFilesystem f => f.ToModel(s).Filesystem_,
        _ => throw new StateException($"kernfs filesystem {fs.GetType().FullName} is not saved by the port"),
    };

    /// <summary>The model of a vfs.Dentry: the vfsd field of its implementation's model.</summary>
    internal static MV.Dentry DentryImplModel(this ModelSaver s, Vfs.IDentryImpl impl) => impl switch
    {
        Tmpfs.Dentry t => t.ToModel(s).vfsd,
        Kernfs.Dentry k => k.ToModel(s).vfsd,
        Vfs.AnonDentry a => a.ToModel(s).vfsd,
        Fsimpl.Ext4lite.Ext4Dentry e => e.ToModel(s).vfsd,
        Fsimpl.Erofs.Dentry e => e.ToModel(s).vfsd,
        Fsimpl.Gofer.Dentry g => g.ToModel(s).vfsd,
        Fsimpl.Overlay.Dentry o => o.ToModel(s).vfsd,
        Fsimpl.Rpcfs.RpcfsDentry r => r.ToModel(s).vfsd,
        Fsimpl.Hostfs.HostfsDentry h => h.ToModel(s).vfsd,
        _ => throw new StateException($"dentry {impl.GetType().FullName} is not saved by the port"),
    };

    /// <summary>The model of a vfs.FileDescription: the vfsfd field of its implementation's model.</summary>
    internal static MV.FileDescription FileDescriptionImplModel(this ModelSaver s, Vfs.FileDescriptionImpl impl) => impl switch
    {
        Tmpfs.RegularFileFD f => f.ToModel(s).fileDescription.vfsfd,
        Tmpfs.DirectoryFD f => f.ToModel(s).fileDescription.vfsfd,
        KernelPkg.Pipe.VFSPipeFD f => f.ToModel(s).vfsfd,
        KernelPkg.PidFD f => f.ToModel(s).vfsFD,
        global::Gvx.Sentry.Socket.Unix.Socket u => u.ToModel(s).vfsfd,
        global::Gvx.Sentry.Socket.Netstack.Sock n => n.ToModel(s).vfsfd,
        Fsimpl.Devpts.MasterFileDescription f => f.ToModel(s).vfsfd,
        Fsimpl.Devpts.ReplicaFileDescription f => f.ToModel(s).vfsfd,
        Kernfs.GenericDirectoryFD f => f.ToModel(s).vfsfd,
        Cg2.EventFD f => f.ToModel(s).DynamicBytesFD.vfsfd,
        Cg2.InterfaceFD f => f.ToModel(s).DynamicBytesFD.vfsfd,
        Kernfs.PollableDynamicBytesFD f => f.ToModel(s).DynamicBytesFD.vfsfd,
        Kernfs.DynamicBytesFD f => f.ToModel(s).vfsfd,
        Fsimpl.Host.TTYFileDescription f => f.ToTtyModel(s).fileDescription.vfsfd,
        global::Gvx.Sentry.Socket.Hostinet.Socket h => h.ToModel(s).vfsfd,
        Fsimpl.Signalfd.SignalFileDescription f => f.ToModel(s).vfsfd,
        Fsimpl.Host.HostFileDescription f => f.ToModel(s).vfsfd,
        Fsimpl.Ext4lite.RegularFD f => f.ToModel(s).fileDescription.vfsfd,
        Fsimpl.Ext4lite.DirFD f => f.ToModel(s).fileDescription.vfsfd,
        Fsimpl.Hostfs.RegularFD f => f.ToModel(s).fileDescription.vfsfd,
        Fsimpl.Hostfs.DirFD f => f.ToModel(s).fileDescription.vfsfd,
        Fsimpl.Erofs.RegularFileFD f => f.ToModel(s).fileDescription.vfsfd,
        Fsimpl.Erofs.DirectoryFD f => f.ToModel(s).fileDescription.vfsfd,
        Fsimpl.Gofer.RegularFileFD f => f.ToModel(s).fileDescription.vfsfd,
        Fsimpl.Gofer.DirectoryFD f => f.ToModel(s).fileDescription.vfsfd,
        Fsimpl.Gofer.SpecialFileFD f => f.ToModel(s).fileDescription.vfsfd,
        Vfs.EpollInstance ep => ep.ToModel(s).vfsfd,
        Vfs.Inotify i => i.ToModel(s).vfsfd,
        Vfs.OPathFD o => o.ToModel(s).vfsfd,
        Fsimpl.Eventfd.EventFileDescription e => e.ToModel(s).vfsfd,
        _ => Fsimpl.Overlay.OverlayModels.FileDescriptionModel(s, impl)
            ?? Devices.Memdev.MemdevModels.VfsfdModel(s, impl)
            ?? StateModelHooks.ExternalFileDescription?.Invoke(s, impl)
            ?? Devices.Tpuproxy.Vfio.VfioModels.VfsfdModel(s, impl)
            ?? Devices.Nvproxy.NvproxyModels.VfsfdModel(s, impl)
            ?? Fsimpl.Rpcfs.RpcfsModels.VfsfdModel(s, impl)
            ?? Fsimpl.Proc.ProcModels.VfsfdModel(s, impl)
            ?? throw new StateException($"file description {impl.GetType().FullName} is not saved by the port"),
    };
}
