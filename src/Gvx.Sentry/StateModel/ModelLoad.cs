// The live objects of models that Go holds in interfaces: the load side of
// ModelDispatch.

using Gvx.State;
using Cg2 = Gvx.Sentry.Fsimpl.Cgroup2fs;
using KernelPkg = Gvx.Sentry.Kernel;
using MCg2 = Gvx.Sentry.StateModel.Sentry.Fsimpl.Cgroup2fs;
using MK = Gvx.Sentry.StateModel.Sentry.Fsimpl.Kernfs;
using MKernel = Gvx.Sentry.StateModel.Sentry.Kernel;
using MTmpfs = Gvx.Sentry.StateModel.Sentry.Fsimpl.Tmpfs;
using MV = Gvx.Sentry.StateModel.Sentry.Vfs;
using Tmpfs = Gvx.Sentry.Fsimpl.Tmpfs;

namespace Gvx.Sentry.StateModel;

/// <summary>Interface dispatch of <see cref="ModelLoader"/>.</summary>
internal static class ModelLoad
{
    /// <summary>The live object of a model that a Go interface holds.</summary>
    internal static object? Iface(ModelLoader l, object? m)
    {
        if (m is null)
        {
            return null;
        }
        if (m is GoValue v)
        {
            return IfaceByValue(v.Value);
        }
        // Model structs box as values.
        if (m.GetType().IsValueType)
        {
            return IfaceByValue(m);
        }
        if (l.TryGet(m, out object live))
        {
            return live;
        }
        return m switch
        {
            MKernel.Kernel => l.Kernel,
            MKernel.PIDNamespace p => KernelPkg.PIDNamespace.Load(l, p),
            MKernel.UTSNamespace u => KernelPkg.UTSNamespace.Load(l, u),
            MKernel.IPCNamespace i => KernelPkg.IPCNamespace.Load(l, i),
            MKernel.CgroupNamespace c => KernelPkg.CgroupNamespace.Load(l, c),
            MKernel.Task t => KernelPkg.Task.Load(l, t),
            MKernel.PidFD fd => KernelPkg.PidFD.Load(l, fd),
            MKernel.IntervalTimer it => KernelPkg.IntervalTimer.Load(l, it),
            Sentry.Ktime.SampledTimer st => Ktime.SampledTimer.Load(l, st),
            MKernel.TimekeeperClock c => KernelPkg.Timekeeper.ClockFromModel(l, c),
            Sentry.Kernel.Auth.UserNamespace u => KernelPkg.Auth.UserNamespace.Load(l, u),
            Sentry.Inet.Namespace n => Inet.Namespace.Load(l, n),
            Sentry.Inet.McastTable t => Inet.McastTable.Load(l, t),
            Sentry.Socket.Netstack.Stack st => global::Gvx.Sentry.Socket.Netstack.Stack.Load(l, st),
            Sentry.Socket.Netstack.Sock so => global::Gvx.Sentry.Socket.Netstack.Sock.Load(l, so),
            Sentry.Socket.Netstack.RestoredStackCreator c => global::Gvx.Sentry.Socket.Netstack.RestoredStackCreator.Load(l, c),
            MV.MountNamespace mn => Vfs.MountNamespace.Load(l, mn),
            MV.FileDescription fd => Vfs.FileDescription.Load(l, fd),
            MV.EpollInstance ep => Vfs.EpollInstance.Load(l, ep),
            MV.EpollInterest epi => Vfs.EpollInterest.Load(l, epi),
            MV.Inotify i => Vfs.Inotify.Load(l, i),
            MV.OpathFD o => Vfs.OPathFD.Load(l, o),
            Sentry.Fsimpl.Eventfd.EventFileDescription e => Fsimpl.Eventfd.EventFileDescription.Load(l, e),
            MKernel.FDTable t => KernelPkg.FDTable.Load(l, t),
            Sentry.Kernel.Pipe.VFSPipeFD fd => KernelPkg.Pipe.VFSPipeFD.Load(l, fd),
            Sentry.Kernel.Pipe.VFSPipe p => KernelPkg.Pipe.VFSPipe.Load(l, p),
            Sentry.Fsimpl.Pipefs.Inode i => Fsimpl.Pipefs.PipefsInode.Load(l, i),
            Sentry.Socket.Unix.Socket u => global::Gvx.Sentry.Socket.Unix.Socket.Load(l, u),
            Sentry.Socket.Unix.Transport.ConnectionedEndpoint e => global::Gvx.Sentry.Socket.Unix.Transport.ConnectionedEndpoint.Load(l, e),
            Sentry.Socket.Unix.Transport.ConnectionlessEndpoint e => global::Gvx.Sentry.Socket.Unix.Transport.ConnectionlessEndpoint.Load(l, e),
            Sentry.Socket.Unix.Transport.QueueReceiver r => global::Gvx.Sentry.Socket.Unix.Transport.QueueReceiver.Load(l, r),
            Sentry.Socket.Unix.Transport.StreamQueueReceiver r => global::Gvx.Sentry.Socket.Unix.Transport.StreamQueueReceiver.Load(l, r),
            Sentry.Socket.Unix.Transport.QueueSender q => global::Gvx.Sentry.Socket.Unix.Transport.QueueSender.Load(l, q),
            Sentry.Socket.Control.ScmCredentials c => global::Gvx.Sentry.Socket.Control.ScmCredentials.Load(l, c),
            Sentry.Socket.Control.RightsFiles r => global::Gvx.Sentry.Socket.Control.RightsFiles.Load(l, r),
            Sentry.Fsimpl.Devpts.FilesystemType t => Fsimpl.Devpts.FilesystemType.Load(l, t),
            Sentry.Fsimpl.Devpts.Filesystem f => Fsimpl.Devpts.DevptsFilesystem.Load(l, f),
            Sentry.Fsimpl.Devpts.RootInode i => Fsimpl.Devpts.RootInode.Load(l, i),
            Sentry.Fsimpl.Devpts.MasterInode i => Fsimpl.Devpts.MasterInode.Load(l, i),
            Sentry.Fsimpl.Devpts.ReplicaInode i => Fsimpl.Devpts.ReplicaInode.Load(l, i),
            Sentry.Fsimpl.Devpts.ExternalReplica i => Fsimpl.Devpts.ExternalReplica.Load(l, i),
            Sentry.Fsimpl.Devpts.MasterFileDescription fd => Fsimpl.Devpts.MasterFileDescription.Load(l, fd),
            Sentry.Fsimpl.Devpts.ReplicaFileDescription fd => Fsimpl.Devpts.ReplicaFileDescription.Load(l, fd),
            Sentry.Fsimpl.Devpts.Terminal t => Fsimpl.Devpts.Terminal.Load(l, t),
            Sentry.Fsimpl.Sockfs.Inode i => Fsimpl.Sockfs.SockfsInode.Load(l, i),
            MV.AnonFilesystemType t => l.Add(t, new Vfs.AnonFilesystemType()),
            Sentry.Fsimpl.Proc.FilesystemType t => l.Add(t, new Fsimpl.Proc.FilesystemType()),
            Sentry.Fsimpl.Dev.FilesystemType t => l.Add(t, new Fsimpl.Dev.FilesystemType()),
            Sentry.Fsimpl.Erofs.FilesystemType t => l.Add(t, new Fsimpl.Erofs.FilesystemType()),
            Sentry.Fsimpl.Fuse.FilesystemType t => l.Add(t, new Fsimpl.Fuse.FilesystemType()),
            MV.AnonFilesystem a => Vfs.AnonFilesystem.Load(l, a),
            MV.AnonDentry d => Vfs.AnonDentry.Load(l, d),
            Sentry.Mm.MemoryManager mm => Mm.MemoryManager.Load(l, mm),
            Sentry.Mm.SpecialMappable sm => Mm.SpecialMappable.Load(l, sm),
            Sentry.Socket.Netstack.Packetmmap.Endpoint pe => global::Gvx.Sentry.Socket.Netstack.Packetmmap.Endpoint.Load(l, pe),
            Sentry.Socket.Netlink.Genetlink.Wireguard.LinkEndpoint we => global::Gvx.Sentry.Socket.Netlink.Genetlink.Wireguard.LinkEndpoint.Load(l, we),
            Sentry.Blockdev.Registry r => Blockdev.Registry.Load(l, r),
            Sentry.Fsimpl.Nsfs.Inode i => Fsimpl.Nsfs.Inode.Load(l, i),
            Sentry.Fsimpl.Nsfs.Filesystem f => Fsimpl.Nsfs.NsfsFilesystem.Load(l, f),
            Sentry.Fsimpl.Mqfs.Filesystem f => Fsimpl.Mqfs.MqFilesystem.Load(l, f),
            Sentry.Fsimpl.Mqfs.FilesystemType t => Fsimpl.Mqfs.FilesystemType.Load(l, t),
            Sentry.Fsimpl.Mqfs.RegistryImpl r => Fsimpl.Mqfs.RegistryImpl.Load(l, r),
            Sentry.Fsimpl.Mqfs.RootInode i => Fsimpl.Mqfs.RootInode.Load(l, i),
            Sentry.Fsimpl.Pipefs.Filesystem f => Fsimpl.Pipefs.PipefsFilesystem.Load(l, f),
            Sentry.Fsimpl.Sockfs.Filesystem f => Fsimpl.Sockfs.SockfsFilesystem.Load(l, f),
            MK.Dentry d => Fsimpl.Kernfs.Dentry.Load(l, d),
            MK.GenericDirectoryFD fd => Fsimpl.Kernfs.GenericDirectoryFD.Load(l, fd),
            MK.DynamicBytesFD fd => Fsimpl.Kernfs.DynamicBytesFD.Load(l, fd),
            MK.PollableDynamicBytesFD fd => Fsimpl.Kernfs.PollableDynamicBytesFD.Load(l, fd),
            MK.StaticDirectory d => Fsimpl.Kernfs.StaticDirectory.Load(l, d),
            MK.StaticSymlink i => Fsimpl.Kernfs.StaticSymlink.Load(l, i),
            MTmpfs.FilesystemType t => Tmpfs.FilesystemType.Load(l, t),
            MTmpfs.Filesystem f => Tmpfs.Filesystem.Load(l, f),
            MTmpfs.Dentry d => Tmpfs.Dentry.Load(l, d),
            MTmpfs.RegularFile f => Tmpfs.RegularFile.Load(l, f),
            MTmpfs.Directory d => Tmpfs.Directory.Load(l, d),
            MTmpfs.SocketFile f => Tmpfs.SocketFile.Load(l, f),
            MTmpfs.Symlink f => Tmpfs.Symlink.Load(l, f),
            MTmpfs.DeviceFile f => Tmpfs.DeviceFile.Load(l, f),
            MTmpfs.NamedPipe f => Tmpfs.NamedPipe.Load(l, f),
            Sentry.Fsimpl.Devtmpfs.FilesystemType t => Fsimpl.Devtmpfs.FilesystemType.Load(l, t),
            MTmpfs.RegularFileFD fd => Tmpfs.RegularFileFD.Load(l, fd),
            MTmpfs.DirectoryFD fd => Tmpfs.DirectoryFD.Load(l, fd),
            MCg2.FilesystemType t => Cg2.FilesystemType.Load(l, t),
            MCg2.Filesystem f => Cg2.Cgroup2Filesystem.Load(l, f),
            MCg2.Cgroup c => Cg2.CgroupNode.Load(l, c),
            MCg2.CgroupInterfaceFile f => Cg2.CgroupInterfaceFile.Load(l, f),
            MCg2.EventFile f => Cg2.EventFile.Load(l, f),
            MCg2.EventFD fd => Cg2.EventFD.Load(l, fd),
            MCg2.InterfaceFD fd => Cg2.InterfaceFD.Load(l, fd),
            MCg2.CgroupType x => Cg2.CgroupType.Load(l, x),
            MCg2.CgroupKill x => Cg2.CgroupKill.Load(l, x),
            MCg2.CgroupFreeze x => Cg2.CgroupFreeze.Load(l, x),
            MCg2.CgroupEvents x => Cg2.CgroupEvents.Load(l, x),
            MCg2.CgroupSourceReadOnly x => Cg2.CgroupSourceReadOnly.Load(l, x),
            MCg2.CgroupSourceWritable x => Cg2.CgroupSourceWritable.Load(l, x),
            MCg2.CgroupProcs x => Cg2.CgroupProcs.Load(l, x),
            MCg2.CgroupControllers x => Cg2.CgroupControllers.Load(l, x),
            MCg2.CgroupSubtreeControl x => Cg2.CgroupSubtreeControl.Load(l, x),
            MCg2.CgroupStat x => Cg2.CgroupStat.Load(l, x),
            MCg2.CgroupMaxDescendants x => Cg2.CgroupMaxDescendants.Load(l, x),
            MCg2.CgroupMaxDepth x => Cg2.CgroupMaxDepth.Load(l, x),
            MCg2.Pids x => Cg2.Pids.Load(l, x),
            MCg2.Cpu x => Cg2.CpuCtrl.Load(l, x),
            MCg2.Memory x => Cg2.MemoryCtrl.Load(l, x),
            MCg2.Cpuset x => Cg2.CpusetCtrl.Load(l, x),
            MCg2.IoCtrl x => Cg2.IoCtrl.Load(l, x),
            MCg2.CpusetCpusEffective x => Cg2.CpusetCpusEffective.Load(l, x),
            MCg2.CpusetMemsEffective x => Cg2.CpusetMemsEffective.Load(l, x),
            _ => global::Gvx.Sentry.Socket.Netstack.LinkChainState.Load(l, m)
                ?? global::Gvx.Sentry.Socket.Netstack.TcpipEndpointLoad.Iface(l, m)
                ?? Cg2.CpuCtrl.SourceFromModel(l, m)
                ?? Cg2.MemoryCtrl.SourceFromModel(l, m)
                ?? Cg2.IoCtrl.SourceFromModel(l, m)
                ?? Cg2.Pids.SourceFromModel(l, m)
                ?? Cg2.CpusetCtrl.SourceFromModel(l, m)
                ?? Fsimpl.Sys.SysModels.Live(l, m)
                ?? Fsimpl.Proc.ProcModels.Live(l, m)
                ?? Fsimpl.Host.HostModels.Live(l, m)
                ?? global::Gvx.Sentry.Socket.Hostinet.HostinetModels.Live(l, m)
                ?? (m is Sentry.Fsimpl.Signalfd.SignalFileDescription sfd ? Fsimpl.Signalfd.SignalFileDescription.Load(l, sfd) : null)
                ?? Devices.Memdev.MemdevModels.Live(l, m)
                ?? global::Gvx.Sentry.Kernel.Shm.IpcModels.Live(l, m)
                ?? Fsimpl.Ext4lite.Ext4Models.Live(l, m)
                ?? Fsimpl.Erofs.ErofsModels.Live(l, m)
                ?? Fsimpl.Gofer.GoferModels.Live(l, m)
                ?? Fsimpl.Overlay.OverlayModels.Live(l, m)
                ?? StateModelHooks.ExternalLive?.Invoke(l, m)
                ?? Fsimpl.Cgroupfs.CgroupfsModels.Live(l, m)
                ?? Devices.Tpuproxy.Vfio.VfioModels.Live(l, m)
                ?? Devices.Nvproxy.NvproxyModels.Live(l, m)
                ?? Fsimpl.Rpcfs.RpcfsModels.Live(l, m)
                ?? Fsimpl.Hostfs.HostfsModels.Live(l, m)
                ?? throw new StateException($"{m.GetType().FullName} is not restored by the port"),
        };
    }

    /// <summary>The live object of a model that a Go interface holds by value.</summary>
    internal static object IfaceByValue(object m) => m switch
    {
        Sentry.Fsimpl.Nsfs.FilesystemType => Fsimpl.Nsfs.NsfsFilesystemType.Instance,
        Sentry.Fsimpl.Pipefs.FilesystemType => Fsimpl.Pipefs.PipefsFilesystemType.Instance,
        Sentry.Fsimpl.Sockfs.FilesystemType => Fsimpl.Sockfs.SockfsFilesystemType.Instance,
        MTmpfs.FilesystemType => new Tmpfs.FilesystemType(),
        MCg2.FilesystemType => new Cg2.FilesystemType(),
        Sentry.Fsimpl.Mqfs.FilesystemType => new Fsimpl.Mqfs.FilesystemType(),
        Sentry.Fsimpl.Dev.FilesystemType => new Fsimpl.Dev.FilesystemType(),
        Sentry.Fsimpl.Host.FilesystemType => new Fsimpl.Host.FilesystemType(),
        Waiter.NoopListener => global::Gvx.Waiter.NoopListener.Instance,
        Sentry.Fsimpl.Ext4lite.FilesystemType => new Fsimpl.Ext4lite.FilesystemType(),
        Sentry.Fsimpl.Erofs.FilesystemType => new Fsimpl.Erofs.FilesystemType(),
        Sentry.Fsimpl.Overlay.FilesystemType => new Fsimpl.Overlay.FilesystemType(),
        Sentry.Fsimpl.Proc.FilesystemType => new Fsimpl.Proc.FilesystemType(),
        Sentry.Fsimpl.Sys.FilesystemType => new Fsimpl.Sys.FilesystemType(),
        Sentry.Fsimpl.Sys.BPFFilesystemType => new Fsimpl.Sys.BPFFilesystemType(),
        Sentry.Fsimpl.Hostfs.FilesystemType => new Fsimpl.Hostfs.FilesystemType(),
        Sentry.Devices.Memdev.NullDevice => new Devices.Memdev.NullDevice(),
        Sentry.Devices.Memdev.ZeroDevice => new Devices.Memdev.ZeroDevice(),
        Sentry.Devices.Memdev.FullDevice => new Devices.Memdev.FullDevice(),
        Sentry.Devices.Memdev.RandomDevice => new Devices.Memdev.RandomDevice(),
        Sentry.Devices.Memdev.KmsgDevice => new Devices.Memdev.KmsgDevice(),
        Sentry.Devices.Ttydev.TtyDevice => new Devices.Ttydev.TtyDevice(),
        Sentry.Devices.Tundev.TunDevice => new Devices.Tundev.TunDevice(),
        Sentry.Fsimpl.Fuse.FuseDevice => new Fsimpl.Fuse.FuseDevice(),
        Sentry.Fsimpl.Rpcfs.FilesystemType => new Fsimpl.Rpcfs.FilesystemType(),
        _ => throw new StateException($"{m.GetType().FullName} held by value is not restored by the port"),
    };
}
