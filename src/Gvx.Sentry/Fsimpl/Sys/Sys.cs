// Port of pkg/sentry/fsimpl/sys/sys.go, sys_amd64.go, numa_xplat.go,
// dir_refs.go, and save_restore.go (the save hooks are not ported).
//
// The host mirrors (TPU proxy PCI devices, IOMMU groups, the RDMA snapshot)
// are not ported: GetFilesystem fails with ENOTSUP when
// InternalData asks for them. ExtXplat.cs ports the declarative topologies.

using System.Buffers;
using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Refs;
using Gvx.Sentry.Fsimpl.Kernfs;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using FileMode = Gvx.Abi.FileMode;
using KDentry = Gvx.Sentry.Fsimpl.Kernfs.Dentry;
using KFilesystem = Gvx.Sentry.Fsimpl.Kernfs.Filesystem;
using KInode = Gvx.Sentry.Fsimpl.Kernfs.Inode;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using VfsDentry = Gvx.Sentry.Vfs.Dentry;
using VfsFilesystem = Gvx.Sentry.Vfs.Filesystem;
using VfsFns = Gvx.Sentry.Vfs.Vfs;

namespace Gvx.Sentry.Fsimpl.Sys;

/// <summary>Package constants and helpers of sysfs.</summary>
public static class Sys
{
    /// <summary>The default filesystem name.</summary>
    public const string Name = "sysfs";

    internal const uint DefaultSysMode = 0x124; // 0444
    internal const uint DefaultSysDirMode = 0x1ED; // 0755
    internal const ulong DefaultMaxCachedDentries = 1000;

    // amd64 has die_* topology files (Go topologyHasDie).
    internal static readonly bool TopologyHasDie = System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture != System.Runtime.InteropServices.Architecture.Arm64;

    /// <summary>
    /// The cpuMask in which all cores CPUs are set (Go fullCPUMask).
    /// </summary>
    internal static string FullCPUMask(uint cores) => CpuMask(0, cores, cores);

    /// <summary>The cpuMask for cores CPUs in which only CPU i is set (Go oneCPUMask).</summary>
    internal static string OneCPUMask(uint i, uint cores) => CpuMask(i, i + 1, cores);

    /// <summary>
    /// A "hex format ASCII string" of a CPU bitmask for cores CPUs in which
    /// CPUs [first, end) are set, as Linux's
    /// include/linux/cpumask.h:cpumap_print_to_pagebuf(list=false) gives (Go
    /// cpuMask).
    /// </summary>
    internal static string CpuMask(uint first, uint end, uint cores)
    {
        var b = new StringBuilder();
        string sep = "";
        // word returns the bits of CPUs [base, base+32).
        uint Word(uint @base)
        {
            uint w = 0;
            for (uint i = Math.Max(first, @base); i < Math.Min(end, @base + 32); i++)
            {
                w |= 1u << (int)(i - @base);
            }
            return w;
        }
        uint rem = cores % 32;
        if (rem != 0)
        {
            cores -= rem;
            uint chars = (rem + 3) / 4; // 4 bits per hex character
            b.Append(Word(cores).ToString("x" + chars.ToString(System.Globalization.CultureInfo.InvariantCulture), System.Globalization.CultureInfo.InvariantCulture));
            sep = ",";
        }
        while (cores != 0)
        {
            cores -= 32;
            b.Append(sep).Append(Word(cores).ToString("x8", System.Globalization.CultureInfo.InvariantCulture));
            sep = ",";
        }
        return b.ToString();
    }

    /// <summary>
    /// Formats CPUs [first, end) in the kernel's "%*pbl" cpulist format (Go
    /// cpuListString).
    /// </summary>
    internal static string CpuListString(uint first, uint end) =>
        end - first == 1 ? $"{first}\n" : $"{first}-{end - 1}\n";

    /// <summary>Whether name is of the form "cpuN" (Go isCPUDirName).</summary>
    internal static bool IsCPUDirName(ReadOnlySpan<byte> name)
    {
        ReadOnlySpan<byte> prefix = "cpu"u8;
        if (name.Length <= prefix.Length || !name.StartsWith(prefix))
        {
            return false;
        }
        foreach (byte c in name[prefix.Length..])
        {
            if (c < '0' || c > '9')
            {
                return false;
            }
        }
        return true;
    }
}

/// <summary>Internal data passed to the sysfs mount (Go InternalData).</summary>
public sealed class InternalData
{
    /// <summary>The value of devices/virtual/dmi/id/product_name.</summary>
    public string ProductName = "";

    /// <summary>Whether to populate sysfs paths used by hardware accelerators. Not ported.</summary>
    public bool EnableTPUProxyPaths;

    /// <summary>A prefix for the sysfs paths, for unit testing.</summary>
    public string TestSysfsPathPrefix = "";

    /// <summary>Declarative sysfs subtrees contributed by sandbox extensions.</summary>
    public List<TopologyAddition>? Topologies;

    /// <summary>
    /// The host sysfs snapshot of the RDMA device topology, served under
    /// /sys/devices/pci..., /sys/class/infiniband*, and /sys/bus/pci, or null.
    /// </summary>
    public Gvx.Rdma.Snapshot? RDMASysfs;
}

/// <summary>The sysfs filesystem type (Go FilesystemType).</summary>
public sealed partial class FilesystemType : IFilesystemType
{
    /// <inheritdoc/>
    public string Name() => Sys.Name;

    /// <inheritdoc/>
    public void Release(IContext ctx)
    {
    }

    /// <inheritdoc/>
    public Errno GetFilesystem(IContext ctx, VirtualFilesystem vfsObj, Credentials creds, string source, GetFilesystemOptions opts, out VfsFilesystem? vfsfs, out VfsDentry? root)
    {
        vfsfs = null;
        root = null;
        Errno err = vfsObj.GetAnonBlockDevMinor(out uint devMinor);
        if (err != Errno.NOERRNO)
        {
            return err;
        }

        Dictionary<string, string> mopts = VfsFns.GenericParseMountOptions(opts.Data ?? "");
        ulong maxCachedDentries = Sys.DefaultMaxCachedDentries;
        if (mopts.Remove("dentry_cache_limit", out string? str))
        {
            if (!GoText.TryParseUint(str, 10, 64, out maxCachedDentries, out _))
            {
                Log.Warningf($"sys.FilesystemType.GetFilesystem: invalid dentry cache limit: dentry_cache_limit={str}");
                return Errno.EINVAL;
            }
        }

        var fs = new SysFilesystem(devMinor) { MaxCachedDentries = maxCachedDentries };
        // Go passes &fsType, a pointer to a copy of the value receiver.
        fs.VFSFilesystem().Init(vfsObj, new FilesystemType(), fs);

        KernelT k = KernelT.KernelFromContext(ctx)!;
        var fsDirChildren = new Dictionary<string, KInode>();
        // Create an empty directory to serve as the mount point for cgroupfs
        // when cgroups are available. This emulates Linux behaviour, see
        // kernel/cgroup.c:cgroup_init(). The Go kernel always has a cgroup
        // registry.
        fsDirChildren["cgroup"] = fs.NewCgroupDir(ctx, creds);

        // Linux creates /sys/fs/bpf as the mountpoint of bpffs, see
        // kernel/bpf/inode.c:bpf_init().
        fsDirChildren["bpf"] = fs.NewBPFMountDir(ctx, creds);

        var classSub = new Dictionary<string, KInode> // /sys/class
        {
            ["block"] = BlockListDir.New(ctx, fs, creds, BlockDirKey.ByDiskName),
            ["power_supply"] = fs.NewDir(ctx, creds, null),
            ["net"] = NetClassDir.New(ctx, fs, creds),
        };
        var devicesSub = new Dictionary<string, KInode>(); // /sys/devices
        var systemSub = new Dictionary<string, KInode> // /sys/devices/system
        {
            ["cpu"] = LazyDir.NewCPURootDir(ctx, fs, creds, (uint)k.ApplicationCores()),
            ["node"] = fs.BuildNUMATopology(ctx, creds, (uint)k.ApplicationCores()),
        };

        var busSub = new Dictionary<string, KInode>(); // /sys/bus
        var pciDevices = new Dictionary<string, KInode>(); // /sys/bus/pci/devices
        var pciDrivers = new Dictionary<string, KInode>(); // /sys/bus/pci/drivers
        var charSub = new Dictionary<string, KInode>(); // /sys/dev/char
        Dictionary<string, KInode> kernelSub = fs.KernelDir(ctx, creds); // /sys/kernel
        if (opts.InternalData is InternalData idata)
        {
            fs.ProductName = idata.ProductName;
            if (idata.EnableTPUProxyPaths)
            {
                throw new VfsException("sysfs: TPU proxy paths are not ported", Errno.EOPNOTSUPP);
            }
            if (idata.RDMASysfs is not null)
            {
                RdmaSysfsDirs rdmaDirs = fs.NewRDMASysfs(ctx, creds, idata.RDMASysfs);
                foreach ((string name, KInode sub) in rdmaDirs.Devices)
                {
                    // TPU proxy paths are not ported, so no /sys/devices
                    // root complex can clash here.
                    devicesSub[name] = sub;
                }
                foreach ((string name, KInode sub) in rdmaDirs.Class)
                {
                    classSub[name] = sub;
                }
                foreach ((string name, KInode sub) in rdmaDirs.BusPCIDevices)
                {
                    pciDevices[name] = sub;
                }
                foreach ((string name, KInode sub) in rdmaDirs.BusPCIDrivers)
                {
                    pciDrivers[name] = sub;
                }
            }
            if (idata.Topologies is { Count: > 0 })
            {
                fs.ApplyTopologies(ctx, creds, idata.Topologies, devicesSub, classSub, busSub, pciDevices, pciDrivers, charSub);
            }
        }
        if (pciDevices.Count > 0 || pciDrivers.Count > 0)
        {
            var pciSub = new Dictionary<string, KInode>();
            if (pciDevices.Count > 0)
            {
                pciSub["devices"] = fs.NewDir(ctx, creds, pciDevices);
            }
            if (pciDrivers.Count > 0)
            {
                pciSub["drivers"] = fs.NewDir(ctx, creds, pciDrivers);
            }
            busSub["pci"] = fs.NewDir(ctx, creds, pciSub);
        }
        devicesSub["system"] = fs.NewDir(ctx, creds, systemSub);

        fs.AddDMIDirs(ctx, creds, classSub, devicesSub);
        var rootDir = (SysDir)fs.NewDir(ctx, creds, new Dictionary<string, KInode>
        {
            ["block"] = BlockListDir.New(ctx, fs, creds, BlockDirKey.ByDiskName),
            ["bus"] = fs.NewDir(ctx, creds, busSub),
            ["class"] = fs.NewDir(ctx, creds, classSub),
            ["dev"] = fs.NewDir(ctx, creds, new Dictionary<string, KInode>
            {
                ["block"] = BlockListDir.New(ctx, fs, creds, BlockDirKey.ByDiskNumber),
                ["char"] = fs.NewDir(ctx, creds, charSub),
            }),
            ["devices"] = fs.NewDir(ctx, creds, devicesSub),
            ["firmware"] = fs.NewDir(ctx, creds, null),
            ["fs"] = fs.NewDir(ctx, creds, fsDirChildren),
            ["kernel"] = fs.NewDir(ctx, creds, kernelSub),
            ["module"] = fs.NewDir(ctx, creds, NetClass.NewModuleDirChildren(ctx, fs, creds)),
            ["power"] = fs.NewDir(ctx, creds, null),
        });
        fs.Root = rootDir;
        var rootD = new KDentry();
        rootD.InitRoot(fs, rootDir);
        vfsfs = fs.VFSFilesystem();
        root = rootD.VFSDentry();
        return Errno.NOERRNO;
    }
}

/// <summary>The sysfs filesystem (Go filesystem).</summary>
internal partial class SysFilesystem(uint devMinor) : KFilesystem
{
    public readonly uint DevMinor = devMinor;

    // The value of devices/virtual/dmi/id/product_name. If empty, the DMI
    // directories are not created.
    internal string ProductName = "";

    internal SysDir? Root;

    /// <inheritdoc/>
    public override void Release(IContext ctx)
    {
        VFSFilesystem().VirtualFilesystem().PutAnonBlockDevMinor(DevMinor);
        base.Release(ctx);
    }

    /// <inheritdoc/>
    public override string MountOptions() => $"dentry_cache_limit={MaxCachedDentries}";

    /// <summary>Returns a directory holding contents (Go filesystem.newDir). Directories are always mode 0755.</summary>
    public KInode NewDir(IContext ctx, Credentials creds, IReadOnlyCollection<KeyValuePair<string, KInode>>? contents) =>
        InitDir(ctx, creds, new SysDir(), contents);

    /// <summary>Initializes d as a directory holding contents.</summary>
    internal T InitDir<T>(IContext ctx, Credentials creds, T d, IReadOnlyCollection<KeyValuePair<string, KInode>>? contents, uint perm = 0x1ED /* 0755 */)
        where T : SysDir
    {
        d.InitAttrs(ctx, creds, Linux.UNNAMED_MAJOR, DevMinor, NextIno(), new FileMode((ushort)(Linux.ModeDirectory | perm)));
        d.Children.Init(default);
        d.InitRefs();
        if (contents is not null)
        {
            d.IncLinks(d.Children.Populate(contents));
        }
        return d;
    }

    /// <summary>Returns the cgroupfs mount point (Go filesystem.newCgroupDir).</summary>
    public KInode NewCgroupDir(IContext ctx, Credentials creds) => InitDir(ctx, creds, new CgroupDir(), null);

    /// <summary>Returns the bpffs mount point (Go filesystem.newBPFMountDir).</summary>
    public KInode NewBPFMountDir(IContext ctx, Credentials creds) => InitDir(ctx, creds, new BPFMountDir(), null);

    /// <summary>Returns a file with fixed contents (Go filesystem.newStaticFile).</summary>
    public KInode NewStaticFile(IContext ctx, Credentials creds, uint mode, string data) =>
        NewStaticFile(ctx, creds, mode, ByteString.FromString(data));

    /// <summary>Returns a file with fixed byte contents.</summary>
    public KInode NewStaticFile(IContext ctx, Credentials creds, uint mode, ByteString data)
    {
        var s = new SysStaticFile(data);
        s.Init(ctx, creds, Linux.UNNAMED_MAJOR, DevMinor, NextIno(), s, new FileMode((ushort)mode));
        return s;
    }

    /// <summary>Returns a CPU list file (Go filesystem.newCPUFile).</summary>
    public KInode NewCPUFile(IContext ctx, Credentials creds, uint maxCores, uint mode)
    {
        var c = new CpuFile(maxCores);
        c.Init(ctx, creds, Linux.UNNAMED_MAJOR, DevMinor, NextIno(), c, new FileMode((ushort)mode));
        return c;
    }

    /// <summary>Returns a file whose reads fail with errno (Go filesystem.newErrorFile).</summary>
    public KInode NewErrorFile(IContext ctx, Credentials creds, uint mode, Errno errno)
    {
        var ef = new ErrorFile(errno);
        ef.Init(ctx, creds, Linux.UNNAMED_MAJOR, DevMinor, NextIno(), ef, new FileMode((ushort)mode));
        return ef;
    }

    /// <summary>
    /// Synthesizes /sys/devices/system/node (Go
    /// filesystem.buildNUMATopology). gVisor's memory model has a single
    /// NUMA node containing every application CPU.
    /// </summary>
    public KInode BuildNUMATopology(IContext ctx, Credentials creds, uint cores)
    {
        var entries = new Dictionary<string, KInode>();
        // The aggregate files are all node-range lists; the single node 0
        // covers them all.
        foreach (string name in new[] { "online", "possible", "has_cpu", "has_memory", "has_normal_memory" })
        {
            entries[name] = NewStaticFile(ctx, creds, Sys.DefaultSysMode, "0\n");
        }
        entries["node0"] = NewDir(ctx, creds, WithNodeCPULinks(ctx, creds, cores, new Dictionary<string, KInode>
        {
            ["cpumap"] = NewStaticFile(ctx, creds, Sys.DefaultSysMode, Sys.FullCPUMask(cores) + "\n"),
            ["cpulist"] = NewStaticFile(ctx, creds, Sys.DefaultSysMode, Sys.CpuListString(0, cores)),
            // The only node's distance to itself (LOCAL_DISTANCE).
            ["distance"] = NewStaticFile(ctx, creds, Sys.DefaultSysMode, "10\n"),
        }));
        return NewDir(ctx, creds, entries);
    }

    // Go filesystem.withNodeCPULinks.
    private Dictionary<string, KInode> WithNodeCPULinks(IContext ctx, Credentials creds, uint cores, Dictionary<string, KInode> entries)
    {
        for (uint i = 0; i < cores; i++)
        {
            string name = "cpu" + i.ToString(System.Globalization.CultureInfo.InvariantCulture);
            entries[name] = StaticSymlink.NewStaticSymlink(ctx, creds, Linux.UNNAMED_MAJOR, DevMinor, NextIno(), ByteString.FromString("../../cpu/" + name));
        }
        return entries;
    }

    /// <summary>The children of /sys/kernel (Go kernelDir).</summary>
    public Dictionary<string, KInode> KernelDir(IContext ctx, Credentials creds)
    {
        // Set up /sys/kernel/debug/kcov. Technically, debugfs should be
        // mounted at debug/, but for our purposes, it is sufficient to keep it
        // in sys.
        var children = new Dictionary<string, KInode>
        {
            ["mm"] = NewDir(ctx, creds, new Dictionary<string, KInode>
            {
                ["transparent_hugepage"] = NewDir(ctx, creds, new Dictionary<string, KInode>
                {
                    ["hpage_pmd_size"] = NewStaticFile(ctx, creds, Sys.DefaultSysMode, $"{HostArch.HugePageSize}\n"),
                }),
            }),
        };
        if (Coverage.KcovSupported())
        {
            Log.Debugf($"Set up /sys/kernel/debug/kcov");
            children["debug"] = InitDir(ctx, creds, new SysDir(), new Dictionary<string, KInode>
            {
                ["kcov"] = NewKcovFile(ctx, creds),
            }, 0x1C0 /* 0700 */);
        }
        return children;
    }

    /// <summary>Adds the DMI entries if ProductName is set (Go filesystem.addDMIDirs).</summary>
    public void AddDMIDirs(IContext ctx, Credentials creds, Dictionary<string, KInode> classSub, Dictionary<string, KInode> devicesSub)
    {
        if (ProductName.Length == 0)
        {
            return;
        }
        Log.Debugf($"Setting product_name: {GoText.Quote(ProductName)}");
        classSub["dmi"] = NewDir(ctx, creds, new Dictionary<string, KInode>
        {
            ["id"] = StaticSymlink.NewStaticSymlink(ctx, creds, Linux.UNNAMED_MAJOR, DevMinor, NextIno(), ByteString.FromString("../../devices/virtual/dmi/id")),
        });
        devicesSub["virtual"] = NewDir(ctx, creds, new Dictionary<string, KInode>
        {
            ["dmi"] = NewDir(ctx, creds, new Dictionary<string, KInode>
            {
                ["id"] = NewDir(ctx, creds, new Dictionary<string, KInode>
                {
                    ["product_name"] = NewStaticFile(ctx, creds, Sys.DefaultSysMode, ProductName + "\n"),
                }),
            }),
        });
    }
}

/// <summary>A sysfs directory (Go dir).</summary>
internal partial class SysDir : OrderedChildrenInode, ICheckedObject
{
    private AtomicRefCount _refs;
    private readonly FileLocks _locks = new();

    /// <summary>Sets the reference count to one (Go dirRefs.InitRefs).</summary>
    public void InitRefs() => _refs.InitRefs(this);

    /// <summary>Directory attributes cannot be changed.</summary>
    public override Errno SetStat(IContext ctx, VfsFilesystem fs, Credentials creds, SetStatOptions opts) => Errno.EPERM;

    /// <inheritdoc/>
    public override Errno Open(IContext ctx, ResolvingPath rp, KDentry kd, OpenOptions opts, out FileDescription? fd)
    {
        fd = null;
        opts.Flags &= (uint)(Linux.O_ACCMODE | Linux.O_CREAT | Linux.O_EXCL | Linux.O_TRUNC |
            Linux.O_DIRECTORY | Linux.O_NOFOLLOW | Linux.O_NONBLOCK | Linux.O_NOCTTY);
        Errno err = GenericDirectoryFD.NewGenericDirectoryFD(rp.Mount(), kd, rp.Credentials(), Children, _locks, opts,
            new GenericDirectoryFDOptions { SeekEnd = SeekEndConfig.SeekEndStaticEntries }, out GenericDirectoryFD? gfd);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        fd = gfd!.VFSFileDescription();
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public override Errno StatFS(IContext ctx, VfsFilesystem fs, out Statfs statfs)
    {
        statfs = VfsFns.GenericStatFS(Linux.SYSFS_MAGIC);
        return Errno.NOERRNO;
    }

    // Go dir.existsOrPermission: creation fails with EEXIST if the name
    // exists, else EPERM.
    private Errno ExistsOrPermission(IContext ctx, ByteString name, out KInode? inode)
    {
        inode = null;
        if (Children.Lookup(ctx, name.Span, out KInode? child) != Errno.NOERRNO)
        {
            return Errno.EPERM;
        }
        child!.DecRef(ctx);
        return Errno.EEXIST;
    }

    /// <inheritdoc/>
    public override Errno NewFile(IContext ctx, ByteString name, OpenOptions opts, out KInode? inode) => ExistsOrPermission(ctx, name, out inode);

    /// <inheritdoc/>
    public override Errno NewDir(IContext ctx, ByteString name, MkdirOptions opts, out KInode? inode) => ExistsOrPermission(ctx, name, out inode);

    /// <inheritdoc/>
    public override Errno NewLink(IContext ctx, ByteString name, KInode target, out KInode? inode) => ExistsOrPermission(ctx, name, out inode);

    /// <inheritdoc/>
    public override Errno NewSymlink(IContext ctx, ByteString name, ByteString target, out KInode? inode) => ExistsOrPermission(ctx, name, out inode);

    /// <inheritdoc/>
    public override Errno NewNode(IContext ctx, ByteString name, MknodOptions opts, out KInode? inode) => ExistsOrPermission(ctx, name, out inode);

    /// <inheritdoc/>
    public override void IncRef() => _refs.IncRef(this);

    /// <inheritdoc/>
    public override bool TryIncRef() => _refs.TryIncRef(this);

    /// <inheritdoc/>
    public override void DecRef(IContext ctx)
    {
        if (_refs.DecRef(this))
        {
            Children.Destroy(ctx);
        }
    }

    public virtual string RefType() => "sys.dir";

    public string LeakMessage() => AtomicRefCount.LeakMessage(this, _refs.ReadRefs());

    public bool LogRefs() => false;
}

/// <summary>
/// A directory in /sys/devices/system/cpu whose children are created on
/// first use (Go lazyDir). Most workloads never access the per-CPU
/// directories.
/// </summary>
internal sealed partial class LazyDir : SysDir
{
    // The value of cpu for /sys/devices/system/cpu itself.
    private const int CpuRootDir = -1;

    private readonly SysFilesystem _fs;
    private readonly Credentials _creds;
    private readonly uint _cores;

    // The CPU index for /sys/devices/system/cpu/cpuN, or CpuRootDir.
    private readonly int _cpu;

    // The saved fields.
    internal SysFilesystem Fs => _fs;

    internal Credentials Creds => _creds;

    internal uint Cores => _cores;

    internal int Cpu => _cpu;

    internal bool Populated
    {
        get => _populated;
        set => _populated = value;
    }

    private readonly System.Threading.Lock _populateMu = new();
    private volatile bool _populated;

    private LazyDir(SysFilesystem fs, Credentials creds, uint cores, int cpu)
    {
        _fs = fs;
        _creds = creds;
        _cores = cores;
        _cpu = cpu;
    }

    /// <summary>Returns /sys/devices/system/cpu (Go filesystem.newLazyCPURootDir).</summary>
    public static LazyDir NewCPURootDir(IContext ctx, SysFilesystem fs, Credentials creds, uint cores)
    {
        LazyDir d = New(ctx, fs, creds, cores, CpuRootDir);
        // Apps read these files often. Create these files now, so that
        // lookups of these files do not create the cpuN directories.
        d.Children.Populate(new Dictionary<string, KInode>
        {
            ["online"] = fs.NewCPUFile(ctx, creds, cores, Sys.DefaultSysMode),
            ["possible"] = fs.NewCPUFile(ctx, creds, cores, Sys.DefaultSysMode),
            ["present"] = fs.NewCPUFile(ctx, creds, cores, Sys.DefaultSysMode),
        });
        return d;
    }

    private static LazyDir New(IContext ctx, SysFilesystem fs, Credentials creds, uint cores, int cpu)
    {
        var d = new LazyDir(fs, creds, cores, cpu);
        fs.InitDir(ctx, creds, d, null, Sys.DefaultSysDirMode);
        // Set the link count of the populated directory now, so that Stat
        // does not need to populate d.
        d.IncLinks(d.Subdirs());
        return d;
    }

    // The number of subdirectories that Populate creates: one cpuN directory
    // per core in /sys/devices/system/cpu, or the topology directory of a
    // cpuN directory.
    private uint Subdirs() => _cpu == CpuRootDir ? _cores : 1;

    // The children that Populate creates.
    private Dictionary<string, KInode> PopulateChildren(IContext ctx)
    {
        if (_cpu == CpuRootDir)
        {
            var children = new Dictionary<string, KInode>((int)_cores);
            for (uint i = 0; i < _cores; i++)
            {
                children["cpu" + i.ToString(System.Globalization.CultureInfo.InvariantCulture)] = New(ctx, _fs, _creds, _cores, (int)i);
            }
            return children;
        }
        // For consistency with /proc/cpuinfo, pretend all CPUs are in the
        // same socket and die and each CPU is a distinct core with its own
        // cluster.
        uint cpu = (uint)_cpu;
        string fullMask = Sys.FullCPUMask(_cores) + "\n";
        string fullList = Sys.CpuListString(0, _cores);
        string oneMask = Sys.OneCPUMask(cpu, _cores) + "\n";
        string oneList = $"{cpu}\n";
        uint m = Sys.DefaultSysMode;
        var topology = new Dictionary<string, KInode>
        {
            ["cluster_cpus"] = _fs.NewStaticFile(ctx, _creds, m, oneMask),
            ["cluster_cpus_list"] = _fs.NewStaticFile(ctx, _creds, m, oneList),
            ["cluster_id"] = _fs.NewStaticFile(ctx, _creds, m, $"{cpu}\n"),
            ["core_cpus"] = _fs.NewStaticFile(ctx, _creds, m, oneMask),
            ["core_cpus_list"] = _fs.NewStaticFile(ctx, _creds, m, oneList),
            ["core_id"] = _fs.NewStaticFile(ctx, _creds, m, $"{cpu}\n"),
            ["core_siblings"] = _fs.NewStaticFile(ctx, _creds, m, fullMask),
            ["core_siblings_list"] = _fs.NewStaticFile(ctx, _creds, m, fullList),
            ["package_cpus"] = _fs.NewStaticFile(ctx, _creds, m, fullMask),
            ["package_cpus_list"] = _fs.NewStaticFile(ctx, _creds, m, fullList),
            ["physical_package_id"] = _fs.NewStaticFile(ctx, _creds, m, "0\n"),
            ["thread_siblings"] = _fs.NewStaticFile(ctx, _creds, m, oneMask),
            ["thread_siblings_list"] = _fs.NewStaticFile(ctx, _creds, m, oneList),
        };
        if (Sys.TopologyHasDie)
        {
            topology["die_cpus"] = _fs.NewStaticFile(ctx, _creds, m, fullMask);
            topology["die_cpus_list"] = _fs.NewStaticFile(ctx, _creds, m, fullList);
            topology["die_id"] = _fs.NewStaticFile(ctx, _creds, m, "0\n");
        }
        return new Dictionary<string, KInode>
        {
            ["topology"] = _fs.NewDir(ctx, _creds, topology),
        };
    }

    // Creates the children unless that has already been done.
    private void Populate(IContext ctx)
    {
        if (_populated)
        {
            return;
        }
        lock (_populateMu)
        {
            if (_populated)
            {
                return;
            }
            uint links = Children.Populate(PopulateChildren(ctx));
            uint want = Subdirs();
            if (links != want)
            {
                throw new InvalidOperationException($"lazyDir(cpu={_cpu}) populated {links} subdirectories, want {want}");
            }
            _populated = true;
        }
    }

    /// <inheritdoc/>
    public override Errno Lookup(IContext ctx, ReadOnlySpan<byte> name, out KInode? inode)
    {
        // Only populate the cpuN directories when they are accessed directly,
        // not on access of the general cpu directory.
        if (_cpu != CpuRootDir || Sys.IsCPUDirName(name))
        {
            Populate(ctx);
        }
        return base.Lookup(ctx, name, out inode);
    }

    /// <inheritdoc/>
    public override Errno Open(IContext ctx, ResolvingPath rp, KDentry kd, OpenOptions opts, out FileDescription? fd)
    {
        // Populate before GenericDirectoryFD reads the children.
        Populate(ctx);
        return base.Open(ctx, rp, kd, opts, out fd);
    }

    /// <summary>The children are never empty once populated.</summary>
    public override bool HasChildren() => !_populated || base.HasChildren();
}

/// <summary>The cgroupfs mount point (Go cgroupDir).</summary>
internal sealed partial class CgroupDir : SysDir, IEmptyDirInode
{
    /// <inheritdoc/>
    public override Errno StatFS(IContext ctx, VfsFilesystem fs, out Statfs statfs)
    {
        statfs = VfsFns.GenericStatFS(Linux.TMPFS_MAGIC);
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public bool IsEmptyDir() => true;
}

/// <summary>A sysfs file with an implStatFS (Go implStatFS).</summary>
internal abstract class SysDynamicFile : DynamicBytesFile, IDynamicBytesSource
{
    /// <inheritdoc/>
    public override Errno StatFS(IContext ctx, VfsFilesystem fs, out Statfs statfs)
    {
        statfs = VfsFns.GenericStatFS(Linux.SYSFS_MAGIC);
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public abstract Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf);
}

/// <summary>A CPU list file (Go cpuFile).</summary>
internal sealed partial class CpuFile(uint maxCores) : SysDynamicFile
{
    internal uint MaxCores => maxCores;

    /// <inheritdoc/>
    public override Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        Proc.ProcText.WriteString(buf, Sys.CpuListString(0, maxCores));
        return Errno.NOERRNO;
    }
}

/// <summary>A file with fixed contents (Go staticFile).</summary>
internal sealed partial class SysStaticFile(ByteString data) : DynamicBytesFile, IDynamicBytesSource
{
    internal ByteString StaticData => data;

    /// <inheritdoc/>
    public Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        buf.Write(data.Span);
        return Errno.NOERRNO;
    }
}

/// <summary>A file whose reads fail with a fixed errno (Go errorFile).</summary>
internal sealed partial class ErrorFile(Errno errno) : DynamicBytesFile, IDynamicBytesSource
{
    internal Errno SavedErrno => errno;

    /// <inheritdoc/>
    public Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf) => errno;
}
