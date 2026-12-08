// The load side of pkg/sentry/mm's stateify code (mm_state_autogen.go and
// save_restore.go's load* and afterLoad methods), and of memmap.MappingSet,
// fsutil.FileRangeSet, and memxattr: the state model to live objects.

using Gvx.Sentry.StateModel;
using Gvx.State;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Platform;
using L = Gvx.Sentry.StateModel.ModelLoader;
using M = Gvx.Sentry.StateModel.Sentry.Mm;
using MH = Gvx.Sentry.StateModel.Hostarch;
using PmaSet = Gvx.Segment.SegmentSet<ulong, Gvx.Sentry.Mm.Pma, Gvx.Sentry.Mm.PmaSetFunctions>;
using VmaSet = Gvx.Segment.SegmentSet<ulong, Gvx.Sentry.Mm.Vma, Gvx.Sentry.Mm.VmaSetFunctions>;

namespace Gvx.Sentry.Mm
{
    public sealed partial class MemoryManager
    {
        private MemoryManager(ModelLoader l)
        {
            // Go: afterLoad sets mf and haveASIO; Go's p is the kernel,
            // which embeds the platform.
            _p = l.Kernel!.Platform;
            _mf = Pgalloc.MemoryFile.FromContext(l.Ctx)!;
            _haveASIO = _p.SupportsAddressSpaceIO();
        }

        internal static MemoryManager? Load(ModelLoader l, M.MemoryManager? m) => l.Obj(m, _ => new MemoryManager(l), (mm, m) => mm.Fill(l, m));

        private void Fill(ModelLoader l, M.MemoryManager m)
        {
            _layout = new MmapLayout(new Addr(m.layout.MinAddr), new Addr(m.layout.MaxAddr), new Addr(m.layout.BottomUpBase),
                new Addr(m.layout.TopDownBase), (MmapDirection)m.layout.DefaultDirection, m.layout.MaxStackRand);
            _users.Store(m.users.value);
            var vmas = new VmaSet.FlatSegment[m.vmas.root.Length];
            for (int i = 0; i < vmas.Length; i++)
            {
                M.VmaFlatSegment f = m.vmas.root.Span[i];
                vmas[i] = new VmaSet.FlatSegment(f.Start, f.End, VmaFromModel(l, f.Value));
            }
            _vmas.ImportSlice(vmas);
            _brk = Range(m.brk);
            _usageAS = m.usageAS;
            _lockedAS = m.lockedAS;
            _dataAS = m.dataAS;
            _defMLockMode = (MLockMode)m.defMLockMode;
            var pmas = new PmaSet.FlatSegment[m.pmas.root.Length];
            for (int i = 0; i < pmas.Length; i++)
            {
                M.PmaFlatSegment f = m.pmas.root.Span[i];
                M.Pma p = f.Value;
                pmas[i] = new PmaSet.FlatSegment(f.Start, f.End, new Pma
                {
                    // Go: loadFile.
                    File = PmaFile(l, p.file),
                    Off = p.off,
                    TranslatePerms = Access(p.translatePerms),
                    EffectivePerms = Access(p.effectivePerms),
                    MaxPerms = Access(p.maxPerms),
                    NeedCOW = p.needCOW,
                    Private = p.@private,
                    Huge = p.huge,
                });
            }
            _pmas.ImportSlice(pmas);
            _curRSS = m.curRSS;
            _maxRSS = m.maxRSS;
            _hasPinned = m.hasPinned;
            _syscallPatchingDisabled = m.syscallPatchingDisabled;
            _dumpability.Store(m.dumpability.value);
            _userNS = Kernel.Auth.UserNamespace.Load(l, m.userNS);
            _argv = Range(m.argv);
            _envv = Range(m.envv);
            _auxv = m.auxv.Array is null ? [] : Array.ConvertAll(m.auxv.Span.ToArray(), a => new Arch.AuxEntry(a.Key, new Addr(a.Value)));
            _executable = Vfs.FileDescription.Load(l, m.executable);
            if (m.aioManager.contexts is { Count: > 0 })
            {
                throw new StateException("AIO contexts are not restored by the port");
            }
            _vdsoSigReturnAddr = m.vdsoSigReturnAddr;
            _membarrierPrivateEnabled.Store(m.membarrierPrivateEnabled.value);
            _membarrierRSeqEnabled.Store(m.membarrierRSeqEnabled.value);
            l.AfterLoad(AfterLoad);
        }

        // Go: afterLoad.
        private void AfterLoad()
        {
            if (_users.Load() != 0)
            {
                Exception? err = _p.NewAddressSpace(new Platform.AddressSpaceOptions { DisableSyscallPatching = _syscallPatchingDisabled }, out IAddressSpace? addressSpace);
                if (err is not null)
                {
                    throw new StateException($"failed to create AddressSpace after restore: {err.Message}");
                }
                _as = addressSpace;
            }
        }

        private static Memmap.IFile PmaFile(ModelLoader l, StateModel.Sentry.Checkpoint.ResourceID id)
        {
            if (id.ContainerName.IsEmpty && id.Path.IsEmpty)
            {
                return Pgalloc.MemoryFile.FromContext(l.Ctx)!;
            }
            throw new StateException("pmas of private memory files are not restored by the port");
        }

        private static AddrRange Range(MH.AddrRange r) => new(new Addr(r.Start), new Addr(r.End));

        private static AccessType Access(MH.AccessType a) => new(a.Read, a.Write, a.Execute);

        private static Vma VmaFromModel(ModelLoader l, M.Vma v)
        {
            long b = v.realPerms;
            return new Vma
            {
                Mappable = (Memmap.IMappable?)ModelLoad.Iface(l, v.mappable),
                Off = v.off,
                // Go: loadRealPerms.
                RealPerms = new AccessType((b & VmaRealPermsRead) != 0, (b & VmaRealPermsWrite) != 0, (b & VmaRealPermsExecute) != 0),
                EffectivePerms = new AccessType((b & VmaEffectivePermsRead) != 0, (b & VmaEffectivePermsWrite) != 0, (b & VmaEffectivePermsExecute) != 0),
                MaxPerms = new AccessType((b & VmaMaxPermsRead) != 0, (b & VmaMaxPermsWrite) != 0, (b & VmaMaxPermsExecute) != 0),
                Private = (b & VmaPrivate) != 0,
                GrowsDown = (b & VmaGrowsDown) != 0,
                IsStack = (b & VmaIsStack) != 0,
                DontFork = v.dontfork,
                DontDump = v.dontdump,
                EagerForkCopy = v.eagerForkCopy,
                Sealed = v.@sealed,
                MLockMode = (MLockMode)v.mlockMode,
                NumaPolicy = new Abi.NumaPolicy(v.numaPolicy),
                NumaNodemask = v.numaNodemask,
                Id = (Memmap.IMappingIdentity?)ModelLoad.Iface(l, v.id),
                Name = L.Str(v.name),
                NameMut = (NameMut)v.nameMut,
                LastFault = v.lastFault,
            };
        }
    }
}

namespace Gvx.Sentry.Memmap
{
    using MM = Gvx.Sentry.StateModel.Sentry.Memmap;

    public sealed partial class MappingSet
    {
        /// <summary>Fills this set, which its owner holds inline, from m (Go: loadRoot).</summary>
        internal void FromModel(ModelLoader l, MM.MappingSet m)
        {
            var fs = new FlatSegment[m.root.Length];
            for (int i = 0; i < fs.Length; i++)
            {
                MM.MappingFlatSegment f = m.root.Span[i];
                MappingsOfRange? set = l.Obj(f.Value, v =>
                {
                    var mrs = new MappingsOfRange(v.Count);
                    foreach (MM.MappingOfRange r in v.Keys)
                    {
                        mrs.Add(new MappingOfRange(
                            (IMappingSpace)ModelLoad.Iface(l, r.MappingSpace)!,
                            new AddrRange(new Addr(r.AddrRange.Start), new Addr(r.AddrRange.End)),
                            r.Writable));
                    }
                    return mrs;
                }, static (_, _) => { });
                fs[i] = new FlatSegment(f.Start, f.End, set);
            }
            ImportSlice(fs);
        }
    }
}

namespace Gvx.Sentry.Fsutil
{
    using MF = Gvx.Sentry.StateModel.Sentry.Fsutil;

    public partial class FileRangeSet
    {
        /// <summary>Fills this set, which its owner holds inline, from m (Go: loadRoot).</summary>
        internal void FromModel(MF.FileRangeSet m)
        {
            var fs = new FlatSegment[m.root.Length];
            for (int i = 0; i < fs.Length; i++)
            {
                MF.FileRangeFlatSegment f = m.root.Span[i];
                fs[i] = new FlatSegment(f.Start, f.End, f.Value);
            }
            ImportSlice(fs);
        }
    }
}

namespace Gvx.Sentry.Vfs.Memxattr
{
    using MX = Gvx.Sentry.StateModel.Sentry.Vfs.Memxattr;

    public sealed partial class SimpleExtendedAttributes
    {
        internal void FromModel(MX.SimpleExtendedAttributes m)
        {
            if (m.xattrs is null)
            {
                _xattrs = null;
                return;
            }
            _xattrs = [];
            foreach ((ByteString k, ByteString v) in m.xattrs)
            {
                _xattrs[L.Str(k)] = v;
            }
        }
    }
}
