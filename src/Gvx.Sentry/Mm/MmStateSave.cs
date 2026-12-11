// The save side of pkg/sentry/mm's stateify code (mm_state_autogen.go and
// save_restore.go), and of memmap.MappingSet, fsutil.FileRangeSet, and
// memxattr: live objects to the state model.

using Gvx.Sentry.StateModel;
using Gvx.State;
using M = Gvx.Sentry.StateModel.Sentry.Mm;
using MH = Gvx.Sentry.StateModel.Hostarch;
using S = Gvx.Sentry.StateModel.ModelSaver;

namespace Gvx.Sentry.Mm
{
    public sealed partial class MemoryManager
    {
        /// <summary>
        /// Invalidates the mappings of every mappable that cannot be saved,
        /// such as one backed by a host FD (Go: InvalidateUnsavable,
        /// save_restore.go).
        /// </summary>
        public Errors.Errno InvalidateUnsavable(IContext ctx)
        {
            _mappingMu.RLock();
            try
            {
                for (var vseg = _vmas.FirstSegment(); vseg.Ok; vseg = vseg.NextSegment())
                {
                    if (vseg.Value.Mappable is { } mappable)
                    {
                        Errors.Errno err = mappable.InvalidateUnsavable(ctx);
                        if (err != Errors.Errno.NOERRNO)
                        {
                            return err;
                        }
                    }
                }
                return Errors.Errno.NOERRNO;
            }
            finally
            {
                _mappingMu.RUnlock();
            }
        }

        // The flags of vma.saveRealPerms.
        private const long VmaRealPermsRead = 1 << 0;
        private const long VmaRealPermsWrite = 1 << 1;
        private const long VmaRealPermsExecute = 1 << 2;
        private const long VmaEffectivePermsRead = 1 << 3;
        private const long VmaEffectivePermsWrite = 1 << 4;
        private const long VmaEffectivePermsExecute = 1 << 5;
        private const long VmaMaxPermsRead = 1 << 6;
        private const long VmaMaxPermsWrite = 1 << 7;
        private const long VmaMaxPermsExecute = 1 << 8;
        private const long VmaPrivate = 1 << 9;
        private const long VmaGrowsDown = 1 << 10;
        private const long VmaIsStack = 1 << 11;

        internal M.MemoryManager ToModel(ModelSaver s)
        {
            if (s.TryGet(this, out M.MemoryManager m))
            {
                return m;
            }
            m = s.Add(this, new M.MemoryManager());
            // Go's memory managers hold the kernel, which embeds the platform.
            m.p = s.Kernel ?? s.Iface(_p);
            m.layout = new StateModel.Sentry.Arch.MmapLayout
            {
                MinAddr = _layout.MinAddr.Value,
                MaxAddr = _layout.MaxAddr.Value,
                BottomUpBase = _layout.BottomUpBase.Value,
                TopDownBase = _layout.TopDownBase.Value,
                DefaultDirection = (long)_layout.DefaultDirection,
                MaxStackRand = _layout.MaxStackRand,
            };
            m.users = S.I32(_users.Load());
            var vmas = new List<M.VmaFlatSegment>();
            for (var seg = _vmas.FirstSegment(); seg.Ok; seg = seg.NextSegment())
            {
                vmas.Add(new M.VmaFlatSegment { Start = seg.Start, End = seg.End, Value = VmaModel(s, seg.Value) });
            }
            m.vmas = new M.VmaSet { root = vmas.Count == 0 ? default : vmas.ToArray() };
            m.brk = Range(_brk);
            m.usageAS = _usageAS;
            m.lockedAS = _lockedAS;
            m.dataAS = _dataAS;
            m.defMLockMode = (long)_defMLockMode;
            var pmas = new List<M.PmaFlatSegment>();
            for (var seg = _pmas.FirstSegment(); seg.Ok; seg = seg.NextSegment())
            {
                Pma p = seg.Value;
                if (p.File is not Pgalloc.MemoryFile)
                {
                    throw new StateException($"cannot save a pma of {p.File?.GetType().Name}");
                }
                pmas.Add(new M.PmaFlatSegment
                {
                    Start = seg.Start,
                    End = seg.End,
                    Value = new M.Pma
                    {
                        file = new StateModel.Sentry.Checkpoint.ResourceID(),
                        off = p.Off,
                        translatePerms = Access(p.TranslatePerms),
                        effectivePerms = Access(p.EffectivePerms),
                        maxPerms = Access(p.MaxPerms),
                        needCOW = p.NeedCOW,
                        @private = p.Private,
                        huge = p.Huge,
                    },
                });
            }
            m.pmas = new M.PmaSet { root = pmas.Count == 0 ? default : pmas.ToArray() };
            m.curRSS = _curRSS;
            m.maxRSS = _maxRSS;
            m.hasPinned = _hasPinned;
            m.syscallPatchingDisabled = _syscallPatchingDisabled;
            m.dumpability = S.I32(_dumpability.Load());
            m.userNS = _userNS?.ToModel(s);
            m.argv = Range(_argv);
            m.envv = Range(_envv);
            m.auxv = _auxv is null ? default : Array.ConvertAll(_auxv, a => new StateModel.Sentry.Arch.AuxEntry { Key = a.Key, Value = a.Value.Value });
            m.executable = _executable?.ToModel(s);
            if (_aioManager.Contexts.Count > 0)
            {
                throw new StateException("AIO contexts are not saved by the port");
            }
            m.aioManager = new M.AioManager { contexts = [] };
            m.vdsoSigReturnAddr = _vdsoSigReturnAddr;
            m.membarrierPrivateEnabled = S.U32(_membarrierPrivateEnabled.Load());
            m.membarrierRSeqEnabled = S.U32(_membarrierRSeqEnabled.Load());
            return m;
        }

        private static MH.AddrRange Range(AddrRange r) => new() { Start = r.Start.Value, End = r.End.Value };

        private static MH.AccessType Access(AccessType a) => new() { Read = a.Read, Write = a.Write, Execute = a.Execute };

        private static M.Vma VmaModel(ModelSaver s, Vma v)
        {
            long b = 0;
            b |= v.RealPerms.Read ? VmaRealPermsRead : 0;
            b |= v.RealPerms.Write ? VmaRealPermsWrite : 0;
            b |= v.RealPerms.Execute ? VmaRealPermsExecute : 0;
            b |= v.EffectivePerms.Read ? VmaEffectivePermsRead : 0;
            b |= v.EffectivePerms.Write ? VmaEffectivePermsWrite : 0;
            b |= v.EffectivePerms.Execute ? VmaEffectivePermsExecute : 0;
            b |= v.MaxPerms.Read ? VmaMaxPermsRead : 0;
            b |= v.MaxPerms.Write ? VmaMaxPermsWrite : 0;
            b |= v.MaxPerms.Execute ? VmaMaxPermsExecute : 0;
            b |= v.Private ? VmaPrivate : 0;
            b |= v.GrowsDown ? VmaGrowsDown : 0;
            b |= v.IsStack ? VmaIsStack : 0;
            return new M.Vma
            {
                mappable = s.Iface(v.Mappable),
                off = v.Off,
                realPerms = b,
                dontfork = v.DontFork,
                dontdump = v.DontDump,
                eagerForkCopy = v.EagerForkCopy,
                @sealed = v.Sealed,
                mlockMode = (long)v.MLockMode,
                numaPolicy = (int)v.NumaPolicy,
                numaNodemask = v.NumaNodemask,
                id = s.Iface(v.Id),
                name = S.S(v.Name),
                nameMut = (byte)v.NameMut,
                lastFault = v.LastFault,
            };
        }
    }
}

namespace Gvx.Sentry.Memmap
{
    using MM = Gvx.Sentry.StateModel.Sentry.Memmap;

    public sealed partial class MappingSet
    {
        internal MM.MappingSet ToModel(ModelSaver s)
        {
            var list = new List<MM.MappingFlatSegment>();
            for (var seg = FirstSegment(); seg.Ok; seg = seg.NextSegment())
            {
                Dictionary<MM.MappingOfRange, GoEmpty> set = null!;
                if (seg.Value is { } mrs)
                {
                    if (!s.TryGet(mrs, out set))
                    {
                        set = s.Add(mrs, new Dictionary<MM.MappingOfRange, GoEmpty>());
                        foreach (MappingOfRange r in mrs)
                        {
                            set[new MM.MappingOfRange
                            {
                                MappingSpace = s.Iface(r.MappingSpace),
                                AddrRange = new MH.AddrRange { Start = r.AddrRange.Start.Value, End = r.AddrRange.End.Value },
                                Writable = r.Writable,
                            }] = default;
                        }
                    }
                }
                list.Add(new MM.MappingFlatSegment { Start = seg.Start, End = seg.End, Value = set });
            }
            return new MM.MappingSet { root = list.Count == 0 ? default : list.ToArray() };
        }
    }
}

namespace Gvx.Sentry.Fsutil
{
    using MF = Gvx.Sentry.StateModel.Sentry.Fsutil;

    public partial class FileRangeSet
    {
        internal MF.FileRangeSet ToModel()
        {
            var list = new List<MF.FileRangeFlatSegment>();
            for (var seg = FirstSegment(); seg.Ok; seg = seg.NextSegment())
            {
                list.Add(new MF.FileRangeFlatSegment { Start = seg.Start, End = seg.End, Value = seg.Value });
            }
            return new MF.FileRangeSet { root = list.Count == 0 ? default : list.ToArray() };
        }
    }
}

namespace Gvx.Sentry.Vfs.Memxattr
{
    using MX = Gvx.Sentry.StateModel.Sentry.Vfs.Memxattr;

    public sealed partial class SimpleExtendedAttributes
    {
        internal MX.SimpleExtendedAttributes ToModel()
        {
            if (_xattrs is null)
            {
                return default;
            }
            var d = new Dictionary<ByteString, ByteString>();
            foreach ((string k, ByteString v) in _xattrs)
            {
                d[S.S(k)] = v;
            }
            return new MX.SimpleExtendedAttributes { xattrs = d };
        }
    }
}
