// The stateify code of fsutil.MmapCachedFile (fsutil_state_autogen.go) and
// of its FrameRefSet (frame_ref_set_impl.go saveRoot and loadRoot). As in
// Go, a load restores the accounted ranges without charging their memory
// again, and the internal host mappings are not saved.

using M = Gvx.Sentry.StateModel.Sentry.Fsutil;

namespace Gvx.Sentry.Fsutil;

public sealed partial class MmapCachedFile
{
    internal M.MmapCachedFile ToModel()
    {
        lock (_refsMu)
        {
            return new M.MmapCachedFile
            {
                fd = new StateModel.Atomicbitops.Int32 { value = _fd.Load() },
                mappableReleased = _mappableReleased,
                refs = _refs is null ? null : new Dictionary<ulong, long>(_refs),
                memAcct = _memAcct.ToModel(),
            };
        }
    }

    internal void FromModel(in M.MmapCachedFile m)
    {
        lock (_refsMu)
        {
            _fd.Store(m.fd.value);
            _mappableReleased = m.mappableReleased;
            _refs = m.refs is null ? null : new Dictionary<ulong, long>(m.refs);
            _memAcct.FromModel(m.memAcct);
        }
    }
}

public partial class FrameRefSet
{
    internal M.FrameRefSet ToModel()
    {
        var list = new List<M.FrameRefFlatSegment>();
        for (var seg = FirstSegment(); seg.Ok; seg = seg.NextSegment())
        {
            list.Add(new M.FrameRefFlatSegment
            {
                Start = seg.Start,
                End = seg.End,
                Value = new M.FrameRefSegInfo { refs = seg.Value.Refs, memCgID = seg.Value.MemCgID },
            });
        }
        return new M.FrameRefSet { root = list.Count == 0 ? default : list.ToArray() };
    }

    /// <summary>Fills this set, which its owner holds inline, from m (Go: loadRoot).</summary>
    internal void FromModel(in M.FrameRefSet m)
    {
        var fs = new FlatSegment[m.root.Length];
        for (int i = 0; i < fs.Length; i++)
        {
            M.FrameRefFlatSegment f = m.root.Span[i];
            fs[i] = new FlatSegment(f.Start, f.End, new FrameRefSegInfo(f.Value.refs, f.Value.memCgID));
        }
        ImportSlice(fs);
    }
}
