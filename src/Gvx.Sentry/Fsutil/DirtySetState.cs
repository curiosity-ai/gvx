// The stateify code of fsutil.DirtySet (the saveRoot and loadRoot methods of
// dirty_set_impl.go): the set saves as its flat segment list.

using MF = Gvx.Sentry.StateModel.Sentry.Fsutil;

namespace Gvx.Sentry.Fsutil;

public partial class DirtySet
{
    internal MF.DirtySet ToModel()
    {
        var list = new List<MF.DirtyFlatSegment>();
        for (var seg = FirstSegment(); seg.Ok; seg = seg.NextSegment())
        {
            list.Add(new MF.DirtyFlatSegment { Start = seg.Start, End = seg.End, Value = new MF.DirtyInfo { Keep = seg.Value.Keep } });
        }
        return new MF.DirtySet { root = list.Count == 0 ? default : list.ToArray() };
    }

    /// <summary>Fills this set, which its owner holds inline, from m (Go: loadRoot).</summary>
    internal void FromModel(MF.DirtySet m)
    {
        var fs = new FlatSegment[m.root.Length];
        for (int i = 0; i < fs.Length; i++)
        {
            MF.DirtyFlatSegment f = m.root.Span[i];
            fs[i] = new FlatSegment(f.Start, f.End, new DirtyInfo(f.Value.Keep));
        }
        ImportSlice(fs);
    }
}
