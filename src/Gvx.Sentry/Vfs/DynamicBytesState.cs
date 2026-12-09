// The stateify code of vfs.DynamicBytesFileDescriptionImpl
// (pkg/sentry/vfs/file_description_impl_util.go and vfs_state_autogen.go).
// Go saves the bytes.Buffer of generated data as buf.Bytes(), whose backing
// array (its capacity and the stale bytes past its length included) is part
// of the checkpoint. The port keeps a shadow of that array.

using Gvx.Sentry.StateModel;
using Gvx.State;
using M = Gvx.Sentry.StateModel.Sentry.Vfs;
using S = Gvx.Sentry.StateModel.ModelSaver;

namespace Gvx.Sentry.Vfs;

public abstract partial class DynamicBytesFileDescriptionImpl
{
    // The backing array of Go's bytes.Buffer, or null while Go's is nil.
    // Its first _buf.WrittenCount bytes are the generated data.
    private byte[]? _goBuf;

    // Mirrors the bytes.Buffer writes of a Generate into an empty buffer.
    // Go's sources write their data in one Write or WriteString call; a
    // source that writes in several calls can grow Go's buffer to a
    // different capacity (docs/port/divergences.md).
    private void NoteGenerated()
    {
        ReadOnlySpan<byte> data = _buf.WrittenSpan;
        _goBuf = GoBufferGrow(_goBuf, data.Length);
        data.CopyTo(_goBuf);
    }

    // The backing array after bytes.Buffer.grow(n) on an empty buffer whose
    // backing array is arr (Go: tryGrowByReslice, then grow).
    private static byte[]? GoBufferGrow(byte[]? arr, int n)
    {
        int cap = arr?.Length ?? 0;
        if (n <= cap)
        {
            return arr;
        }
        // smallBufferSize.
        if (arr is null && n <= 64)
        {
            return new byte[64];
        }
        // growSlice: append([]byte(nil), make([]byte, c)...).
        long c = Math.Max(n, 2L * cap);
        return new byte[GoSliceGrowth.Cap(0, c, 1, noscan: true)];
    }

    /// <summary>Fills m, the vfs.DynamicBytesFileDescriptionImpl of the implementation's model.</summary>
    internal void FillDynamicBytesModel(ModelSaver s, ref M.DynamicBytesFileDescriptionImpl m, M.FileDescription vfsfd)
    {
        m.vfsfd = vfsfd;
        m.data = s.Iface(_data);
        lock (_mu)
        {
            m.buf = _goBuf is null ? default : new GoSlice<byte>((byte[])_goBuf.Clone(), _buf.WrittenCount);
            m.off = S.I64(Volatile.Read(ref _off));
            m.lastRead = _lastRead;
        }
    }

    /// <summary>Loads m, the vfs.DynamicBytesFileDescriptionImpl of the implementation's model (Go loadBuf: buf.Write(p)).</summary>
    internal void DynamicBytesFromModel(ModelLoader l, in M.DynamicBytesFileDescriptionImpl m, FileDescription vfsfd)
    {
        _vfsfd = vfsfd;
        _data = (IDynamicBytesSource)ModelLoad.Iface(l, m.data)!;
        _buf.ResetWrittenCount();
        _goBuf = null;
        ReadOnlySpan<byte> p = m.buf.Span;
        if (p.Length > 0)
        {
            System.Buffers.BuffersExtensions.Write(_buf, p);
            NoteGenerated();
        }
        Volatile.Write(ref _off, m.off.value);
        _lastRead = m.lastRead;
    }
}
