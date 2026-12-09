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
    // Sources marked IGoLineWrites write each line in its own call.
    private void NoteGenerated(bool singleWrite = false)
    {
        ReadOnlySpan<byte> data = _buf.WrittenSpan;
        if (!singleWrite && _data is IGoLineWrites)
        {
            int len = 0;
            while (len < data.Length)
            {
                int nl = data[len..].IndexOf((byte)'\n');
                int n = nl < 0 ? data.Length - len : nl + 1;
                _goBuf = GoBufferGrowBy(_goBuf, len, n);
                len += n;
            }
        }
        else
        {
            _goBuf = GoBufferGrow(_goBuf, data.Length);
        }
        data.CopyTo(_goBuf);
    }

    // The backing array after bytes.Buffer.grow(n) on a buffer of len bytes
    // whose backing array is arr and whose read offset is 0.
    private static byte[]? GoBufferGrowBy(byte[]? arr, int len, int n)
    {
        if (len == 0)
        {
            return GoBufferGrow(arr, n);
        }
        int cap = arr!.Length;
        if (n <= cap - len)
        {
            return arr;
        }
        // n <= c/2-m copies within the array; otherwise growSlice.
        if (n <= cap / 2 - len)
        {
            return arr;
        }
        long c = Math.Max((long)len + n, 2L * cap);
        return new byte[GoSliceGrowth.Cap(0, c, 1, noscan: true)];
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
            NoteGenerated(singleWrite: true);
        }
        Volatile.Write(ref _off, m.off.value);
        _lastRead = m.lastRead;
    }
}
