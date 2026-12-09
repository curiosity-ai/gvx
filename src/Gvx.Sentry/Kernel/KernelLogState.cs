// The stateify code of pkg/sentry/kernel's KernelLog (syslog_xplat.go and
// kernel_xplat_state_autogen.go): the kernel log ring to and from the state
// model. cgroup2fs saves the ring in its root state.

using Gvx.Sentry.StateModel;
using Gvx.State;
using M = Gvx.Sentry.StateModel.Sentry.Kernel;
using S = Gvx.Sentry.StateModel.ModelSaver;

namespace Gvx.Sentry.Kernel;

public sealed partial class KernelLog
{
    // The size of Go's KernelLogRecord: Seq, Time, Facility, Level, and the
    // Text string header.
    private const long RecordSize = 40;

    // The capacity of Go's records slice, which a save records.
    private long _recordsCap;

    private KernelLog(long bufLen, long maxRecords)
    {
        _bufLen = bufLen;
        _maxRecords = maxRecords;
    }

    // Tracks Go's append(l.records, r) before _records grows to newLen.
    private void GrowRecordsCap(long newLen)
    {
        if (newLen > _recordsCap)
        {
            _recordsCap = GoSliceGrowth.Cap(_recordsCap, newLen, RecordSize, false);
        }
    }

    internal M.KernelLog ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.KernelLog m))
        {
            return m;
        }
        m = s.Add(this, new M.KernelLog());
        m.bufLen = _bufLen;
        m.maxRecords = _maxRecords;
        m.devkmsg = S.I32(Volatile.Read(ref _devkmsg));
        m.dmesgRestrict = S.B(_dmesgRestrict);
        m.queue = _queue.ToModel(s);
        lock (_mu)
        {
            var records = new M.KernelLogRecord[_recordsCap];
            for (int i = 0; i < _records.Count; i++)
            {
                KernelLogRecord r = _records[i];
                records[i] = new M.KernelLogRecord
                {
                    Seq = r.Seq,
                    Time = r.Time,
                    Facility = r.Facility,
                    Level = r.Level,
                    Text = r.Text is { Length: > 0 } t ? new ByteString(t) : default,
                };
            }
            m.records = new GoSlice<M.KernelLogRecord>(_recordsCap == 0 ? null : records, _records.Count);
            m.first = _first;
            m.used = _used;
            m.nextSeq = _nextSeq;
            m.clearSeq = _clearSeq;
            m.syslogSeq = _syslogSeq;
            m.syslogPartial = _syslogPartial;
            for (int i = 0; i < 4; i++)
            {
                m.levels[i] = _levels[i];
            }
            m.savedConsole = _savedConsole;
        }
        return m;
    }

    internal static KernelLog? Load(ModelLoader l, M.KernelLog? m) => l.Obj(m, m => new KernelLog(m.bufLen, m.maxRecords), (k, m) =>
    {
        Volatile.Write(ref k._devkmsg, m.devkmsg.value);
        k._dmesgRestrict = ModelLoader.B(m.dmesgRestrict);
        Vfs.VfsObjectModels.LoadQueue(l, m.queue, k._queue);
        lock (k._mu)
        {
            foreach (M.KernelLogRecord r in m.records.Span)
            {
                k._records.Add(new KernelLogRecord(r.Seq, r.Time, r.Facility, r.Level, r.Text.Span.ToArray()));
            }
            k._recordsCap = m.records.Array?.Length ?? 0;
            k._first = (int)m.first;
            k._used = m.used;
            k._nextSeq = m.nextSeq;
            k._clearSeq = m.clearSeq;
            k._syslogSeq = m.syslogSeq;
            k._syslogPartial = (int)m.syslogPartial;
            for (int i = 0; i < 4; i++)
            {
                k._levels[i] = (int)m.levels[i];
            }
            k._savedConsole = (int)m.savedConsole;
        }
        // Go: afterLoad binds the ring to the Kernel of the restore.
        l.AfterLoad(() =>
        {
            if (Kernel.KernelFromContext(l.Ctx) is { } kernel)
            {
                kernel.AttachKernelLog(k);
            }
        });
    });
}
