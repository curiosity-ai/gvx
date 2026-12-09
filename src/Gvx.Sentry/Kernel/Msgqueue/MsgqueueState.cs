// The stateify code of SysV message queues (pkg/sentry/kernel/msgqueue
// msgqueue_state_autogen.go).

using Gvx.Sentry.StateModel;
using Gvx.State;
using IpcObject = Gvx.Sentry.Kernel.Ipc.Object;
using KTime = Gvx.Sentry.Ktime.Time;
using M = Gvx.Sentry.StateModel.Sentry.Kernel.Msgqueue;
using MKtime = Gvx.Sentry.StateModel.Sentry.Ktime;

namespace Gvx.Sentry.Kernel.Msgqueue;

public sealed partial class Queue
{
    internal M.Queue ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.Queue m))
        {
            return m;
        }
        m = s.Add(this, new M.Queue());
        m.registry = _registry.ToModel(s);
        m.obj = _obj.ToModel(s);
        m.senders = Gvx.Sentry.Kernel.KernelModelExtensions.ToModel(_senders, s);
        m.receivers = Gvx.Sentry.Kernel.KernelModelExtensions.ToModel(_receivers, s);
        lock (Mu)
        {
            m.dead = _dead;
            M.Message? prev = null;
            for (Message? msg = _messages.Front(); msg is not null; msg = msg.Entry.Next)
            {
                var mm = s.Add(msg, new M.Message { Type = msg.Type, Text = msg.Text });
                mm.msgEntry.prev = prev;
                if (prev is null)
                {
                    m.messages.head = mm;
                }
                else
                {
                    prev.msgEntry.next = mm;
                }
                prev = mm;
            }
            m.messages.tail = prev;
            m.sendTime = new MKtime.Time { ns = _sendTime.Nanoseconds() };
            m.receiveTime = new MKtime.Time { ns = _receiveTime.Nanoseconds() };
            m.changeTime = new MKtime.Time { ns = _changeTime.Nanoseconds() };
            m.byteCount = ByteCount;
            m.messageCount = MessageCount;
            m.maxBytes = _maxBytes;
            m.sendPID = _sendPID;
            m.receivePID = _receivePID;
        }
        return m;
    }

    internal static Queue? Load(ModelLoader l, M.Queue? m) => l.Obj(m, m => new Queue(
        Registry.Load(l, m.registry)!,
        IpcObject.Load(l, m.obj!),
        KTime.FromNanoseconds(m.changeTime.ns)), (q, m) =>
    {
        Vfs.VfsObjectModels.LoadQueue(l, m.senders, q._senders);
        Vfs.VfsObjectModels.LoadQueue(l, m.receivers, q._receivers);
        lock (q.Mu)
        {
            q._dead = m.dead;
            for (M.Message? mm = m.messages.head; mm is not null; mm = mm.msgEntry.next)
            {
                q._messages.PushBack(new Message(mm.Type, mm.Text.Span.ToArray()));
            }
            q._sendTime = KTime.FromNanoseconds(m.sendTime.ns);
            q._receiveTime = KTime.FromNanoseconds(m.receiveTime.ns);
            q.ByteCount = m.byteCount;
            q.MessageCount = m.messageCount;
            q._maxBytes = m.maxBytes;
            q._sendPID = m.sendPID;
            q._receivePID = m.receivePID;
        }
    });
}
