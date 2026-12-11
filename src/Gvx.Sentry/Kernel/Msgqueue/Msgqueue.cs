// Port of pkg/sentry/kernel/msgqueue/msgqueue.go and message_list.go.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Ilist;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using Gvx.Sync;
using Gvx.Waiter;
using AuthPkg = Gvx.Sentry.Kernel.Auth.Auth;
using FileMode = Gvx.Abi.FileMode;
using IpcObject = Gvx.Sentry.Kernel.Ipc.Object;
using IpcRegistry = Gvx.Sentry.Kernel.Ipc.Registry;
using KtimePkg = Gvx.Sentry.Ktime.Ktime;
using KTime = Gvx.Sentry.Ktime.Time;
using Lock = System.Threading.Lock;
using WaiterQueue = Gvx.Waiter.Queue;

namespace Gvx.Sentry.Kernel.Msgqueue;

/// <summary>The message queues of one IPC namespace (Go msgqueue.Registry).</summary>
public sealed partial class Registry
{
    internal const int MaxQueues = (int)Linux.MSGMNI;
    internal const ulong MaxQueueBytes = (ulong)Linux.MSGMNB;

    internal readonly IpcRegistry Reg;

    /// <summary>Returns an empty registry.</summary>
    public Registry(UserNamespace userNS) => Reg = new IpcRegistry(userNS);

    /// <summary>Returns the queue for key, creating it if allowed (msgget).</summary>
    public Errno FindOrCreate(IContext ctx, int key, FileMode mode, bool @private, bool create, bool exclusive, out Queue? queue)
    {
        queue = null;
        lock (Reg.Mu)
        {
            if (!@private)
            {
                Errno err = Reg.Find(ctx, key, mode, create, exclusive, out Ipc.IMechanism? m);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                if (m is not null)
                {
                    queue = (Queue)m;
                    return Errno.NOERRNO;
                }
            }
            if (Reg.ObjectCount() >= MaxQueues)
            {
                return Errno.ENOSPC;
            }
            Credentials creds = AuthPkg.CredentialsFromContext(ctx);
            var q = new Queue(this, new IpcObject(Reg.UserNS, key, creds, creds, mode), KtimePkg.NowFromContext(ctx));
            Errno rerr = Reg.Register(q);
            if (rerr != Errno.NOERRNO)
            {
                return rerr;
            }
            queue = q;
            return Errno.NOERRNO;
        }
    }

    /// <summary>Removes the queue with id (IPC_RMID).</summary>
    public Errno Remove(int id, Credentials creds)
    {
        lock (Reg.Mu)
        {
            return Reg.Remove(id, creds);
        }
    }

    /// <summary>Returns the queue with id, or EINVAL.</summary>
    public Errno FindByID(int id, out Queue? queue)
    {
        lock (Reg.Mu)
        {
            queue = (Queue?)Reg.FindByID(id);
            return queue is null ? Errno.EINVAL : Errno.NOERRNO;
        }
    }

    /// <summary>Returns the limits for IPC_INFO.</summary>
    public MsgInfo IPCInfo(IContext ctx) => new()
    {
        MsgPool = (int)Linux.MSGPOOL,
        MsgMap = (int)Linux.MSGMAP,
        MsgMax = (int)Linux.MSGMAX,
        MsgMnb = (int)Linux.MSGMNB,
        MsgMni = (int)Linux.MSGMNI,
        MsgSsz = (int)Linux.MSGSSZ,
        MsgTql = (int)Linux.MSGTQL,
        MsgSeg = (ushort)Linux.MSGSEG,
    };

    /// <summary>Returns the limits and usage for MSG_INFO.</summary>
    public MsgInfo MsgInfo(IContext ctx)
    {
        lock (Reg.Mu)
        {
            ulong messages = 0, bytes = 0;
            foreach (Ipc.IMechanism o in Reg.Objects)
            {
                var q = (Queue)o;
                lock (q.Mu)
                {
                    messages += q.MessageCount;
                    bytes += q.ByteCount;
                }
            }
            return new MsgInfo
            {
                MsgPool = Reg.ObjectCount(),
                MsgMap = (int)messages,
                MsgTql = (int)bytes,
                MsgMax = (int)Linux.MSGMAX,
                MsgMnb = (int)Linux.MSGMNB,
                MsgMni = (int)Linux.MSGMNI,
                MsgSsz = (int)Linux.MSGSSZ,
                MsgSeg = (ushort)Linux.MSGSEG,
            };
        }
    }
}

/// <summary>A message (Go msgqueue.Message).</summary>
public sealed class Message : ILinked<Message>
{
    private Entry<Message> _entry;

    /// <inheritdoc/>
    public ref Entry<Message> Entry => ref _entry;

    /// <summary>The message type, positive.</summary>
    public long Type;

    /// <summary>The payload.</summary>
    public byte[] Text = [];

    /// <summary>Returns a message of type t with text.</summary>
    public Message(long type, byte[] text)
    {
        Type = type;
        Text = text;
    }
}

/// <summary>A SysV message queue (Go msgqueue.Queue).</summary>
public sealed partial class Queue : Ipc.IMechanism
{
    private readonly Registry _registry;
    internal readonly Lock Mu = new();
    private bool _dead;
    private readonly IpcObject _obj;
    private readonly WaiterQueue _senders = new();
    private readonly WaiterQueue _receivers = new();
    private List<Message, DefaultLinker<Message>> _messages;
    private KTime _sendTime;
    private KTime _receiveTime;
    private KTime _changeTime;
    internal ulong ByteCount;
    internal ulong MessageCount;
    private ulong _maxBytes = Registry.MaxQueueBytes;
    private int _sendPID;
    private int _receivePID;

    internal Queue(Registry registry, IpcObject obj, KTime changeTime)
    {
        _registry = registry;
        _obj = obj;
        _changeTime = changeTime;
    }

    /// <summary>
    /// Sends m (msgsnd). With wait, blocks while the queue is full. The queue
    /// takes ownership of m; Go copies the message value instead.
    /// </summary>
    public Errno Send(IContext ctx, Message m, bool wait, int pid)
    {
        Credentials creds = AuthPkg.CredentialsFromContext(ctx);
        Errno err = Push(ctx, m, creds, pid);
        if (err != Errno.EAGAIN)
        {
            return err;
        }
        if (!wait)
        {
            return Errno.EAGAIN;
        }
        return SendBlocking(ctx, m, creds, pid);
    }

    private Errno SendBlocking(IContext ctx, Message m, Credentials creds, int pid)
    {
        Entry e = Entry.NewChannelEntry(EventMask.EventOut, out Notification ch);
        _senders.EventRegister(e);
        try
        {
            while (true)
            {
                Errno err = Push(ctx, m, creds, pid);
                if (err != Errno.EAGAIN)
                {
                    return err;
                }
                err = ctx.Block(ch);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
        }
        finally
        {
            _senders.EventUnregister(e);
        }
    }

    private Errno Push(IContext ctx, Message m, Credentials creds, int pid)
    {
        if (m.Type <= 0)
        {
            return Errno.EINVAL;
        }
        lock (Mu)
        {
            if (!_obj.CheckPermissions(creds, AccessTypes.MayWrite))
            {
                return Errno.EACCES;
            }
            if (_dead)
            {
                return Errno.EIDRM;
            }
            if ((ulong)m.Text.Length + ByteCount > _maxBytes || MessageCount + 1 > _maxBytes)
            {
                return Errno.EAGAIN;
            }
            // Go pushes a pointer to its by-value copy of the message; the
            // port takes ownership of m instead (see Send).
            _messages.PushBack(m);
            ByteCount += (ulong)m.Text.Length;
            MessageCount++;
            _sendPID = pid;
            _sendTime = KtimePkg.NowFromContext(ctx);
            _receivers.Notify(EventMask.EventIn);
            return Errno.NOERRNO;
        }
    }

    /// <summary>Receives a message (msgrcv). mType selects as in msgrcv(2).</summary>
    public Errno Receive(IContext ctx, long mType, ulong maxSize, int flags, int pid, out Message? msg)
    {
        msg = null;
        if (maxSize > long.MaxValue)
        {
            return Errno.EINVAL;
        }
        Credentials creds = AuthPkg.CredentialsFromContext(ctx);
        Errno err = Pop(ctx, creds, mType, maxSize, flags, pid, out msg);
        if (err != Errno.EAGAIN)
        {
            return err;
        }
        if ((flags & Linux.IPC_NOWAIT) != 0)
        {
            return Errno.ENOMSG;
        }
        return ReceiveBlocking(ctx, creds, mType, maxSize, flags, pid, out msg);
    }

    private Errno ReceiveBlocking(IContext ctx, Credentials creds, long mType, ulong maxSize, int flags, int pid, out Message? msg)
    {
        Entry e = Entry.NewChannelEntry(EventMask.EventIn, out Notification ch);
        _receivers.EventRegister(e);
        try
        {
            while (true)
            {
                Errno err = Pop(ctx, creds, mType, maxSize, flags, pid, out msg);
                if (err != Errno.EAGAIN)
                {
                    return err;
                }
                err = ctx.Block(ch);
                if (err != Errno.NOERRNO)
                {
                    msg = null;
                    return err;
                }
            }
        }
        finally
        {
            _receivers.EventUnregister(e);
        }
    }

    private Errno Pop(IContext ctx, Credentials creds, long mType, ulong maxSize, int flags, int pid, out Message? msg)
    {
        msg = null;
        lock (Mu)
        {
            if (!_obj.CheckPermissions(creds, AccessTypes.MayRead))
            {
                return Errno.EACCES;
            }
            if (_dead)
            {
                return Errno.EIDRM;
            }
            if (_messages.Empty())
            {
                return Errno.EAGAIN;
            }

            Message? m;
            if ((flags & Linux.MSG_COPY) != 0)
            {
                m = MsgAtIndex(mType);
            }
            else if (mType == 0)
            {
                m = _messages.Front();
            }
            else if (mType > 0)
            {
                m = MsgOfType(mType, (flags & Linux.MSG_EXCEPT) != 0);
            }
            else
            {
                m = MsgOfTypeLessThan(-1 * mType);
            }
            if (m is null)
            {
                return Errno.EAGAIN;
            }

            if (maxSize < (ulong)m.Text.Length)
            {
                if ((flags & Linux.MSG_NOERROR) == 0)
                {
                    return Errno.E2BIG;
                }
                if ((flags & Linux.MSG_COPY) != 0)
                {
                    return Errno.EINVAL;
                }
            }

            if ((flags & Linux.MSG_COPY) == 0)
            {
                _messages.Remove(m);
                ByteCount -= (ulong)m.Text.Length;
                MessageCount--;
                _receivePID = pid;
                _receiveTime = KtimePkg.NowFromContext(ctx);
                _senders.Notify(EventMask.EventOut);
            }
            msg = m;
            return Errno.NOERRNO;
        }
    }

    private Message? MsgOfType(long mType, bool except)
    {
        for (Message? m = _messages.Front(); m is not null; m = m.Entry.Next)
        {
            if ((m.Type != mType) == except)
            {
                return m;
            }
        }
        return null;
    }

    private Message? MsgOfTypeLessThan(long mType)
    {
        Message? found = null;
        long min = mType;
        for (Message? m = _messages.Front(); m is not null; m = m.Entry.Next)
        {
            if (m.Type <= mType && m.Type < min)
            {
                found = m;
                min = m.Type;
            }
        }
        return found;
    }

    private Message? MsgAtIndex(long mType)
    {
        Message? m = _messages.Front();
        for (; mType != 0 && m is not null; mType--)
        {
            m = m.Entry.Next;
        }
        return m;
    }

    /// <summary>Applies IPC_SET.</summary>
    public Errno Set(IContext ctx, in MsqidDS ds)
    {
        lock (Mu)
        {
            Credentials creds = AuthPkg.CredentialsFromContext(ctx);
            if (ds.MsgQbytes > Registry.MaxQueueBytes && !creds.HasCapabilityIn(Linux.CAP_SYS_RESOURCE, _obj.UserNS))
            {
                return Errno.EPERM;
            }
            Errno err = _obj.Set(ctx, ds.MsgPerm);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            _maxBytes = ds.MsgQbytes;
            _changeTime = KtimePkg.NowFromContext(ctx);
            return Errno.NOERRNO;
        }
    }

    /// <summary>Returns IPC_STAT data; needs read permission.</summary>
    public Errno Stat(IContext ctx, out MsqidDS ds) => StatImpl(ctx, AccessTypes.MayRead, out ds);

    /// <summary>Returns MSG_STAT_ANY data; needs no permission.</summary>
    public Errno StatAny(IContext ctx, out MsqidDS ds) => StatImpl(ctx, 0, out ds);

    private Errno StatImpl(IContext ctx, AccessTypes ats, out MsqidDS ds)
    {
        lock (Mu)
        {
            ds = default;
            Credentials creds = AuthPkg.CredentialsFromContext(ctx);
            if (!_obj.CheckPermissions(creds, ats))
            {
                return Errno.EACCES;
            }
            ds.MsgPerm = new IPCPerm
            {
                Key = (uint)_obj.Key,
                UID = creds.UserNamespace.MapFromKUID(_obj.OwnerUID).Value,
                GID = creds.UserNamespace.MapFromKGID(_obj.OwnerGID).Value,
                CUID = creds.UserNamespace.MapFromKUID(_obj.CreatorUID).Value,
                CGID = creds.UserNamespace.MapFromKGID(_obj.CreatorGID).Value,
                Mode = (ushort)_obj.Mode,
                Seq = 0,
            };
            ds.MsgStime = _sendTime.TimeT();
            ds.MsgRtime = _receiveTime.TimeT();
            ds.MsgCtime = _changeTime.TimeT();
            ds.MsgCbytes = ByteCount;
            ds.MsgQnum = MessageCount;
            ds.MsgQbytes = _maxBytes;
            ds.MsgLspid = _sendPID;
            ds.MsgLrpid = _receivePID;
            return Errno.NOERRNO;
        }
    }

    /// <inheritdoc/>
    public void Lock() => Mu.Enter();

    /// <inheritdoc/>
    public void Unlock() => Mu.Exit();

    /// <inheritdoc/>
    public IpcObject Object() => _obj;

    /// <inheritdoc/>
    public void Destroy()
    {
        _dead = true;
        _senders.Notify(EventMask.EventOut);
        _receivers.Notify(EventMask.EventIn);
    }

    /// <summary>The queue's ID.</summary>
    public int ID() => _obj.ID;
}
