// Port of pkg/sentry/kernel/mq/mq.go and message_list.go.

using System.Buffers;
using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Ilist;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using Gvx.Waiter;
using AuthPkg = Gvx.Sentry.Kernel.Auth.Auth;
using FileMode = Gvx.Abi.FileMode;
using Lock = System.Threading.Lock;
using WaiterQueue = Gvx.Waiter.Queue;

namespace Gvx.Sentry.Kernel.Mq;

/// <summary>The access mode a queue is opened with (Go mq.AccessType).</summary>
public enum AccessType
{
    ReadOnly = 0,
    WriteOnly = 1,
    ReadWrite = 2,
}

/// <summary>Package constants of pkg/sentry/kernel/mq.</summary>
public static class Mq
{
    /// <summary>The longest queue name.</summary>
    public const int MaxName = 255;

    internal const long MaxMsgDefault = (long)Linux.DFLT_MSG;
    internal const long MaxMsgLimit = (long)Linux.DFLT_MSGMAX;
    internal const long MaxMsgHardLimit = (long)Linux.HARD_MSGMAX;
    internal const long MsgSizeDefault = (long)Linux.DFLT_MSGSIZE;
    internal const long MsgSizeLimit = (long)Linux.DFLT_MSGSIZEMAX;
}

/// <summary>The filesystem side of a registry (Go mq.RegistryImpl).</summary>
public interface IRegistryImpl
{
    /// <summary>Returns a new file for the queue called name, and whether it exists.</summary>
    Errno Get(IContext ctx, string name, AccessType access, bool block, uint flags, out FileDescription? fd, out bool exists);

    /// <summary>Creates the queue called name for q and returns a file for it.</summary>
    Errno New(IContext ctx, string name, Queue q, AccessType access, bool block, FileMode perm, uint flags, out FileDescription? fd);

    /// <summary>Removes the queue called name.</summary>
    Errno Unlink(IContext ctx, string name);

    /// <summary>Releases the implementation's resources.</summary>
    void Destroy(IContext ctx);
}

/// <summary>Options of <see cref="Registry.FindOrCreate"/> (Go mq.OpenOpts).</summary>
public struct OpenOpts
{
    public string Name;
    public AccessType Access;
    public bool Create;
    public bool Exclusive;
    public bool Block;
}

/// <summary>The POSIX message queues of one IPC namespace (Go mq.Registry).</summary>
public sealed partial class Registry
{
    private readonly UserNamespace _userNS;
    private readonly Lock _mu = new();
    private readonly IRegistryImpl _impl;

    /// <summary>Returns a registry over impl.</summary>
    public Registry(UserNamespace userNS, IRegistryImpl impl)
    {
        _userNS = userNS;
        _impl = impl;
    }

    /// <summary>Opens or creates a queue (mq_open).</summary>
    public Errno FindOrCreate(IContext ctx, OpenOpts opts, FileMode mode, MqAttr? attr, out FileDescription? fd)
    {
        fd = null;
        // Go counts bytes; names here are byte strings in Latin-1 form or ASCII.
        int nameLen = Encoding.UTF8.GetByteCount(opts.Name);
        if (nameLen == 0)
        {
            return Errno.ENOENT;
        }
        if (nameLen > Mq.MaxName)
        {
            return Errno.ENAMETOOLONG;
        }
        if (opts.Name.Contains('/'))
        {
            return Errno.EACCES;
        }
        if (opts.Name is "." or "..")
        {
            return Errno.EINVAL;
        }

        uint flags = 0;
        if (opts.Block)
        {
            // Go sets O_NONBLOCK when Block is true.
            flags = Linux.O_NONBLOCK;
        }
        switch (opts.Access)
        {
            case AccessType.ReadOnly:
                flags |= Linux.O_RDONLY;
                break;
            case AccessType.WriteOnly:
                flags |= Linux.O_WRONLY;
                break;
            case AccessType.ReadWrite:
                flags |= Linux.O_RDWR;
                break;
        }

        lock (_mu)
        {
            Errno err = _impl.Get(ctx, opts.Name, opts.Access, opts.Block, flags, out FileDescription? got, out bool ok);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (ok)
            {
                if (opts.Create && opts.Exclusive)
                {
                    got!.DecRef(ctx);
                    return Errno.EEXIST;
                }
                fd = got;
                return Errno.NOERRNO;
            }
            if (!opts.Create)
            {
                return Errno.ENOENT;
            }
            err = NewQueueLocked(AuthPkg.CredentialsFromContext(ctx), attr, out Queue? q);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            return _impl.New(ctx, opts.Name, q!, opts.Access, opts.Block, mode.Permissions(), flags, out fd);
        }
    }

    private Errno NewQueueLocked(Credentials creds, MqAttr? attr, out Queue? q)
    {
        q = null;
        if (attr is not { } a)
        {
            q = new Queue(Mq.MaxMsgDefault, (ulong)Mq.MsgSizeDefault);
            return Errno.NOERRNO;
        }
        if (a.MqMaxmsg <= 0 || a.MqMsgsize <= 0)
        {
            return Errno.EINVAL;
        }
        if (a.MqMaxmsg > Mq.MaxMsgHardLimit || (!creds.HasCapabilityIn(Linux.CAP_SYS_RESOURCE, _userNS) && (a.MqMaxmsg > Mq.MaxMsgLimit || a.MqMsgsize > Mq.MsgSizeLimit)))
        {
            return Errno.EINVAL;
        }
        q = new Queue(a.MqMaxmsg, (ulong)a.MqMsgsize);
        return Errno.NOERRNO;
    }

    /// <summary>Removes the queue called name (mq_unlink).</summary>
    public Errno Remove(IContext ctx, string name)
    {
        if (Encoding.UTF8.GetByteCount(name) > Mq.MaxName)
        {
            return Errno.ENAMETOOLONG;
        }
        lock (_mu)
        {
            return _impl.Unlink(ctx, name);
        }
    }

    /// <summary>Destroys the implementation.</summary>
    public void Destroy(IContext ctx)
    {
        lock (_mu)
        {
            _impl.Destroy(ctx);
        }
    }

    /// <summary>Returns the implementation.</summary>
    public IRegistryImpl Impl() => _impl;
}

/// <summary>A message (Go mq.Message).</summary>
public sealed class Message : ILinked<Message>
{
    private Entry<Message> _entry;

    /// <inheritdoc/>
    public ref Entry<Message> Entry => ref _entry;

    public ByteString Text;
    public ulong Size;
    public uint Priority;
}

/// <summary>A process registered for notification (Go mq.Subscriber).</summary>
public sealed class Subscriber
{
    internal int Pid;
}

/// <summary>A POSIX message queue (Go mq.Queue).</summary>
public sealed class Queue : IWaitable, IDynamicBytesSource
{
    internal readonly Lock Mu = new();
    private readonly WaiterQueue _queue = new();
    internal List<Message, DefaultLinker<Message>> Messages;
    internal Subscriber? Subscriber;
    internal long MessageCount;
    internal readonly long MaxMessageCount;
    internal readonly ulong MaxMessageSize;
    internal ulong ByteCount;

    internal Queue(long maxMessageCount, ulong maxMessageSize)
    {
        MaxMessageCount = maxMessageCount;
        MaxMessageSize = maxMessageSize;
    }

    /// <summary>Writes the queue's status line, as read from mqueuefs.</summary>
    public Errno Generate(IContext ctx, StringBuilder buf)
    {
        lock (Mu)
        {
            int pid = Subscriber?.Pid ?? 0;
            const int method = 0, sigNumber = 0;
            buf.Append($"QSIZE:{ByteCount,-10} NOTIFY:{method,-5} SIGNO:{sigNumber,-5} NOTIFY_PID:{pid,-6}\n");
            return Errno.NOERRNO;
        }
    }

    /// <summary>
    /// Writes the queue's status line (Go Queue.Generate, as
    /// vfs.DynamicBytesSource). mqfs serves it as the queue file's contents.
    /// </summary>
    public Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        ulong byteCount;
        int pid;
        lock (Mu)
        {
            byteCount = ByteCount;
            pid = Subscriber?.Pid ?? 0;
        }
        // Go: "QSIZE:%-10d NOTIFY:%-5d SIGNO:%-5d NOTIFY_PID:%-6d\n". Method
        // and signal number stay 0 until mq_notify(2) is implemented.
        Span<byte> dst = buf.GetSpan(128);
        int n = 0;
        n += Put(dst[n..], "QSIZE:"u8);
        n += PutPadded(dst[n..], byteCount, false, 10);
        n += Put(dst[n..], " NOTIFY:"u8);
        n += PutPadded(dst[n..], 0, false, 5);
        n += Put(dst[n..], " SIGNO:"u8);
        n += PutPadded(dst[n..], 0, false, 5);
        n += Put(dst[n..], " NOTIFY_PID:"u8);
        n += PutPadded(dst[n..], (ulong)(long)pid, pid < 0, 6);
        dst[n++] = (byte)'\n';
        buf.Advance(n);
        return Errno.NOERRNO;
    }

    private static int Put(Span<byte> dst, ReadOnlySpan<byte> s)
    {
        s.CopyTo(dst);
        return s.Length;
    }

    // Writes v (negated if neg) left-justified in width columns, as %-Nd does.
    private static int PutPadded(Span<byte> dst, ulong v, bool neg, int width)
    {
        int n = 0;
        if (neg)
        {
            dst[n++] = (byte)'-';
            v = 0 - v;
        }
        System.Buffers.Text.Utf8Formatter.TryFormat(v, dst[n..], out int w);
        n += w;
        while (n < width)
        {
            dst[n++] = (byte)' ';
        }
        return n;
    }

    /// <summary>Removes the caller's notification registration.</summary>
    public void Flush(IContext ctx)
    {
        lock (Mu)
        {
            if (AuthPkg.ThreadGroupIDFromContext(ctx, out int pid) && Subscriber is not null && pid == Subscriber.Pid)
            {
                Subscriber = null;
            }
        }
    }

    /// <inheritdoc/>
    public EventMask Readiness(EventMask mask)
    {
        lock (Mu)
        {
            EventMask events = 0;
            if (MessageCount > 0)
            {
                events |= EventMask.ReadableEvents;
            }
            if (MessageCount < MaxMessageCount)
            {
                events |= EventMask.WritableEvents;
            }
            return events & mask;
        }
    }

    /// <inheritdoc/>
    public Errno EventRegister(Entry e)
    {
        lock (Mu)
        {
            _queue.EventRegister(e);
            return Errno.NOERRNO;
        }
    }

    /// <inheritdoc/>
    public void EventUnregister(Entry e)
    {
        lock (Mu)
        {
            _queue.EventUnregister(e);
        }
    }
}

/// <summary>A view of a queue opened with one access mode (Go mq.View).</summary>
public interface IView : IWaitable
{
    /// <summary>Removes the caller's notification registration.</summary>
    void Flush(IContext ctx);
}

/// <summary>A read-write view (Go mq.ReaderWriter).</summary>
public sealed class ReaderWriter(Queue q, bool block) : IView
{
    public Queue Queue { get; } = q;

    public bool Block { get; } = block;

    public void Flush(IContext ctx) => Queue.Flush(ctx);

    public EventMask Readiness(EventMask mask) => Queue.Readiness(mask);

    public Errno EventRegister(Entry e) => Queue.EventRegister(e);

    public void EventUnregister(Entry e) => Queue.EventUnregister(e);
}

/// <summary>A read-only view (Go mq.Reader).</summary>
public sealed class Reader(Queue q, bool block) : IView
{
    public Queue Queue { get; } = q;

    public bool Block { get; } = block;

    public void Flush(IContext ctx) => Queue.Flush(ctx);

    public EventMask Readiness(EventMask mask) => Queue.Readiness(mask);

    public Errno EventRegister(Entry e) => Queue.EventRegister(e);

    public void EventUnregister(Entry e) => Queue.EventUnregister(e);
}

/// <summary>A write-only view (Go mq.Writer).</summary>
public sealed class Writer(Queue q, bool block) : IView
{
    public Queue Queue { get; } = q;

    public bool Block { get; } = block;

    public void Flush(IContext ctx) => Queue.Flush(ctx);

    public EventMask Readiness(EventMask mask) => Queue.Readiness(mask);

    public Errno EventRegister(Entry e) => Queue.EventRegister(e);

    public void EventUnregister(Entry e) => Queue.EventUnregister(e);
}

/// <summary>Constructors of pkg/sentry/kernel/mq views.</summary>
public static class Views
{
    /// <summary>Returns a view of q for access (Go NewView).</summary>
    public static Errno NewView(Queue q, AccessType access, bool block, out IView? view)
    {
        view = access switch
        {
            AccessType.ReadWrite => new ReaderWriter(q, block),
            AccessType.WriteOnly => new Writer(q, block),
            AccessType.ReadOnly => new Reader(q, block),
            _ => null,
        };
        return view is null ? Errno.EINVAL : Errno.NOERRNO;
    }
}
