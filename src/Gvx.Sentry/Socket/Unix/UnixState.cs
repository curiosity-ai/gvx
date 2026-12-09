// The save and load sides of the stateify code of pkg/sentry/socket/unix
// (unix_state_autogen.go), socket/unix/transport (transport_state_autogen.go,
// connectioned_state.go, connectionless_state.go), socket/control's
// scmCredentials, and sockfs's inode: live Unix sockets to the state model
// and back.
//
// The port does not save sockets bound to a host socket or socket error
// queues (Unix sockets never queue errors).

using Gvx.Sentry.StateModel;
using Gvx.State;
using MT = Gvx.Sentry.StateModel.Sentry.Socket.Unix.Transport;
using MTcpip = Gvx.Sentry.StateModel.Tcpip;
using S = Gvx.Sentry.StateModel.ModelSaver;
using WaiterQueue = Gvx.Waiter.Queue;

namespace Gvx.Sentry.Socket.Unix
{
    using M = Gvx.Sentry.StateModel.Sentry.Socket.Unix;

    public sealed partial class Socket
    {
        internal M.Socket ToModel(ModelSaver s)
        {
            if (s.TryGet(this, out M.Socket m))
            {
                return m;
            }
            m = s.Add(this, new M.Socket());
            Vfsfd.FillModel(s, m.vfsfd);
            m.LockFD = new StateModel.Sentry.Vfs.LockFD { locks = Locks()?.ToModel(s) };
            m.SendReceiveTimeout = new StateModel.Sentry.Socket.SendReceiveTimeout
            {
                send = S.I64(_timeouts.SendTimeout()),
                recv = S.I64(_timeouts.RecvTimeout()),
            };
            m.socketRefs = new M.SocketRefs { refCount = S.I64(_refs.ReadRefs()) };
            m.@namespace = _namespace?.ToModel(s);
            m.ep = s.Iface(_ep);
            m.stype = _stype.Value;
            m.abstractName = _abstractName;
            m.abstractBound = _abstractBound;
            return m;
        }

        internal static Socket? Load(ModelLoader l, M.Socket? m) => l.Obj(m, m =>
        {
            var sock = new Socket((Transport.IEndpoint)ModelLoad.Iface(l, m.ep)!, new Abi.SockType(m.stype), Inet.Namespace.Load(l, m.@namespace));
            sock.InitLocks(Vfs.FileLocks.Load(l, m.LockFD.locks)!);
            l.Add(m.vfsfd, sock.Vfsfd);
            return sock;
        }, (sock, m) =>
        {
            sock.Vfsfd.FromModel(l, m.vfsfd);
            sock._timeouts.SetSendTimeout(m.SendReceiveTimeout.send.value);
            sock._timeouts.SetRecvTimeout(m.SendReceiveTimeout.recv.value);
            sock._refs.LoadRefs(sock, m.socketRefs.refCount.value);
            sock._abstractName = m.abstractName;
            sock._abstractBound = m.abstractBound;
        });
    }
}

namespace Gvx.Sentry.Socket.Unix.Transport
{
    /// <summary>Model conversions shared by the transport types.</summary>
    /// <summary>The model of a tcpip.SocketOptions, shared by every endpoint that has one.</summary>
    internal static class SocketOptionsModel
    {
        /// <summary>The live state of a model (Go: the SocketOptions fields that stateify loads).</summary>
        internal static Tcpip.SocketOptionsState State(MTcpip.SocketOptions o) => new()
        {
            BroadcastEnabled = o.broadcastEnabled.value,
            PassCredEnabled = o.passCredEnabled.value,
            NoChecksumEnabled = o.noChecksumEnabled.value,
            ReuseAddressEnabled = o.reuseAddressEnabled.value,
            ReusePortEnabled = o.reusePortEnabled.value,
            KeepAliveEnabled = o.keepAliveEnabled.value,
            MulticastLoopEnabled = o.multicastLoopEnabled.value,
            ReceiveTOSEnabled = o.receiveTOSEnabled.value,
            ReceiveTTLEnabled = o.receiveTTLEnabled.value,
            ReceiveHopLimitEnabled = o.receiveHopLimitEnabled.value,
            ReceiveTClassEnabled = o.receiveTClassEnabled.value,
            ReceivePacketInfoEnabled = o.receivePacketInfoEnabled.value,
            ReceiveIPv6PacketInfoEnabled = o.receiveIPv6PacketInfoEnabled.value,
            HdrIncludedEnabled = o.hdrIncludedEnabled.value,
            V6OnlyEnabled = o.v6OnlyEnabled.value,
            QuickAckEnabled = o.quickAckEnabled.value,
            DelayOptionEnabled = o.delayOptionEnabled.value,
            CorkOptionEnabled = o.corkOptionEnabled.value,
            ReceiveOriginalDstAddress = o.receiveOriginalDstAddress.value,
            Ipv4RecvErrEnabled = o.ipv4RecvErrEnabled.value,
            Ipv6RecvErrEnabled = o.ipv6RecvErrEnabled.value,
            ErrQueue = [],
            BindToDevice = o.bindToDevice.value,
            SendBufferSize = o.sendBufferSize.value,
            ReceiveBufferSize = o.receiveBufferSize.value,
            Rcvlowat = o.rcvlowat.value,
            ExperimentOptionValue = o.experimentOptionValue.value,
            Mark = o.mark.value,
            Linger = new Tcpip.LingerOption { Enabled = o.linger.Enabled, Timeout = new global::Gvx.Time.Duration(o.linger.Timeout) },
    };

        internal static void Fill(MTcpip.SocketOptions m, in Tcpip.SocketOptionsState st, object handler)
        {
            if (st.ErrQueue.Length != 0)
            {
                throw new StateException("socket error queues are not saved by the port");
            }
            m.handler = handler;
            m.broadcastEnabled = S.U32(st.BroadcastEnabled);
            m.passCredEnabled = S.U32(st.PassCredEnabled);
            m.noChecksumEnabled = S.U32(st.NoChecksumEnabled);
            m.reuseAddressEnabled = S.U32(st.ReuseAddressEnabled);
            m.reusePortEnabled = S.U32(st.ReusePortEnabled);
            m.keepAliveEnabled = S.U32(st.KeepAliveEnabled);
            m.multicastLoopEnabled = S.U32(st.MulticastLoopEnabled);
            m.receiveTOSEnabled = S.U32(st.ReceiveTOSEnabled);
            m.receiveTTLEnabled = S.U32(st.ReceiveTTLEnabled);
            m.receiveHopLimitEnabled = S.U32(st.ReceiveHopLimitEnabled);
            m.receiveTClassEnabled = S.U32(st.ReceiveTClassEnabled);
            m.receivePacketInfoEnabled = S.U32(st.ReceivePacketInfoEnabled);
            m.receiveIPv6PacketInfoEnabled = S.U32(st.ReceiveIPv6PacketInfoEnabled);
            m.hdrIncludedEnabled = S.U32(st.HdrIncludedEnabled);
            m.v6OnlyEnabled = S.U32(st.V6OnlyEnabled);
            m.quickAckEnabled = S.U32(st.QuickAckEnabled);
            m.delayOptionEnabled = S.U32(st.DelayOptionEnabled);
            m.corkOptionEnabled = S.U32(st.CorkOptionEnabled);
            m.receiveOriginalDstAddress = S.U32(st.ReceiveOriginalDstAddress);
            m.ipv4RecvErrEnabled = S.U32(st.Ipv4RecvErrEnabled);
            m.ipv6RecvErrEnabled = S.U32(st.Ipv6RecvErrEnabled);
            m.bindToDevice = S.I32(st.BindToDevice);
            m.sendBufferSize = S.I64(st.SendBufferSize);
            m.receiveBufferSize = S.I64(st.ReceiveBufferSize);
            m.rcvlowat = S.I32(st.Rcvlowat);
            m.experimentOptionValue = S.U32(st.ExperimentOptionValue);
            m.mark = S.U32(st.Mark);
            m.linger = new MTcpip.LingerOption { Enabled = st.Linger.Enabled, Timeout = st.Linger.Timeout.Nanoseconds() };
        }
    }

    internal static class TransportState
    {
        internal static MT.ControlMessages ToModel(this ControlMessages c, ModelSaver s)
        {
            return new MT.ControlMessages { Rights = s.Iface(c.Rights), Credentials = s.Iface(c.Credentials) };
        }

        internal static ControlMessages ControlFromModel(ModelLoader l, MT.ControlMessages m)
        {
            return new ControlMessages
            {
                Rights = (IRightsControlMessage?)ModelLoad.Iface(l, m.Rights),
                Credentials = (ICredentialsControlMessage?)ModelLoad.Iface(l, m.Credentials),
            };
        }

        /// <summary>
        /// The model of a tcpip.Error. Go's errors are pointers to empty
        /// structs; the port's are singletons.
        /// </summary>
        internal static object? ErrorModel(Tcpip.Error? err) => err switch
        {
            null => null,
            Tcpip.ErrConnectionReset => s_connectionReset,
            _ => throw new StateException($"socket error {err.GetType().Name} is not saved by the port"),
        };

        // Go's pointers to empty structs share one address: one model each.
        private static readonly MTcpip.ErrConnectionReset s_connectionReset = new();

        /// <summary>The live tcpip.Error of a model.</summary>
        internal static Tcpip.Error? ErrorFromModel(object? m) => m switch
        {
            null => null,
            MTcpip.ErrConnectionReset => Tcpip.ErrConnectionReset.Instance,
            _ => throw new StateException($"socket error {m.GetType().Name} is not restored by the port"),
        };

        /// <summary>The live waiter queue of a model that Go points to, shared by every pointer to it.</summary>
        internal static WaiterQueue LoadWaiterQueue(ModelLoader l, StateModel.Waiter.Queue? m)
        {
            if (m is null)
            {
                throw new StateException("a nil waiter queue is not restored by the port");
            }
            return l.Obj(m, _ => new WaiterQueue(), (_, m) =>
            {
                if (m.list.head is not null)
                {
                    throw new StateException("waiter queue entries are not restored by the port");
                }
            })!;
        }
    }

    internal sealed partial class MessageQueue
    {
        internal MT.Queue ToModel(ModelSaver s)
        {
            if (s.TryGet(this, out MT.Queue m))
            {
                return m;
            }
            m = s.Add(this, new MT.Queue());
            m.queueRefs = new MT.QueueRefs { refCount = S.I64(_refs.ReadRefs()) };
            m.readerWaiters = global::Gvx.Sentry.Kernel.KernelModelExtensions.ToModel(ReaderWaiters, s);
            m.writerWaiters = global::Gvx.Sentry.Kernel.KernelModelExtensions.ToModel(WriterWaiters, s);
            lock (_mu)
            {
                m.closed = S.B(_closed);
                m.unread = _unread;
                m.used = _used;
                m.limit = _limit;
                MT.Message? prev = null;
                foreach (Message msg in _dataList)
                {
                    MT.Message mm = msg.ToModel(s);
                    mm.messageEntry.prev = prev;
                    if (prev is null)
                    {
                        m.dataList.head = mm;
                    }
                    else
                    {
                        prev.messageEntry.next = mm;
                    }
                    prev = mm;
                }
                m.dataList.tail = prev;
            }
            return m;
        }

        internal static MessageQueue? Load(ModelLoader l, MT.Queue? m) => l.Obj(m, m =>
            new MessageQueue(TransportState.LoadWaiterQueue(l, m.readerWaiters), TransportState.LoadWaiterQueue(l, m.writerWaiters), m.limit),
            (q, m) =>
            {
                q._refs.LoadRefs(q, m.queueRefs.refCount.value);
                q._closed = ModelLoader.B(m.closed);
                q._unread = m.unread;
                q._used = m.used;
                for (MT.Message? mm = m.dataList.head; mm is not null; mm = mm.messageEntry.next)
                {
                    q._dataList.Enqueue(Message.FromModel(l, mm));
                }
            });
    }

    internal sealed partial class Message
    {
        internal MT.Message ToModel(ModelSaver s) => s.Add(this, new MT.Message
        {
            Data = Data.ToArray(),
            Control = Control.ToModel(s),
            Address = new MT.Address { Addr = Address.Addr },
        });

        internal static Message FromModel(ModelLoader l, MT.Message m) => l.Add(m, new Message
        {
            Data = m.Data.Span.ToArray(),
            Control = TransportState.ControlFromModel(l, m.Control),
            Address = new Address(m.Address.Addr),
        });
    }

    internal partial class QueueReceiver
    {
        internal virtual object ToModel(ModelSaver s)
        {
            if (s.TryGet(this, out MT.QueueReceiver m))
            {
                return m;
            }
            m = s.Add(this, new MT.QueueReceiver());
            m.readQueue = ReadQueue.ToModel(s);
            return m;
        }

        internal static QueueReceiver? Load(ModelLoader l, MT.QueueReceiver? m) =>
            l.Obj(m, m => new QueueReceiver(MessageQueue.Load(l, m.readQueue)!), static (_, _) => { });
    }

    internal sealed partial class StreamQueueReceiver
    {
        internal override object ToModel(ModelSaver s)
        {
            if (s.TryGet(this, out MT.StreamQueueReceiver m))
            {
                return m;
            }
            m = s.Add(this, new MT.StreamQueueReceiver());
            m.queueReceiver.readQueue = ReadQueue.ToModel(s);
            lock (_mu)
            {
                // Go's buffer is nil until a message is first loaded, and
                // a possibly empty tail of the last message after.
                m.buffer = _bufferSet ? _buffer.ToArray() : default(GoSlice<byte>);
                m.control = _control.ToModel(s);
                m.addr = new MT.Address { Addr = _addr.Addr };
            }
            return m;
        }

        internal static StreamQueueReceiver? Load(ModelLoader l, MT.StreamQueueReceiver? m) =>
            l.Obj(m, m => new StreamQueueReceiver(MessageQueue.Load(l, m.queueReceiver.readQueue)!), (r, m) =>
            {
                r._bufferSet = m.buffer.Array is not null;
                r._buffer = m.buffer.Span.ToArray();
                r._control = TransportState.ControlFromModel(l, m.control);
                r._addr = new Address(m.addr.Addr);
            });
    }

    internal sealed partial class QueueSender
    {
        internal MT.QueueSender ToModel(ModelSaver s)
        {
            if (s.TryGet(this, out MT.QueueSender m))
            {
                return m;
            }
            m = s.Add(this, new MT.QueueSender());
            m.endpoint = s.Iface(Endpoint);
            m.writeQueue = WriteQueue.ToModel(s);
            return m;
        }

        internal static QueueSender? Load(ModelLoader l, MT.QueueSender? m) => l.Obj(m, m =>
            new QueueSender((ISenderEndpoint)ModelLoad.Iface(l, m.endpoint)!, MessageQueue.Load(l, m.writeQueue)!), static (_, _) => { });
    }

    public abstract partial class BaseEndpoint
    {
        // Go: the baseEndpoint fields. handler is the model of the endpoint
        // that embeds this baseEndpoint.
        private protected void FillBaseModel(ModelSaver s, ref MT.BaseEndpoint m, object handler)
        {
            m.WaitQueue = global::Gvx.Sentry.Kernel.KernelModelExtensions.ToModel(WaitQueue, s);
            lock (_mu)
            {
                m.receiver = ReceiverField switch
                {
                    null => null,
                    QueueReceiver r => r.ToModel(s),
                    _ => throw new StateException($"Unix socket receiver {ReceiverField.GetType().FullName} is not saved by the port"),
                };
                m.peer = PeerField switch
                {
                    null => null,
                    QueueSender q => q.ToModel(s),
                    _ => throw new StateException($"Unix socket sender {PeerField.GetType().FullName} is not saved by the port"),
                };
                m.path = PathField;
                m.sendShutdown = SendShutdown;
            }
            m.ops = OptionsModel(_ops.SaveState(), handler);
            lock (_lastErrorMu)
            {
                m.lastError = TransportState.ErrorModel(_lastError);
            }
        }

        private static MTcpip.SocketOptions OptionsModel(in Tcpip.SocketOptionsState st, object handler)
        {
            var m = new MTcpip.SocketOptions();
            SocketOptionsModel.Fill(m, st, handler);
            return m;
        }

        // Go: the baseEndpoint fields, then afterLoad's ops.InitHandler.
        private protected void BaseFromModel(ModelLoader l, in MT.BaseEndpoint m)
        {
            ReceiverField = (IReceiver?)ModelLoad.Iface(l, m.receiver);
            PeerField = (ISender?)ModelLoad.Iface(l, m.peer);
            PathField = m.path;
            SendShutdown = m.sendShutdown;
            _lastError = TransportState.ErrorFromModel(m.lastError);
            MTcpip.SocketOptions o = m.ops;
            if (o.errQueue.head is not null)
            {
                throw new StateException("socket error queues are not restored by the port");
            }
            _ops.LoadState(SocketOptionsModel.State(o));
            InitHandler();
        }
    }

    public sealed partial class ConnectionedEndpoint
    {
        // Restores a shell; BaseFromModel and the fill set the rest.
        private ConnectionedEndpoint(WaiterQueue wq, ulong id, global::Gvx.Sentry.UniqueId.IProvider uid, Abi.SockType stype)
            : base(wq)
        {
            _id = id;
            _idGenerator = uid;
            _stype = stype;
        }

        internal MT.ConnectionedEndpoint ToModel(ModelSaver s)
        {
            if (s.TryGet(this, out MT.ConnectionedEndpoint m))
            {
                return m;
            }
            // Go: beforeSave.
            if (_boundSocketFD is not null)
            {
                throw new StateException("Cannot save endpoint with bound host socket");
            }
            m = s.Add(this, new MT.ConnectionedEndpoint());
            FillBaseModel(s, ref m.baseEndpoint, m);
            m.id = _id;
            m.idGenerator = s.Iface(_idGenerator);
            m.stype = _stype.Value;
            Lock();
            try
            {
                m.peerCreds = s.Iface(_peerCreds);
                // Go: saveAcceptedChan, a slice as long as the channel's
                // contents and as large as its capacity.
                if (_acceptedChan is not null)
                {
                    var items = new MT.ConnectionedEndpoint?[(int)_acceptedChan.Capacity];
                    int n = 0;
                    foreach (ConnectionedEndpoint ep in _acceptedChan.Items)
                    {
                        items[n++] = ep.ToModel(s);
                    }
                    m.acceptedChan = new GoSlice<MT.ConnectionedEndpoint?>(items, n);
                }
            }
            finally
            {
                Unlock();
            }
            return m;
        }

        internal static ConnectionedEndpoint? Load(ModelLoader l, MT.ConnectionedEndpoint? m) => l.Obj(m, m =>
            new ConnectionedEndpoint(
                TransportState.LoadWaiterQueue(l, m.baseEndpoint.WaitQueue),
                m.id,
                (global::Gvx.Sentry.UniqueId.IProvider)ModelLoad.Iface(l, m.idGenerator)!,
                new Abi.SockType(m.stype)),
            (e, m) =>
            {
                e.BaseFromModel(l, m.baseEndpoint);
                e._peerCreds = (ICredentialsControlMessage?)ModelLoad.Iface(l, m.peerCreds);
                if (m.boundSocketFD is not null)
                {
                    throw new StateException("an endpoint bound to a host socket is not restored by the port");
                }
                // Go: loadAcceptedChan.
                if (m.acceptedChan.Array is { } accepted)
                {
                    e._acceptedChan = new AcceptQueue(accepted.Length);
                    foreach (MT.ConnectionedEndpoint? a in m.acceptedChan.Span)
                    {
                        e._acceptedChan.Items.Enqueue(Load(l, a)!);
                    }
                }
            });
    }

    public sealed partial class ConnectionlessEndpoint
    {
        // Restores a shell; BaseFromModel sets the rest.
        private ConnectionlessEndpoint(WaiterQueue wq)
            : base(wq)
        {
        }

        internal MT.ConnectionlessEndpoint ToModel(ModelSaver s)
        {
            if (s.TryGet(this, out MT.ConnectionlessEndpoint m))
            {
                return m;
            }
            m = s.Add(this, new MT.ConnectionlessEndpoint());
            FillBaseModel(s, ref m.baseEndpoint, m);
            return m;
        }

        internal static ConnectionlessEndpoint? Load(ModelLoader l, MT.ConnectionlessEndpoint? m) => l.Obj(m, m =>
            new ConnectionlessEndpoint(TransportState.LoadWaiterQueue(l, m.baseEndpoint.WaitQueue)),
            (e, m) => e.BaseFromModel(l, m.baseEndpoint));
    }
}

namespace Gvx.Sentry.Socket.Control
{
    using M = Gvx.Sentry.StateModel.Sentry.Socket.Control;

    internal sealed partial class ScmCredentials
    {
        internal M.ScmCredentials ToModel(ModelSaver s)
        {
            if (s.TryGet(this, out M.ScmCredentials m))
            {
                return m;
            }
            m = s.Add(this, new M.ScmCredentials { kuid = _kuid.Value, kgid = _kgid.Value });
            m.pids = [];
            foreach ((Kernel.PIDNamespace ns, Kernel.ThreadID id) in _pids)
            {
                m.pids[ns.ToModel(s)] = id.Value;
            }
            return m;
        }

        internal static ScmCredentials? Load(ModelLoader l, M.ScmCredentials? m) => l.Obj(m, m =>
        {
            var pids = new Dictionary<Kernel.PIDNamespace, Kernel.ThreadID>();
            foreach ((StateModel.Sentry.Kernel.PIDNamespace ns, int id) in m.pids ?? [])
            {
                pids[Kernel.PIDNamespace.Load(l, ns)!] = new Kernel.ThreadID(id);
            }
            return new ScmCredentials(pids, new Kernel.Auth.KUID(m.kuid), new Kernel.Auth.KGID(m.kgid));
        }, static (_, _) => { });
    }

    public sealed partial class RightsFiles
    {
        // Go saves the slice: as long as the files held, as large as the
        // backing array the slice still reaches.
        internal M.RightsFiles ToModel(ModelSaver s)
        {
            if (s.TryGet(this, out M.RightsFiles m))
            {
                return m;
            }
            m = s.Add(this, new M.RightsFiles());
            if (_files.Count != 0 || _cap != 0)
            {
                var arr = new StateModel.Sentry.Vfs.FileDescription?[Math.Max(_cap, _files.Count)];
                for (int i = 0; i < _files.Count; i++)
                {
                    arr[i] = _files[i].ToModel(s);
                }
                m.Value = new GoSlice<StateModel.Sentry.Vfs.FileDescription?>(arr, _files.Count);
            }
            return m;
        }

        internal static RightsFiles? Load(ModelLoader l, M.RightsFiles? m) => l.Obj(m, _ => new RightsFiles([]), (r, m) =>
        {
            foreach (StateModel.Sentry.Vfs.FileDescription? fd in m.Value.Span)
            {
                r._files.Add(Vfs.FileDescription.Load(l, fd)!);
            }
            r._cap = m.Value.Array?.Length ?? 0;
        });
    }
}

namespace Gvx.Sentry.Fsimpl.Sockfs
{
    using M = Gvx.Sentry.StateModel.Sentry.Fsimpl.Sockfs;

    internal sealed partial class SockfsInode
    {
        internal M.Inode ToModel(ModelSaver s)
        {
            if (s.TryGet(this, out M.Inode m))
            {
                return m;
            }
            m = s.Add(this, new M.Inode());
            m.InodeAttrs = AttrsModel();
            m.InodeWatches = WatchesModel(s);
            return m;
        }

        internal static SockfsInode? Load(ModelLoader l, M.Inode? m) => l.Obj(m, _ => new SockfsInode(), (i, m) =>
        {
            i.AttrsFromModel(m.InodeAttrs);
            i.WatchesFromModel(l, m.InodeWatches);
        });
    }
}
