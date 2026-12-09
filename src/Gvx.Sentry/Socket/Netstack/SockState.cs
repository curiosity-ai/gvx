// Converts netstack sockets to the checkpoint state model and back (Go:
// netstack.sock's stateify code in netstack_state_autogen.go, and its
// afterLoad, which re-registers the endpoint's events).

using Gvx.Sentry.StateModel;
using Gvx.State;
using M = Gvx.Sentry.StateModel.Sentry.Socket.Netstack;
using MTime = Gvx.Sentry.StateModel.Time.Time;
using S = Gvx.Sentry.StateModel.ModelSaver;

namespace Gvx.Sentry.Socket.Netstack;

public sealed partial class Sock
{
    internal M.Sock ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.Sock m))
        {
            return m;
        }
        m = s.Add(this, new M.Sock());
        Vfsfd.FillModel(s, m.vfsfd);
        m.LockFD = new StateModel.Sentry.Vfs.LockFD { locks = Locks()?.ToModel(s) };
        m.SendReceiveTimeout = new StateModel.Sentry.Socket.SendReceiveTimeout
        {
            send = S.I64(_timeouts.SendTimeout()),
            recv = S.I64(_timeouts.RecvTimeout()),
        };
        m.Queue = global::Gvx.Sentry.Kernel.KernelModelExtensions.ToModel(Queue, s);
        m.family = _family;
        m.Endpoint = s.Iface(Endpoint);
        m.skType = _skType.Value;
        m.protocol = _protocol;
        m.@namespace = _namespace.ToModel(s);
        lock (_readMu)
        {
            m.sockOptTimestamp = _sockOptTimestamp;
            m.timestampValid = _timestampValid;
            m.timestamp = MTime.FromDateTime(_timestamp);
            m.sockOptInq = _sockOptInq;
        }
        return m;
    }

    internal static Sock? Load(ModelLoader l, M.Sock? m) => l.Obj(m, m =>
    {
        var sock = new Sock(
            global::Gvx.Sentry.Socket.Unix.Transport.TransportState.LoadWaiterQueue(l, m.Queue),
            m.family,
            (Gvx.Tcpip.IEndpoint)ModelLoad.Iface(l, m.Endpoint)!,
            new Abi.SockType((int)m.skType),
            m.protocol,
            Inet.Namespace.Load(l, m.@namespace)!);
        sock.InitLocks(Vfs.FileLocks.Load(l, m.LockFD.locks)!);
        l.Add(m.vfsfd, sock.Vfsfd);
        return sock;
    }, (sock, m) =>
    {
        sock.Vfsfd.FromModel(l, m.vfsfd);
        sock._timeouts.SetSendTimeout(m.SendReceiveTimeout.send.value);
        sock._timeouts.SetRecvTimeout(m.SendReceiveTimeout.recv.value);
        lock (sock._readMu)
        {
            sock._sockOptTimestamp = m.sockOptTimestamp;
            sock._timestampValid = m.timestampValid;
            sock._timestamp = m.timestamp.ToDateTime();
            sock._sockOptInq = m.sockOptInq;
        }
    });
}
