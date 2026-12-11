// Port of pkg/sentry/socket/netlink/port/port.go.

namespace Gvx.Sentry.Socket.Netlink.Port;

/// <summary>
/// Allocates netlink port IDs per protocol (Go <c>port.Manager</c>). Port 0
/// is reserved for the kernel. A free hint goes to the caller; otherwise the
/// ID comes from the negative range below -4096, as in Linux.
/// </summary>
public sealed partial class Manager
{
    /// <summary>The most ports a protocol may hold.</summary>
    internal const int MaxPorts = 10000;

    private readonly Lock _mu = new();
    private readonly Dictionary<long, HashSet<int>> _ports = [];

    /// <summary>
    /// Reserves hint if it is free, or else a random free negative port.
    /// Returns false when the protocol already holds MaxPorts ports.
    /// </summary>
    public bool Allocate(long protocol, int hint, out int port)
    {
        lock (_mu)
        {
            if (!_ports.TryGetValue(protocol, out HashSet<int>? proto))
            {
                proto = [0];
                _ports[protocol] = proto;
            }

            if (proto.Count >= MaxPorts)
            {
                port = 0;
                return false;
            }

            if (proto.Add(hint))
            {
                port = hint;
                return true;
            }

            // Search down from a random start in [MinInt32, -4096].
            int start = (int)(int.MinValue + Rand.Int63n(int.MaxValue - 4096L + 1));
            int curr = start;
            while (true)
            {
                if (proto.Add(curr))
                {
                    port = curr;
                    return true;
                }

                curr--;
                if (curr >= -4096)
                {
                    curr = -4097;
                }
                if (curr == start)
                {
                    throw new InvalidOperationException($"No free port found in {proto.Count} ports");
                }
            }
        }
    }

    /// <summary>Releases an allocated port. Throws if it is not allocated.</summary>
    public void Release(long protocol, int port)
    {
        lock (_mu)
        {
            if (!_ports.TryGetValue(protocol, out HashSet<int>? proto))
            {
                throw new InvalidOperationException($"Released port {port} for protocol {protocol} which has no allocations");
            }
            if (!proto.Remove(port))
            {
                throw new InvalidOperationException($"Released port {port} for protocol {protocol} is not allocated");
            }
        }
    }
}
