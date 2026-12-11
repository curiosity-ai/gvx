// The visitor of the generated netstack.Metrics table
// (Generated/NetstackMetrics.g.cs), which ports the Metrics literal of
// pkg/sentry/socket/netstack/netstack.go.

using Gvx.Tcpip;

namespace Gvx.Sentry.Socket.Netstack;

/// <summary>Receives each counter of netstack.Metrics with its metric.</summary>
internal interface INetstackMetricVisitor
{
    /// <summary>Visits the counter c, registered as the metric name.</summary>
    void Visit(ref StatCounter c, string name, string description, bool cumulative);
}
