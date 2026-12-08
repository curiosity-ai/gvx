// Port of the dangling endpoint registry of pkg/tcpip/tcpip.go
// (GetDanglingEndpoints, ReleaseDanglingEndpoints, AddDanglingEndpoint,
// DeleteDanglingEndpoint).
//
// Go keys a map by the endpoint interface value, which compares pointers. The
// set here compares references for the same reason.

namespace Gvx.Tcpip;

public static partial class Tcpip
{
    private static readonly Lock DanglingEndpointsMu = new();

    // Endpoints the application no longer owns. Guarded by DanglingEndpointsMu.
    private static readonly HashSet<IEndpoint> DanglingEndpoints = new(ReferenceEqualityComparer.Instance);

    /// <summary>Returns every dangling endpoint (GetDanglingEndpoints). Go returns them in map order.</summary>
    public static IEndpoint[] GetDanglingEndpoints()
    {
        lock (DanglingEndpointsMu)
        {
            return [.. DanglingEndpoints];
        }
    }

    /// <summary>
    /// Aborts every dangling endpoint, which releases the reference counted
    /// objects they hold (ReleaseDanglingEndpoints).
    /// </summary>
    public static void ReleaseDanglingEndpoints()
    {
        // Abort outside the lock: Abort deletes the endpoint, and calling it
        // on an endpoint that was deleted meanwhile does nothing.
        foreach (IEndpoint ep in GetDanglingEndpoints())
        {
            ep.Abort();
        }
    }

    /// <summary>Adds a dangling endpoint (AddDanglingEndpoint).</summary>
    public static void AddDanglingEndpoint(IEndpoint e)
    {
        lock (DanglingEndpointsMu)
        {
            DanglingEndpoints.Add(e);
        }
    }

    /// <summary>Removes a dangling endpoint (DeleteDanglingEndpoint).</summary>
    public static void DeleteDanglingEndpoint(IEndpoint e)
    {
        lock (DanglingEndpointsMu)
        {
            DanglingEndpoints.Remove(e);
        }
    }
}
