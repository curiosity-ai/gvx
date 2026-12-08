// Marker for the fault errors of pkg/safecopy (SegvError, BusError,
// AlignmentError). pkg/syserr's FromError maps them to EFAULT; Gvx.Base
// cannot reference Gvx.Memory, so Syserr.FromFault matches this interface.

namespace Gvx.Errors;

/// <summary>A memory fault reported by safecopy.</summary>
public interface ISafecopyFault;
