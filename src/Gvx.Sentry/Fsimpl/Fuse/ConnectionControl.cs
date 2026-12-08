// Port of pkg/sentry/fsimpl/fuse/connection_control.go: FUSE_INIT
// negotiation and connection abort.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel.Auth;

namespace Gvx.Sentry.Fsimpl.Fuse;

internal sealed partial class Connection
{
    // fuseMaxMaxPages is the maximum MaxPages accepted from InitOut, as in Linux.
    internal const ushort FuseMaxMaxPages = 256;

    // fuseMaxTimeGranNs is the maximum time granularity for file times, 1s.
    internal const uint FuseMaxTimeGranNs = 1000000000;

    // fuseMinMaxWrite and fuseMinMaxRead are the minimums of MaxWrite and MaxRead.
    internal const uint FuseMinMaxWrite = 4096;
    internal const uint FuseMinMaxRead = 4096;

    // fuseDefaultMaxReadahead is the temporary default max readahead, 128 KiB.
    internal const uint FuseDefaultMaxReadahead = 131072;

    // fuseDefaultInitFlags are the FUSE_INIT_IN flags sent to the daemon.
    internal const uint FuseDefaultInitFlags = Linux.FUSE_MAX_PAGES | Linux.FUSE_ATOMIC_O_TRUNC | Linux.FUSE_BIG_WRITES;

    // fuseDatagramUnsafeInitFlags cannot be offered over a transport that
    // carries each request in one datagram: a max_write-sized FUSE_WRITE
    // exceeds the default datagram size limit and cannot be fragmented.
    internal const uint FuseDatagramUnsafeInitFlags = Linux.FUSE_BIG_WRITES;

    // minInitSize is the minimum length of an INIT response.
    internal const uint MinInitSize = 24;

    /// <summary>Sends a FUSE_INIT request (Go InitSend).</summary>
    internal Errno InitSend(Credentials creds, uint pid)
    {
        var @in = new FUSEInitIn
        {
            Major = Linux.FUSE_KERNEL_VERSION,
            Minor = Linux.FUSE_KERNEL_MINOR_VERSION,
            MaxReadahead = FuseDefaultMaxReadahead,
            Flags = FuseDefaultInitFlags,
        };
        Request req = NewRequest(creds, pid, 0, Linux.FUSE_INIT, in @in);
        // No task blocks on FUSE_INIT, which unblocks the other requests, so
        // Go uses context.Background().
        return CallAsync(Gvx.Context.Background(), req);
    }

    /// <summary>Processes a FUSE_INIT reply (Go InitRecv). Mu must be held.</summary>
    internal Errno InitRecv(Response res, bool hasSysAdminCap)
    {
        Errno err = res.Error();
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (res.DataLen() < MinInitSize)
        {
            return Errno.EINVAL;
        }
        var initRes = new FuseInitRes { InitLen = res.DataLen() };
        err = res.UnmarshalPayloadM(ref initRes);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        return InitProcessReply(initRes.InitOut, hasSysAdminCap);
    }

    // initProcessReply processes the FUSE_INIT reply. It takes AsyncMu if
    // the minor version is at least 13. Mu must be held.
    private Errno InitProcessReply(in FUSEInitOut @out, bool hasSysAdminCap)
    {
        // Always set initialized, error or not, to unblock waiting requests.
        try
        {
            // Old major versions are not supported.
            if (@out.Major != Linux.FUSE_KERNEL_VERSION)
            {
                ConnInitError = true;
                return Errno.NOERRNO;
            }

            ConnInitSuccess = true;
            Minor = @out.Minor;

            // MaxWrite is negotiated from minor version 5.
            MaxWrite = @out.Minor >= 5 ? @out.MaxWrite : FuseMinMaxWrite;
            if (MaxWrite < FuseMinMaxWrite)
            {
                MaxWrite = FuseMinMaxWrite;
            }

            // These flags exist from minor version 6.
            if (@out.Minor >= 6)
            {
                AsyncRead = (@out.Flags & Linux.FUSE_ASYNC_READ) != 0;
                BigWrites = (@out.Flags & Linux.FUSE_BIG_WRITES) != 0;
                DontMask = (@out.Flags & Linux.FUSE_DONT_MASK) != 0;
                WritebackCache = (@out.Flags & Linux.FUSE_WRITEBACK_CACHE) != 0;
                AtomicOTrunc = (@out.Flags & Linux.FUSE_ATOMIC_O_TRUNC) != 0;

                if ((@out.Flags & Linux.FUSE_MAX_PAGES) != 0)
                {
                    ushort maxPages = @out.MaxPages;
                    if (maxPages < 1)
                    {
                        maxPages = 1;
                    }
                    if (maxPages > FuseMaxMaxPages)
                    {
                        maxPages = FuseMaxMaxPages;
                    }
                    MaxPages = maxPages;
                }
            }

            // Limits exist from minor version 13.
            if (@out.Minor >= 13)
            {
                lock (AsyncMu)
                {
                    if (@out.MaxBackground > 0)
                    {
                        AsyncNumMax = @out.MaxBackground;
                        if (!hasSysAdminCap && AsyncNumMax > Fuse.MaxUserBackgroundRequest)
                        {
                            AsyncNumMax = Fuse.MaxUserBackgroundRequest;
                        }
                    }
                    if (@out.CongestionThreshold > 0)
                    {
                        AsyncCongestionThreshold = @out.CongestionThreshold;
                        if (!hasSysAdminCap && AsyncCongestionThreshold > Fuse.MaxUserCongestionThreshold)
                        {
                            AsyncCongestionThreshold = Fuse.MaxUserCongestionThreshold;
                        }
                    }
                }
            }
            return Errno.NOERRNO;
        }
        finally
        {
            SetInitializedLocked();
        }
    }

    /// <summary>
    /// Aborts the connection (Go Abort). Takes Mu and AsyncMu. Every request
    /// waiting or blocked fails with ECONNABORTED.
    /// </summary>
    internal void Abort(IContext ctx)
    {
        List<ulong> terminate = [];
        lock (Mu)
        {
            lock (AsyncMu)
            {
                if (!Connected)
                {
                    return;
                }
                Connected = false;

                // Drop the requests the daemon has not read, and the pending
                // FUSE_INTERRUPT requests, including those of abandoned ones.
                while (!RequestQueue.Empty())
                {
                    RequestQueue.Remove(RequestQueue.Front()!);
                }
                while (!Interrupts.Empty())
                {
                    Interrupts.Remove(Interrupts.Front()!);
                }

                // Collect the requests not sent or not answered.
                foreach ((ulong unique, FutureResponse fut) in Completions)
                {
                    fut.IntrReq = null;
                    terminate.Add(unique);
                }
            }
        }

        // Requests blocked before initialization reach Call's connected
        // check and return.
        if (!IsInitialized())
        {
            SetInitialized();
        }

        // Fail the collected requests with ECONNABORTED, as a received error.
        lock (Mu)
        {
            foreach (ulong toTerminate in terminate)
            {
                SendError(ctx, -(int)Errno.ECONNABORTED, toTerminate);
            }

            // Requests not yet queued reach CallFutureLocked's connected check.
            FullQueueCh.Close();
        }
    }

    /// <summary>Sends an error response to the waiting task, if any (Go sendError). Mu must be held.</summary>
    internal Errno SendError(IContext ctx, int errno, ulong unique)
    {
        var respHdr = new FUSEHeaderOut
        {
            Len = Linux.SizeOfFUSEHeaderOut,
            Error = errno,
            Unique = unique,
        };
        if (!Completions.Remove(respHdr.Unique, out FutureResponse? fut))
        {
            // A response for a request never sent, or already answered.
            return Errno.EINVAL;
        }
        fut.Hdr = respHdr;
        fut.HasHdr = true;
        return SendResponse(ctx, fut);
    }
}
