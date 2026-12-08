// Port of pkg/tcpip/transport/tcp/sack.go and the SACKInfo type of
// endpoint.go: the receiver's list of SACK blocks (RFC 2018).

using System.Runtime.CompilerServices;
using Gvx.Tcpip.Header;
using Gvx.Tcpip.Seqnum;

namespace Gvx.Tcpip.Transport.Tcp;

/// <summary>The inline block storage of <see cref="SACKInfo"/>.</summary>
[InlineArray(Tcp.MaxSACKBlocks)]
public struct SACKBlockArray6
{
    private SACKBlock _e0;
}

/// <summary>The SACK blocks an endpoint tracks (tcp.SACKInfo).</summary>
public struct SACKInfo
{
    /// <summary>The tracked blocks; only the first NumBlocks are valid.</summary>
    public SACKBlockArray6 Blocks;

    /// <summary>The number of valid blocks.</summary>
    public long NumBlocks;
}

/// <summary>The package-level constants and functions of pkg/tcpip/transport/tcp.</summary>
public static partial class Tcp
{
    /// <summary>The maximum number of SACK blocks tracked per endpoint.</summary>
    public const int MaxSACKBlocks = 6;

    /// <summary>
    /// Adds [segStart, segEnd) to the SACK list, merging overlapping blocks
    /// and dropping blocks below rcvNxt. The newest block goes first, as RFC
    /// 2018 section 4 requires (UpdateSACKBlocks).
    /// </summary>
    public static void UpdateSACKBlocks(ref SACKInfo sack, Value segStart, Value segEnd, Value rcvNxt)
    {
        var newSB = new SACKBlock(segStart, segEnd);

        // Ignore any invalid SACK blocks or blocks that are before rcvNxt as
        // those bytes have already been acked.
        if (newSB.End.LessThanEq(newSB.Start) || newSB.End.LessThan(rcvNxt))
        {
            return;
        }

        // Cases to consider:
        // 1. The new SACK block can be merged with an existing block.
        // 2. The new SACK block is disjoint from the existing blocks.
        if (sack.NumBlocks == 0)
        {
            sack.Blocks[0] = newSB;
            sack.NumBlocks = 1;
            return;
        }
        int n = 0;
        for (int i = 0; i < sack.NumBlocks; i++)
        {
            Value start = sack.Blocks[i].Start;
            Value end = sack.Blocks[i].End;
            if (end.LessThanEq(rcvNxt))
            {
                // Discard any sack blocks that are before rcvNxt as those
                // have already been acked.
                continue;
            }
            if (newSB.Start.LessThanEq(end) && start.LessThanEq(newSB.End))
            {
                // Merge this SACK block into newSB and discard this SACK block.
                if (start.LessThan(newSB.Start))
                {
                    newSB.Start = start;
                }
                if (newSB.End.LessThan(end))
                {
                    newSB.End = end;
                }
            }
            else
            {
                // Save this block.
                sack.Blocks[n] = sack.Blocks[i];
                n++;
            }
        }
        if (rcvNxt.LessThan(newSB.Start))
        {
            // If this was an out of order segment then make sure that the
            // first SACK block is the one that includes the segment.
            if (n == MaxSACKBlocks)
            {
                // If the number of SACK blocks is equal to MaxSACKBlocks
                // then discard the last SACK block.
                n--;
            }
            for (int i = n - 1; i >= 0; i--)
            {
                sack.Blocks[i + 1] = sack.Blocks[i];
            }
            sack.Blocks[0] = newSB;
            n++;
        }
        sack.NumBlocks = n;
    }

    /// <summary>Drops blocks below rcvNxt and trims a block that straddles it (TrimSACKBlockList).</summary>
    public static void TrimSACKBlockList(ref SACKInfo sack, Value rcvNxt)
    {
        int n = 0;
        for (int i = 0; i < sack.NumBlocks; i++)
        {
            if (sack.Blocks[i].End.LessThanEq(rcvNxt))
            {
                continue;
            }
            if (sack.Blocks[i].Start.LessThan(rcvNxt))
            {
                // Shrink this SACK block.
                sack.Blocks[i].Start = rcvNxt;
            }
            sack.Blocks[n] = sack.Blocks[i];
            n++;
        }
        sack.NumBlocks = n;
    }
}
