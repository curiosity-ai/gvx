// Port of pkg/sentry/fsimpl/ext4lite/jbd2.go.
//
// The journal format is the JBD2 format of the Linux kernel, so the kernel
// and e2fsck can replay a log that ext4lite wrote. Journal fields are big
// endian. The journal is the file of inode 8. Its first block is the journal
// superblock, and the log follows. A transaction holds optional revoke
// blocks, then descriptor blocks that each precede the data blocks they list,
// then a commit block.

using System.Buffers.Binary;

namespace Gvx.Sentry.Fsimpl.Ext4lite;

/// <summary>The decoded journal superblock (Go: journalSuper).</summary>
internal struct JournalSuper
{
    public uint BlockType;
    public uint Maxlen;
    public uint First;
    public uint Sequence;
    public uint Start;
    public int Errno;
    public uint Compat;
    public uint Incompat;
    public uint RoCompat;
    public byte[] Uuid;

    /// <summary>The block image of the journal superblock.</summary>
    public readonly byte[] Encode()
    {
        byte[] b = new byte[Ext4lite.BlockSize];
        BinaryPrimitives.WriteUInt32BigEndian(b, Ext4lite.Jbd2Magic);
        BinaryPrimitives.WriteUInt32BigEndian(b.AsSpan(4), Ext4lite.Jbd2BlockSuperV2);
        BinaryPrimitives.WriteUInt32BigEndian(b.AsSpan(Ext4lite.JsbBlocksize), Ext4lite.BlockSize);
        BinaryPrimitives.WriteUInt32BigEndian(b.AsSpan(Ext4lite.JsbMaxlen), Maxlen);
        BinaryPrimitives.WriteUInt32BigEndian(b.AsSpan(Ext4lite.JsbFirst), First);
        BinaryPrimitives.WriteUInt32BigEndian(b.AsSpan(Ext4lite.JsbSequence), Sequence);
        BinaryPrimitives.WriteUInt32BigEndian(b.AsSpan(Ext4lite.JsbStart), Start);
        BinaryPrimitives.WriteUInt32BigEndian(b.AsSpan(Ext4lite.JsbErrno), (uint)Errno);
        BinaryPrimitives.WriteUInt32BigEndian(b.AsSpan(Ext4lite.JsbFeatureCompat), Compat);
        BinaryPrimitives.WriteUInt32BigEndian(b.AsSpan(Ext4lite.JsbFeatureIncomp), Incompat);
        BinaryPrimitives.WriteUInt32BigEndian(b.AsSpan(Ext4lite.JsbFeatureRoComp), RoCompat);
        Uuid.AsSpan(0, 16).CopyTo(b.AsSpan(Ext4lite.JsbUUID));
        BinaryPrimitives.WriteUInt32BigEndian(b.AsSpan(Ext4lite.JsbNrUsers), 1);
        return b;
    }

    /// <summary>The size of a tag in a journal with these features.</summary>
    public readonly int TagBytes() => (Incompat & Ext4lite.Jbd2Incompat64bit) != 0 ? 12 : 8;

    public readonly int RevokeRecordBytes() => (Incompat & Ext4lite.Jbd2Incompat64bit) != 0 ? 8 : 4;
}

/// <summary>The encoded form of one transaction (Go: journalTxn).</summary>
internal record struct JournalTxn(byte[] Buf, uint Blocks);

/// <summary>One data block of a transaction in the log (Go: replayTag).</summary>
internal record struct ReplayTag(ulong Blk, uint LogPos, bool Escape);

/// <summary>One committed transaction that the scan found (Go: replayedTxn).</summary>
internal sealed class ReplayedTxn
{
    public uint Tid;
    public List<ReplayTag> Tags = [];
    public List<ulong> Revokes = [];
}

/// <summary>Reads the log block at position pos.</summary>
internal delegate Ext4Error? LogReader(uint pos, out byte[]? block);

public static partial class Ext4lite
{
    internal const uint Jbd2Magic = 0xC03B3998;
    internal const uint Jbd2BlockDescriptor = 1;
    internal const uint Jbd2BlockCommit = 2;
    internal const uint Jbd2BlockSuperV1 = 3;
    internal const uint Jbd2BlockSuperV2 = 4;
    internal const uint Jbd2BlockRevoke = 5;

    internal const uint Jbd2CompatChecksum = 0x1;
    internal const uint Jbd2IncompatRevoke = 0x1;
    internal const uint Jbd2Incompat64bit = 0x2;
    internal const uint Jbd2KnownCompat = Jbd2CompatChecksum;
    internal const uint Jbd2KnownIncompat = Jbd2IncompatRevoke | Jbd2Incompat64bit;
    internal const uint Jbd2WrittenCompat = Jbd2CompatChecksum;
    internal const uint Jbd2WrittenIncompat = Jbd2IncompatRevoke | Jbd2Incompat64bit;
    internal const byte Jbd2CRC32Checksum = 1;
    internal const byte Jbd2CRC32ChecksumLen = 4;

    internal const ushort Jbd2FlagEscape = 1;
    internal const ushort Jbd2FlagSameUUID = 2;
    internal const ushort Jbd2FlagDeleted = 4;
    internal const ushort Jbd2FlagLastTag = 8;

    internal const int JsbBlocksize = 0x0C;
    internal const int JsbMaxlen = 0x10;
    internal const int JsbFirst = 0x14;
    internal const int JsbSequence = 0x18;
    internal const int JsbStart = 0x1C;
    internal const int JsbErrno = 0x20;
    internal const int JsbFeatureCompat = 0x24;
    internal const int JsbFeatureIncomp = 0x28;
    internal const int JsbFeatureRoComp = 0x2C;
    internal const int JsbUUID = 0x30;
    internal const int JsbNrUsers = 0x40;

    /// <summary>The size of the header that starts every log block.</summary>
    internal const int Jbd2HeaderSize = 12;

    /// <summary>The size of one tag of a journal with 64-bit block numbers.</summary>
    internal const int Jbd2TagSize = 12;

    internal const int Jbd2UUIDLen = 16;

    /// <summary>The number of tags in one descriptor block.</summary>
    internal const int Jbd2MaxTags = (BlockSize - Jbd2HeaderSize - Jbd2UUIDLen) / Jbd2TagSize;

    /// <summary>The number of 64-bit records in one revoke block.</summary>
    internal const int Jbd2RevokePerBlock = (BlockSize - 16) / 8;

    internal const int JcmChecksumType = 12;
    internal const int JcmChecksumSize = 13;
    internal const int JcmChecksum = 16;
    internal const int JcmCommitSec = 48;
    internal const int JcmCommitNsec = 56;

    internal const uint CompatHasJournal = 0x0004;
    internal const uint IncompatRecover = 0x0004;
    internal const int SbJournalInum = 0xE0;
    internal const int SbLastOrphan = 0xE8;
    internal const int SbJnlBackupType = 0xFD;
    internal const int SbJnlBlocks = 0x10C;

    /// <summary>The size of the journal in blocks; the smallest journal that Linux accepts.</summary>
    internal const uint JournalBlocks = 1024;

    /// <summary>The reserved inode of the journal.</summary>
    internal const uint JournalIno = 8;

    internal static readonly Ext4Error ErrJournalCorrupt = Ext4Error.New("ext4lite: the journal is damaged");
    internal static readonly Ext4Error ErrJournalTooBig = Ext4Error.New("ext4lite: the transaction does not fit into the journal");

    /// <summary>The table of the big-endian CRC-32 that JBD2 uses (no reflection, no final inversion).</summary>
    private static readonly uint[] s_crc32beTable = BuildCrc32beTable();

    private static uint[] BuildCrc32beTable()
    {
        uint[] t = new uint[256];
        for (int i = 0; i < 256; i++)
        {
            uint c = (uint)i << 24;
            for (int k = 0; k < 8; k++)
            {
                c = (c & 0x80000000) != 0 ? c << 1 ^ 0x04C11DB7 : c << 1;
            }
            t[i] = c;
        }
        return t;
    }

    /// <summary>Extends crc with p.</summary>
    internal static uint Crc32be(uint crc, ReadOnlySpan<byte> p)
    {
        uint[] t = s_crc32beTable;
        foreach (byte b in p)
        {
            crc = crc << 8 ^ t[(byte)(crc >> 24) ^ b];
        }
        return crc;
    }

    private static uint Be32(ReadOnlySpan<byte> b, int off) => BinaryPrimitives.ReadUInt32BigEndian(b[off..]);

    /// <summary>Parses and checks a journal superblock. blocks is the size of the journal file.</summary>
    internal static Ext4Error? DecodeJournalSuper(ReadOnlySpan<byte> b, uint blocks, out JournalSuper s)
    {
        s = new JournalSuper { Uuid = new byte[16] };
        if (Be32(b, 0) != Jbd2Magic)
        {
            return ErrJournalCorrupt;
        }
        s.BlockType = Be32(b, 4);
        if (s.BlockType != Jbd2BlockSuperV2)
        {
            return Corrupt($"journal superblock has the type {s.BlockType}, want {Jbd2BlockSuperV2}");
        }
        uint got = Be32(b, JsbBlocksize);
        if (got != BlockSize)
        {
            return Corrupt($"journal block size is {got}");
        }
        s.Maxlen = Be32(b, JsbMaxlen);
        s.First = Be32(b, JsbFirst);
        s.Sequence = Be32(b, JsbSequence);
        s.Start = Be32(b, JsbStart);
        s.Errno = (int)Be32(b, JsbErrno);
        s.Compat = Be32(b, JsbFeatureCompat);
        s.Incompat = Be32(b, JsbFeatureIncomp);
        s.RoCompat = Be32(b, JsbFeatureRoComp);
        b.Slice(JsbUUID, 16).CopyTo(s.Uuid);
        if (s.Maxlen < JournalBlocks || s.Maxlen > blocks)
        {
            return Corrupt($"journal length {s.Maxlen} blocks, the journal file has {blocks}");
        }
        if (s.First < 1 || s.First >= s.Maxlen || (s.Start != 0 && (s.Start < s.First || s.Start >= s.Maxlen)))
        {
            return Corrupt($"journal log starts at {s.Start}, first block is {s.First} of {s.Maxlen}");
        }
        if ((s.Compat & ~Jbd2KnownCompat) != 0 || (s.Incompat & ~Jbd2KnownIncompat) != 0 || s.RoCompat != 0)
        {
            return Corrupt($"journal uses unsupported features {GoText.Hx(s.Compat)}/{GoText.Hx(s.Incompat)}/{GoText.Hx(s.RoCompat)}");
        }
        return null;
    }

    internal static void LogHeader(Span<byte> b, uint blockType, uint tid)
    {
        BinaryPrimitives.WriteUInt32BigEndian(b, Jbd2Magic);
        BinaryPrimitives.WriteUInt32BigEndian(b[4..], blockType);
        BinaryPrimitives.WriteUInt32BigEndian(b[8..], tid);
    }

    /// <summary>
    /// Builds the log blocks of a transaction. images are the metadata blocks
    /// to journal; revokes are the blocks that the transaction frees.
    /// </summary>
    internal static JournalTxn EncodeTxn(uint tid, ReadOnlySpan<byte> fsUUID, List<BlockWrite> images, List<ulong> revokes, long commitTime)
    {
        int nRevoke = (revokes.Count + Jbd2RevokePerBlock - 1) / Jbd2RevokePerBlock;
        int nDesc = (images.Count + Jbd2MaxTags - 1) / Jbd2MaxTags;
        int total = nRevoke + nDesc + images.Count + 1;
        byte[] buf = new byte[total * BlockSize];
        int pos = 0;
        Span<byte> Next()
        {
            Span<byte> b = buf.AsSpan(pos * BlockSize, BlockSize);
            pos++;
            return b;
        }
        for (int i = 0; i < nRevoke; i++)
        {
            Span<byte> b = Next();
            LogHeader(b, Jbd2BlockRevoke, tid);
            int lo = i * Jbd2RevokePerBlock;
            int hi = Math.Min(revokes.Count, (i + 1) * Jbd2RevokePerBlock);
            for (int k = lo; k < hi; k++)
            {
                BinaryPrimitives.WriteUInt64BigEndian(b[(16 + 8 * (k - lo))..], revokes[k]);
            }
            BinaryPrimitives.WriteUInt32BigEndian(b[12..], (uint)(16 + 8 * (hi - lo)));
        }
        uint crc = uint.MaxValue;
        for (int i = 0; i < nDesc; i++)
        {
            int descPos = pos;
            Span<byte> desc = Next();
            LogHeader(desc, Jbd2BlockDescriptor, tid);
            int lo = i * Jbd2MaxTags;
            int hi = Math.Min(images.Count, (i + 1) * Jbd2MaxTags);
            int off = Jbd2HeaderSize;
            int dataStart = pos;
            for (int k = lo; k < hi; k++)
            {
                BlockWrite w = images[k];
                ushort flags = 0;
                if (k > lo)
                {
                    flags |= Jbd2FlagSameUUID;
                }
                if (k == hi - 1)
                {
                    flags |= Jbd2FlagLastTag;
                }
                Span<byte> data = Next();
                w.Data.AsSpan(0, Math.Min(w.Data.Length, BlockSize)).CopyTo(data);
                if (Be32(data, 0) == Jbd2Magic)
                {
                    BinaryPrimitives.WriteUInt32BigEndian(data, 0);
                    flags |= Jbd2FlagEscape;
                }
                desc = buf.AsSpan(descPos * BlockSize, BlockSize);
                BinaryPrimitives.WriteUInt32BigEndian(desc[off..], (uint)w.Blk);
                BinaryPrimitives.WriteUInt16BigEndian(desc[(off + 6)..], flags);
                BinaryPrimitives.WriteUInt32BigEndian(desc[(off + 8)..], (uint)(w.Blk >> 32));
                off += Jbd2TagSize;
                if (k == lo)
                {
                    fsUUID[..16].CopyTo(desc[off..]);
                    off += Jbd2UUIDLen;
                }
            }
            crc = Crc32be(crc, buf.AsSpan(descPos * BlockSize, BlockSize));
            for (int k = 0; k < hi - lo; k++)
            {
                crc = Crc32be(crc, buf.AsSpan((dataStart + k) * BlockSize, BlockSize));
            }
        }
        Span<byte> cm = Next();
        LogHeader(cm, Jbd2BlockCommit, tid);
        cm[JcmChecksumType] = Jbd2CRC32Checksum;
        cm[JcmChecksumSize] = Jbd2CRC32ChecksumLen;
        BinaryPrimitives.WriteUInt32BigEndian(cm[JcmChecksum..], crc);
        BinaryPrimitives.WriteUInt64BigEndian(cm[JcmCommitSec..], (ulong)commitTime);
        return new JournalTxn(buf, (uint)total);
    }

    /// <summary>
    /// Reads the committed transactions of the log. The scan stops at the
    /// first block that is not part of a complete, valid transaction.
    /// </summary>
    internal static Ext4Error? ScanLog(in JournalSuper s, LogReader read, out List<ReplayedTxn> output)
    {
        output = [];
        uint pos = s.Start;
        uint tid = s.Sequence;
        int tagSize = s.TagBytes();
        int recSize = s.RevokeRecordBytes();
        uint crc = uint.MaxValue;
        var cur = new ReplayedTxn { Tid = tid };
        uint steps = 0;
        while (true)
        {
            if (++steps > s.Maxlen)
            {
                return null;
            }
            if (pos < s.First || pos >= s.Maxlen)
            {
                return null;
            }
            Ext4Error? err = read(pos, out byte[]? b);
            if (err is not null)
            {
                return err;
            }
            if (Be32(b, 0) != Jbd2Magic || Be32(b, 8) != tid)
            {
                return null;
            }
            switch (Be32(b, 4))
            {
                case Jbd2BlockDescriptor:
                {
                    crc = Crc32be(crc, b);
                    int off = Jbd2HeaderSize;
                    bool first = true;
                    int count = 0;
                    while (off + tagSize <= BlockSize)
                    {
                        ulong blk = Be32(b, off);
                        ushort flags = BinaryPrimitives.ReadUInt16BigEndian(b.AsSpan(off + 6));
                        if (tagSize == 12)
                        {
                            blk |= (ulong)Be32(b, off + 8) << 32;
                        }
                        count++;
                        if (pos + (uint)count >= s.Maxlen)
                        {
                            return null;
                        }
                        cur.Tags.Add(new ReplayTag(blk, pos + (uint)count, (flags & Jbd2FlagEscape) != 0));
                        off += tagSize;
                        if ((flags & Jbd2FlagSameUUID) == 0)
                        {
                            off += Jbd2UUIDLen;
                        }
                        first = false;
                        if ((flags & Jbd2FlagLastTag) != 0)
                        {
                            break;
                        }
                    }
                    if (first)
                    {
                        return null;
                    }
                    for (int k = 0; k < count; k++)
                    {
                        err = read(pos + 1 + (uint)k, out byte[]? d);
                        if (err is not null)
                        {
                            return err;
                        }
                        crc = Crc32be(crc, d);
                    }
                    pos += 1 + (uint)count;
                    break;
                }
                case Jbd2BlockRevoke:
                {
                    uint n = Be32(b, 12);
                    if (n < 16 || n > BlockSize)
                    {
                        return null;
                    }
                    for (int off = 16; off + recSize <= (int)n; off += recSize)
                    {
                        cur.Revokes.Add(recSize == 8 ? BinaryPrimitives.ReadUInt64BigEndian(b.AsSpan(off)) : Be32(b, off));
                    }
                    pos++;
                    break;
                }
                case Jbd2BlockCommit:
                {
                    if ((s.Compat & Jbd2CompatChecksum) != 0 && b![JcmChecksumType] != 0)
                    {
                        if (b[JcmChecksumType] != Jbd2CRC32Checksum || b[JcmChecksumSize] != Jbd2CRC32ChecksumLen || Be32(b, JcmChecksum) != crc)
                        {
                            return null;
                        }
                    }
                    output.Add(cur);
                    tid++;
                    cur = new ReplayedTxn { Tid = tid };
                    crc = uint.MaxValue;
                    pos++;
                    break;
                }
                default:
                    return null;
            }
        }
    }
}
