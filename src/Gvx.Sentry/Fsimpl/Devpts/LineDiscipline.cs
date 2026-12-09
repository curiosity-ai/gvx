// Port of pkg/sentry/fsimpl/devpts/line_discipline.go and the readInputOnce
// half of vmin_xplat.go. It corresponds most closely to Linux's
// drivers/tty/n_tty.c.
//
// Two queues connect the master and replica: the input queue carries bytes
// from master to replica, and the output queue from replica to master. With
// ECHO, the input transformer also writes bytes to the output queue.
//
// Lock order: TermiosMu, then InQueue.Mu, then OutQueue.Mu.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel;
using Gvx.Sync;
using Gvx.Usermem;
using Gvx.Waiter;
using Marshaller = Gvx.Marshalling.Marshaller;
using SyscallArguments = Gvx.Sentry.Arch.SyscallArguments;
using WaiterQueue = Gvx.Waiter.Queue;

using Task = Gvx.Sentry.Kernel.Task;

namespace Gvx.Sentry.Fsimpl.Devpts;

/// <summary>An end of a pty (Go ptyEndpoint).</summary>
internal enum PtyEndpoint
{
    Master,
    Replica,
}

/// <summary>How input and output pass between a pty master and replica (Go lineDiscipline).</summary>
internal sealed partial class LineDiscipline
{
    /// <summary>The bytes of one line in canonical mode, N_TTY_BUF_SIZE (Go canonMaxBytes).</summary>
    public const int CanonMaxBytes = 4096;

    /// <summary>The most bytes read at once in noncanonical mode (Go nonCanonMaxBytes).</summary>
    public const int NonCanonMaxBytes = CanonMaxBytes - 1;

    private const int SpacesPerTab = 8;

    private readonly System.Threading.Lock _sizeMu = new();
    private Winsize _size;

    /// <summary>The input queue.</summary>
    public readonly Queue InQueue = new(input: true);

    /// <summary>The output queue.</summary>
    public readonly Queue OutQueue = new(input: false);

    // Protects Termios, _numReplicas, _replicaOpened, _packet, and _packetStatus.
    internal RWMutex TermiosMu;

    /// <summary>The terminal configuration. Protected by TermiosMu.</summary>
    internal KernelTermios Termios;

    // The cursor column. Protected by OutQueue.Mu.
    private int _column;

    private int _numReplicas;
    private bool _replicaOpened;

    /// <summary>Waiters on the master end.</summary>
    public readonly WaiterQueue MasterWaiter = new();

    /// <summary>Waiters on the replica end.</summary>
    public readonly WaiterQueue ReplicaWaiter = new();

    private readonly Terminal _terminal;

    private bool _packet;
    private byte _packetStatus;

    public LineDiscipline(in KernelTermios termios, Terminal terminal)
    {
        Termios = termios;
        _terminal = terminal;
    }

    /// <summary>Copies the termios, without speeds, to args[2] (Go getTermios).</summary>
    public Errno GetTermios(Task task, in SyscallArguments args)
    {
        TermiosMu.RLock();
        try
        {
            Termios t = Termios.ToTermios();
            return Marshaller.CopyOut(task, args[2].Pointer(), in t);
        }
        finally
        {
            TermiosMu.RUnlock();
        }
    }

    /// <summary>Copies the kernel termios to args[2] (Go getTermios2).</summary>
    public Errno GetTermios2(Task task, in SyscallArguments args)
    {
        TermiosMu.RLock();
        try
        {
            return Marshaller.CopyOut(task, args[2].Pointer(), in Termios);
        }
        finally
        {
            TermiosMu.RUnlock();
        }
    }

    /// <summary>Sets the kernel termios from args[2] (Go setTermios2).</summary>
    public Errno SetTermios2(Task task, in SyscallArguments args, bool flushInput)
    {
        Errno err = Marshaller.CopyIn(task, args[2].Pointer(), out KernelTermios t);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        return SetTermiosImpl(in t, null, flushInput);
    }

    /// <summary>Sets the termios, keeping speeds, from args[2] (Go setTermios).</summary>
    public Errno SetTermios(Task task, in SyscallArguments args, bool flushInput)
    {
        Errno err = Marshaller.CopyIn(task, args[2].Pointer(), out Termios t);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        return SetTermiosImpl(default, t, flushInput);
    }

    private Errno SetTermiosImpl(in KernelTermios kt, Termios? t, bool flushInput)
    {
        if (flushInput)
        {
            Errno err = TcFlush(PtyEndpoint.Replica, Linux.TCIFLUSH);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
        TermiosMu.Lock();
        bool oldCanonEnabled = Termios.LEnabled(Linux.ICANON);
        if (t is { } tt)
        {
            Termios.FromTermios(in tt);
        }
        else
        {
            Termios = kt;
        }

        // Turning canonical mode off moves the wait buffer to the read
        // buffer; anything in the read buffer becomes readable.
        if (oldCanonEnabled && !Termios.LEnabled(Linux.ICANON))
        {
            lock (InQueue.Mu)
            {
                InQueue.PushWaitBufLocked(this, out _);
                InQueue.Readable = InQueue.ReadLen > 0;
            }
            TermiosMu.Unlock();
            ReplicaWaiter.Notify(EventMask.ReadableEvents);
        }
        else
        {
            TermiosMu.Unlock();
        }
        return Errno.NOERRNO;
    }

    /// <summary>Copies the window size to args[2] (Go windowSize).</summary>
    public Errno WindowSize(Task t, in SyscallArguments args)
    {
        lock (_sizeMu)
        {
            return Marshaller.CopyOut(t, args[2].Pointer(), in _size);
        }
    }

    /// <summary>Sets the window size from args[2], sending SIGWINCH on a change (Go setWindowSize).</summary>
    public Errno SetWindowSize(Task t, in SyscallArguments args)
    {
        lock (_sizeMu)
        {
            Winsize oldSize = _size;
            Errno err = Marshaller.CopyIn(t, args[2].Pointer(), ref _size, out _);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (oldSize.Row != _size.Row || oldSize.Col != _size.Col || oldSize.Xpixel != _size.Xpixel || oldSize.Ypixel != _size.Ypixel)
            {
                _terminal.ReplicaKTTY.SignalForegroundProcessGroup(Signals.SignalInfoPriv(new Signal(Linux.SIGWINCH)));
            }
            return Errno.NOERRNO;
        }
    }

    /// <summary>The readiness of the master end (Go masterReadiness).</summary>
    public EventMask MasterReadiness()
    {
        // The master termios is immutable; TermiosMu is not needed.
        EventMask res = InQueue.WriteReadiness() | OutQueue.ReadReadiness();
        TermiosMu.RLock();
        if (_packet && _packetStatus != 0)
        {
            res |= EventMask.EventPri | EventMask.ReadableEvents;
        }
        if (ReplicaHungUp())
        {
            res |= EventMask.EventHUp;
        }
        TermiosMu.RUnlock();
        return res;
    }

    /// <summary>The readiness of the replica end (Go replicaReadiness).</summary>
    public EventMask ReplicaReadiness()
    {
        TermiosMu.RLock();
        try
        {
            return OutQueue.WriteReadiness() | InQueue.ReadReadiness();
        }
        finally
        {
            TermiosMu.RUnlock();
        }
    }

    /// <summary>Copies the readable size of the input queue (Go inputQueueReadSize).</summary>
    public Errno InputQueueReadSize(Task t, in SyscallArguments args) => InQueue.ReadableSize(t, args);

    /// <summary>Reads from the input queue (Go inputQueueRead).</summary>
    public Errno InputQueueRead(IContext ctx, IOSequence dst, out long n)
    {
        Errno err = ReadInputOnce(ctx, dst, out n, out bool isCanon, out _, out _);
        if (err == Errno.NOERRNO && n == 0 && !isCanon)
        {
            return Errno.EAGAIN;
        }
        return err;
    }

    /// <summary>
    /// Reads the input queue and snapshots ICANON, VMIN, and VTIME together
    /// (Go readInputOnce). A canonical read of nothing is EOF.
    /// </summary>
    public Errno ReadInputOnce(IContext ctx, IOSequence dst, out long n, out bool canon, out byte vmin, out byte vtime)
    {
        TermiosMu.RLock();
        Errno err = InQueue.Read(ctx, dst, this, false, out n, out bool pushed, out bool notifyEcho);
        canon = Termios.LEnabled(Linux.ICANON);
        vmin = Termios.ControlCharacters[Linux.VMIN];
        vtime = Termios.ControlCharacters[Linux.VTIME];
        TermiosMu.RUnlock();
        if (err != Errno.NOERRNO)
        {
            n = 0;
            return err;
        }
        if (n > 0)
        {
            MasterWaiter.Notify(notifyEcho ? EventMask.ReadableEvents | EventMask.WritableEvents : EventMask.WritableEvents);
            if (pushed)
            {
                ReplicaWaiter.Notify(EventMask.ReadableEvents);
            }
            return Errno.NOERRNO;
        }
        if (notifyEcho)
        {
            MasterWaiter.Notify(EventMask.ReadableEvents);
        }
        if (!pushed && canon)
        {
            return Errno.NOERRNO; // EOF
        }
        return Errno.EAGAIN;
    }

    /// <summary>Writes to the input queue from the master (Go inputQueueWrite).</summary>
    public Errno InputQueueWrite(IContext ctx, IOSequence src, out long n)
    {
        n = 0;
        // Writing nothing would look like a full queue and block forever.
        if (src.NumBytes == 0)
        {
            return Errno.NOERRNO;
        }
        TermiosMu.RLock();
        Errno err = InQueue.Write(ctx, src, this, out n, out bool notifyEcho);
        TermiosMu.RUnlock();
        if (err != Errno.NOERRNO)
        {
            n = 0;
            return err;
        }
        if (notifyEcho)
        {
            MasterWaiter.Notify(EventMask.ReadableEvents);
        }
        if (n > 0)
        {
            ReplicaWaiter.Notify(EventMask.ReadableEvents);
            return Errno.NOERRNO;
        }
        return Errno.EAGAIN;
    }

    /// <summary>Copies the readable size of the output queue (Go outputQueueReadSize).</summary>
    public Errno OutputQueueReadSize(Task t, in SyscallArguments args) => OutQueue.ReadableSize(t, args);

    /// <summary>Reads the output queue from the master (Go outputQueueRead).</summary>
    public Errno OutputQueueRead(IContext ctx, IOSequence dst, out long n)
    {
        n = 0;
        if (dst.NumBytes == 0)
        {
            return Errno.NOERRNO;
        }
        if (ConsumePacketStatus(out byte status))
        {
            ReadOnlySpan<byte> b = [status];
            Errno cerr = dst.CopyOut(ctx, b, out int cn);
            n = cn;
            return cerr;
        }
        TermiosMu.RLock();
        // Reading the output queue never produces echo.
        Errno err = OutQueue.Read(ctx, dst, this, _packet, out n, out bool pushed, out _);
        TermiosMu.RUnlock();
        if (err != Errno.NOERRNO)
        {
            n = 0;
            return err;
        }
        if (n > 0)
        {
            ReplicaWaiter.Notify(EventMask.WritableEvents);
            if (pushed)
            {
                MasterWaiter.Notify(EventMask.ReadableEvents);
            }
            return Errno.NOERRNO;
        }
        return Errno.EAGAIN;
    }

    /// <summary>Writes to the output queue from the replica (Go outputQueueWrite).</summary>
    public Errno OutputQueueWrite(IContext ctx, IOSequence src, out long n)
    {
        TermiosMu.RLock();
        // Writing the output queue never produces echo.
        Errno err = OutQueue.Write(ctx, src, this, out n, out _);
        TermiosMu.RUnlock();
        if (err != Errno.NOERRNO)
        {
            n = 0;
            return err;
        }
        MasterWaiter.Notify(EventMask.ReadableEvents);
        return Errno.NOERRNO;
    }

    /// <summary>Counts an opened replica file descriptor (Go replicaOpen).</summary>
    public void ReplicaOpen()
    {
        TermiosMu.Lock();
        _numReplicas++;
        _replicaOpened = true;
        TermiosMu.Unlock();
    }

    /// <summary>
    /// Whether a replica was opened and every replica descriptor has since
    /// closed (Go replicaHungUp). TermiosMu must be held for reading.
    /// </summary>
    public bool ReplicaHungUp() => _numReplicas == 0 && _replicaOpened;

    /// <summary>Counts a closed replica file descriptor (Go replicaClose).</summary>
    public void ReplicaClose()
    {
        TermiosMu.Lock();
        _numReplicas--;
        bool notify = _numReplicas == 0;
        TermiosMu.Unlock();
        if (notify)
        {
            MasterWaiter.Notify(EventMask.EventHUp);
        }
    }

    /// <summary>
    /// Output processing for one end of the pty (Go
    /// outputQueueTransformer.transform; Linux do_output_char). q is
    /// OutQueue, and its Mu is held.
    /// </summary>
    internal int TransformOutput(Queue q, ReadOnlySpan<byte> buf, out bool notifyEcho)
    {
        notifyEcho = false;
        // The master termios never has ICANON, so output is noncanonical.
        int sizeBudget = NonCanonMaxBytes - q.ReadLen;
        if (sizeBudget <= 0)
        {
            return 0;
        }

        if (!Termios.OEnabled(Linux.OPOST))
        {
            int copySize = Math.Min(buf.Length, sizeBudget);
            q.ReadBufAppend(buf[..copySize]);
            if (q.ReadLen > 0)
            {
                q.Readable = true;
            }
            return copySize;
        }

        int ret = 0;
        Span<byte> cBytes = stackalloc byte[4];
        for (; buf.Length > 0 && sizeBudget > 0; sizeBudget = NonCanonMaxBytes - q.ReadLen)
        {
            int size = Peek(buf);
            if (size > sizeBudget)
            {
                break;
            }
            buf[..size].CopyTo(cBytes);
            Span<byte> c = cBytes[..size];
            buf = buf[size..];
            bool append = true;
            switch (c[0])
            {
                case (byte)'\n':
                    if (Termios.OEnabled(Linux.ONLRET))
                    {
                        _column = 0;
                    }
                    if (Termios.OEnabled(Linux.ONLCR))
                    {
                        if (sizeBudget < 2)
                        {
                            goto Done;
                        }
                        ret += size;
                        q.ReadBufAppend("\r\n"u8);
                        append = false;
                    }
                    break;
                case (byte)'\r':
                    if (Termios.OEnabled(Linux.ONOCR) && _column == 0)
                    {
                        // The carriage return is a processed no-op.
                        ret += size;
                        append = false;
                        break;
                    }
                    if (Termios.OEnabled(Linux.OCRNL))
                    {
                        c[0] = (byte)'\n';
                        if (Termios.OEnabled(Linux.ONLRET))
                        {
                            _column = 0;
                        }
                        break;
                    }
                    _column = 0;
                    break;
                case (byte)'\t':
                    {
                        int spaces = SpacesPerTab - _column % SpacesPerTab;
                        if ((Termios.OutputFlags & Linux.TABDLY) == Linux.XTABS)
                        {
                            if (sizeBudget < SpacesPerTab)
                            {
                                goto Done;
                            }
                            ret += size;
                            _column += spaces;
                            q.ReadBufAppend("        "u8);
                            append = false;
                            break;
                        }
                        _column += spaces;
                        break;
                    }
                case (byte)'\b':
                    if (_column > 0)
                    {
                        _column--;
                    }
                    break;
                default:
                    _column++;
                    break;
            }
            if (append)
            {
                ret += size;
                q.ReadBufAppend(c);
            }
        }
    Done:
        if (q.ReadLen > 0)
        {
            q.Readable = true;
        }
        return ret;
    }

    /// <summary>
    /// Input processing for one end of the pty (Go
    /// inputQueueTransformer.transform; Linux n_tty_receive_char_special).
    /// q is InQueue, and its Mu is held; echo takes OutQueue.Mu.
    /// </summary>
    internal int TransformInput(Queue q, ReadOnlySpan<byte> buf, out bool notifyEcho)
    {
        notifyEcho = false;
        bool icanon = Termios.LEnabled(Linux.ICANON);
        // A complete canonical line waits to be read; add nothing more.
        if (icanon && q.Readable)
        {
            return 0;
        }
        int maxBytes = icanon ? CanonMaxBytes : NonCanonMaxBytes;

        int ret = 0;
        Span<byte> cBytes = stackalloc byte[4];
        while (buf.Length > 0 && q.ReadLen < CanonMaxBytes)
        {
            int size = Peek(buf);
            buf[..size].CopyTo(cBytes);
            Span<byte> c = cBytes[..size];
            byte c0 = c[0];
            // Go's switch compares c0 against its cases in order.
            if (c0 == '\r')
            {
                if (Termios.IEnabled(Linux.IGNCR))
                {
                    buf = buf[size..];
                    ret += size;
                    continue;
                }
                if (Termios.IEnabled(Linux.ICRNL))
                {
                    c[0] = (byte)'\n';
                }
            }
            else if (c0 == '\n')
            {
                if (Termios.IEnabled(Linux.INLCR))
                {
                    c[0] = (byte)'\r';
                }
            }
            else if (c0 == Termios.ControlCharacters[Linux.VINTR])
            {
                if (SignalChar(new Signal(Linux.SIGINT), ref buf, size, ref ret))
                {
                    continue;
                }
            }
            else if (c0 == Termios.ControlCharacters[Linux.VSUSP])
            {
                if (SignalChar(new Signal(Linux.SIGTSTP), ref buf, size, ref ret))
                {
                    continue;
                }
            }
            else if (c0 == Termios.ControlCharacters[Linux.VQUIT])
            {
                if (SignalChar(new Signal(Linux.SIGQUIT), ref buf, size, ref ret))
                {
                    continue;
                }
            }
            else if (c0 == Termios.ControlCharacters[Linux.VWERASE] || c0 == Termios.ControlCharacters[Linux.VERASE])
            {
                // VWERASE needs IEXTEN, then falls through to VERASE, which
                // needs ICANON (n_tty_receive_char_canon and eraser).
                bool isWerase = c0 == Termios.ControlCharacters[Linux.VWERASE];
                if ((!isWerase || Termios.LEnabled(Linux.IEXTEN)) && icanon)
                {
                    Erase(q, c0);
                    buf = buf[1..];
                    ret += 1;
                    notifyEcho = true;
                    continue;
                }
            }

            // In canonical mode, discard non-terminating characters after
            // the first 4095.
            if (ShouldDiscard(q, c))
            {
                buf = buf[size..];
                ret += size;
                continue;
            }

            // Stop if the buffer would overflow.
            if (q.ReadLen + size > maxBytes)
            {
                break;
            }
            buf = buf[size..];
            ret += size;

            // EOF makes the buffer readable.
            if (icanon && Termios.IsEOF(c[0]))
            {
                q.Readable = true;
                break;
            }

            q.ReadBufAppend(c);

            // Everything written to the read buffer is echoed.
            if (Termios.LEnabled(Linux.ECHO))
            {
                OutQueue.WriteBytes(c, this);
                notifyEcho = true;
            }

            // A finished line becomes readable.
            if (icanon && Termios.IsTerminating(c))
            {
                q.Readable = true;
                break;
            }
        }

        // In noncanonical mode, everything is readable.
        if (!icanon && q.ReadLen > 0)
        {
            q.Readable = true;
        }
        return ret;
    }

    // Handles a signal character. Returns true if it was consumed.
    private bool SignalChar(Signal sig, ref ReadOnlySpan<byte> buf, int size, ref int ret)
    {
        if (!Termios.LEnabled(Linux.ISIG))
        {
            return false;
        }
        _terminal.ReplicaKTTY.SignalForegroundProcessGroup(Signals.SignalInfoPriv(sig));
        // Linux consumes signal characters (n_tty_receive_signal_char).
        buf = buf[size..];
        ret += size;
        return true;
    }

    // Erases characters for VERASE or VWERASE c (Linux eraser).
    private void Erase(Queue q, byte c)
    {
        int killType = c == Termios.ControlCharacters[Linux.VWERASE] ? Linux.VWERASE : Linux.VERASE;
        bool seenAlphanumeric = false;
        while (q.ReadLen > 0)
        {
            // Erase a character; with IUTF8, a whole multibyte character.
            ReadOnlySpan<byte> rb = q.ReadBuf;
            byte toErase = 0;
            int cnt = 0;
            bool isContinuationByte = true;
            for (; cnt < rb.Length && isContinuationByte; cnt++)
            {
                toErase = rb[rb.Length - cnt - 1];
                isContinuationByte = Termios.IEnabled(Linux.IUTF8) && (toErase & 0xc0) == 0x80;
            }
            if (isContinuationByte)
            {
                // Do not partially erase a multibyte character.
                break;
            }

            // VWERASE erases until the first non-alphanumeric character
            // after an alphanumeric one; "_" counts as alphanumeric.
            if (killType == Linux.VWERASE)
            {
                if (char.IsLetter((char)toErase) || char.IsDigit((char)toErase) || toErase == '_')
                {
                    seenAlphanumeric = true;
                }
                else if (seenAlphanumeric)
                {
                    break;
                }
            }

            q.ReadBufTruncate(cnt);
            if (Termios.LEnabled(Linux.ECHO) && !Termios.LEnabled(Linux.ECHOPRT) &&
                !(killType == Linux.VERASE && !Termios.LEnabled(Linux.ECHOE)) && toErase != '\t')
            {
                const byte unicodeDelete = 0x7f;
                bool isCtrl = toErase < 0x20 || toErase == unicodeDelete;
                // ECHOCTL echoes control characters as ^X, two columns;
                // without it they are not echoed at all.
                int charsToDelete = isCtrl ? (Termios.LEnabled(Linux.ECHOCTL) ? 2 : 0) : 1;
                for (int i = 0; i < charsToDelete; i++)
                {
                    // Write a space over the old character, as Linux does.
                    OutQueue.WriteBytes("\b \b"u8, this);
                }
            }

            // VERASE erases one character.
            if (killType == Linux.VERASE)
            {
                break;
            }
        }
    }

    // Whether c is discarded because the canonical line is full (Go shouldDiscard).
    private bool ShouldDiscard(Queue q, ReadOnlySpan<byte> c) =>
        Termios.LEnabled(Linux.ICANON) && q.ReadLen + c.Length >= CanonMaxBytes && !Termios.IsTerminating(c);

    // The size of the next character; at least 1 for nonempty b (Go peek).
    private int Peek(ReadOnlySpan<byte> b)
    {
        if (Termios.IEnabled(Linux.IUTF8))
        {
            return GoText.DecodeRune(b).Size;
        }
        return 1;
    }

    /// <summary>Enables or disables packet mode (Go setPacketMode).</summary>
    public void SetPacketMode(int mode)
    {
        TermiosMu.Lock();
        if (mode == 0)
        {
            _packet = false;
        }
        else
        {
            if (!_packet)
            {
                _packetStatus = 0;
            }
            _packet = true;
        }
        TermiosMu.Unlock();
    }

    /// <summary>Returns 1 in packet mode, else 0 (Go getPacketMode).</summary>
    public int GetPacketMode()
    {
        TermiosMu.RLock();
        int m = _packet ? 1 : 0;
        TermiosMu.RUnlock();
        return m;
    }

    private bool ConsumePacketStatus(out byte status)
    {
        TermiosMu.Lock();
        try
        {
            if (!_packet || _packetStatus == 0)
            {
                status = 0;
                return false;
            }
            status = _packetStatus;
            _packetStatus = 0;
            return true;
        }
        finally
        {
            TermiosMu.Unlock();
        }
    }

    private static byte PacketStatusForFlush(PtyEndpoint endpoint, uint arg)
    {
        if (endpoint != PtyEndpoint.Replica)
        {
            return 0;
        }
        return arg switch
        {
            Linux.TCIFLUSH => Linux.TIOCPKT_FLUSHREAD,
            Linux.TCOFLUSH => Linux.TIOCPKT_FLUSHWRITE,
            Linux.TCIOFLUSH => Linux.TIOCPKT_FLUSHREAD | Linux.TIOCPKT_FLUSHWRITE,
            _ => 0,
        };
    }

    private void NotifyPacketStatus(byte status)
    {
        if (status == 0)
        {
            return;
        }
        TermiosMu.Lock();
        if (!_packet)
        {
            TermiosMu.Unlock();
            return;
        }
        _packetStatus |= status;
        TermiosMu.Unlock();
        MasterWaiter.Notify(EventMask.EventPri | EventMask.ReadableEvents);
    }

    private void FlushAndNotify(Queue q)
    {
        q.Flush();
        if (q == InQueue)
        {
            MasterWaiter.Notify(EventMask.WritableEvents);
        }
        else
        {
            ReplicaWaiter.Notify(EventMask.WritableEvents);
        }
    }

    /// <summary>
    /// Handles TCFLSH from the calling end (Go tcFlush). Linux reads
    /// TCIFLUSH and TCOFLUSH relative to the fd that issued the ioctl.
    /// </summary>
    public Errno TcFlush(PtyEndpoint endpoint, uint arg)
    {
        Queue inputQueue = endpoint == PtyEndpoint.Master ? OutQueue : InQueue;
        Queue outputQueue = endpoint == PtyEndpoint.Master ? InQueue : OutQueue;
        switch (arg)
        {
            case Linux.TCIFLUSH:
                FlushAndNotify(inputQueue);
                break;
            case Linux.TCOFLUSH:
                FlushAndNotify(outputQueue);
                break;
            case Linux.TCIOFLUSH:
                FlushAndNotify(inputQueue);
                FlushAndNotify(outputQueue);
                break;
            default:
                return Errno.EINVAL;
        }
        NotifyPacketStatus(PacketStatusForFlush(endpoint, arg));
        return Errno.NOERRNO;
    }
}
