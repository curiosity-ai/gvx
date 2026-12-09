// Port of pkg/gvx/boot_stdio.go (the guest terminal, the stdio file
// descriptions, and setupKernelStdio), stdio_device.go, stdin_pump.go, the
// stdio types of state_bridge.go, and tty_linux.go with tty_export.go.
//
// Checkpoint save and restore of these types is not ported.

using System.Buffers.Binary;
using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using Gvx.Waiter;
using AuthPkg = Gvx.Sentry.Kernel.Auth.Auth;
using FileMode = Gvx.Abi.FileMode;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using KTask = Gvx.Sentry.Kernel.Task;
using Linux = Gvx.Abi.Linux;
using Marshaller = Gvx.Marshalling.Marshaller;
using SyscallArguments = Gvx.Sentry.Arch.SyscallArguments;
using WaiterQueue = Gvx.Waiter.Queue;

namespace Gvx.Sdk;

/// <summary>Which host stream backs a stdio device or file (Go: stdioStreamKind).</summary>
internal enum StdioStreamKind : byte
{
    Stdin,
    Stdout,
    Stderr,
    CTTY,
}

/// <summary>A guest console or host terminal (Go: ttyState). It implements kernel.TTYOperations.</summary>
internal sealed class TtyState : ITTYOperations, ISaveQuiescer
{
    // Lock order: _deliveryMu before Mu, then Wq.
    private readonly Lock _deliveryMu = new();
    internal readonly Lock Mu = new();
    private TaskCompletionSource? _saveResumed;
    internal KernelTermios Termios;
    internal Winsize Winsize;
    private int _fgPgrp;
    private int _session;
    private readonly bool _rawHost;
    private readonly List<byte> _lineBuf = [];
    private readonly List<byte> _readBuf = [];
    private bool _pendingEOF;
    private bool _hostEOF;
    private Exception? _hostErr;
    private bool _stopped;
    private bool _pumpStarted;
    private readonly Stream? _in;
    private readonly Stream? _out;
    internal readonly Lock OutMu = new();
    internal readonly TTY KTTY;
    internal readonly WaiterQueue Wq = new();

    // Go: newTTYState.
    public TtyState(Stream? input, Stream? output, bool rawHost, ushort rows, ushort cols)
    {
        Termios = Linux.DefaultReplicaTermios;
        Winsize = new Winsize { Row = rows == 0 ? (ushort)24 : rows, Col = cols == 0 ? (ushort)80 : cols };
        _fgPgrp = 1;
        _session = 1;
        _rawHost = rawHost;
        _in = input;
        _out = output;
        KTTY = TTY.NewTTY(0, this);
    }

    internal Stream? In => _in;

    internal Stream? Out => _out;

    public void IncRef()
    {
    }

    public void DecRef(IContext ctx)
    {
    }

    public Errno OpenTTY(IContext ctx, Gvx.Sentry.Vfs.Mount mnt, Dentry vfsd, OpenOptions opts, out FileDescription? fd)
    {
        fd = null;
        var sfd = new StdioFD(StdioStreamKind.CTTY, false, null, _in, _out, this, null, OutMu);
        Errno err = sfd.Vfsfd.Init(sfd, opts.Flags, AuthPkg.CredentialsFromContext(ctx), mnt, vfsd, new FileDescriptionOptions { SpecialFile = true });
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if ((opts.Flags & Linux.O_NOCTTY) == 0 && KernelT.TaskFromContext(ctx) is { } tsk)
        {
            _ = tsk.ThreadGroup().SetControllingTTY(ctx, KTTY, false, sfd.Vfsfd.IsReadable());
        }
        fd = sfd.Vfsfd;
        return Errno.NOERRNO;
    }

    // Go: ensurePumpStarted.
    internal void EnsurePumpStarted()
    {
        bool canStart;
        lock (Mu)
        {
            canStart = !_pumpStarted && !_stopped && !_hostEOF && _in is not null;
        }
        if (canStart)
        {
            StartPump();
        }
    }

    // Go: startPump.
    internal void StartPump()
    {
        Stream? input;
        lock (Mu)
        {
            if (_pumpStarted || _stopped)
            {
                return;
            }
            _pumpStarted = true;
            input = _in;
        }
        if (input is null)
        {
            FinishInput(null);
            return;
        }
        var t = new Thread(() =>
        {
            byte[] buf = new byte[4096];
            while (true)
            {
                int n;
                Exception? err = null;
                try
                {
                    n = input.Read(buf, 0, buf.Length);
                    if (n == 0)
                    {
                        err = new EndOfStreamException();
                    }
                }
                catch (Exception e) when (e is IOException or ObjectDisposedException or NotSupportedException)
                {
                    n = 0;
                    err = e;
                }
                if (!DeliverInput(buf.AsSpan(0, n), err))
                {
                    return;
                }
            }
        })
        {
            IsBackground = true,
            Name = "gvx-tty-pump",
        };
        t.Start();
    }

    // Go: deliverInput.
    private bool DeliverInput(ReadOnlySpan<byte> chunk, Exception? readErr)
    {
        while (true)
        {
            System.Threading.Tasks.Task? resumed = null;
            bool keepGoing = true;
            Stream? output = null;
            List<byte>? echo = null;
            lock (_deliveryMu)
            {
                lock (Mu)
                {
                    resumed = _saveResumed?.Task;
                    if (resumed is null && _stopped)
                    {
                        return false;
                    }
                }
                if (resumed is null)
                {
                    if (chunk.Length > 0)
                    {
                        (keepGoing, output, echo) = ConsumeInputState(chunk);
                    }
                    if (keepGoing && readErr is not null)
                    {
                        FinishInput(readErr);
                        keepGoing = false;
                    }
                }
            }
            if (resumed is not null)
            {
                resumed.Wait();
                continue;
            }
            // Write echoed bytes after releasing the delivery lock so a blocked
            // host stdout cannot deadlock QuiesceForSave or Stop.
            if (echo is { Count: > 0 } && output is not null)
            {
                lock (OutMu)
                {
                    WriteHost(output, [.. echo]);
                }
            }
            return keepGoing;
        }
    }

    // Go: deliverWinsize.
    internal void DeliverWinsize(Winsize ws)
    {
        while (true)
        {
            System.Threading.Tasks.Task? resumed;
            bool changed = false;
            lock (_deliveryMu)
            {
                lock (Mu)
                {
                    resumed = _saveResumed?.Task;
                    if (resumed is null)
                    {
                        if (_stopped)
                        {
                            return;
                        }
                        changed = Winsize.Row != ws.Row || Winsize.Col != ws.Col;
                        Winsize = ws;
                    }
                }
                if (resumed is null)
                {
                    if (changed)
                    {
                        SignalForeground(Linux.SIGWINCH);
                    }
                    return;
                }
            }
            resumed.Wait();
        }
    }

    /// <summary>Blocks deliveries of host input and resizes until ResumeAfterSave (Go: QuiesceForSave).</summary>
    public void QuiesceForSave()
    {
        lock (Mu)
        {
            _saveResumed ??= new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        }
        lock (_deliveryMu)
        {
        }
    }

    /// <summary>Lifts the save barrier (Go: ResumeAfterSave).</summary>
    public void ResumeAfterSave()
    {
        lock (Mu)
        {
            _saveResumed?.TrySetResult();
            _saveResumed = null;
        }
    }

    // Go: stop.
    internal void Stop()
    {
        bool alreadyStopped;
        lock (Mu)
        {
            alreadyStopped = _stopped;
            _stopped = true;
            _hostEOF = true;
        }
        if (!alreadyStopped)
        {
            Wq.Notify(EventMask.ReadableEvents | EventMask.EventHUp);
        }
        lock (_deliveryMu)
        {
        }
    }

    // Go: finishInput.
    private void FinishInput(Exception? err)
    {
        lock (Mu)
        {
            if (_stopped)
            {
                return;
            }
            if (_lineBuf.Count > 0)
            {
                _readBuf.AddRange(_lineBuf);
                _lineBuf.Clear();
            }
            _hostEOF = true;
            if (err is not null && err is not EndOfStreamException)
            {
                _hostErr = err;
            }
        }
        Wq.Notify(EventMask.ReadableEvents | EventMask.EventHUp);
    }

    // Go: cc. The kernel termios has NCCS (19) control characters.
    private byte Cc(long idx) => idx < 0 || idx >= 19 ? (byte)0 : Termios.ControlCharacters[(int)idx];

    private void AppendOutputNewlineLocked(List<byte> dst)
    {
        if (Termios.OEnabled(Linux.OPOST) && Termios.OEnabled(Linux.ONLCR))
        {
            dst.Add((byte)'\r');
            dst.Add((byte)'\n');
            return;
        }
        dst.Add((byte)'\n');
    }

    private void AppendEchoByteLocked(List<byte> dst, byte b)
    {
        if (b == '\n')
        {
            AppendOutputNewlineLocked(dst);
            return;
        }
        if ((b < 0x20 || b == 0x7f) && b != '\t' && Termios.LEnabled(Linux.ECHOCTL))
        {
            dst.Add((byte)'^');
            dst.Add(b == 0x7f ? (byte)'?' : (byte)(b + 0x40));
            return;
        }
        dst.Add(b);
    }

    private bool PopLastCharLocked(out byte erased)
    {
        erased = 0;
        if (_lineBuf.Count == 0)
        {
            return false;
        }
        if (Termios.IEnabled(Linux.IUTF8))
        {
            int size = LastRuneSize(_lineBuf);
            if (size > 0)
            {
                erased = _lineBuf[^size];
                _lineBuf.RemoveRange(_lineBuf.Count - size, size);
                return true;
            }
        }
        erased = _lineBuf[^1];
        _lineBuf.RemoveAt(_lineBuf.Count - 1);
        return true;
    }

    // utf8.DecodeLastRune's size: an invalid tail is one byte.
    private static int LastRuneSize(List<byte> b)
    {
        int end = b.Count;
        int start = Math.Max(0, end - 4);
        for (int i = end - 1; i >= start; i--)
        {
            if ((b[i] & 0xC0) != 0x80)
            {
                byte[] tail = [.. b.GetRange(i, end - i)];
                return System.Text.Rune.DecodeFromUtf8(tail, out _, out int consumed) == System.Buffers.OperationStatus.Done && consumed == tail.Length ? consumed : 1;
            }
        }
        return 1;
    }

    private void EchoEraseCharLocked(List<byte> dst, byte erased)
    {
        if (!Termios.LEnabled(Linux.ECHO) || !Termios.LEnabled(Linux.ECHOE))
        {
            return;
        }
        int cols = 1;
        if ((erased < 0x20 || erased == 0x7f) && erased != '\t')
        {
            cols = Termios.LEnabled(Linux.ECHOCTL) ? 2 : 0;
        }
        for (int i = 0; i < cols; i++)
        {
            dst.Add((byte)'\b');
            dst.Add((byte)' ');
            dst.Add((byte)'\b');
        }
    }

    private void EraseOneCharLocked(List<byte> echo)
    {
        if (PopLastCharLocked(out byte erased))
        {
            EchoEraseCharLocked(echo, erased);
        }
    }

    private void EraseOneWordLocked(List<byte> echo)
    {
        bool seenWord = false;
        while (_lineBuf.Count > 0)
        {
            byte last = _lineBuf[^1];
            bool isWord = char.IsLetter((char)last) || char.IsDigit((char)last) || last == '_';
            if (isWord)
            {
                seenWord = true;
            }
            else if (seenWord)
            {
                break;
            }
            if (!PopLastCharLocked(out byte erased))
            {
                break;
            }
            EchoEraseCharLocked(echo, erased);
        }
    }

    private void EraseLineLocked(List<byte> echo)
    {
        while (_lineBuf.Count > 0)
        {
            if (!PopLastCharLocked(out byte erased))
            {
                break;
            }
            if (Termios.LEnabled(Linux.ECHOK))
            {
                EchoEraseCharLocked(echo, erased);
            }
        }
    }

    /// <summary>
    /// Updates the buffers, delivers foreground signals, and notifies waiters;
    /// returns the echo to write after the locks drop (Go: consumeInputState).
    /// </summary>
    internal (bool KeepGoing, Stream? Out, List<byte>? Echo) ConsumeInputState(ReadOnlySpan<byte> chunk)
    {
        var echo = new List<byte>();
        var sigs = new List<long>();
        bool notifyRead = false;
        Stream? output;
        lock (Mu)
        {
            if (_stopped)
            {
                return (false, null, null);
            }
            if (!_rawHost)
            {
                _readBuf.AddRange(chunk.ToArray());
                output = null;
                notifyRead = true;
                goto Notify;
            }
            foreach (byte rawByte in chunk)
            {
                if (TranslateInputByteLocked(rawByte, out byte b))
                {
                    continue;
                }
                if (TrySignalCharLocked(b, echo, out long sig))
                {
                    sigs.Add(sig);
                    continue;
                }
                if (!Termios.LEnabled(Linux.ICANON))
                {
                    _readBuf.Add(b);
                    notifyRead = true;
                    if (Termios.LEnabled(Linux.ECHO))
                    {
                        AppendEchoByteLocked(echo, b);
                    }
                    continue;
                }
                if (ConsumeCanonicalByteLocked(b, echo))
                {
                    notifyRead = true;
                }
            }
            output = _out;
        }
        foreach (long sig in sigs)
        {
            SignalForeground(sig);
        }
    Notify:
        if (notifyRead)
        {
            Wq.Notify(EventMask.ReadableEvents);
        }
        return (true, output, echo);
    }

    // Go: translateInputByteLocked. Returns true to skip the byte.
    private bool TranslateInputByteLocked(byte inB, out byte b)
    {
        b = inB;
        if (Termios.IEnabled(Linux.ISTRIP))
        {
            b &= 0x7f;
        }
        switch (b)
        {
            case (byte)'\r':
                if (Termios.IEnabled(Linux.IGNCR))
                {
                    return true;
                }
                if (Termios.IEnabled(Linux.ICRNL))
                {
                    b = (byte)'\n';
                }
                break;
            case (byte)'\n':
                if (Termios.IEnabled(Linux.INLCR))
                {
                    b = (byte)'\r';
                }
                break;
        }
        if (Termios.IEnabled(Linux.IUCLC) && b >= 'A' && b <= 'Z')
        {
            b += 'a' - 'A';
        }
        return false;
    }

    // Go: trySignalCharLocked.
    private bool TrySignalCharLocked(byte b, List<byte> echo, out long sig)
    {
        sig = 0;
        if (!Termios.LEnabled(Linux.ISIG) || b == 0)
        {
            return false;
        }
        if (b == Cc(Linux.VINTR))
        {
            sig = Linux.SIGINT;
        }
        else if (b == Cc(Linux.VQUIT))
        {
            sig = Linux.SIGQUIT;
        }
        else if (b == Cc(Linux.VSUSP))
        {
            sig = Linux.SIGTSTP;
        }
        else
        {
            return false;
        }
        if (!Termios.LEnabled(Linux.NOFLSH))
        {
            _lineBuf.Clear();
            _readBuf.Clear();
            _pendingEOF = false;
        }
        if (Termios.LEnabled(Linux.ECHO))
        {
            if (Termios.LEnabled(Linux.ECHOCTL))
            {
                echo.Add((byte)'^');
                echo.Add((byte)(b + 0x40));
            }
            AppendOutputNewlineLocked(echo);
        }
        return true;
    }

    // Go: consumeCanonicalByteLocked.
    private bool ConsumeCanonicalByteLocked(byte b, List<byte> echo)
    {
        byte verase = Cc(Linux.VERASE);
        if (b != 0 && (b == verase || (verase == 0x7f && b == '\b')))
        {
            EraseOneCharLocked(echo);
            return false;
        }
        if (Termios.LEnabled(Linux.IEXTEN) && b != 0 && b == Cc(Linux.VWERASE))
        {
            EraseOneWordLocked(echo);
            return false;
        }
        if (b != 0 && b == Cc(Linux.VKILL))
        {
            EraseLineLocked(echo);
            return false;
        }
        if (b != 0 && b == Cc(Linux.VEOF))
        {
            if (_lineBuf.Count > 0)
            {
                _readBuf.AddRange(_lineBuf);
                _lineBuf.Clear();
            }
            else
            {
                _pendingEOF = true;
            }
            return true;
        }
        _lineBuf.Add(b);
        if (Termios.LEnabled(Linux.ECHO))
        {
            AppendEchoByteLocked(echo, b);
        }
        else if (b == '\n' && Termios.LEnabled(Linux.ECHONL))
        {
            AppendOutputNewlineLocked(echo);
        }
        byte veol = Cc(Linux.VEOL);
        byte veol2 = Cc(Linux.VEOL2);
        if (b == '\n' || (b != 0 && (b == veol || b == veol2)))
        {
            _readBuf.AddRange(_lineBuf);
            _lineBuf.Clear();
            return true;
        }
        return false;
    }

    // Go: signalForeground.
    internal void SignalForeground(long sig) => KTTY.SignalForegroundProcessGroup(Signals.SignalInfoPriv(new Signal((uint)sig)));

    // Go: read.
    internal Errno Read(IContext ctx, IOSequence dst, out long n)
    {
        n = 0;
        if (dst.NumBytes == 0)
        {
            return Errno.NOERRNO;
        }
        byte[] chunk;
        lock (Mu)
        {
            if (_readBuf.Count > 0)
            {
                int count = (int)Math.Min(dst.NumBytes, _readBuf.Count);
                chunk = [.. _readBuf.GetRange(0, count)];
                _readBuf.RemoveRange(0, count);
            }
            else if (_pendingEOF)
            {
                _pendingEOF = false;
                return GoErr.EOF;
            }
            else if (_hostEOF)
            {
                return _hostErr is not null ? StdioFD.TranslateHostReadErr(_hostErr) : GoErr.EOF;
            }
            else
            {
                chunk = [];
            }
        }
        if (chunk.Length == 0)
        {
            EnsurePumpStarted();
            return Errno.EWOULDBLOCK;
        }
        Errno err = dst.CopyOut(ctx, chunk, out int copied);
        n = copied;
        return err;
    }

    // Go: readReadiness.
    internal EventMask ReadReadiness()
    {
        lock (Mu)
        {
            EventMask mask = 0;
            if (_readBuf.Count > 0 || _pendingEOF || _hostEOF)
            {
                mask |= EventMask.ReadableEvents;
            }
            if (_hostEOF && _readBuf.Count == 0)
            {
                mask |= EventMask.EventHUp;
            }
            return mask;
        }
    }

    private int ReadableBytes()
    {
        lock (Mu)
        {
            return _readBuf.Count;
        }
    }

    private void FlushInput()
    {
        lock (Mu)
        {
            _lineBuf.Clear();
            _readBuf.Clear();
            _pendingEOF = false;
        }
    }

    // Go: shouldTranslateONLCR.
    internal bool ShouldTranslateONLCR()
    {
        if (!_rawHost)
        {
            return false;
        }
        lock (Mu)
        {
            return Termios.OEnabled(Linux.OPOST) && Termios.OEnabled(Linux.ONLCR);
        }
    }

    // Go: setTermios.
    internal void SetTermios(KernelTermios kt, bool flushInput)
    {
        bool notify;
        lock (Mu)
        {
            bool wasCanon = Termios.LEnabled(Linux.ICANON);
            Termios = kt;
            if (flushInput)
            {
                _lineBuf.Clear();
                _readBuf.Clear();
                _pendingEOF = false;
            }
            else if (wasCanon && !Termios.LEnabled(Linux.ICANON) && _lineBuf.Count > 0)
            {
                _readBuf.AddRange(_lineBuf);
                _lineBuf.Clear();
            }
            notify = _readBuf.Count > 0;
        }
        if (notify)
        {
            Wq.Notify(EventMask.ReadableEvents);
        }
    }

    // Go: setWinsize.
    private void SetWinsize(Winsize ws)
    {
        bool changed;
        lock (Mu)
        {
            changed = Winsize.Row != ws.Row || Winsize.Col != ws.Col;
            Winsize = ws;
        }
        if (changed)
        {
            SignalForeground(Linux.SIGWINCH);
        }
    }

    // Go: ioctlTermios.
    internal Errno IoctlTermios(KTask tsk, uint cmd, Addr argPtr)
    {
        switch (cmd)
        {
            case Linux.TCGETS:
                {
                    Termios termios;
                    lock (Mu)
                    {
                        termios = Termios.ToTermios();
                    }
                    return Marshaller.CopyOut(tsk, argPtr, in termios);
                }
            case Linux.TCSETS or Linux.TCSETSW or Linux.TCSETSF:
                {
                    Errno err = Marshaller.CopyIn(tsk, argPtr, out Termios termios);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    KernelTermios kt;
                    lock (Mu)
                    {
                        kt = Termios;
                    }
                    kt.FromTermios(in termios);
                    SetTermios(kt, cmd == Linux.TCSETSF);
                    return Errno.NOERRNO;
                }
            case Linux.TCGETS2:
                {
                    KernelTermios kt;
                    lock (Mu)
                    {
                        kt = Termios;
                    }
                    return Marshaller.CopyOut(tsk, argPtr, in kt);
                }
            default:
                {
                    Errno err = Marshaller.CopyIn(tsk, argPtr, out KernelTermios kt);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    SetTermios(kt, cmd == Linux.TCSETSF2);
                    return Errno.NOERRNO;
                }
        }
    }

    // Go: ioctlWinsize.
    internal Errno IoctlWinsize(KTask tsk, uint cmd, Addr argPtr)
    {
        if (cmd == Linux.TIOCGWINSZ)
        {
            Winsize ws;
            lock (Mu)
            {
                ws = Winsize;
            }
            return Marshaller.CopyOut(tsk, argPtr, in ws);
        }
        Errno err = Marshaller.CopyIn(tsk, argPtr, out Winsize nws);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        SetWinsize(nws);
        return Errno.NOERRNO;
    }

    // Go: ioctlProcessGroup.
    internal Errno IoctlProcessGroup(IContext ctx, KTask tsk, uint cmd, Addr argPtr)
    {
        switch (cmd)
        {
            case Linux.TIOCGPGRP:
                {
                    if (tsk.ThreadGroup().ForegroundProcessGroupID(KTTY, out ProcessGroupID pgid) == Errno.NOERRNO)
                    {
                        int v = pgid.Value;
                        return Marshaller.CopyOut(tsk, argPtr, in v);
                    }
                    int fg;
                    lock (Mu)
                    {
                        fg = _fgPgrp;
                    }
                    return Marshaller.CopyOut(tsk, argPtr, in fg);
                }
            case Linux.TIOCSPGRP:
                {
                    Errno err = Marshaller.CopyIn(tsk, argPtr, out int pgid);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    lock (Mu)
                    {
                        _fgPgrp = pgid;
                    }
                    if (tsk.ThreadGroup().TTY() == KTTY)
                    {
                        return tsk.ThreadGroup().SetForegroundProcessGroupID(ctx, KTTY, new ProcessGroupID(pgid));
                    }
                    return Errno.NOERRNO;
                }
            default:
                {
                    if (tsk.ThreadGroup().SessionID(KTTY, false, out SessionID sid) == Errno.NOERRNO)
                    {
                        int v = sid.Value;
                        return Marshaller.CopyOut(tsk, argPtr, in v);
                    }
                    int s;
                    lock (Mu)
                    {
                        s = _session;
                    }
                    return Marshaller.CopyOut(tsk, argPtr, in s);
                }
        }
    }

    // Go: ioctlControl.
    internal Errno IoctlControl(IContext ctx, KTask tsk, uint cmd, Gvx.Sentry.Arch.SyscallArgument arg)
    {
        switch (cmd)
        {
            case Linux.TIOCSCTTY:
                _ = tsk.ThreadGroup().SetControllingTTY(ctx, KTTY, arg.Int() == 1, true);
                return Errno.NOERRNO;
            case Linux.TIOCNOTTY:
                _ = tsk.ThreadGroup().ReleaseControllingTTY(ctx, KTTY);
                return Errno.NOERRNO;
            case Linux.TIOCGPTN:
                {
                    uint v = 0;
                    return Marshaller.CopyOut(tsk, arg.Pointer(), in v);
                }
            case Linux.FIONREAD:
                {
                    int v = ReadableBytes();
                    return Marshaller.CopyOut(tsk, arg.Pointer(), in v);
                }
            default:
                switch (arg.Uint())
                {
                    case Linux.TCIFLUSH or Linux.TCIOFLUSH:
                        FlushInput();
                        return Errno.NOERRNO;
                    case Linux.TCOFLUSH:
                        return Errno.NOERRNO;
                    default:
                        return Errno.EINVAL;
                }
        }
    }

    // Writes to the host and reports failure as false.
    internal static bool WriteHost(Stream output, ReadOnlySpan<byte> data)
    {
        try
        {
            output.Write(data);
            output.Flush();
            return true;
        }
        catch (Exception e) when (e is IOException or ObjectDisposedException or NotSupportedException)
        {
            return false;
        }
    }
}

/// <summary>
/// Reads a host stream on a helper thread so guest reads stay interruptible
/// (Go: stdinPump). At most one host read runs at a time.
/// </summary>
internal sealed class StdinPump : ISaveQuiescer
{
    // Go: maxStdinChunk.
    private const int MaxStdinChunk = 64 * 1024;

    private readonly Stream? _r;
    internal readonly WaiterQueue Wq = new();
    private readonly Lock _deliveryMu = new();
    private readonly Lock _mu = new();
    private TaskCompletionSource? _saveResumed;
    private byte[] _buf = [];
    private Exception? _err;
    private bool _pending;
    private bool _stopped;
    private Thread? _reader;

    // Go: newStdinPump.
    public StdinPump(Stream? r)
    {
        _r = r;
        if (r is null)
        {
            _err = new EndOfStreamException();
        }
    }

    // Go: read. It returns EWOULDBLOCK while no data and no error is available.
    internal Errno Read(IContext ctx, IOSequence dst, out long n)
    {
        n = 0;
        if (dst.NumBytes == 0)
        {
            return Errno.NOERRNO;
        }
        byte[] chunk;
        lock (_mu)
        {
            if (_buf.Length > 0)
            {
                int take = (int)Math.Min(dst.NumBytes, _buf.Length);
                chunk = _buf[..take];
                _buf = _buf[take..];
            }
            else if (_err is not null)
            {
                return StdioFD.TranslateHostReadErr(_err);
            }
            else
            {
                StartReadLocked((int)Math.Min(dst.NumBytes, MaxStdinChunk));
                return Errno.EWOULDBLOCK;
            }
        }
        Errno err = dst.CopyOut(ctx, chunk, out int copied);
        if (copied < chunk.Length)
        {
            // Bytes that did not reach the guest stay unread, as in a pipe.
            lock (_mu)
            {
                _buf = [.. chunk.AsSpan(copied), .. _buf];
            }
        }
        n = copied;
        return err;
    }

    // Go: startReadLocked.
    private void StartReadLocked(int size)
    {
        if (_pending || _stopped)
        {
            return;
        }
        if (_r is null)
        {
            _err = new EndOfStreamException();
            return;
        }
        Stream r = _r;
        _pending = true;
        _reader = new Thread(() =>
        {
            byte[] buf = new byte[size];
            int n = 0;
            Exception? err = null;
            try
            {
                n = r.Read(buf, 0, size);
                if (n == 0)
                {
                    err = new EndOfStreamException();
                }
            }
            catch (Exception e) when (e is IOException or ObjectDisposedException or NotSupportedException)
            {
                err = e;
            }
            DeliverRead(buf.AsSpan(0, n).ToArray(), err);
        })
        {
            IsBackground = true,
            Name = "gvx-stdin-pump",
        };
        _reader.Start();
    }

    // Go: deliverRead.
    private void DeliverRead(byte[] data, Exception? readErr)
    {
        while (true)
        {
            System.Threading.Tasks.Task? resumed;
            bool stopped;
            lock (_deliveryMu)
            {
                lock (_mu)
                {
                    resumed = _saveResumed?.Task;
                    if (resumed is not null)
                    {
                        goto Park;
                    }
                    stopped = _stopped;
                    if (!stopped)
                    {
                        _buf = [.. _buf, .. data];
                        if (readErr is not null)
                        {
                            _err = readErr;
                        }
                    }
                    _pending = false;
                }
                if (!stopped)
                {
                    Wq.Notify(EventMask.ReadableEvents);
                }
                return;
            }
        Park:
            resumed!.Wait();
        }
    }

    public void QuiesceForSave()
    {
        lock (_mu)
        {
            _saveResumed ??= new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        }
        lock (_deliveryMu)
        {
        }
    }

    public void ResumeAfterSave()
    {
        lock (_mu)
        {
            _saveResumed?.TrySetResult();
            _saveResumed = null;
        }
    }

    // Go: stop. A blocked host read cannot be interrupted; its thread is a
    // background thread and its result is dropped.
    internal void Stop()
    {
        bool alreadyStopped;
        lock (_mu)
        {
            alreadyStopped = _stopped;
            _stopped = true;
            _err ??= new EndOfStreamException();
        }
        if (!alreadyStopped)
        {
            Wq.Notify(EventMask.ReadableEvents | EventMask.EventHUp);
        }
        lock (_deliveryMu)
        {
        }
    }

    // Go: readiness.
    internal EventMask Readiness()
    {
        lock (_mu)
        {
            if (_stopped)
            {
                return EventMask.ReadableEvents | EventMask.EventHUp;
            }
            return _buf.Length > 0 || _err is not null ? EventMask.ReadableEvents : 0;
        }
    }

    // Go: register. It starts a host read so a poll sees the input.
    internal void Register(Entry e)
    {
        Wq.EventRegister(e);
        lock (_mu)
        {
            if (!_stopped && _buf.Length == 0 && _err is null)
            {
                StartReadLocked(4096);
            }
        }
    }
}

/// <summary>A guest standard stream device (Go: stdioDevice).</summary>
internal sealed class StdioDevice(StdioStreamKind stream, bool sharedOutErr, Stream? reader, Stream? writer, TtyState? tty, StdinPump? pump, Lock? mu) : IDevice
{
    public readonly StdioStreamKind Stream = stream;
    public readonly bool SharedOutErr = sharedOutErr;
    public readonly Stream? Reader = reader;
    public readonly Stream? Writer = writer;
    public readonly TtyState? Tty = tty;
    public readonly StdinPump? Pump = pump;
    public Lock Mu = mu ?? new Lock();

    public Errno Open(IContext ctx, Gvx.Sentry.Vfs.Mount mnt, Dentry vfsd, OpenOptions opts, out FileDescription? fd)
    {
        fd = null;
        var sfd = new StdioFD(Stream, SharedOutErr, this, Reader, Writer, Tty, Pump, Mu);
        Errno err = sfd.Vfsfd.Init(sfd, opts.Flags, AuthPkg.CredentialsFromContext(ctx), mnt, vfsd, new FileDescriptionOptions { SpecialFile = Tty is not null });
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        fd = sfd.Vfsfd;
        return Errno.NOERRNO;
    }
}

/// <summary>An open guest standard stream (Go: stdioFD).</summary>
internal sealed class StdioFD(StdioStreamKind stream, bool sharedOutErr, StdioDevice? dev, Stream? reader, Stream? writer, TtyState? tty, StdinPump? pump, Lock mu) : FileDescriptionImpl
{
    public readonly FileDescription Vfsfd = new();
    private readonly Stream? _reader = reader;
    private readonly Stream? _writer = writer;
    private readonly TtyState? _tty = tty;
    private readonly StdinPump? _pump = pump;
    private readonly Lock _mu = mu;
    internal readonly StdioStreamKind StreamKind = stream;
    internal readonly bool SharedOutErr = sharedOutErr;
    internal readonly StdioDevice? Dev = dev;

    public override void Release(IContext ctx)
    {
    }

    public override Errno EventRegister(Entry e)
    {
        if (_tty is not null)
        {
            _tty.Wq.EventRegister(e);
            _tty.EnsurePumpStarted();
        }
        _pump?.Register(e);
        return Errno.NOERRNO;
    }

    public override void EventUnregister(Entry e)
    {
        _tty?.Wq.EventUnregister(e);
        _pump?.Wq.EventUnregister(e);
    }

    public override EventMask Readiness(EventMask mask)
    {
        if (_pump is not null)
        {
            return _pump.Readiness() & mask;
        }
        if (_tty is null)
        {
            return EventMask.ReadableEvents | EventMask.WritableEvents;
        }
        EventMask ready = 0;
        if (_writer is not null)
        {
            ready |= EventMask.WritableEvents;
        }
        if (_reader is not null || Vfsfd.IsReadable())
        {
            ready |= _tty.ReadReadiness();
        }
        return ready & mask;
    }

    public override bool Epollable() => _tty is not null || _pump is not null;

    public override Errno Stat(IContext ctx, StatOptions opts, out Statx stat)
    {
        if (_tty is not null)
        {
            stat = new Statx
            {
                Mask = Linux.STATX_BASIC_STATS,
                Mode = (ushort)(Linux.S_IFCHR | 0x190 /* 0620 */),
                Nlink = 1,
                Blksize = 1024,
                Ino = 1,
                RdevMajor = Linux.UNIX98_PTY_REPLICA_MAJOR,
                RdevMinor = 0,
            };
            return Errno.NOERRNO;
        }
        stat = new Statx
        {
            Mask = Linux.STATX_BASIC_STATS,
            Mode = (ushort)(Linux.S_IFIFO | 0x1B6 /* 0666 */),
            Nlink = 1,
            Blksize = 4096,
        };
        return Errno.NOERRNO;
    }

    public override Errno SetStat(IContext ctx, SetStatOptions opts) => Errno.NOERRNO;

    public override Errno Read(IContext ctx, IOSequence dst, ReadOptions opts, out long n)
    {
        if (_tty is not null)
        {
            return _tty.Read(ctx, dst, out n);
        }
        if (_pump is not null)
        {
            return _pump.Read(ctx, dst, out n);
        }
        n = 0;
        if (_reader is null)
        {
            return GoErr.EOF;
        }
        if (dst.NumBytes == 0)
        {
            return Errno.NOERRNO;
        }
        int chunk = (int)Math.Min(dst.NumBytes, 64 * 1024);
        byte[] buf = new byte[chunk];
        int got;
        Exception? rErr = null;
        lock (_mu)
        {
            try
            {
                got = _reader.Read(buf, 0, chunk);
            }
            catch (Exception e) when (e is IOException or ObjectDisposedException or NotSupportedException)
            {
                got = 0;
                rErr = e;
            }
        }
        if (got > 0)
        {
            Errno cErr = dst.CopyOut(ctx, buf.AsSpan(0, got), out int copied);
            n = copied;
            return cErr;
        }
        return rErr is not null ? TranslateHostReadErr(rErr) : GoErr.EOF;
    }

    /// <summary>
    /// Converts a host stream error into EOF or EIO, so the Sentry never sees
    /// a raw transport error (Go: translateHostReadErr).
    /// </summary>
    internal static Errno TranslateHostReadErr(Exception err) =>
        err is EndOfStreamException or ObjectDisposedException or OperationCanceledException ? GoErr.EOF : Errno.EIO;

    public override Errno PRead(IContext ctx, IOSequence dst, long offset, ReadOptions opts, out long n) => Read(ctx, dst, opts, out n);

    /// <summary>Expands every LF to CRLF (Go: translateONLCR).</summary>
    internal static byte[] TranslateONLCR(byte[] src)
    {
        int nl = 0;
        foreach (byte b in src)
        {
            if (b == '\n')
            {
                nl++;
            }
        }
        if (nl == 0)
        {
            return src;
        }
        byte[] outb = new byte[src.Length + nl];
        int j = 0;
        foreach (byte b in src)
        {
            if (b == '\n')
            {
                outb[j++] = (byte)'\r';
            }
            outb[j++] = b;
        }
        return outb;
    }

    /// <summary>
    /// Copies guest output to the host stream. A failed host write returns
    /// EIO, so the guest never sees a dropped write succeed (Go: Write).
    /// </summary>
    public override Errno Write(IContext ctx, IOSequence src, WriteOptions opts, out long n)
    {
        n = 0;
        int total = (int)src.NumBytes;
        if (total == 0)
        {
            return Errno.NOERRNO;
        }
        byte[] buf = new byte[total];
        Errno inErr = src.CopyIn(ctx, buf, out int got);
        if (got > 0 && _writer is not null)
        {
            byte[] output = got == total ? buf : buf[..got];
            if (_tty is not null && _tty.ShouldTranslateONLCR())
            {
                output = TranslateONLCR(output);
            }
            bool ok;
            lock (_mu)
            {
                ok = TtyState.WriteHost(_writer, output);
            }
            if (!ok)
            {
                return Errno.EIO;
            }
        }
        n = got;
        return inErr;
    }

    public override Errno PWrite(IContext ctx, IOSequence src, long offset, WriteOptions opts, out long n) => Write(ctx, src, opts, out n);

    public override Errno Ioctl(IContext ctx, IIO uio, ulong sysno, in SyscallArguments args, out ulong result)
    {
        result = 0;
        if (_tty is null)
        {
            return Errno.ENOTTY;
        }
        KTask? t = KernelT.TaskFromContext(ctx);
        if (t is null)
        {
            return Errno.ENOTTY;
        }
        uint cmd = args[1].Uint();
        switch (cmd)
        {
            case Linux.TCGETS or Linux.TCSETS or Linux.TCSETSW or Linux.TCSETSF or Linux.TCGETS2 or Linux.TCSETS2 or Linux.TCSETSW2 or Linux.TCSETSF2:
                return _tty.IoctlTermios(t, cmd, args[2].Pointer());
            case Linux.TIOCGWINSZ or Linux.TIOCSWINSZ:
                return _tty.IoctlWinsize(t, cmd, args[2].Pointer());
            case Linux.TIOCGPGRP or Linux.TIOCSPGRP or Linux.TIOCGSID:
                return _tty.IoctlProcessGroup(ctx, t, cmd, args[2].Pointer());
            case Linux.TIOCSCTTY or Linux.TIOCNOTTY or Linux.TIOCGPTN or Linux.FIONREAD or Linux.TCFLSH:
                return _tty.IoctlControl(ctx, t, cmd, args[2]);
            case Linux.TCSBRK or Linux.TIOCSPTLCK:
                return Errno.NOERRNO;
            default:
                return Errno.ENOTTY;
        }
    }
}

public static partial class GvxSdk
{
    // Go: stdioDeviceMajor, a major number that Linux reserves for local use.
    internal const uint StdioDeviceMajor = 240;

    /// <summary>
    /// Registers three stdio devices at minors baseMinor..baseMinor+2 and
    /// opens them (Go: openStdioFDsAtMinor). It returns the descriptions and
    /// the function that unregisters the devices.
    /// </summary>
    internal static (FileDescription[] Fds, Action Unregister) OpenStdioFDsAtMinor(IContext ctx, VirtualFilesystem vfsObj, Credentials creds, uint baseMinor, Stream? input, Stream? output, Stream? errw, TtyState? tty, StdinPump? pump)
    {
        StdioDevice[] devs;
        uint[] flags;
        if (tty is not null)
        {
            bool sharedOutErr = ReferenceEquals(errw, output);
            Lock errMu = sharedOutErr ? tty.OutMu : new Lock();
            devs =
            [
                new StdioDevice(StdioStreamKind.Stdin, false, input, output, tty, null, tty.OutMu),
                new StdioDevice(StdioStreamKind.Stdout, false, input, output, tty, null, tty.OutMu),
                new StdioDevice(StdioStreamKind.Stderr, sharedOutErr, input, errw, tty, null, errMu),
            ];
            flags = [Linux.O_RDWR, Linux.O_RDWR, Linux.O_RDWR];
        }
        else
        {
            devs =
            [
                new StdioDevice(StdioStreamKind.Stdin, false, input, null, null, pump, null),
                new StdioDevice(StdioStreamKind.Stdout, false, null, output, null, null, null),
                new StdioDevice(StdioStreamKind.Stderr, false, null, errw, null, null, null),
            ];
            flags = [Linux.O_RDONLY, Linux.O_WRONLY, Linux.O_WRONLY];
        }
        string[] names = ["stdin", "stdout", "stderr"];
        var registered = new List<uint>();
        void UnregisterAll()
        {
            foreach (uint minor in registered)
            {
                vfsObj.UnregisterDevice(DeviceKind.CharDevice, StdioDeviceMajor, minor);
            }
        }
        for (int i = 0; i < devs.Length; i++)
        {
            uint minor = baseMinor + (uint)i;
            try
            {
                vfsObj.RegisterDevice(DeviceKind.CharDevice, StdioDeviceMajor, minor, devs[i], default);
            }
            catch (Exception e) when (e is InvalidOperationException or ArgumentException)
            {
                UnregisterAll();
                throw GvxErrors.Errorf($"gvx: register the {names[i]} device: {e.Message}", e);
            }
            registered.Add(minor);
        }

        Errno err = new Gvx.Sentry.Fsimpl.Tmpfs.FilesystemType().GetFilesystem(ctx, vfsObj, creds, "", new GetFilesystemOptions { Data = "" }, out Filesystem? fs, out Dentry? rootDentry);
        if (err != Errno.NOERRNO)
        {
            UnregisterAll();
            throw new GvxException($"gvx: create the stdio device filesystem: {err.Message()}");
        }
        Gvx.Sentry.Vfs.Mount mnt = vfsObj.NewDisconnectedMount(fs!, rootDentry, new MountOptions { Internal = true });
        fs!.DecRef(ctx);
        var root = new VirtualDentry(mnt, rootDentry);
        var fds = new FileDescription[3];
        bool ok = false;
        try
        {
            for (int i = 0; i < names.Length; i++)
            {
                PathOperation pop = Pop(root, names[i]);
                err = vfsObj.MknodAt(ctx, creds, ref pop, new MknodOptions
                {
                    Mode = new FileMode((ushort)(Linux.S_IFCHR | 0x1B6)),
                    DevMajor = StdioDeviceMajor,
                    DevMinor = baseMinor + (uint)i,
                });
                if (err != Errno.NOERRNO)
                {
                    throw new GvxException($"gvx: create the {names[i]} device node: {err.Message()}");
                }
                pop = Pop(root, names[i]);
                var oopts = new OpenOptions { Flags = flags[i] };
                err = vfsObj.OpenAt(ctx, creds, ref pop, ref oopts, out FileDescription? fd);
                if (err != Errno.NOERRNO)
                {
                    throw new GvxException($"gvx: open the {names[i]} device node: {err.Message()}");
                }
                fds[i] = fd!;
            }
            ok = true;
            return (fds, UnregisterAll);
        }
        finally
        {
            root.DecRef(ctx);
            if (!ok)
            {
                foreach (FileDescription? fd in fds)
                {
                    fd?.DecRef(ctx);
                }
                UnregisterAll();
            }
        }
    }

    // The termios layout of the TCGETS ioctl: four flag words, the line
    // discipline, and NCCS control characters.
    private const int KernelTermiosBytes = 36;
    private const ulong IoctlTCGETS = 0x5401;
    private const ulong IoctlTCSETS = 0x5402;
    private const ulong IoctlTIOCGWINSZ = 0x5413;

    // Go: isHostTerminal. A FileStream over a descriptor that answers TCGETS.
    internal static bool IsHostTerminal(object? stream)
    {
        if (HostTerminalFD(stream) is not int fd)
        {
            return false;
        }
        byte[] t = new byte[KernelTermiosBytes];
        return Gvx.Interop.Posix.Ioctl(fd, IoctlTCGETS, t) >= 0;
    }

    private static int? HostTerminalFD(object? stream)
    {
        if (stream is FileStream fs && !fs.SafeFileHandle.IsInvalid)
        {
            return (int)fs.SafeFileHandle.DangerousGetHandle();
        }
        return null;
    }

    /// <summary>Reports whether stream is an interactive host terminal (Go: IsHostTerminal).</summary>
    public static bool IsHostTerminalStream(object? stream) => IsHostTerminal(stream);

    /// <summary>The rows and columns of a host terminal (Go: hostTerminalSize).</summary>
    internal static (ushort Rows, ushort Cols, bool Ok) HostTerminalSize(Stream? input, Stream? output)
    {
        foreach (Stream? s in (Stream?[])[output, input])
        {
            if (HostTerminalFD(s) is not int fd)
            {
                continue;
            }
            byte[] ws = new byte[8];
            if (Gvx.Interop.Posix.Ioctl(fd, IoctlTIOCGWINSZ, ws) >= 0)
            {
                ushort rows = BinaryPrimitives.ReadUInt16LittleEndian(ws);
                ushort cols = BinaryPrimitives.ReadUInt16LittleEndian(ws.AsSpan(2));
                if (rows > 0 && cols > 0)
                {
                    return (rows, cols, true);
                }
            }
        }
        return (0, 0, false);
    }

    /// <summary>
    /// Switches the host terminal to raw mode and returns the restore function
    /// and whether raw mode is on (Go: enterHostRawMode).
    /// </summary>
    internal static (Action Restore, bool Active) EnterHostRawMode(Stream? input)
    {
        if (HostTerminalFD(input) is not int fd)
        {
            return (static () => { }, false);
        }
        byte[] orig = new byte[KernelTermiosBytes];
        if (Gvx.Interop.Posix.Ioctl(fd, IoctlTCGETS, orig) < 0)
        {
            return (static () => { }, false);
        }
        byte[] raw = (byte[])orig.Clone();
        Span<byte> r = raw;
        uint iflag = BinaryPrimitives.ReadUInt32LittleEndian(r);
        uint oflag = BinaryPrimitives.ReadUInt32LittleEndian(r[4..]);
        uint cflag = BinaryPrimitives.ReadUInt32LittleEndian(r[8..]);
        uint lflag = BinaryPrimitives.ReadUInt32LittleEndian(r[12..]);
        iflag &= ~(uint)(Linux.IGNBRK | Linux.BRKINT | Linux.PARMRK | Linux.ISTRIP | Linux.INLCR | Linux.IGNCR | Linux.ICRNL | Linux.IXON);
        oflag &= ~(uint)Linux.OPOST;
        lflag &= ~(uint)(Linux.ECHO | Linux.ECHONL | Linux.ICANON | Linux.ISIG | Linux.IEXTEN);
        cflag &= ~(uint)(Linux.CSIZE | Linux.PARENB);
        cflag |= Linux.CS8;
        BinaryPrimitives.WriteUInt32LittleEndian(r, iflag);
        BinaryPrimitives.WriteUInt32LittleEndian(r[4..], oflag);
        BinaryPrimitives.WriteUInt32LittleEndian(r[8..], cflag);
        BinaryPrimitives.WriteUInt32LittleEndian(r[12..], lflag);
        r[17 + Linux.VMIN] = 1;
        r[17 + Linux.VTIME] = 0;
        if (Gvx.Interop.Posix.Ioctl(fd, IoctlTCSETS, raw) < 0)
        {
            return (static () => { }, false);
        }
        return (() => Gvx.Interop.Posix.Ioctl(fd, IoctlTCSETS, orig), true);
    }

    /// <summary>
    /// Calls onResize when the host terminal size changes, until the returned
    /// function runs (Go: watchHostWinch).
    /// </summary>
    internal static Action WatchHostWinch(Stream? input, Stream? output, Action<ushort, ushort> onResize)
    {
        if (OperatingSystem.IsWindows() || (!IsHostTerminal(input) && !IsHostTerminal(output)))
        {
            return static () => { };
        }
        var reg = System.Runtime.InteropServices.PosixSignalRegistration.Create(System.Runtime.InteropServices.PosixSignal.SIGWINCH, _ =>
        {
            (ushort rows, ushort cols, bool ok) = HostTerminalSize(input, output);
            if (ok)
            {
                onResize(rows, cols);
            }
        });
        return reg.Dispose;
    }

    /// <summary>
    /// Sets up the guest terminal or the stdin pump and binds descriptors 0
    /// to 2 (Go: setupKernelStdio).
    /// </summary>
    internal static (TtyState? Tty, Action Cleanup) SetupKernelStdio(Config cfg, Action<ISaveQuiescer, bool> quiescers, IContext sctx, VirtualFilesystem vfsObj, Credentials creds, FDTable fdTable)
    {
        var cleanups = new List<Action>();
        void RunCleanup()
        {
            for (int i = cleanups.Count - 1; i >= 0; i--)
            {
                cleanups[i]();
            }
        }
        TtyState? tty = null;
        if (cfg.TTY || IsHostTerminal(cfg.Stdin))
        {
            (Action restoreTerm, bool rawHost) = EnterHostRawMode(cfg.Stdin);
            cleanups.Add(restoreTerm);
            (ushort rows, ushort cols, _) = HostTerminalSize(cfg.Stdin, cfg.Stdout);
            tty = new TtyState(cfg.Stdin, cfg.Stdout, rawHost, rows, cols);
            TtyState t = tty;
            Action stopWinch = WatchHostWinch(cfg.Stdin, cfg.Stdout, (r, c) => t.DeliverWinsize(new Winsize { Row = r, Col = c }));
            quiescers(tty, true);
            // LIFO cleanup stops the TTY before unregistering it.
            cleanups.Add(stopWinch);
            cleanups.Add(() => quiescers(t, false));
            cleanups.Add(t.Stop);
        }
        StdinPump? pump = null;
        if (cfg.Stdin is not null && tty is null)
        {
            pump = new StdinPump(cfg.Stdin);
            quiescers(pump, true);
            StdinPump p = pump;
            cleanups.Add(() => quiescers(p, false));
            cleanups.Add(p.Stop);
        }
        FileDescription[] stdio;
        try
        {
            (stdio, _) = OpenStdioFDsAtMinor(sctx, vfsObj, creds, 0, cfg.Stdin, cfg.Stdout, cfg.Stderr, tty, pump);
        }
        catch
        {
            RunCleanup();
            throw;
        }
        Errno fdErr = fdTable.NewFDs(sctx, 0, stdio, default, out _);
        foreach (FileDescription fd in stdio)
        {
            fd.DecRef(sctx);
        }
        if (fdErr != Errno.NOERRNO)
        {
            RunCleanup();
            throw new GvxException($"gvx: bind stdio FDs: {fdErr.Message()}");
        }
        return (tty, RunCleanup);
    }
}

public sealed partial class Sandbox
{
    // Go: addStdioQuiescer and its removal.
    private void StdioQuiescer(ISaveQuiescer q, bool add)
    {
        lock (_mu)
        {
            if (add)
            {
                _stdioQuiescers.Add(q);
            }
            else
            {
                _stdioQuiescers.Remove(q);
            }
        }
    }

    // Go: (*Sandbox).setupKernelStdio.
    private (TtyState?, Action) SetupKernelStdio(CancellationToken ct, IContext sctx, VirtualFilesystem vfsObj, Credentials creds, FDTable fdTable)
    {
        _ = ct;
        return GvxSdk.SetupKernelStdio(_cfg, StdioQuiescer, sctx, vfsObj, creds, fdTable);
    }
}
