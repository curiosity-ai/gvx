// Port of the pages file paths of pkg/sentry/pgalloc/save_restore.go:
// SaveOpts, LoadOpts, AsyncPagesFileSave, and AsyncPagesFileLoad.
//
// Go saves and loads pages on a background goroutine that overlaps the
// kernel save and the restored kernel's start. The port writes and reads
// the pages file synchronously, inside SaveTo and LoadFrom. The pages file
// and the metadata stream hold the same bytes; see docs/port/divergences.md.

using Gvx.Errors;
using Gvx.Interop;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.State.Stateio;

namespace Gvx.Sentry.Pgalloc;

/// <summary>Options of MemoryFile.SaveTo (Go: pgalloc.SaveOpts).</summary>
public sealed class SaveOpts
{
    /// <summary>When set, page contents go to this pages file rather than the stream.</summary>
    public AsyncPagesFileSave? PagesFile { get; set; }

    /// <summary>Scans committed pages for zeroes too.</summary>
    public bool ExcludeCommittedZeroPages { get; set; }

    /// <summary>The sentry exits soon after the save, so committed zero pages may stay committed.</summary>
    public bool ExitAfterSaving { get; set; }
}

/// <summary>Options of MemoryFile.LoadFrom (Go: pgalloc.LoadOpts).</summary>
public sealed class LoadOpts
{
    /// <summary>When set, page contents come from this pages file, at PagesFileOffset.</summary>
    public AsyncPagesFileLoad? PagesFile { get; set; }

    /// <summary>The pages file offset of the next file's pages; LoadFrom advances it.</summary>
    public ulong PagesFileOffset { get; set; }

    /// <summary>
    /// Called with LoadFrom's error, or null, when loading this file ends.
    /// Loading is synchronous, so LoadFrom calls it before it returns,
    /// whether or not it fails.
    /// </summary>
    public Action<Exception?>? DoneCallback { get; set; }
}

/// <summary>Page saving state for one pages file (Go: AsyncPagesFileSave).</summary>
public sealed class AsyncPagesFileSave
{
    private readonly IAsyncWriter _aw;
    private readonly ulong _maxWriteBytes;
    private readonly Action<Exception?>? _doneCallback;
    private readonly List<Completion> _cs = [];
    private ulong _saveOff;
    private Exception? _err;
    private bool _done;

    private AsyncPagesFileSave(IAsyncWriter aw, ulong maxWriteBytes, Action<Exception?>? doneCallback)
    {
        _aw = aw;
        _maxWriteBytes = maxWriteBytes;
        _doneCallback = doneCallback;
    }

    /// <summary>
    /// Starts page saving to aw (Go: StartAsyncPagesFileSave), which it owns
    /// even on failure. doneCallback receives the final error, or null,
    /// once <see cref="MemoryFilesDone"/> finishes the file.
    /// </summary>
    public static AsyncPagesFileSave Start(IAsyncWriter aw, Action<Exception?>? doneCallback)
    {
        ulong maxWriteBytes = HostArch.PageRoundDown(aw.MaxWriteBytes());
        if (maxWriteBytes == 0)
        {
            aw.Close();
            throw new IOException($"stateio.AsyncWriter.MaxWriteBytes() ({aw.MaxWriteBytes()}) must be at least one page)");
        }
        return new AsyncPagesFileSave(aw, maxWriteBytes, doneCallback);
    }

    /// <summary>The pages file offset of the next page written (Go: PagesFileOffset).</summary>
    public ulong PagesFileOffset() => _saveOff;

    internal bool NeedRegisterSourceFD() => _aw.NeedRegisterSourceFD();

    internal Errno RegisterSourceFD(int fd, ulong size, out object? sf) => _aw.RegisterSourceFD(fd, size, null, out sf);

    // Appends the bytes of mapping, which views fr of the source file sf.
    internal void Write(object? sf, FileRange fr, nint mapping)
    {
        _saveOff += fr.Length();
        if (_err is not null)
        {
            return;
        }
        for (ulong done = 0; done < fr.Length();)
        {
            ulong n = Math.Min(fr.Length() - done, _maxWriteBytes);
            var iov = new Iovec { Base = mapping + (nint)done, Len = n };
            _aw.AddWrite(0, sf, new FileRange(fr.Start + done, fr.Start + done + n), iov);
            _cs.Clear();
            Errno err = _aw.Wait(_cs, 1);
            if (err != Errno.NOERRNO)
            {
                _err = new IOException($"stateio.AsyncWriter.Wait failed: {err.Message()}");
                return;
            }
            foreach (Completion c in _cs)
            {
                if (c.Err != Errno.NOERRNO)
                {
                    _err = new IOException($"write for MemoryFile range {fr} failed: {c.Err.Message()}");
                    return;
                }
            }
            done += n;
        }
    }

    /// <summary>
    /// Finishes the pages file after every MemoryFile's SaveTo (Go:
    /// MemoryFilesDone): finalizes and closes it, then reports the result.
    /// Later calls have no effect.
    /// </summary>
    public void MemoryFilesDone()
    {
        if (_done)
        {
            return;
        }
        _done = true;
        if (_err is null)
        {
            Errno ferr = _aw.Finalize();
            if (ferr != Errno.NOERRNO)
            {
                _err = new IOException($"stateio.AsyncWriter.Finalize failed: {ferr.Message()}");
            }
        }
        Errno cerr = _aw.Close();
        if (cerr != Errno.NOERRNO)
        {
            Log.Warningf($"Async page saving: stateio.AsyncWriter.Close failed: {cerr.Message()}");
        }
        _doneCallback?.Invoke(_err);
    }
}

/// <summary>Page loading state for one pages file (Go: AsyncPagesFileLoad).</summary>
public sealed class AsyncPagesFileLoad
{
    private readonly IAsyncReader _ar;
    private readonly ulong _maxReadBytes;
    private readonly Action<Exception?>? _doneCallback;
    private readonly List<Completion> _cs = [];
    private Exception? _err;
    private bool _done;

    private AsyncPagesFileLoad(IAsyncReader ar, ulong maxReadBytes, Action<Exception?>? doneCallback)
    {
        _ar = ar;
        _maxReadBytes = maxReadBytes;
        _doneCallback = doneCallback;
    }

    /// <summary>
    /// Starts page loading from ar (Go: StartAsyncPagesFileLoad), which it
    /// owns even on failure. doneCallback receives the final error, or null,
    /// once <see cref="MemoryFilesDone"/> runs.
    /// </summary>
    public static AsyncPagesFileLoad Start(IAsyncReader ar, Action<Exception?>? doneCallback)
    {
        ulong maxReadBytes = HostArch.PageRoundDown(ar.MaxReadBytes());
        if (maxReadBytes == 0)
        {
            ar.Close();
            throw new IOException($"stateio.AsyncReader.MaxReadBytes() ({ar.MaxReadBytes()}) must be at least one page");
        }
        return new AsyncPagesFileLoad(ar, maxReadBytes, doneCallback);
    }

    /// <summary>The first page loading error, or null.</summary>
    public Exception? Err() => _err;

    internal bool NeedRegisterDestinationFD() => _ar.NeedRegisterDestinationFD();

    internal Errno RegisterDestinationFD(int fd, ulong size, out object? df) => _ar.RegisterDestinationFD(fd, size, null, out df);

    // Reads fr.Length() bytes at off into mapping, which views fr of df.
    internal void Read(object? df, FileRange fr, ulong off, nint mapping)
    {
        // Several MemoryFiles of a filesystem checkpoint may load from one
        // pages file on different threads.
        lock (_cs)
        {
            ReadLocked(df, fr, off, mapping);
        }
    }

    private void ReadLocked(object? df, FileRange fr, ulong off, nint mapping)
    {
        if (_err is not null)
        {
            return;
        }
        for (ulong done = 0; done < fr.Length();)
        {
            ulong n = Math.Min(fr.Length() - done, _maxReadBytes);
            var iov = new Iovec { Base = mapping + (nint)done, Len = n };
            _ar.AddRead(0, (long)(off + done), df, new FileRange(fr.Start + done, fr.Start + done + n), iov);
            _cs.Clear();
            Errno err = _ar.Wait(_cs, 1);
            if (err != Errno.NOERRNO)
            {
                _err = new IOException($"stateio.AsyncReader.Wait failed: {err.Message()}");
                return;
            }
            foreach (Completion c in _cs)
            {
                if (c.Err != Errno.NOERRNO)
                {
                    _err = new IOException($"read for MemoryFile range {fr} failed: {c.Err.Message()}");
                    return;
                }
                if (c.N != n)
                {
                    _err = new IOException($"read for MemoryFile range {fr} failed: {GoErr.UnexpectedEOF.Message()}");
                    return;
                }
            }
            done += n;
        }
    }

    /// <summary>Allows full I/O parallelism (Go: Unthrottle). Loading is synchronous, so it does nothing.</summary>
    public void Unthrottle()
    {
    }

    /// <summary>
    /// Ends loading after every MemoryFile's LoadFrom (Go: MemoryFilesDone):
    /// closes the file and reports the result. Later calls have no effect.
    /// </summary>
    public void MemoryFilesDone()
    {
        if (_done)
        {
            return;
        }
        _done = true;
        Errno cerr = _ar.Close();
        if (cerr != Errno.NOERRNO)
        {
            Log.Warningf($"Async page loading: stateio.AsyncReader.Close failed: {cerr.Message()}");
        }
        _doneCallback?.Invoke(_err);
    }
}
