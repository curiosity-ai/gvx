// Port of the pages file paths of pkg/sentry/pgalloc/save_restore.go:
// SaveOpts, LoadOpts, and AsyncPagesFileSave. AsyncPagesFileLoad is in
// AsyncPageLoad.cs.
//
// Go saves pages on a background goroutine that overlaps the kernel save.
// The port writes the pages file synchronously, inside SaveTo. The pages
// file and the metadata stream hold the same bytes; see
// docs/port/divergences.md.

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
    /// Called with the error, or null, when loading this file ends, whether
    /// or not LoadFrom fails. With a pages file, reading continues after
    /// LoadFrom returns, and the callback runs when it ends.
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
