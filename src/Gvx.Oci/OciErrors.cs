// Sentinel errors and error wrapping of pkg/oci (reference.go, registry.go,
// pull.go, cache.go, store.go, credentials.go), plus the os errors that the
// cache reports.

namespace Gvx.Oci;

/// <summary>A Go sentinel error (errors.New) that callers compare with errors.Is.</summary>
public sealed class OciSentinel(string message) : OciException(message)
{
}

/// <summary>
/// A Go error that wraps several errors (fmt.Errorf with several %w, or
/// errors.Join). InnerException is the first wrapped error.
/// </summary>
public sealed class OciMultiException(string message, Exception[] wrapped) : OciException(message, wrapped.Length > 0 ? wrapped[0] : null)
{
    /// <summary>The wrapped errors in order.</summary>
    public IReadOnlyList<Exception> Wrapped { get; } = wrapped;
}

/// <summary>StatusError: an unexpected HTTP status from a registry.</summary>
public sealed class StatusException(string url, int statusCode) : OciException($"oci: request {url} returned HTTP {statusCode}")
{
    /// <summary>The URL of the request.</summary>
    public string Url { get; } = url;

    /// <summary>The HTTP status code.</summary>
    public int StatusCode { get; } = statusCode;
}

/// <summary>An *os.PathError or *os.LinkError: "op path: text". IsNotExist reports ENOENT.</summary>
public sealed class OciPathException(string message, bool notExist, Exception? inner = null) : IOException(message, inner)
{
    /// <summary>Reports whether the error is os.ErrNotExist.</summary>
    public bool NotExist { get; } = notExist;
}

/// <summary>The sentinel errors of pkg/oci.</summary>
public static class OciErrors
{
    /// <summary>ErrInvalidReference.</summary>
    public static readonly OciSentinel ErrInvalidReference = new("oci: invalid image reference");

    /// <summary>ErrAuthRequired.</summary>
    public static readonly OciSentinel ErrAuthRequired = new("oci: registry requires authentication");

    /// <summary>ErrDigestMismatch. DigestMismatchException values match it too.</summary>
    public static readonly OciSentinel ErrDigestMismatch = new("oci: content digest mismatch");

    /// <summary>ErrLimitExceeded. LimitException values match it.</summary>
    public static readonly OciSentinel ErrLimitExceeded = new("oci: size limit exceeded");

    /// <summary>ErrSchema1Unsupported.</summary>
    public static readonly OciSentinel ErrSchema1Unsupported = new("oci: image uses Docker manifest schema 1, which is not supported; rebuild or re-push it with a current Docker");

    /// <summary>ErrNotCached.</summary>
    public static readonly OciSentinel ErrNotCached = new("oci: image is not in the layer cache");

    /// <summary>ErrCacheCorrupt.</summary>
    public static readonly OciSentinel ErrCacheCorrupt = new("oci: cached layer failed its integrity check");

    /// <summary>ErrAmbiguousImage.</summary>
    public static readonly OciSentinel ErrAmbiguousImage = new("oci: the image ID prefix matches several images");

    /// <summary>ErrNoRegistrySource.</summary>
    public static readonly OciSentinel ErrNoRegistrySource = new("oci: the image has no registry source for its original layers");

    /// <summary>ErrLoginRejected.</summary>
    public static readonly OciSentinel ErrLoginRejected = new("oci: the registry rejected the credentials");

    /// <summary>errors.Is(e, target), following InnerException and multi-error wraps.</summary>
    public static bool Is(Exception? e, Exception target)
    {
        if (e is null)
        {
            return false;
        }
        if (ReferenceEquals(e, target))
        {
            return true;
        }
        if (ReferenceEquals(target, ErrDigestMismatch) && e is DigestMismatchException)
        {
            return true;
        }
        if (ReferenceEquals(target, ErrLimitExceeded) && e is LimitException)
        {
            return true;
        }
        if (e is OciMultiException m)
        {
            foreach (Exception w in m.Wrapped)
            {
                if (Is(w, target))
                {
                    return true;
                }
            }
            return false;
        }
        return Is(e.InnerException, target);
    }

    /// <summary>errors.Is(e, os.ErrNotExist).</summary>
    public static bool IsNotExist(Exception? e)
    {
        for (; e is not null; e = e.InnerException)
        {
            switch (e)
            {
                case OciPathException p:
                    return p.NotExist;
                case FileNotFoundException or DirectoryNotFoundException:
                    return true;
                case OciMultiException m:
                    foreach (Exception w in m.Wrapped)
                    {
                        if (IsNotExist(w))
                        {
                            return true;
                        }
                    }
                    return false;
            }
        }
        return false;
    }

    /// <summary>errors.As(e, &amp;*StatusError).</summary>
    public static StatusException? AsStatus(Exception? e)
    {
        for (; e is not null; e = e.InnerException)
        {
            if (e is StatusException s)
            {
                return s;
            }
        }
        return null;
    }

    /// <summary>fmt.Errorf with one %w: message is the full text.</summary>
    public static OciException Wrap(string message, Exception inner) => new(message, inner);

    /// <summary>fmt.Errorf with several %w.</summary>
    public static OciException Wrap(string message, params Exception[] wrapped) => new OciMultiException(message, wrapped);

    /// <summary>errors.Join: null when errs holds no error.</summary>
    public static Exception? Join(IEnumerable<Exception?> errs)
    {
        var list = new List<Exception>();
        foreach (Exception? e in errs)
        {
            if (e is not null)
            {
                list.Add(e);
            }
        }
        if (list.Count == 0)
        {
            return null;
        }
        return new OciMultiException(string.Join("\n", list.Select(x => x.Message)), [.. list]);
    }

    /// <summary>
    /// Converts a .NET file system exception into Go's *os.PathError text
    /// ("op path: errno text").
    /// </summary>
    public static OciPathException PathError(string op, string path, Exception e)
    {
        if (e is OciPathException p)
        {
            return p;
        }
        bool notExist = e is FileNotFoundException or DirectoryNotFoundException;
        string text = notExist ? "no such file or directory"
            : e is UnauthorizedAccessException ? "permission denied"
            : e.Message;
        return new OciPathException($"{op} {path}: {text}", notExist, e);
    }

    /// <summary>An *os.LinkError: "op old new: text".</summary>
    public static OciPathException LinkError(string op, string oldPath, string newPath, Exception e)
    {
        bool notExist = e is FileNotFoundException or DirectoryNotFoundException;
        string text = notExist ? "no such file or directory"
            : e is UnauthorizedAccessException ? "permission denied"
            : e.Message;
        return new OciPathException($"{op} {oldPath} {newPath}: {text}", notExist, e);
    }
}
