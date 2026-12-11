// Port of pkg/sentry/fsimpl/overlay/dentry_cache_xplat.go: the least
// recently used list of dentries without references.
using SyncLock = System.Threading.Lock;

namespace Gvx.Sentry.Fsimpl.Overlay;

/// <summary>
/// Dentries without references, most recently used first (Go dentryCache).
/// Mu is a leaf lock ordered after every other overlay lock.
/// </summary>
internal sealed class DentryCache
{
    // The default number of unreferenced dentries kept for later lookups, and
    // the eviction batch size (Go defaultMaxUnusedDentries, unusedEvictBatch).
    public const int DefaultMaxUnusedDentries = 32768;
    public const int UnusedEvictBatch = 64;

    public readonly SyncLock Mu = new();
    public Dentry? Head;
    public Dentry? Tail;
    public int Len;

    // Overrides DefaultMaxUnusedDentries when positive (for tests).
    public int MaxLen;

    // Set once release or a save drain started; dentries that lose their
    // last reference then are destroyed at once.
    public bool Closed;

    public int Limit() => MaxLen > 0 ? MaxLen : DefaultMaxUnusedDentries;

    // Inserts d at the head; d must not be in the cache. Mu must be held.
    public void PushFrontLocked(Dentry d)
    {
        d.UnusedPrev = null;
        d.UnusedNext = Head;
        d.UnusedCached = true;
        if (Head is not null)
        {
            Head.UnusedPrev = d;
        }
        else
        {
            Tail = d;
        }
        Head = d;
        Len++;
    }

    // Takes d out of the cache if it is there. Mu must be held.
    public void RemoveLocked(Dentry d)
    {
        if (!d.UnusedCached)
        {
            return;
        }
        if (d.UnusedPrev is not null)
        {
            d.UnusedPrev.UnusedNext = d.UnusedNext;
        }
        else
        {
            Head = d.UnusedNext;
        }
        if (d.UnusedNext is not null)
        {
            d.UnusedNext.UnusedPrev = d.UnusedPrev;
        }
        else
        {
            Tail = d.UnusedPrev;
        }
        d.UnusedPrev = null;
        d.UnusedNext = null;
        d.UnusedCached = false;
        Len--;
    }

    public void Remove(Dentry d)
    {
        lock (Mu)
        {
            RemoveLocked(d);
        }
    }
}

internal sealed partial class Filesystem
{
    /// <summary>
    /// Moves an unreferenced, live, unwatched non-root dentry to the head of
    /// the cache without RenameMu (Go tryCacheUnused). Returns false when the
    /// caller must lock RenameMu for writing instead.
    /// </summary>
    public bool TryCacheUnused(Dentry d)
    {
        if (d.Vfsd.IsDead() || d.WatchesSize() > 0 || d.Parent is null)
        {
            return false;
        }
        lock (Unused.Mu)
        {
            if (Volatile.Read(ref d.Refs) != 0)
            {
                // A lookup referenced d again, or DestroyLocked marked it.
                return true;
            }
            if (Unused.Closed)
            {
                return false;
            }
            if (!d.UnusedCached && Unused.Len >= Unused.Limit())
            {
                return false;
            }
            Unused.RemoveLocked(d);
            Unused.PushFrontLocked(d);
            return true;
        }
    }

    /// <summary>
    /// Keeps d at the head of the cache and destroys a batch of the least
    /// recently used dentries when the cache is over its limit (Go
    /// cacheOrDestroyLocked). RenameMu is locked for writing; d.Refs == 0.
    /// </summary>
    public void CacheOrDestroyLocked(IContext ctx, Dentry d)
    {
        if (!d.Vfsd.IsDead() && d.WatchesSize() > 0)
        {
            Unused.Remove(d);
            return;
        }
        if (d.Vfsd.IsDead() || d.Parent is null)
        {
            d.DestroyLocked(ctx);
            return;
        }

        Dentry[]? victims = null;
        int nVictims = 0;
        lock (Unused.Mu)
        {
            if (Volatile.Read(ref d.Refs) != 0)
            {
                return;
            }
            if (Unused.Closed)
            {
                goto destroy;
            }
            Unused.RemoveLocked(d);
            Unused.PushFrontLocked(d);
            int limit = Unused.Limit();
            if (Unused.Len > limit)
            {
                int batch = Math.Min(DentryCache.UnusedEvictBatch, Math.Max(1, limit / 4));
                int target = Math.Max(Unused.Len - limit, batch);
                victims = new Dentry[target];
                while (nVictims < target && Unused.Tail is not null && !ReferenceEquals(Unused.Tail, d))
                {
                    Dentry victim = Unused.Tail;
                    Unused.RemoveLocked(victim);
                    victims[nVictims++] = victim;
                }
            }
        }

        for (int i = 0; i < nVictims; i++)
        {
            Dentry victim = victims![i];
            // A lookup can reference a cached dentry; it returns to the cache
            // when it loses that reference.
            if (Volatile.Read(ref victim.Refs) == 0 && (victim.Vfsd.IsDead() || victim.WatchesSize() == 0))
            {
                victim.DestroyLocked(ctx);
            }
        }
        return;

    destroy:
        d.DestroyLocked(ctx);
    }

    // Destroys every cached dentry and stops caching (Go
    // evictUnusedDentries). The cache holds references on parents and through
    // them on the layers, so release must empty it.
    public void EvictUnusedDentries(IContext ctx) => DrainUnusedDentries(ctx, true);

    public void DrainUnusedDentries(IContext ctx, bool closeCache)
    {
        RenameMu.Lock();
        try
        {
            Unused.Mu.Enter();
            bool wasClosed = Unused.Closed;
            Unused.Closed = true;
            while (true)
            {
                Dentry? victim = Unused.Tail;
                if (victim is null)
                {
                    break;
                }
                Unused.RemoveLocked(victim);
                Unused.Mu.Exit();
                if (Volatile.Read(ref victim.Refs) == 0 && (closeCache || victim.Vfsd.IsDead() || victim.WatchesSize() == 0))
                {
                    victim.DestroyLocked(ctx);
                }
                Unused.Mu.Enter();
            }
            if (!closeCache)
            {
                Unused.Closed = wasClosed;
            }
            Unused.Mu.Exit();
        }
        finally
        {
            RenameMu.Unlock();
        }
    }
}
