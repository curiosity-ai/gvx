// Port of golang.zx2c4.com/wireguard/ratelimiter/ratelimiter.go.

namespace Gvx.Wireguard;

/// <summary>A per-source token bucket for handshakes under load (Ratelimiter).</summary>
public sealed class Ratelimiter
{
    private const long PacketsPerSecond = 20;
    private const long PacketsBurstable = 5;
    private const long GarbageCollectTime = 1_000_000_000;
    private const long PacketCost = 1_000_000_000 / PacketsPerSecond;
    private const long MaxTokens = PacketCost * PacketsBurstable;

    private sealed class Entry
    {
        public readonly Lock Mu = new();
        public long LastTime;
        public long Tokens;
    }

    private Gvx.Sync.RWMutex _mu;
    private Dictionary<GoNetip.Addr, Entry> _table = [];
    private IClock _clock = SystemClock.Instance;
    private IClockTimer? _ticker;
    private bool _tickerOn;
    private bool _closed;

    /// <summary>Starts the limiter on clock (Init; Go's timeNow seam).</summary>
    public void Init(IClock clock)
    {
        _mu.Lock();
        _clock = clock;
        _ticker?.Stop();
        _closed = false;
        _tickerOn = false;
        _table = [];
        IClockTimer? t = null;
        t = clock.NewTimer(() => Tick(t!));
        _ticker = t;
        _mu.Unlock();
    }

    private void Tick(IClockTimer t)
    {
        _mu.Lock();
        bool stop = _closed || t != _ticker;
        _mu.Unlock();
        if (stop)
        {
            return;
        }
        bool empty = Cleanup();
        _mu.Lock();
        if (!empty && !_closed && t == _ticker)
        {
            t.Reset(1_000_000_000);
        }
        else
        {
            _tickerOn = false;
        }
        _mu.Unlock();
    }

    /// <summary>Stops the cleanup ticker (Close).</summary>
    public void Close()
    {
        _mu.Lock();
        _closed = true;
        _ticker?.Stop();
        _mu.Unlock();
    }

    private bool Cleanup()
    {
        _mu.Lock();
        try
        {
            List<GoNetip.Addr>? dead = null;
            foreach (KeyValuePair<GoNetip.Addr, Entry> kv in _table)
            {
                lock (kv.Value.Mu)
                {
                    if (_clock.Now() - kv.Value.LastTime > GarbageCollectTime)
                    {
                        (dead ??= []).Add(kv.Key);
                    }
                }
            }
            if (dead is not null)
            {
                foreach (GoNetip.Addr a in dead)
                {
                    _table.Remove(a);
                }
            }
            return _table.Count == 0;
        }
        finally
        {
            _mu.Unlock();
        }
    }

    /// <summary>Reports whether a handshake from ip may proceed (Allow).</summary>
    public bool Allow(GoNetip.Addr ip)
    {
        _mu.RLock();
        _table.TryGetValue(ip, out Entry? entry);
        _mu.RUnlock();
        if (entry is null)
        {
            entry = new Entry { Tokens = MaxTokens - PacketCost, LastTime = _clock.Now() };
            _mu.Lock();
            _table[ip] = entry;
            if (_table.Count == 1 && !_closed && !_tickerOn)
            {
                _tickerOn = true;
                _ticker?.Reset(1_000_000_000);
            }
            _mu.Unlock();
            return true;
        }
        lock (entry.Mu)
        {
            long now = _clock.Now();
            entry.Tokens += now - entry.LastTime;
            entry.LastTime = now;
            if (entry.Tokens > MaxTokens)
            {
                entry.Tokens = MaxTokens;
            }
            if (entry.Tokens > PacketCost)
            {
                entry.Tokens -= PacketCost;
                return true;
            }
            return false;
        }
    }
}
