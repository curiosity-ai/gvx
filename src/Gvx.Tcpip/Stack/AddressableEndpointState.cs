// Port of pkg/tcpip/stack/addressable_endpoint_state.go and address_state_refs.go.

using Gvx.Refs;
using Gvx.Sync;

namespace Gvx.Tcpip.Stack;

/// <summary>Options of an <see cref="AddressableEndpointState"/> (stack.AddressableEndpointStateOptions).</summary>
public struct AddressableEndpointStateOptions
{
    /// <summary>Hides addresses while the network endpoint is disabled.</summary>
    public bool HiddenWhileDisabled;
}

/// <summary>The address state of a network endpoint (stack.AddressableEndpointState).</summary>
public sealed class AddressableEndpointState : IAddressableEndpoint
{
    internal INetworkEndpoint NetworkEndpoint = null!;
    internal AddressableEndpointStateOptions Options;
    internal RWMutex _mu;
    internal Dictionary<Address, AddressState> _endpoints = [];
    internal readonly List<AddressState> _primary = [];

    /// <summary>
    /// The capacity Go's primary slice has, which a checkpoint saves: appends
    /// grow it by Go's rules, and removals keep it.
    /// </summary>
    internal long PrimaryCap;

    /// <summary>Initializes the state for networkEndpoint (Init).</summary>
    public void Init(INetworkEndpoint networkEndpoint, AddressableEndpointStateOptions options)
    {
        NetworkEndpoint = networkEndpoint;
        Options = options;
        _mu.Lock();
        _endpoints = [];
        _mu.Unlock();
    }

    internal static AddressLifetimes Sanitize(AddressLifetimes l) => l.Deprecated ? l with { PreferredUntil = default } : l;

    /// <summary>Notifies dispatchers after the network endpoint is enabled or disabled.</summary>
    public void OnNetworkEndpointEnabledChanged()
    {
        _mu.RLock();
        try
        {
            foreach (AddressState ep in _endpoints.Values)
            {
                ep.Mu.Lock();
                ep.NotifyChangedLocked();
                ep.Mu.Unlock();
            }
        }
        finally
        {
            _mu.RUnlock();
        }
    }

    /// <summary>The endpoint of addr without taking a reference, or null.</summary>
    public IAddressEndpoint? GetAddress(Address addr)
    {
        _mu.RLock();
        try
        {
            return _endpoints.TryGetValue(addr, out AddressState? ep) ? ep : null;
        }
        finally
        {
            _mu.RUnlock();
        }
    }

    /// <summary>Calls f for each endpoint until it returns false.</summary>
    public void ForEachEndpoint(Func<IAddressEndpoint, bool> f)
    {
        _mu.RLock();
        try
        {
            foreach (AddressState ep in _endpoints.Values)
            {
                if (!f(ep))
                {
                    return;
                }
            }
        }
        finally
        {
            _mu.RUnlock();
        }
    }

    /// <summary>Calls f for each primary endpoint until it returns false.</summary>
    public void ForEachPrimaryEndpoint(Func<IAddressEndpoint, bool> f)
    {
        _mu.RLock();
        try
        {
            foreach (AddressState ep in _primary)
            {
                if (!f(ep))
                {
                    return;
                }
            }
        }
        finally
        {
            _mu.RUnlock();
        }
    }

    private void ReleaseAddressStateLocked(AddressState addrState)
    {
        _primary.Remove(addrState);
        _endpoints.Remove(addrState.Addr.Address);
    }

    public Error? AddAndAcquirePermanentAddress(AddressWithPrefix addr, AddressProperties properties, out IAddressEndpoint? ep) =>
        AddAndAcquireAddress(addr, properties, AddressKind.Permanent, out ep);

    public Error? AddAndAcquireTemporaryAddress(AddressWithPrefix addr, PrimaryEndpointBehavior peb, out IAddressEndpoint? ep) =>
        AddAndAcquireAddress(addr, new AddressProperties { PEB = peb }, AddressKind.Temporary, out ep);

    /// <summary>Adds addr, or promotes a temporary address to permanent, and takes a reference.</summary>
    public Error? AddAndAcquireAddress(AddressWithPrefix addr, AddressProperties properties, AddressKind kind, out IAddressEndpoint? ep)
    {
        _mu.Lock();
        try
        {
            Error? err = AddAndAcquireAddressLocked(addr, properties, kind, out AddressState? s);
            ep = s;
            return err;
        }
        finally
        {
            _mu.Unlock();
        }
    }

    private Error? AddAndAcquireAddressLocked(AddressWithPrefix addr, AddressProperties properties, AddressKind kind, out AddressState? result)
    {
        result = null;
        bool permanent;
        switch (kind)
        {
            case AddressKind.PermanentExpired:
                throw new InvalidOperationException($"cannot add address {addr} in PermanentExpired state");
            case AddressKind.Permanent:
            case AddressKind.PermanentTentative:
                permanent = true;
                break;
            case AddressKind.Temporary:
                permanent = false;
                break;
            default:
                throw new InvalidOperationException($"unknown address kind: {(long)kind}");
        }

        bool attemptAddToPrimary = true;
        if (_endpoints.TryGetValue(addr.Address, out AddressState? addrState))
        {
            if (!permanent)
            {
                return ErrDuplicateAddress.Instance;
            }
            addrState.Mu.RLock();
            if (addrState.Refs.ReadRefs() == 0)
            {
                addrState.Mu.RUnlock();
                throw new InvalidOperationException($"found an address that should have been released (ref count == 0); address = {addrState.Addr}");
            }
            bool isPermanent = addrState.Kind.IsPermanent();
            addrState.Mu.RUnlock();
            if (isPermanent)
            {
                return ErrDuplicateAddress.Instance;
            }
            int i = _primary.IndexOf(addrState);
            if (i >= 0)
            {
                switch (properties.PEB)
                {
                    case PrimaryEndpointBehavior.CanBePrimaryEndpoint:
                        attemptAddToPrimary = false;
                        break;
                    case PrimaryEndpointBehavior.FirstPrimaryEndpoint:
                        if (i == 0)
                        {
                            attemptAddToPrimary = false;
                        }
                        else
                        {
                            _primary.RemoveAt(i);
                        }
                        break;
                    case PrimaryEndpointBehavior.NeverPrimaryEndpoint:
                        _primary.RemoveAt(i);
                        break;
                    default:
                        throw new InvalidOperationException($"unrecognized primary endpoint behaviour = {(long)properties.PEB}");
                }
            }
            addrState.Refs.IncRef(addrState);
        }
        else
        {
            addrState = new AddressState(this, addr, properties.Temporary);
            addrState.Refs.InitRefs(addrState);
            _endpoints[addr.Address] = addrState;
            addrState.Kind = AddressKind.Temporary;
        }

        addrState.Mu.Lock();
        try
        {
            if (permanent)
            {
                if (addrState.Kind.IsPermanent())
                {
                    throw new InvalidOperationException($"only non-permanent addresses should be promoted to permanent; address = {addrState.Addr}");
                }
                addrState.Refs.IncRef(addrState);
                addrState.Kind = kind;
            }
            addrState.ConfigTypeValue = properties.ConfigType;
            addrState.LifetimesValue = Sanitize(properties.Lifetimes);
            addrState.Disp = properties.Disp;

            if (attemptAddToPrimary)
            {
                switch (properties.PEB)
                {
                    case PrimaryEndpointBehavior.NeverPrimaryEndpoint:
                        break;
                    case PrimaryEndpointBehavior.CanBePrimaryEndpoint:
                        if (_primary.Count == PrimaryCap)
                        {
                            PrimaryCap = GoSliceGrowth.Cap(PrimaryCap, _primary.Count + 1, 8, false);
                        }
                        _primary.Add(addrState);
                        break;
                    case PrimaryEndpointBehavior.FirstPrimaryEndpoint:
                        // Go prepends to a new one-element slice when the
                        // slice is full, and shifts in place otherwise.
                        if (_primary.Count == PrimaryCap)
                        {
                            PrimaryCap = _primary.Count == 0 ? 1 : GoSliceGrowth.Cap(1, _primary.Count + 1, 8, false);
                        }
                        _primary.Insert(0, addrState);
                        break;
                    default:
                        throw new InvalidOperationException($"unrecognized primary endpoint behaviour = {(long)properties.PEB}");
                }
            }
            addrState.NotifyChangedLocked();
        }
        finally
        {
            addrState.Mu.Unlock();
        }
        result = addrState;
        return null;
    }

    public Error? RemovePermanentAddress(Address addr)
    {
        _mu.Lock();
        try
        {
            return _endpoints.TryGetValue(addr, out AddressState? s)
                ? RemovePermanentEndpointLocked(s, AddressRemovalReason.AddressRemovalManualAction)
                : ErrBadLocalAddress.Instance;
        }
        finally
        {
            _mu.Unlock();
        }
    }

    /// <summary>Removes a permanent endpoint of this state.</summary>
    public Error? RemovePermanentEndpoint(IAddressEndpoint ep, AddressRemovalReason reason)
    {
        if (ep is not AddressState s || s.Owner != this)
        {
            return ErrInvalidEndpointState.Instance;
        }
        _mu.Lock();
        try
        {
            return RemovePermanentEndpointLocked(s, reason);
        }
        finally
        {
            _mu.Unlock();
        }
    }

    private Error? RemovePermanentEndpointLocked(AddressState addrState, AddressRemovalReason reason)
    {
        if (!addrState.GetKind().IsPermanent())
        {
            return ErrBadLocalAddress.Instance;
        }
        addrState.Remove(reason);
        DecAddressRefLocked(addrState);
        return null;
    }

    internal void DecAddressRef(AddressState addrState)
    {
        _mu.Lock();
        try
        {
            DecAddressRefLocked(addrState);
        }
        finally
        {
            _mu.Unlock();
        }
    }

    private void DecAddressRefLocked(AddressState addrState)
    {
        if (!addrState.Refs.DecRef(addrState))
        {
            return;
        }
        addrState.Mu.Lock();
        try
        {
            if (addrState.Kind.IsPermanent())
            {
                throw new InvalidOperationException($"permanent addresses should be removed through the AddressableEndpoint: addr = {addrState.Addr}, kind = {(long)addrState.Kind}");
            }
            ReleaseAddressStateLocked(addrState);
        }
        finally
        {
            addrState.Mu.Unlock();
        }
    }

    public Error? SetDeprecated(Address addr, bool deprecated)
    {
        _mu.RLock();
        try
        {
            if (!_endpoints.TryGetValue(addr, out AddressState? s))
            {
                return ErrBadLocalAddress.Instance;
            }
            s.SetDeprecated(deprecated);
            return null;
        }
        finally
        {
            _mu.RUnlock();
        }
    }

    public Error? SetLifetimes(Address addr, AddressLifetimes lifetimes)
    {
        _mu.RLock();
        try
        {
            if (!_endpoints.TryGetValue(addr, out AddressState? s))
            {
                return ErrBadLocalAddress.Instance;
            }
            s.SetLifetimes(lifetimes);
            return null;
        }
        finally
        {
            _mu.RUnlock();
        }
    }

    public AddressWithPrefix MainAddress()
    {
        _mu.RLock();
        try
        {
            AddressState? ep = AcquirePrimaryAddressRLocked(default, default, s => s.GetKind() switch
            {
                AddressKind.Permanent => NetworkEndpoint.Enabled() || !Options.HiddenWhileDisabled,
                AddressKind.PermanentTentative or AddressKind.PermanentExpired or AddressKind.Temporary => false,
                AddressKind k => throw new InvalidOperationException($"unknown address kind: {(long)k}"),
            });
            if (ep is null)
            {
                return default;
            }
            AddressWithPrefix addr = ep.AddressWithPrefix();
            ep.DecRefMustNotFree();
            return addr;
        }
        finally
        {
            _mu.RUnlock();
        }
    }

    private AddressState? AcquirePrimaryAddressRLocked(Address remoteAddr, Address srcHint, Func<AddressState, bool> isValid)
    {
        if (remoteAddr.Len() == Header.Header.IPv4AddressSize && remoteAddr != default)
        {
            AddressState? best = null;
            byte bestLen = 0;
            foreach (AddressState state in _primary)
            {
                if (!isValid(state))
                {
                    continue;
                }
                if (state.Addr.Address == srcHint && srcHint != default)
                {
                    best = state;
                    break;
                }
                byte stateLen = state.Addr.Address.MatchingPrefix(remoteAddr);
                if (best is null || bestLen < stateLen)
                {
                    best = state;
                    bestLen = stateLen;
                }
            }
            if (best is not null && best.TryIncRef())
            {
                return best;
            }
        }

        AddressState? deprecatedEndpoint = null;
        foreach (AddressState ep in _primary)
        {
            if (!isValid(ep))
            {
                continue;
            }
            if (!ep.Deprecated())
            {
                if (ep.TryIncRef())
                {
                    deprecatedEndpoint?.DecRefMustNotFree();
                    return ep;
                }
            }
            else if (deprecatedEndpoint is null && ep.TryIncRef())
            {
                deprecatedEndpoint = ep;
            }
        }
        return deprecatedEndpoint;
    }

    /// <summary>
    /// The endpoint of localAddr, or one that f accepts; with allowTemp, adds a
    /// temporary address when none exists. readOnly skips the reference.
    /// </summary>
    public IAddressEndpoint? AcquireAssignedAddressOrMatching(Address localAddr, Func<IAddressEndpoint, bool>? f, bool allowTemp, PrimaryEndpointBehavior tempPEB, bool readOnly)
    {
        var m = new FuncAddressMatcher(f);
        return AcquireAssignedAddressOrMatching(localAddr, ref m, allowTemp, tempPEB, readOnly);
    }

    private readonly struct FuncAddressMatcher(Func<IAddressEndpoint, bool>? f) : IAddressMatcher
    {
        public bool HasMatcher => f is not null;

        public bool Match(IAddressEndpoint ep) => f!(ep);
    }

    /// <summary>Like the delegate overload, with a struct matcher that the JIT specializes.</summary>
    public IAddressEndpoint? AcquireAssignedAddressOrMatching<TMatcher>(Address localAddr, ref TMatcher f, bool allowTemp, PrimaryEndpointBehavior tempPEB, bool readOnly)
        where TMatcher : struct, IAddressMatcher
    {
        AddressState? Lookup(ref TMatcher f)
        {
            if (_endpoints.TryGetValue(localAddr, out AddressState? s))
            {
                if (!s.IsAssigned(allowTemp))
                {
                    return null;
                }
                if (!readOnly && !s.TryIncRef())
                {
                    throw new InvalidOperationException($"failed to increase the reference count for address = {s.Addr}");
                }
                return s;
            }
            if (f.HasMatcher)
            {
                foreach (AddressState s2 in _endpoints.Values)
                {
                    if (s2.IsAssigned(allowTemp) && f.Match(s2))
                    {
                        if (!readOnly && !s2.TryIncRef())
                        {
                            continue;
                        }
                        return s2;
                    }
                }
            }
            return null;
        }

        _mu.RLock();
        AddressState? ep;
        try
        {
            ep = Lookup(ref f);
        }
        finally
        {
            _mu.RUnlock();
        }
        if (ep is not null)
        {
            return ep;
        }
        if (!allowTemp)
        {
            return null;
        }

        _mu.Lock();
        try
        {
            ep = Lookup(ref f);
            if (ep is not null)
            {
                return ep;
            }
            if (!NetworkEndpoint.Enabled())
            {
                return null;
            }
            AddressWithPrefix addr = localAddr.WithPrefix();
            Error? err = AddAndAcquireAddressLocked(addr, new AddressProperties { PEB = tempPEB, Temporary = true }, AddressKind.Temporary, out ep);
            if (err is not null)
            {
                throw new InvalidOperationException($"a.addAndAcquireAddressLocked({addr}, AddressProperties{{PEB: {tempPEB.String()}}}, false): {err}");
            }
            if (ep is null)
            {
                return null;
            }
            if (readOnly)
            {
                DecAddressRefLocked(ep);
            }
            return ep;
        }
        finally
        {
            _mu.Unlock();
        }
    }

    public IAddressEndpoint? AcquireAssignedAddress(Address localAddr, bool allowTemp, PrimaryEndpointBehavior tempPEB, bool readOnly)
    {
        var m = new FuncAddressMatcher(null);
        return AcquireAssignedAddressOrMatching(localAddr, ref m, allowTemp, tempPEB, readOnly);
    }

    public IAddressEndpoint? AcquireOutgoingPrimaryAddress(Address remoteAddr, Address srcHint, bool allowExpired)
    {
        _mu.Lock();
        try
        {
            return AcquirePrimaryAddressRLocked(remoteAddr, srcHint, s => s.IsAssigned(allowExpired));
        }
        finally
        {
            _mu.Unlock();
        }
    }

    public List<AddressWithPrefix> PrimaryAddresses()
    {
        _mu.RLock();
        try
        {
            var addrs = new List<AddressWithPrefix>();
            if (Options.HiddenWhileDisabled && !NetworkEndpoint.Enabled())
            {
                return addrs;
            }
            foreach (AddressState ep in _primary)
            {
                switch (ep.GetKind())
                {
                    case AddressKind.PermanentTentative:
                    case AddressKind.PermanentExpired:
                    case AddressKind.Temporary:
                        continue;
                    case AddressKind.Permanent:
                        break;
                    case AddressKind k:
                        throw new InvalidOperationException($"address {ep.AddressWithPrefix()} has unknown kind {(long)k}");
                }
                addrs.Add(ep.AddressWithPrefix());
            }
            return addrs;
        }
        finally
        {
            _mu.RUnlock();
        }
    }

    /// <summary>The permanent addresses, in insertion order (Go map order is random).</summary>
    public List<AddressWithPrefix> PermanentAddresses()
    {
        _mu.RLock();
        try
        {
            var addrs = new List<AddressWithPrefix>();
            foreach (AddressState ep in _endpoints.Values)
            {
                if (ep.GetKind().IsPermanent())
                {
                    addrs.Add(ep.AddressWithPrefix());
                }
            }
            return addrs;
        }
        finally
        {
            _mu.RUnlock();
        }
    }

    /// <summary>Information on the permanent addresses (Go map order is random).</summary>
    public List<AddressInfo> AddressInfos()
    {
        _mu.RLock();
        try
        {
            var infos = new List<AddressInfo>();
            foreach (AddressState ep in _endpoints.Values)
            {
                switch (ep.GetKind())
                {
                    case AddressKind.Permanent:
                    case AddressKind.PermanentTentative:
                        break;
                    case AddressKind.Temporary:
                    case AddressKind.PermanentExpired:
                        continue;
                    case AddressKind k:
                        throw new InvalidOperationException($"address {ep.AddressWithPrefix()} has unknown kind {(long)k}");
                }
                MonotonicTime validUntil = ep.Lifetimes().ValidUntil;
                infos.Add(new AddressInfo(ep.AddressWithPrefix(), !ep.Temporary() && (validUntil == default || validUntil == MonotonicTime.MonotonicTimeInfinite())));
            }
            return infos;
        }
        finally
        {
            _mu.RUnlock();
        }
    }

    /// <summary>Removes every permanent address (Cleanup).</summary>
    public void Cleanup()
    {
        _mu.Lock();
        try
        {
            foreach (AddressState ep in _endpoints.Values.ToArray())
            {
                Error? err = RemovePermanentEndpointLocked(ep, AddressRemovalReason.AddressRemovalInterfaceRemoved);
                if (err is not null and not ErrBadLocalAddress)
                {
                    throw new InvalidOperationException($"unexpected error from removePermanentEndpointLocked({ep.Addr}): {err}");
                }
            }
        }
        finally
        {
            _mu.Unlock();
        }
    }
}

/// <summary>An address of an <see cref="AddressableEndpointState"/> (stack.addressState).</summary>
internal sealed class AddressState(AddressableEndpointState owner, AddressWithPrefix addr, bool temporary) : IAddressEndpoint, ICheckedObject
{
    internal readonly AddressableEndpointState Owner = owner;
    internal readonly AddressWithPrefix Addr = addr;
    internal readonly Subnet _subnet = addr.Subnet();
    internal readonly bool _temporary = temporary;
    internal RWMutex Mu;
    internal AtomicRefCount Refs;

    // Guarded by Mu.
    internal AddressKind Kind;
    internal AddressConfigType ConfigTypeValue;
    internal AddressLifetimes LifetimesValue;
    internal IAddressDispatcher? Disp;

    public string RefType() => "stack.addressState";

    public string LeakMessage() => AtomicRefCount.LeakMessage(this, Refs.ReadRefs());

    public bool LogRefs() => false;

    public AddressWithPrefix AddressWithPrefix() => Addr;

    public Subnet Subnet() => _subnet;

    public AddressKind GetKind()
    {
        Mu.RLock();
        AddressKind k = Kind;
        Mu.RUnlock();
        return k;
    }

    public void SetKind(AddressKind kind)
    {
        Mu.Lock();
        try
        {
            AddressKind prevKind = Kind;
            Kind = kind;
            if (kind == AddressKind.PermanentExpired)
            {
                NotifyRemovedLocked(AddressRemovalReason.AddressRemovalManualAction);
            }
            else if (prevKind != kind && Owner.NetworkEndpoint.Enabled())
            {
                NotifyChangedLocked();
            }
        }
        finally
        {
            Mu.Unlock();
        }
    }

    private void NotifyRemovedLocked(AddressRemovalReason reason)
    {
        if (Disp is { } d)
        {
            d.OnRemoved(reason);
            Disp = null;
        }
    }

    internal void Remove(AddressRemovalReason reason)
    {
        Mu.Lock();
        Kind = AddressKind.PermanentExpired;
        NotifyRemovedLocked(reason);
        Mu.Unlock();
    }

    public bool IsAssigned(bool allowExpired)
    {
        if (Owner.Options.HiddenWhileDisabled && !Owner.NetworkEndpoint.Enabled())
        {
            return false;
        }
        return GetKind() switch
        {
            AddressKind.PermanentTentative => false,
            AddressKind.PermanentExpired => allowExpired,
            AddressKind.Permanent or AddressKind.Temporary => true,
            AddressKind k => throw new InvalidOperationException($"address {Addr} has unknown kind {(long)k}"),
        };
    }

    public bool TryIncRef() => Refs.TryIncRef(this);

    public void DecRef() => Owner.DecAddressRef(this);

    internal void DecRefMustNotFree()
    {
        if (Refs.DecRef(this))
        {
            throw new InvalidOperationException($"cannot decrease addressState {Addr} without freeing the endpoint");
        }
    }

    public AddressConfigType ConfigType()
    {
        Mu.RLock();
        AddressConfigType t = ConfigTypeValue;
        Mu.RUnlock();
        return t;
    }

    internal void NotifyChangedLocked()
    {
        if (Disp is null)
        {
            return;
        }
        AddressAssignmentState state = AddressAssignmentState.AddressDisabled;
        if (Owner.NetworkEndpoint.Enabled())
        {
            switch (Kind)
            {
                case AddressKind.Permanent:
                    state = AddressAssignmentState.AddressAssigned;
                    break;
                case AddressKind.PermanentTentative:
                    state = AddressAssignmentState.AddressTentative;
                    break;
                case AddressKind.Temporary:
                case AddressKind.PermanentExpired:
                    return;
                default:
                    throw new InvalidOperationException($"unrecognized address kind = {(long)Kind}");
            }
        }
        Disp.OnChanged(LifetimesValue, state);
    }

    public void SetDeprecated(bool d)
    {
        Mu.Lock();
        try
        {
            bool changed = false;
            if (LifetimesValue.Deprecated != d)
            {
                LifetimesValue = LifetimesValue with { Deprecated = d };
                changed = true;
            }
            if (d)
            {
                LifetimesValue = LifetimesValue with { PreferredUntil = default };
            }
            if (changed)
            {
                NotifyChangedLocked();
            }
        }
        finally
        {
            Mu.Unlock();
        }
    }

    public bool Deprecated()
    {
        Mu.RLock();
        bool d = LifetimesValue.Deprecated;
        Mu.RUnlock();
        return d;
    }

    public void SetLifetimes(AddressLifetimes lifetimes)
    {
        Mu.Lock();
        try
        {
            lifetimes = AddressableEndpointState.Sanitize(lifetimes);
            bool changed = LifetimesValue != lifetimes;
            LifetimesValue = lifetimes;
            if (changed)
            {
                NotifyChangedLocked();
            }
        }
        finally
        {
            Mu.Unlock();
        }
    }

    public AddressLifetimes Lifetimes()
    {
        Mu.RLock();
        AddressLifetimes l = LifetimesValue;
        Mu.RUnlock();
        return l;
    }

    public bool Temporary() => _temporary;

    public void RegisterDispatcher(IAddressDispatcher? disp)
    {
        Mu.Lock();
        try
        {
            if (disp is not null)
            {
                Disp = disp;
                NotifyChangedLocked();
            }
        }
        finally
        {
            Mu.Unlock();
        }
    }
}

/// <summary>Matches address endpoints for AcquireAssignedAddressOrMatching without a delegate.</summary>
public interface IAddressMatcher
{
    /// <summary>False when there is no matcher (a nil func in Go).</summary>
    bool HasMatcher { get; }

    bool Match(IAddressEndpoint ep);
}
