// Port of pkg/tcpip/network/ipv6/ndp.go and
// dhcpv6configurationfromndpra_string.go: Neighbor Discovery (RFC 4861)
// router and prefix discovery, Duplicate Address Detection, and stateless
// address autoconfiguration (RFC 4862) with temporary addresses (RFC 4941).
//
// Go keeps the NDP state in maps of value structs and copies them in and
// out. Here the maps hold classes. Where Go acts on a stale copy, the port
// reads the field before the call that would change it.

using System.Runtime.CompilerServices;
using Gvx.Tcpip.Header;
using Gvx.Tcpip.Network.Internal.Ip;
using Gvx.Tcpip.Stack;
using Gvx.Time;
using H = Gvx.Tcpip.Header.Header;

namespace Gvx.Tcpip.Network.Ipv6;

/// <summary>An endpoint that supports NDP (ipv6.NDPEndpoint).</summary>
public interface INDPEndpoint
{
    /// <summary>Sets the NDP configurations.</summary>
    void SetNDPConfigurations(NDPConfigurations c);

    /// <summary>The NDP configurations.</summary>
    NDPConfigurations NDPConfigurations();
}

/// <summary>A configuration available through DHCPv6 that an RA announced (ipv6.DHCPv6ConfigurationFromNDPRA).</summary>
public enum DHCPv6ConfigurationFromNDPRA : long
{
    /// <summary>No configurations are available through DHCPv6.</summary>
    DHCPv6NoConfiguration = 1,

    /// <summary>Addresses, and with them other configurations, are available through DHCPv6.</summary>
    DHCPv6ManagedAddress,

    /// <summary>Configurations other than addresses are available through DHCPv6.</summary>
    DHCPv6OtherConfigurations,
}

/// <summary>When Router Advertisements may be handled (ipv6.HandleRAsConfiguration).</summary>
public enum HandleRAsConfiguration : long
{
    HandlingRAsDisabled,
    HandlingRAsEnabledWhenForwardingDisabled,
    HandlingRAsAlwaysEnabled,
}

/// <summary>Go String methods and helpers of the NDP enums.</summary>
public static class NdpEnumStrings
{
    /// <summary>The stringer output of DHCPv6ConfigurationFromNDPRA.</summary>
    public static string String(this DHCPv6ConfigurationFromNDPRA c) => c switch
    {
        DHCPv6ConfigurationFromNDPRA.DHCPv6NoConfiguration => "DHCPv6NoConfiguration",
        DHCPv6ConfigurationFromNDPRA.DHCPv6ManagedAddress => "DHCPv6ManagedAddress",
        DHCPv6ConfigurationFromNDPRA.DHCPv6OtherConfigurations => "DHCPv6OtherConfigurations",
        _ => $"DHCPv6ConfigurationFromNDPRA({(long)c})",
    };

    public static string String(this HandleRAsConfiguration c) => c switch
    {
        HandleRAsConfiguration.HandlingRAsDisabled => "HandlingRAsDisabled",
        HandleRAsConfiguration.HandlingRAsEnabledWhenForwardingDisabled => "HandlingRAsEnabledWhenForwardingDisabled",
        HandleRAsConfiguration.HandlingRAsAlwaysEnabled => "HandlingRAsAlwaysEnabled",
        _ => $"HandleRAsConfiguration({(long)c})",
    };

    // enabled reports whether RAs may be handled given the forwarding status.
    internal static bool Enabled(this HandleRAsConfiguration c, bool forwarding) => c switch
    {
        HandleRAsConfiguration.HandlingRAsDisabled => false,
        HandleRAsConfiguration.HandlingRAsEnabledWhenForwardingDisabled => !forwarding,
        HandleRAsConfiguration.HandlingRAsAlwaysEnabled => true,
        _ => throw new InvalidOperationException($"unhandled HandleRAsConfiguration = {(long)c}"),
    };
}

/// <summary>
/// Receives NDP events (ipv6.NDPDispatcher). Callbacks must not block and
/// must not call into the stack.
/// </summary>
public interface INDPDispatcher
{
    void OnDuplicateAddressDetectionResult(NICID nicID, Address addr, DADResult result);

    void OnOffLinkRouteUpdated(NICID nicID, Subnet dest, Address router, NDPRoutePreference prf);

    void OnOffLinkRouteInvalidated(NICID nicID, Subnet dest, Address router);

    void OnOnLinkPrefixDiscovered(NICID nicID, Subnet prefix);

    void OnOnLinkPrefixInvalidated(NICID nicID, Subnet prefix);

    /// <summary>A new SLAAC address. A non-null result receives the address's events.</summary>
    IAddressDispatcher? OnAutoGenAddress(NICID nicID, AddressWithPrefix addr);

    void OnAutoGenAddressDeprecated(NICID nicID, AddressWithPrefix addr);

    void OnAutoGenAddressInvalidated(NICID nicID, AddressWithPrefix addr);

    /// <summary>DNS servers learned from an RA. addrs is null when the option lists none.</summary>
    void OnRecursiveDNSServerOption(NICID nicID, List<Address>? addrs, Duration lifetime);

    /// <summary>A DNS search list learned from an RA. names is null when the option lists none.</summary>
    void OnDNSSearchListOption(NICID nicID, List<string>? names, Duration lifetime);

    void OnDHCPv6Configuration(NICID nicID, DHCPv6ConfigurationFromNDPRA configuration);
}

/// <summary>The NDP configurations (ipv6.NDPConfigurations).</summary>
public struct NDPConfigurations
{
    /// <summary>The number of Router Solicitations to send when the endpoint is enabled.</summary>
    public byte MaxRtrSolicitations;

    /// <summary>The time between Router Solicitations; at least 0.5s.</summary>
    public Duration RtrSolicitationInterval;

    /// <summary>The longest delay before the first Router Solicitation.</summary>
    public Duration MaxRtrSolicitationDelay;

    public HandleRAsConfiguration HandleRAs;
    public bool DiscoverDefaultRouters;
    public bool DiscoverMoreSpecificRoutes;
    public bool DiscoverOnLinkPrefixes;
    public bool AutoGenGlobalAddresses;
    public byte AutoGenAddressConflictRetries;
    public bool AutoGenTempGlobalAddresses;
    public Duration MaxTempAddrValidLifetime;
    public Duration MaxTempAddrPreferredLifetime;
    public Duration RegenAdvanceDuration;

    /// <summary>The default configurations (DefaultNDPConfigurations).</summary>
    public static NDPConfigurations DefaultNDPConfigurations() => new()
    {
        MaxRtrSolicitations = Ndp.DefaultMaxRtrSolicitations,
        RtrSolicitationInterval = Ndp.DefaultRtrSolicitationInterval,
        MaxRtrSolicitationDelay = Ndp.DefaultMaxRtrSolicitationDelay,
        HandleRAs = HandleRAsConfiguration.HandlingRAsEnabledWhenForwardingDisabled,
        DiscoverDefaultRouters = true,
        DiscoverMoreSpecificRoutes = true,
        DiscoverOnLinkPrefixes = true,
        AutoGenGlobalAddresses = true,
        AutoGenTempGlobalAddresses = true,
        MaxTempAddrValidLifetime = Ndp.DefaultMaxTempAddrValidLifetime,
        MaxTempAddrPreferredLifetime = Ndp.DefaultMaxTempAddrPreferredLifetime,
        RegenAdvanceDuration = Ndp.DefaultRegenAdvanceDuration,
    };

    // validate replaces invalid values with defaults.
    internal void Validate()
    {
        if (RtrSolicitationInterval < Ndp.MinimumRtrSolicitationInterval)
        {
            RtrSolicitationInterval = Ndp.DefaultRtrSolicitationInterval;
        }
        if (MaxRtrSolicitationDelay < Duration.Zero)
        {
            MaxRtrSolicitationDelay = Ndp.DefaultMaxRtrSolicitationDelay;
        }
        if (MaxTempAddrValidLifetime < Ndp.MinMaxTempAddrValidLifetime)
        {
            MaxTempAddrValidLifetime = Ndp.MinMaxTempAddrValidLifetime;
        }
        if (MaxTempAddrPreferredLifetime < Ndp.MinMaxTempAddrPreferredLifetime || MaxTempAddrPreferredLifetime > MaxTempAddrValidLifetime)
        {
            MaxTempAddrPreferredLifetime = Ndp.MinMaxTempAddrPreferredLifetime;
        }
        if (RegenAdvanceDuration < Duration.Zero)
        {
            RegenAdvanceDuration = Duration.Zero;
        }
    }
}

/// <summary>The NDP constants (ndp.go).</summary>
public static class Ndp
{
    internal const byte DefaultMaxRtrSolicitations = 3;
    internal static readonly Duration DefaultRtrSolicitationInterval = Duration.FromSeconds(4);
    internal static readonly Duration DefaultMaxRtrSolicitationDelay = Duration.Second;
    internal static readonly Duration MinimumRtrSolicitationInterval = Duration.FromMilliseconds(500);

    /// <summary>The most off-link routes discovered.</summary>
    public const int MaxDiscoveredOffLinkRoutes = 10;

    /// <summary>The most on-link prefixes discovered.</summary>
    public const int MaxDiscoveredOnLinkPrefixes = 10;

    /// <summary>The most SLAAC prefixes discovered.</summary>
    public const int MaxDiscoveredSLAACPrefixes = 10;

    internal const int ValidPrefixLenForAutoGen = 64;
    internal static readonly Duration DefaultMaxTempAddrValidLifetime = 7 * 24 * Duration.Hour;
    internal static readonly Duration DefaultMaxTempAddrPreferredLifetime = 24 * Duration.Hour;
    internal static readonly Duration DefaultRegenAdvanceDuration = Duration.FromSeconds(5);
    internal const int MaxSLAACAddrLocalRegenAttempts = 10;

    /// <summary>The smallest valid lifetime that updates a SLAAC address's valid lifetime.</summary>
    public static readonly Duration MinPrefixInformationValidLifetimeForUpdate = 2 * Duration.Hour;

    /// <summary>The upper bound of the temporary address desync factor.</summary>
    public static readonly Duration MaxDesyncFactor = 10 * Duration.Minute;

    /// <summary>The smallest allowed maximum preferred lifetime of temporary addresses.</summary>
    public static readonly Duration MinMaxTempAddrPreferredLifetime = DefaultRegenAdvanceDuration + MaxDesyncFactor + Duration.Hour;

    /// <summary>The smallest allowed maximum valid lifetime of temporary addresses.</summary>
    public static readonly Duration MinMaxTempAddrValidLifetime = 2 * Duration.Hour;
}

/// <summary>A discovered off-link route (ipv6.offLinkRoute).</summary>
internal readonly record struct OffLinkRoute(Subnet Dest, Address Router);

/// <summary>ipv6.offLinkRouteState.</summary>
internal sealed class OffLinkRouteState
{
    internal NDPRoutePreference Prf;
    internal Job InvalidationJob = null!;
}

/// <summary>ipv6.onLinkPrefixState.</summary>
internal sealed class OnLinkPrefixState
{
    internal Job InvalidationJob = null!;
}

/// <summary>ipv6.tempSLAACAddrState.</summary>
internal sealed class TempSLAACAddrState
{
    internal Job DeprecationJob = null!;
    internal Job InvalidationJob = null!;
    internal Job RegenJob = null!;
    internal MonotonicTime CreatedAt;
    internal IAddressEndpoint? AddressEndpoint;
    internal bool Regenerated;
}

/// <summary>ipv6.slaacPrefixState.</summary>
internal sealed class SlaacPrefixState
{
    internal Job DeprecationJob = null!;
    internal Job InvalidationJob = null!;

    // Null when valid or preferred forever.
    internal MonotonicTime? ValidUntil;
    internal MonotonicTime? PreferredUntil;

    // stableAddrState.
    internal IAddressEndpoint? StableAddressEndpoint;
    internal byte StableLocalGenerationFailures;

    internal Dictionary<Address, TempSLAACAddrState> TempAddrs = [];
    internal byte GenerationAttempts;
    internal byte MaxGenerationAttempts;
}

/// <summary>The router solicitation timer (ipv6.timer).</summary>
internal sealed class RtrSolicitTimer
{
    internal readonly StrongBox<bool> Done = new(false);

    // Null on a timer a checkpoint loaded (Go: timer is not saved).
    internal ITimer? Timer;
}

/// <summary>The per-interface NDP state (ipv6.ndpState).</summary>
internal sealed class NdpState : IDADProtocol
{
    internal Endpoint _ep = null!;
    internal NDPConfigurations Configs;
    internal readonly DAD Dad = new();
    internal Dictionary<OffLinkRoute, OffLinkRouteState>? _offLinkRoutes;
    internal RtrSolicitTimer? _rtrSolicitTimer;
    internal Dictionary<Subnet, OnLinkPrefixState> _onLinkPrefixes = null!;
    internal Dictionary<Subnet, SlaacPrefixState> _slaacPrefixes = null!;
    internal DHCPv6ConfigurationFromNDPRA _dhcpv6Configuration;
    internal readonly byte[] _temporaryIIDHistory = new byte[H.IIDSize];
    internal Duration _temporaryAddressDesyncFactor;

    private INDPDispatcher? Disp => _ep.Proto.Options.NDPDisp;

    private NICID NicID => _ep.Nic.ID();

    private IClock Clock => _ep.Proto.Stack.Clock();

    internal void Init(Endpoint ep, DADOptions dadOptions)
    {
        if (_offLinkRoutes is not null)
        {
            throw new InvalidOperationException("attempted to initialize NDP state twice");
        }
        _ep = ep;
        Configs = ep.Proto.Options.NDPConfigs;
        Dad.Init(ep.Mu, ep.Proto.Options.DADConfigs, dadOptions);
        _offLinkRoutes = [];
        _onLinkPrefixes = [];
        _slaacPrefixes = [];
        H.InitialTempIID(_temporaryIIDHistory, ep.Proto.Options.TempIIDSeed, ep.Nic.ID());
        _temporaryAddressDesyncFactor = new Duration(ep.Proto.Stack.InsecureRNG().Int63n(Ndp.MaxDesyncFactor.Nanoseconds()));
    }

    // startDuplicateAddressDetection performs DAD on a tentative address.
    internal Error? StartDuplicateAddressDetection(Address addr, IAddressEndpoint addressEndpoint)
    {
        if (!H.IsV6UnicastAddress(addr))
        {
            return ErrAddressFamilyNotSupported.Instance;
        }
        if (addressEndpoint.GetKind() != AddressKind.PermanentTentative)
        {
            throw new InvalidOperationException($"ndpdad: addr {addr} is not tentative on NIC({(int)NicID})");
        }
        DADCheckAddressDisposition ret = Dad.CheckDuplicateAddressLocked(addr, r =>
        {
            if (addressEndpoint.GetKind() != AddressKind.PermanentTentative)
            {
                throw new InvalidOperationException($"ndpdad: addr {addr} is no longer tentative on NIC({(int)NicID})");
            }
            bool dadSucceeded = r switch
            {
                DADAborted or DADError or DADDupAddrDetected => false,
                DADSucceeded => true,
                _ => throw new InvalidOperationException($"unrecognized DAD result = {r.GetType().Name}"),
            };
            if (dadSucceeded)
            {
                addressEndpoint.SetKind(AddressKind.Permanent);
            }
            Disp?.OnDuplicateAddressDetectionResult(NicID, addr, r);
            if (dadSucceeded)
            {
                if (addressEndpoint.ConfigType() == AddressConfigType.AddressConfigSlaac && !addressEndpoint.Temporary())
                {
                    RegenerateTempSLAACAddr(addressEndpoint.AddressWithPrefix().Subnet(), resetGenAttempts: true);
                }
                _ep.OnAddressAssignedLocked(addr);
            }
        });
        switch (ret)
        {
            case DADCheckAddressDisposition.DADStarting:
                break;
            case DADCheckAddressDisposition.DADAlreadyRunning:
                throw new InvalidOperationException($"ndpdad: already performing DAD for addr {addr} on NIC({(int)NicID})");
            case DADCheckAddressDisposition.DADDisabled:
                addressEndpoint.SetKind(AddressKind.Permanent);
                Disp?.OnDuplicateAddressDetectionResult(NicID, addr, DADSucceeded.Instance);
                _ep.OnAddressAssignedLocked(addr);
                break;
        }
        return null;
    }

    internal void StopDuplicateAddressDetection(Address addr, DADResult reason) => Dad.StopLocked(addr, reason);

    // handleRA handles a Router Advertisement from ip.
    internal void HandleRA(Address ip, NDPRouterAdvert ra)
    {
        if (!Configs.HandleRAs.Enabled(_ep.Forwarding()))
        {
            _ep.Stats_.LocalStats.UnhandledRouterAdvertisements.Increment();
            return;
        }

        if (Disp is { } ndpDisp)
        {
            DHCPv6ConfigurationFromNDPRA configuration;
            if (ra.ManagedAddrConfFlag())
            {
                configuration = DHCPv6ConfigurationFromNDPRA.DHCPv6ManagedAddress;
            }
            else if (ra.OtherConfFlag())
            {
                configuration = DHCPv6ConfigurationFromNDPRA.DHCPv6OtherConfigurations;
            }
            else
            {
                configuration = DHCPv6ConfigurationFromNDPRA.DHCPv6NoConfiguration;
            }
            if (_dhcpv6Configuration != configuration)
            {
                _dhcpv6Configuration = configuration;
                ndpDisp.OnDHCPv6Configuration(NicID, configuration);
            }
        }

        if (Configs.DiscoverDefaultRouters)
        {
            NDPRoutePreference prf = ra.DefaultRouterPreference();
            if (prf == NDPRoutePreference.ReservedRoutePreference)
            {
                prf = NDPRoutePreference.MediumRoutePreference;
            }
            HandleOffLinkRouteDiscovery(new OffLinkRoute(H.IPv6EmptySubnet, ip), ra.RouterLifetime(), prf);
        }

        ra.Options().Iter(false, out NDPOptionIterator it);
        while (true)
        {
            it.Next(out NDPOption opt, out bool done);
            if (done)
            {
                break;
            }
            switch (opt.Kind)
            {
                case NDPOptionIdentifier.NdpRecursiveDNSServerOptionType:
                {
                    if (Disp is not { } d)
                    {
                        continue;
                    }
                    NDPRecursiveDNSServer o = opt.AsRecursiveDNSServer();
                    o.Addresses(out List<Address>? addrs);
                    d.OnRecursiveDNSServerOption(NicID, addrs, o.Lifetime());
                    break;
                }
                case NDPOptionIdentifier.NdpDNSSearchListOptionType:
                {
                    if (Disp is not { } d)
                    {
                        continue;
                    }
                    NDPDNSSearchList o = opt.AsDNSSearchList();
                    o.DomainNames(out List<string>? names);
                    d.OnDNSSearchListOption(NicID, names, o.Lifetime());
                    break;
                }
                case NDPOptionIdentifier.NdpPrefixInformationType:
                {
                    NDPPrefixInformation pi = opt.AsPrefixInformation();
                    Subnet prefix = pi.Subnet();
                    if (H.IsV6LinkLocalUnicastAddress(prefix.ID()))
                    {
                        continue;
                    }
                    if (prefix.Prefix() == 0)
                    {
                        continue;
                    }
                    if (pi.OnLinkFlag())
                    {
                        HandleOnLinkPrefixInformation(pi);
                    }
                    if (pi.AutonomousAddressConfigurationFlag())
                    {
                        HandleAutonomousPrefixInformation(pi);
                    }
                    break;
                }
                case NDPOptionIdentifier.NdpRouteInformationType:
                {
                    if (!Configs.DiscoverMoreSpecificRoutes)
                    {
                        continue;
                    }
                    NDPRouteInformation ri = opt.AsRouteInformation();
                    if (ri.Prefix(out Subnet dest) is { } err)
                    {
                        throw new InvalidOperationException($"header.NDPRouteInformation.Prefix(): {err.Message}");
                    }
                    NDPRoutePreference prf = ri.RoutePreference();
                    if (prf == NDPRoutePreference.ReservedRoutePreference)
                    {
                        continue;
                    }
                    HandleOffLinkRouteDiscovery(new OffLinkRoute(dest, ip), ri.RouteLifetime(), prf);
                    break;
                }
            }
        }
    }

    internal void InvalidateOffLinkRoute(OffLinkRoute route)
    {
        if (!_offLinkRoutes!.Remove(route, out OffLinkRouteState? state))
        {
            return;
        }
        state.InvalidationJob.Cancel();
        Disp?.OnOffLinkRouteInvalidated(NicID, route.Dest, route.Router);
    }

    private void HandleOffLinkRouteDiscovery(OffLinkRoute route, Duration lifetime, NDPRoutePreference prf)
    {
        if (Disp is not { } ndpDisp)
        {
            return;
        }
        bool ok = _offLinkRoutes!.TryGetValue(route, out OffLinkRouteState? state);
        if (!ok && lifetime != Duration.Zero)
        {
            if (_offLinkRoutes.Count < Ndp.MaxDiscoveredOffLinkRoutes)
            {
                ndpDisp.OnOffLinkRouteUpdated(NicID, route.Dest, route.Router, prf);
                var s = new OffLinkRouteState
                {
                    Prf = prf,
                    InvalidationJob = Job.NewJob(Clock, _ep.Mu, () => InvalidateOffLinkRoute(route)),
                };
                s.InvalidationJob.Schedule(lifetime);
                _offLinkRoutes[route] = s;
            }
        }
        else if (ok && lifetime != Duration.Zero)
        {
            state!.InvalidationJob.Cancel();
            state.InvalidationJob.Schedule(lifetime);
            if (prf != state.Prf)
            {
                state.Prf = prf;
                ndpDisp.OnOffLinkRouteUpdated(NicID, route.Dest, route.Router, prf);
            }
        }
        else if (ok && lifetime == Duration.Zero)
        {
            InvalidateOffLinkRoute(route);
        }
    }

    private void RememberOnLinkPrefix(Subnet prefix, Duration l)
    {
        if (Disp is not { } ndpDisp)
        {
            return;
        }
        ndpDisp.OnOnLinkPrefixDiscovered(NicID, prefix);
        var state = new OnLinkPrefixState
        {
            InvalidationJob = Job.NewJob(Clock, _ep.Mu, () => InvalidateOnLinkPrefix(prefix)),
        };
        if (l < H.NDPInfiniteLifetime)
        {
            state.InvalidationJob.Schedule(l);
        }
        _onLinkPrefixes[prefix] = state;
    }

    private void InvalidateOnLinkPrefix(Subnet prefix)
    {
        if (!_onLinkPrefixes.Remove(prefix, out OnLinkPrefixState? s))
        {
            return;
        }
        s.InvalidationJob.Cancel();
        Disp?.OnOnLinkPrefixInvalidated(NicID, prefix);
    }

    private void HandleOnLinkPrefixInformation(NDPPrefixInformation pi)
    {
        Subnet prefix = pi.Subnet();
        bool ok = _onLinkPrefixes.TryGetValue(prefix, out OnLinkPrefixState? prefixState);
        Duration vl = pi.ValidLifetime();
        if (!ok && vl == Duration.Zero)
        {
            return;
        }
        if (!ok)
        {
            if (Configs.DiscoverOnLinkPrefixes && _onLinkPrefixes.Count < Ndp.MaxDiscoveredOnLinkPrefixes)
            {
                RememberOnLinkPrefix(prefix, vl);
            }
            return;
        }
        if (vl == Duration.Zero)
        {
            InvalidateOnLinkPrefix(prefix);
            return;
        }
        prefixState!.InvalidationJob.Cancel();
        if (vl < H.NDPInfiniteLifetime)
        {
            prefixState.InvalidationJob.Schedule(vl);
        }
    }

    private void HandleAutonomousPrefixInformation(NDPPrefixInformation pi)
    {
        Duration vl = pi.ValidLifetime();
        Duration pl = pi.PreferredLifetime();
        if (pl > vl)
        {
            return;
        }
        Subnet prefix = pi.Subnet();
        if (_slaacPrefixes.TryGetValue(prefix, out SlaacPrefixState? state))
        {
            RefreshSLAACPrefixLifetimes(prefix, state, pl, vl);
            return;
        }
        if (!Configs.AutoGenGlobalAddresses)
        {
            return;
        }
        if (_slaacPrefixes.Count == Ndp.MaxDiscoveredSLAACPrefixes)
        {
            return;
        }
        DoSLAAC(prefix, pl, vl);
    }

    // doSLAAC generates a new SLAAC address with the lifetimes for prefix.
    internal void DoSLAAC(Subnet prefix, Duration pl, Duration vl)
    {
        if (vl == Duration.Zero)
        {
            return;
        }
        if (prefix.Prefix() != Ndp.ValidPrefixLenForAutoGen)
        {
            return;
        }
        var state = new SlaacPrefixState
        {
            DeprecationJob = Job.NewJob(Clock, _ep.Mu, () => SlaacPrefixDeprecation(prefix)),
            InvalidationJob = Job.NewJob(Clock, _ep.Mu, () => SlaacPrefixInvalidation(prefix)),
            MaxGenerationAttempts = (byte)(Configs.AutoGenAddressConflictRetries + 1),
        };
        MonotonicTime now = Clock.NowMonotonic();
        if (pl < H.NDPInfiniteLifetime)
        {
            state.PreferredUntil = now.Add(pl);
        }
        if (vl < H.NDPInfiniteLifetime)
        {
            state.ValidUntil = now.Add(vl);
        }
        if (!GenerateSLAACAddr(prefix, state))
        {
            return;
        }
        if (pl < H.NDPInfiniteLifetime && pl != Duration.Zero)
        {
            state.DeprecationJob.Schedule(pl);
        }
        if (vl < H.NDPInfiniteLifetime)
        {
            state.InvalidationJob.Schedule(vl);
        }
        if (state.StableAddressEndpoint!.GetKind() == AddressKind.Permanent)
        {
            GenerateTempSLAACAddr(prefix, state, resetGenAttempts: true);
        }
        _slaacPrefixes[prefix] = state;
    }

    private void SlaacPrefixDeprecation(Subnet prefix)
    {
        if (!_slaacPrefixes.TryGetValue(prefix, out SlaacPrefixState? state))
        {
            throw new InvalidOperationException($"ndp: must have a slaacPrefixes entry for the deprecated SLAAC prefix {prefix}");
        }
        DeprecateSLAACAddress(state.StableAddressEndpoint!);
    }

    private void SlaacPrefixInvalidation(Subnet prefix)
    {
        if (!_slaacPrefixes.TryGetValue(prefix, out SlaacPrefixState? state))
        {
            throw new InvalidOperationException($"ndp: must have a slaacPrefixes entry for the invalidated SLAAC prefix {prefix}");
        }
        InvalidateSLAACPrefix(prefix, state);
    }

    private IAddressEndpoint AddAndAcquireSLAACAddr(AddressWithPrefix addr, bool temporary, AddressLifetimes lifetimes)
    {
        Error? err = _ep.AddAndAcquirePermanentAddressLocked(addr, new AddressProperties
        {
            PEB = PrimaryEndpointBehavior.FirstPrimaryEndpoint,
            ConfigType = AddressConfigType.AddressConfigSlaac,
            Lifetimes = lifetimes,
            Temporary = temporary,
        }, out IAddressEndpoint? addressEndpoint);
        if (err is not null)
        {
            throw new InvalidOperationException($"ndp: error when adding SLAAC address {addr}: {err}");
        }
        if (Disp is { } ndpDisp)
        {
            if (ndpDisp.OnAutoGenAddress(NicID, addr) is { } disp)
            {
                addressEndpoint!.RegisterDispatcher(disp);
            }
        }
        return addressEndpoint!;
    }

    // generateSLAACAddr generates the stable SLAAC address of prefix.
    private bool GenerateSLAACAddr(Subnet prefix, SlaacPrefixState state)
    {
        if (state.StableAddressEndpoint is { } existing)
        {
            throw new InvalidOperationException($"ndp: SLAAC prefix {prefix} already has a permanent address {existing.AddressWithPrefix()}");
        }
        if (state.GenerationAttempts == state.MaxGenerationAttempts)
        {
            return false;
        }

        AddressWithPrefix generatedAddr;
        Address prefixID = prefix.ID();
        byte[] addrBytes = prefixID.AsSlice().ToArray();
        for (int i = 0; ; i++)
        {
            if (i == Ndp.MaxSLAACAddrLocalRegenAttempts)
            {
                return false;
            }
            byte dadCounter = (byte)(state.GenerationAttempts + state.StableLocalGenerationFailures);
            OpaqueInterfaceIdentifierOptions oIID = _ep.Proto.Options.OpaqueIIDOpts;
            if (oIID.NICNameFromID is not null)
            {
                addrBytes = H.AppendOpaqueInterfaceIdentifier(
                    addrBytes.AsSpan(0, H.IIDOffsetInIPv6Address),
                    prefix,
                    oIID.NICNameFromID(NicID, _ep.Nic.Name()),
                    dadCounter,
                    oIID.SecretKey);
            }
            else if (dadCounter == 0)
            {
                LinkAddress linkAddr = _ep.Nic.LinkAddress();
                if (!H.IsValidUnicastEthernetAddress(linkAddr))
                {
                    return false;
                }
                H.EthernetAdddressToModifiedEUI64IntoBuf(linkAddr, addrBytes.AsSpan(H.IIDOffsetInIPv6Address));
            }
            else
            {
                return false;
            }
            generatedAddr = new AddressWithPrefix(Address.AddrFrom16Slice(addrBytes), Ndp.ValidPrefixLenForAutoGen);
            if (!_ep.HasPermanentAddressRLocked(generatedAddr.Address))
            {
                break;
            }
            state.StableLocalGenerationFailures++;
        }

        bool deprecated = state.PreferredUntil is { } pu && !pu.After(Clock.NowMonotonic());
        MonotonicTime preferredUntil = default;
        if (!deprecated)
        {
            preferredUntil = state.PreferredUntil ?? MonotonicTime.MonotonicTimeInfinite();
        }
        MonotonicTime validUntil = state.ValidUntil ?? MonotonicTime.MonotonicTimeInfinite();
        IAddressEndpoint addressEndpoint = AddAndAcquireSLAACAddr(generatedAddr, temporary: false, new AddressLifetimes(deprecated, preferredUntil, validUntil));
        state.StableAddressEndpoint = addressEndpoint;
        state.GenerationAttempts++;
        return true;
    }

    // regenerateSLAACAddr regenerates the address of a SLAAC prefix, or
    // invalidates the prefix when that fails.
    internal void RegenerateSLAACAddr(Subnet prefix)
    {
        if (!_slaacPrefixes.TryGetValue(prefix, out SlaacPrefixState? state))
        {
            throw new InvalidOperationException($"ndp: SLAAC prefix state not found to regenerate address for {prefix}");
        }
        if (GenerateSLAACAddr(prefix, state))
        {
            return;
        }
        InvalidateSLAACPrefix(prefix, state);
    }

    // generateTempSLAACAddr generates a new temporary SLAAC address.
    private bool GenerateTempSLAACAddr(Subnet prefix, SlaacPrefixState prefixState, bool resetGenAttempts)
    {
        if (!Configs.AutoGenTempGlobalAddresses || prefix == H.IPv6LinkLocalPrefix.Subnet())
        {
            return false;
        }
        if (resetGenAttempts)
        {
            prefixState.GenerationAttempts = 0;
            prefixState.MaxGenerationAttempts = (byte)(Configs.AutoGenAddressConflictRetries + 1);
        }
        if (prefixState.GenerationAttempts == prefixState.MaxGenerationAttempts)
        {
            return false;
        }
        Address stableAddr = prefixState.StableAddressEndpoint!.AddressWithPrefix().Address;
        MonotonicTime now = Clock.NowMonotonic();

        Duration vl = Configs.MaxTempAddrValidLifetime;
        if (prefixState.ValidUntil is { } vu)
        {
            Duration prefixVL = vu.Sub(now);
            if (vl > prefixVL)
            {
                vl = prefixVL;
            }
        }
        if (vl <= Duration.Zero)
        {
            return false;
        }
        Duration pl = Configs.MaxTempAddrPreferredLifetime - _temporaryAddressDesyncFactor;
        if (prefixState.PreferredUntil is { } pu)
        {
            Duration prefixPL = pu.Sub(now);
            if (pl > prefixPL)
            {
                pl = prefixPL;
            }
        }
        if (pl <= Configs.RegenAdvanceDuration)
        {
            return false;
        }

        AddressWithPrefix generatedAddr;
        for (int i = 0; ; i++)
        {
            if (i == Ndp.MaxSLAACAddrLocalRegenAttempts)
            {
                return false;
            }
            generatedAddr = H.GenerateTempIPv6SLAACAddr(_temporaryIIDHistory, stableAddr);
            if (!_ep.HasPermanentAddressRLocked(generatedAddr.Address))
            {
                break;
            }
        }

        IAddressEndpoint addressEndpoint = AddAndAcquireSLAACAddr(generatedAddr, temporary: true, new AddressLifetimes(false, now.Add(pl), now.Add(vl)));
        AddressWithPrefix ga = generatedAddr;
        var state = new TempSLAACAddrState
        {
            DeprecationJob = Job.NewJob(Clock, _ep.Mu, () => TempSLAACAddrDeprecation(prefix, ga)),
            InvalidationJob = Job.NewJob(Clock, _ep.Mu, () => TempSLAACAddrInvalidation(prefix, ga)),
            RegenJob = Job.NewJob(Clock, _ep.Mu, () => TempSLAACAddrRegen(prefix, ga)),
            CreatedAt = now,
            AddressEndpoint = addressEndpoint,
        };
        state.DeprecationJob.Schedule(pl);
        state.InvalidationJob.Schedule(vl);
        state.RegenJob.Schedule(pl - Configs.RegenAdvanceDuration);
        prefixState.GenerationAttempts++;
        prefixState.TempAddrs[generatedAddr.Address] = state;
        return true;
    }

    private void TempSLAACAddrDeprecation(Subnet prefix, AddressWithPrefix generatedAddr)
    {
        if (!_slaacPrefixes.TryGetValue(prefix, out SlaacPrefixState? prefixState))
        {
            throw new InvalidOperationException($"ndp: must have a slaacPrefixes entry for {prefix} to deprecate temporary address {generatedAddr}");
        }
        if (!prefixState.TempAddrs.TryGetValue(generatedAddr.Address, out TempSLAACAddrState? tempAddrState))
        {
            throw new InvalidOperationException($"ndp: must have a tempAddr entry to deprecate temporary address {generatedAddr}");
        }
        DeprecateSLAACAddress(tempAddrState.AddressEndpoint!);
    }

    private void TempSLAACAddrInvalidation(Subnet prefix, AddressWithPrefix generatedAddr)
    {
        if (!_slaacPrefixes.TryGetValue(prefix, out SlaacPrefixState? prefixState))
        {
            throw new InvalidOperationException($"ndp: must have a slaacPrefixes entry for {prefix} to invalidate temporary address {generatedAddr}");
        }
        if (!prefixState.TempAddrs.TryGetValue(generatedAddr.Address, out TempSLAACAddrState? tempAddrState))
        {
            throw new InvalidOperationException($"ndp: must have a tempAddr entry to invalidate temporary address {generatedAddr}");
        }
        InvalidateTempSLAACAddr(prefixState.TempAddrs, generatedAddr.Address, tempAddrState);
    }

    private void TempSLAACAddrRegen(Subnet prefix, AddressWithPrefix generatedAddr)
    {
        if (!_slaacPrefixes.TryGetValue(prefix, out SlaacPrefixState? prefixState))
        {
            throw new InvalidOperationException($"ndp: must have a slaacPrefixes entry for {prefix} to regenerate temporary address after {generatedAddr}");
        }
        if (!prefixState.TempAddrs.TryGetValue(generatedAddr.Address, out TempSLAACAddrState? tempAddrState))
        {
            throw new InvalidOperationException($"ndp: must have a tempAddr entry to regenerate temporary address after {generatedAddr}");
        }
        if (tempAddrState.Regenerated)
        {
            return;
        }
        tempAddrState.Regenerated = GenerateTempSLAACAddr(prefix, prefixState, resetGenAttempts: true);
    }

    // regenerateTempSLAACAddr regenerates a temporary address for prefix.
    internal void RegenerateTempSLAACAddr(Subnet prefix, bool resetGenAttempts)
    {
        if (!_slaacPrefixes.TryGetValue(prefix, out SlaacPrefixState? state))
        {
            throw new InvalidOperationException($"ndp: SLAAC prefix state not found to regenerate temporary address for {prefix}");
        }
        GenerateTempSLAACAddr(prefix, state, resetGenAttempts);
    }

    // refreshSLAACPrefixLifetimes refreshes the lifetimes of a SLAAC prefix
    // to the preferred lifetime pl and the valid lifetime vl.
    private void RefreshSLAACPrefixLifetimes(Subnet prefix, SlaacPrefixState prefixState, Duration pl, Duration vl)
    {
        prefixState.DeprecationJob.Cancel();
        MonotonicTime now = Clock.NowMonotonic();

        bool deprecated = pl == Duration.Zero;
        if (pl < H.NDPInfiniteLifetime)
        {
            if (!deprecated)
            {
                prefixState.DeprecationJob.Schedule(pl);
            }
            prefixState.PreferredUntil = now.Add(pl);
        }
        else
        {
            prefixState.PreferredUntil = null;
        }

        if (vl >= H.NDPInfiniteLifetime)
        {
            prefixState.InvalidationJob.Cancel();
            prefixState.ValidUntil = null;
        }
        else
        {
            Duration effectiveVl = Duration.Zero;
            Duration rl = prefixState.ValidUntil is { } vu ? vu.Sub(now) : H.NDPInfiniteLifetime;
            if (vl > Ndp.MinPrefixInformationValidLifetimeForUpdate || vl > rl)
            {
                effectiveVl = vl;
            }
            else if (rl > Ndp.MinPrefixInformationValidLifetimeForUpdate)
            {
                effectiveVl = Ndp.MinPrefixInformationValidLifetimeForUpdate;
            }
            if (effectiveVl != Duration.Zero)
            {
                prefixState.InvalidationJob.Cancel();
                prefixState.InvalidationJob.Schedule(effectiveVl);
                prefixState.ValidUntil = now.Add(effectiveVl);
            }
        }

        {
            MonotonicTime preferredUntil = default;
            if (!deprecated)
            {
                preferredUntil = prefixState.PreferredUntil ?? MonotonicTime.MonotonicTimeInfinite();
            }
            MonotonicTime validUntil = prefixState.ValidUntil ?? MonotonicTime.MonotonicTimeInfinite();
            IAddressEndpoint addressEndpoint = prefixState.StableAddressEndpoint!;
            if (!addressEndpoint.Deprecated() && deprecated)
            {
                Disp?.OnAutoGenAddressDeprecated(NicID, addressEndpoint.AddressWithPrefix());
            }
            addressEndpoint.SetLifetimes(new AddressLifetimes(deprecated, preferredUntil, validUntil));
        }

        if (prefixState.StableAddressEndpoint!.GetKind() != AddressKind.Permanent)
        {
            return;
        }

        Address regenForAddr = default;
        bool allAddressesRegenerated = true;
        foreach ((Address tempAddr, TempSLAACAddrState tempAddrState) in prefixState.TempAddrs)
        {
            MonotonicTime validUntil = tempAddrState.CreatedAt.Add(Configs.MaxTempAddrValidLifetime);
            if (prefixState.ValidUntil is { } pvu && pvu.Before(validUntil))
            {
                validUntil = pvu;
            }
            Duration newValidLifetime = validUntil.Sub(now);
            if (newValidLifetime <= Duration.Zero)
            {
                InvalidateTempSLAACAddr(prefixState.TempAddrs, tempAddr, tempAddrState);
                continue;
            }
            tempAddrState.InvalidationJob.Cancel();
            tempAddrState.InvalidationJob.Schedule(newValidLifetime);

            MonotonicTime preferredUntil = tempAddrState.CreatedAt.Add(Configs.MaxTempAddrPreferredLifetime - _temporaryAddressDesyncFactor);
            if (prefixState.PreferredUntil is { } ppu && ppu.Before(preferredUntil))
            {
                preferredUntil = ppu;
            }
            Duration newPreferredLifetime = preferredUntil.Sub(now);
            tempAddrState.DeprecationJob.Cancel();
            bool tempDeprecated = newPreferredLifetime <= Duration.Zero;
            if (!tempDeprecated)
            {
                tempAddrState.DeprecationJob.Schedule(newPreferredLifetime);
            }
            IAddressEndpoint ae = tempAddrState.AddressEndpoint!;
            if (!ae.Deprecated() && tempDeprecated)
            {
                Disp?.OnAutoGenAddressDeprecated(NicID, ae.AddressWithPrefix());
            }
            ae.SetLifetimes(new AddressLifetimes(tempDeprecated, preferredUntil, validUntil));

            tempAddrState.RegenJob.Cancel();
            if (!tempAddrState.Regenerated)
            {
                allAddressesRegenerated = false;
                if (newPreferredLifetime <= Configs.RegenAdvanceDuration)
                {
                    regenForAddr = tempAddr;
                }
                else
                {
                    tempAddrState.RegenJob.Schedule(newPreferredLifetime - Configs.RegenAdvanceDuration);
                }
            }
        }

        if (regenForAddr.BitLen() != 0 || allAddressesRegenerated)
        {
            // Go looks the entry up before generating the new address.
            bool ok = prefixState.TempAddrs.TryGetValue(regenForAddr, out TempSLAACAddrState? state);
            if (GenerateTempSLAACAddr(prefix, prefixState, resetGenAttempts: true) && ok)
            {
                state!.Regenerated = true;
            }
        }
    }

    // deprecateSLAACAddress deprecates the address and notifies the dispatcher.
    private void DeprecateSLAACAddress(IAddressEndpoint addressEndpoint)
    {
        if (addressEndpoint.Deprecated())
        {
            return;
        }
        addressEndpoint.SetDeprecated(true);
        Disp?.OnAutoGenAddressDeprecated(NicID, addressEndpoint.AddressWithPrefix());
    }

    // invalidateSLAACPrefix invalidates a SLAAC prefix. Go passes state by
    // value, so its stable address survives the cleanup below.
    private void InvalidateSLAACPrefix(Subnet prefix, SlaacPrefixState state)
    {
        IAddressEndpoint? addressEndpoint = state.StableAddressEndpoint;
        CleanupSLAACPrefixResources(prefix, state);
        if (addressEndpoint is not null)
        {
            Disp?.OnAutoGenAddressInvalidated(NicID, addressEndpoint.AddressWithPrefix());
            if (_ep.RemovePermanentEndpointInnerLocked(addressEndpoint, AddressRemovalReason.AddressRemovalInvalidated, DADAborted.Instance) is { } err)
            {
                throw new InvalidOperationException($"ndp: error removing stable SLAAC address {addressEndpoint.AddressWithPrefix()}: {err}");
            }
        }
    }

    // cleanupSLAACAddrResourcesAndNotify cleans up an invalidated SLAAC address.
    internal void CleanupSLAACAddrResourcesAndNotify(AddressWithPrefix addr, bool invalidatePrefix)
    {
        Disp?.OnAutoGenAddressInvalidated(NicID, addr);
        Subnet prefix = addr.Subnet();
        if (!_slaacPrefixes.TryGetValue(prefix, out SlaacPrefixState? state) || state.StableAddressEndpoint is null ||
            addr.Address != state.StableAddressEndpoint.AddressWithPrefix().Address)
        {
            return;
        }
        if (!invalidatePrefix)
        {
            state.StableAddressEndpoint.DecRef();
            state.StableAddressEndpoint = null;
            return;
        }
        CleanupSLAACPrefixResources(prefix, state);
    }

    // cleanupSLAACPrefixResources cancels a SLAAC prefix's jobs and drops its entry.
    private void CleanupSLAACPrefixResources(Subnet prefix, SlaacPrefixState state)
    {
        foreach ((Address tempAddr, TempSLAACAddrState tempAddrState) in state.TempAddrs)
        {
            InvalidateTempSLAACAddr(state.TempAddrs, tempAddr, tempAddrState);
        }
        if (state.StableAddressEndpoint is not null)
        {
            state.StableAddressEndpoint.DecRef();
            state.StableAddressEndpoint = null;
        }
        state.DeprecationJob.Cancel();
        state.InvalidationJob.Cancel();
        _slaacPrefixes.Remove(prefix);
    }

    private void InvalidateTempSLAACAddr(Dictionary<Address, TempSLAACAddrState> tempAddrs, Address tempAddr, TempSLAACAddrState tempAddrState)
    {
        // Go passes the state by value, so the endpoint survives the cleanup.
        IAddressEndpoint addressEndpoint = tempAddrState.AddressEndpoint!;
        CleanupTempSLAACAddrResourcesAndNotifyInner(tempAddrs, tempAddr, tempAddrState);
        if (_ep.RemovePermanentEndpointInnerLocked(addressEndpoint, AddressRemovalReason.AddressRemovalInvalidated, DADAborted.Instance) is { } err)
        {
            throw new InvalidOperationException($"error removing temporary SLAAC address {addressEndpoint.AddressWithPrefix()}: {err}");
        }
    }

    internal void CleanupTempSLAACAddrResourcesAndNotify(AddressWithPrefix addr)
    {
        Subnet prefix = addr.Subnet();
        if (!_slaacPrefixes.TryGetValue(prefix, out SlaacPrefixState? state))
        {
            throw new InvalidOperationException($"ndp: must have a slaacPrefixes entry to clean up temp addr {addr} resources");
        }
        if (!state.TempAddrs.TryGetValue(addr.Address, out TempSLAACAddrState? tempAddrState))
        {
            throw new InvalidOperationException($"ndp: must have a tempAddr entry to clean up temp addr {addr} resources");
        }
        CleanupTempSLAACAddrResourcesAndNotifyInner(state.TempAddrs, addr.Address, tempAddrState);
    }

    private void CleanupTempSLAACAddrResourcesAndNotifyInner(Dictionary<Address, TempSLAACAddrState> tempAddrs, Address tempAddr, TempSLAACAddrState tempAddrState)
    {
        Disp?.OnAutoGenAddressInvalidated(NicID, tempAddrState.AddressEndpoint!.AddressWithPrefix());
        tempAddrState.AddressEndpoint!.DecRef();
        tempAddrState.AddressEndpoint = null;
        tempAddrState.DeprecationJob.Cancel();
        tempAddrState.InvalidationJob.Cancel();
        tempAddrState.RegenJob.Cancel();
        tempAddrs.Remove(tempAddr);
    }

    // cleanupState invalidates all discovered prefixes, routers, and SLAAC addresses.
    internal void CleanupState()
    {
        foreach ((Subnet prefix, SlaacPrefixState state) in _slaacPrefixes)
        {
            InvalidateSLAACPrefix(prefix, state);
        }
        foreach (Subnet prefix in _onLinkPrefixes.Keys)
        {
            InvalidateOnLinkPrefix(prefix);
        }
        if (_onLinkPrefixes.Count != 0)
        {
            throw new InvalidOperationException($"ndp: still have discovered on-link prefixes after cleaning up; found = {_onLinkPrefixes.Count}");
        }
        foreach (OffLinkRoute route in _offLinkRoutes!.Keys)
        {
            InvalidateOffLinkRoute(route);
        }
        if (_offLinkRoutes.Count != 0)
        {
            throw new InvalidOperationException($"ndp: still have discovered off-link routes after cleaning up; found = {_offLinkRoutes.Count}");
        }
        _dhcpv6Configuration = 0;
    }

    // startSolicitingRouters starts soliciting routers (RFC 4861 section 6.3.7).
    internal void StartSolicitingRouters()
    {
        if (_rtrSolicitTimer is { Timer: not null })
        {
            return;
        }
        byte remaining = Configs.MaxRtrSolicitations;
        if (remaining == 0)
        {
            return;
        }
        if (!Configs.HandleRAs.Enabled(_ep.Forwarding()))
        {
            return;
        }
        Duration delay = Duration.Zero;
        if (Configs.MaxRtrSolicitationDelay > Duration.Zero)
        {
            delay = new Duration(_ep.Proto.Stack.InsecureRNG().Int63n(Configs.MaxRtrSolicitationDelay.Nanoseconds()));
        }
        var t = new RtrSolicitTimer();
        StrongBox<bool> done = t.Done;
        _rtrSolicitTimer = t;
        t.Timer = Clock.AfterFunc(delay, () =>
        {
            Address localAddr = H.IPv6Any;
            if (_ep.AcquireOutgoingPrimaryAddress(H.IPv6AllRoutersLinkLocalMulticastAddress, default, false) is { } addressEndpoint)
            {
                localAddr = addressEndpoint.AddressWithPrefix().Address;
                addressEndpoint.DecRef();
            }
            NDPOptionsSerializer optsSerializer = default;
            LinkAddress linkAddress = _ep.Nic.LinkAddress();
            if (localAddr != H.IPv6Any && H.IsValidUnicastEthernetAddress(linkAddress))
            {
                optsSerializer = new NDPSerializableOption[] { NDPSerializableOption.SourceLinkLayerAddress(linkAddress) };
            }
            int payloadSize = H.ICMPv6HeaderSize + H.NDPRSMinimumSize + optsSerializer.Length();
            View icmpView = View.NewSize(payloadSize);
            ICMPv6 icmpData = icmpView.AsSlice();
            icmpData.SetType(ICMPv6Type.ICMPv6RouterSolicit);
            ((NDPRouterSolicit)icmpData.MessageBody()).Options().Serialize(optsSerializer);
            icmpData.SetChecksum(H.ICMPv6Checksum(new ICMPv6ChecksumParams
            {
                Header = icmpData,
                Src = localAddr,
                Dst = H.IPv6AllRoutersLinkLocalMulticastAddress,
            }));
            PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions
            {
                ReserveHeaderBytes = _ep.MaxHeaderLength(),
                Payload = Gvx.Buffer.MakeWithView(icmpView),
            });
            try
            {
                if (Ipv6.AddIPHeader(localAddr, H.IPv6AllRoutersLinkLocalMulticastAddress, pkt, new NetworkHeaderParams
                {
                    Protocol = H.ICMPv6ProtocolNumber,
                    TTL = H.NDPHopLimit,
                }, default) is { } err)
                {
                    throw new InvalidOperationException($"failed to add IP header: {err}");
                }
                if (_ep.Nic.WritePacketToRemote(H.EthernetAddressFromMulticastIPv6Address(H.IPv6AllRoutersLinkLocalMulticastAddress), pkt) is not null)
                {
                    _ep.Stats_.ICMP.PacketsSent.Dropped.Increment();
                    remaining = 0;
                }
                else
                {
                    _ep.Stats_.ICMP.PacketsSent.P.RouterSolicit.Increment();
                    remaining--;
                }
                lock (_ep.Mu)
                {
                    if (done.Value)
                    {
                        return;
                    }
                    if (remaining == 0)
                    {
                        StopSolicitingRouters();
                        return;
                    }
                    _rtrSolicitTimer!.Timer!.Reset(Configs.RtrSolicitationInterval);
                }
            }
            finally
            {
                pkt.DecRef();
            }
        });
    }

    /// <summary>
    /// Starts router solicitation again on a restored endpoint whose
    /// solicitation was in progress at the checkpoint (Go: the end of
    /// ndpState.restore). The caller holds the endpoint's Mu.
    /// </summary>
    internal void RestoreRouterSolicitation()
    {
        if (_rtrSolicitTimer is { } t && !t.Done.Value)
        {
            _rtrSolicitTimer = null;
            if (_ep.Enabled())
            {
                StartSolicitingRouters();
            }
        }
    }

    // forwardingChanged starts or stops router solicitation after a change
    // in forwarding.
    internal void ForwardingChanged(bool forwarding)
    {
        if (forwarding)
        {
            if (Configs.HandleRAs.Enabled(forwarding))
            {
                return;
            }
            StopSolicitingRouters();
            return;
        }
        if (_ep.Enabled())
        {
            StartSolicitingRouters();
        }
    }

    internal void StopSolicitingRouters()
    {
        if (_rtrSolicitTimer is not { Timer: { } timer } t)
        {
            return;
        }
        timer.Stop();
        t.Done.Value = true;
        _rtrSolicitTimer = null;
    }

    public Error? SendDADMessage(Address addr, ReadOnlySpan<byte> nonce)
    {
        Address snmc = H.SolicitedNodeAddr(addr);
        return _ep.SendNDPNS(H.IPv6Any, snmc, addr, H.EthernetAddressFromMulticastIPv6Address(snmc),
            new NDPSerializableOption[] { NDPSerializableOption.Nonce(nonce) });
    }
}
