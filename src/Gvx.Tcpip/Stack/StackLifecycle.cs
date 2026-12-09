// Port of the lifecycle hooks of pkg/tcpip/stack/ext_state_xplat.go
// (RegisterLifecycleHooks, UnregisterLifecycleHooks, runPreSaveHooks, and
// runResumeHooks). BeforeSave runs the pre-save hooks and Resume the resume
// hooks.

namespace Gvx.Tcpip.Stack;

public sealed partial class Stack
{
    private readonly Lock _hooksMu = new();
    private Dictionary<ulong, (Action? PreSave, Action? Resume)>? _hooks;
    private ulong _nextHookID;

    /// <summary>
    /// Registers callbacks to run before a save and after a resume (RegisterLifecycleHooks).
    /// Returns an id for UnregisterLifecycleHooks. The callbacks should hold only weak
    /// references, as in Go.
    /// </summary>
    public ulong RegisterLifecycleHooks(Action? preSave, Action? resume)
    {
        lock (_hooksMu)
        {
            _hooks ??= [];
            _nextHookID++;
            _hooks[_nextHookID] = (preSave, resume);
            return _nextHookID;
        }
    }

    /// <summary>Removes the hooks registered under id; 0 is ignored (UnregisterLifecycleHooks).</summary>
    public void UnregisterLifecycleHooks(ulong id)
    {
        if (id == 0)
        {
            return;
        }
        lock (_hooksMu)
        {
            _hooks?.Remove(id);
        }
    }

    /// <summary>
    /// Runs every registered pre-save hook outside the lock, then freezes and
    /// prepares the registered transport endpoints (runPreSaveHooks).
    /// </summary>
    public void RunPreSaveHooks()
    {
        foreach (Action f in CollectHooks(true))
        {
            f();
        }
        List<ITransportEndpoint> eps = RegisteredEndpoints();
        foreach (ITransportEndpoint ep in eps)
        {
            (ep as IPreSaveTransportEndpoint)?.FreezeSave();
        }
        foreach (ITransportEndpoint ep in eps)
        {
            (ep as IPreSaveTransportEndpoint)?.PrepareSave();
        }
    }

    /// <summary>Runs every registered resume hook outside the lock (runResumeHooks).</summary>
    public void RunResumeHooks()
    {
        foreach (Action f in CollectHooks(false))
        {
            f();
        }
    }

    private List<Action> CollectHooks(bool preSave)
    {
        var fns = new List<Action>();
        lock (_hooksMu)
        {
            if (_hooks is null)
            {
                return fns;
            }
            foreach ((Action? p, Action? r) in _hooks.Values)
            {
                if ((preSave ? p : r) is { } f)
                {
                    fns.Add(f);
                }
            }
        }
        return fns;
    }
}
