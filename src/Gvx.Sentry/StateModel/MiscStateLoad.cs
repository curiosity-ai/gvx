// The load side of the stateify code of small Sentry packages: arch,
// usage, ktime, limits, futex, ipc registries, inet, netlink port, loader,
// mm's SpecialMappable, and blockdev. Each partial class makes its live
// object from the state model.

using Gvx.Sentry.StateModel;
using Gvx.State;
using AuthNS = Gvx.Sentry.Kernel.Auth.UserNamespace;
using L = Gvx.Sentry.StateModel.ModelLoader;

// The model of arch.Context64 follows the GOARCH of the build (GVX_ARM64).
#if GVX_ARM64
namespace Gvx.Sentry.Arch.Arm64
{
    using M = Gvx.Sentry.StateModel.Sentry.Arch;

    public sealed partial class Context64
    {
        internal static Context64? Load(ModelLoader l, M.Context64? m) => l.Obj(m, _ => new Context64(), (c, m) =>
        {
            c.FromModel(m.State);
            c.sigFPState.Clear();
            for (int i = 0; i < m.sigFPState.Length; i++)
            {
                GoSlice<byte> s = m.sigFPState.Span[i];
                c.sigFPState.Add(s.Array is null ? default : new Fpu.Arm64.State(s.Array, s.Length));
            }
        });
    }

    public partial class State
    {
        internal void FromModel(M.State m)
        {
            StateModel.Abi.Linux.PtraceRegs r = m.Regs.PtraceRegs;
            var regs = new Registers { Sp = r.Sp, Pc = r.Pc, Pstate = r.Pstate, TPIDR_EL0 = m.Regs.TPIDR_EL0 };
            for (int i = 0; i < 31; i++)
            {
                regs.Regs[i] = r.Regs[i];
            }
            Regs = regs;
            fpState = m.fpState.Array is null ? default : new Fpu.Arm64.State(m.fpState.Array, m.fpState.Length);
            OrigR0 = m.OrigR0;
        }
    }
}
#else
namespace Gvx.Sentry.Arch.Amd64
{
    using M = Gvx.Sentry.StateModel.Sentry.Arch;

    public sealed partial class Context64
    {
        internal static Context64? Load(ModelLoader l, M.Context64? m) => l.Obj(m, _ => new Context64(), (c, m) =>
        {
            c.FromModel(m.State);
            // Go: State.afterLoad.
            l.AfterLoad(c.AfterLoad);
        });
    }

    public partial class State
    {
        internal void FromModel(M.State m)
        {
            StateModel.Abi.Linux.PtraceRegs r = m.Regs.PtraceRegs;
            Regs = new Abi.Amd64.PtraceRegs
            {
                R15 = r.R15, R14 = r.R14, R13 = r.R13, R12 = r.R12, Rbp = r.Rbp, Rbx = r.Rbx, R11 = r.R11, R10 = r.R10,
                R9 = r.R9, R8 = r.R8, Rax = r.Rax, Rcx = r.Rcx, Rdx = r.Rdx, Rsi = r.Rsi, Rdi = r.Rdi, Orig_rax = r.Orig_rax,
                Rip = r.Rip, Cs = r.Cs, Eflags = r.Eflags, Rsp = r.Rsp, Ss = r.Ss, Fs_base = r.Fs_base, Gs_base = r.Gs_base,
                Ds = r.Ds, Es = r.Es, Fs = r.Fs, Gs = r.Gs,
            };
            fpState = m.fpState.Array is null ? default : new Fpu.Amd64.State(m.fpState.Array, m.fpState.Length);
        }
    }
}
#endif

namespace Gvx.Sentry.Usage
{
    using M = Gvx.Sentry.StateModel.Sentry.Usage;

    public sealed partial class IO
    {
        /// <summary>Fills this IO, which its owner holds inline, from m.</summary>
        internal void FromModel(ModelLoader l, M.IO? m)
        {
            if (m is null)
            {
                return;
            }
            l.Add(m, this);
            CharsRead.Store(m.CharsRead.value);
            CharsWritten.Store(m.CharsWritten.value);
            ReadSyscalls.Store(m.ReadSyscalls.value);
            WriteSyscalls.Store(m.WriteSyscalls.value);
            BytesRead.Store(m.BytesRead.value);
            BytesWritten.Store(m.BytesWritten.value);
            BytesWriteCancelled.Store(m.BytesWriteCancelled.value);
        }
    }
}

namespace Gvx.Sentry.Ktime
{
    using M = Gvx.Sentry.StateModel.Sentry.Ktime;

    internal static class KtimeLoad
    {
        internal static Setting FromModel(this M.Setting v) =>
            new() { Enabled = v.Enabled, Next = Time.FromNanoseconds(v.Next.ns), Period = v.Period };

        /// <summary>The live clock an interface model holds.</summary>
        internal static IClock ClockFromModel(ModelLoader l, object? m) => m switch
        {
            StateModel.Sentry.Kernel.TimekeeperClock tc => Kernel.Timekeeper.ClockFromModel(l, tc)!,
            M.SyntheticClock sc => l.Inline<SyntheticClock>(sc),
            _ => throw new StateException($"clock {m?.GetType().FullName} is not restored by the port"),
        };
    }

    public sealed partial class SampledTimer
    {
        internal static SampledTimer? Load(ModelLoader l, M.SampledTimer? m) => l.Obj(m, m =>
        {
            var clock = (ISampledClock)KtimeLoad.ClockFromModel(l, m.clock);
            var listener = (IListener)ModelLoad.Iface(l, m.listener)!;
            return new SampledTimer(clock, listener, l.Kernel!.TimekeeperField!.TimerScheduler, m.setting.FromModel(), m.pauseState);
        }, static (_, _) => { });
    }

    public sealed partial class SyntheticTimer
    {
        /// <summary>The live timer of m, a model its owner holds inline.</summary>
        internal static SyntheticTimer Load(ModelLoader l, M.SyntheticTimer m)
        {
            if (l.TryGet(m, out SyntheticTimer t))
            {
                return t;
            }
            var clock = (SyntheticClock)KtimeLoad.ClockFromModel(l, m.clock);
            t = l.Add(m, new SyntheticTimer(clock, (IListener)ModelLoad.Iface(l, m.listener)!));
            // The clock's model enqueues the armed timers.
            t.SettingValue = m.setting.FromModel();
            return t;
        }
    }

    public sealed partial class SyntheticClock
    {
        /// <summary>Fills this clock, which its owner holds inline, from m.</summary>
        internal void FromModel(ModelLoader l, M.SyntheticClock m)
        {
            _now.RacyStore(m.now.value);
            // Go: loadRoot. Timers enqueue in Go's set order, which keeps
            // the order of timers that expire together.
            foreach (M.SyntheticTimerFlatSegment seg in m.timers.root.Span)
            {
                for (M.SyntheticTimer? tm = seg.Value.timers.head; tm is not null; tm = tm.syntheticTimerEntry.next)
                {
                    SyntheticTimer t = SyntheticTimer.Load(l, tm);
                    if (t.Clock() != this || !t.SettingValue.Enabled || (ulong)t.SettingValue.Next.Nanoseconds() != seg.Start)
                    {
                        throw new StateException("a synthetic timer set entry does not match its timer");
                    }
                    lock (Mu)
                    {
                        AddTimerLocked(t);
                    }
                }
            }
        }
    }
}

namespace Gvx.Sentry.Limits
{
    using M = Gvx.Sentry.StateModel.Sentry.Limits;

    public sealed partial class LimitSet
    {
        internal static LimitSet? Load(ModelLoader l, M.LimitSet? m) => l.Obj(m, _ => new LimitSet(), (ls, m) =>
        {
            if (m.data is null)
            {
                return;
            }
            foreach ((long t, M.Limit v) in m.data)
            {
                ls.SetUnchecked((LimitType)t, new Limit(v.Cur, v.Max));
            }
        });
    }
}

namespace Gvx.Sentry.Kernel.Futex
{
    using M = Gvx.Sentry.StateModel.Sentry.Kernel.Futex;

    public sealed partial class Manager
    {
        internal static Manager? Load(ModelLoader l, M.Manager? m) =>
            l.Obj(m, m => new Manager(m.sharedBucket is null ? new Bucket() : l.Obj(m.sharedBucket, _ => new Bucket(), static (_, _) => { })!), static (_, _) => { });
    }
}

namespace Gvx.Sentry.Kernel.Ipc
{
    using M = Gvx.Sentry.StateModel.Sentry.Kernel.Ipc;

    public sealed partial class Registry
    {
        /// <summary>Fills this registry, which a registry of a mechanism owns, from m.</summary>
        internal void FromModel(ModelLoader l, M.Registry? m)
        {
            if (m is null)
            {
                return;
            }
            l.Add(m, this);
            foreach ((int id, object? om) in m.objects ?? [])
            {
                _objects[id] = (IMechanism?)Shm.IpcModels.Live(l, om!)
                    ?? throw new StateException($"System V IPC object {om?.GetType().FullName} is not restored by the port");
            }
            foreach ((int key, int id) in m.keysToIDs ?? [])
            {
                _keysToIDs[key] = id;
            }
            _lastIDUsed = m.lastIDUsed;
        }
    }
}

namespace Gvx.Sentry.Kernel.Msgqueue
{
    using M = Gvx.Sentry.StateModel.Sentry.Kernel.Msgqueue;

    public sealed partial class Registry
    {
        internal static Registry? Load(ModelLoader l, M.Registry? m) =>
            l.Obj(m, m => new Registry(AuthNS.Load(l, m.reg?.UserNS)!), (r, m) => r.Reg.FromModel(l, m.reg));
    }
}

namespace Gvx.Sentry.Kernel.Semaphore
{
    using M = Gvx.Sentry.StateModel.Sentry.Kernel.Semaphore;

    public sealed partial class Registry
    {
        internal static Registry? Load(ModelLoader l, M.Registry? m) =>
            l.Obj(m, m => new Registry(AuthNS.Load(l, m.reg?.UserNS)!), (r, m) =>
            {
                r.Reg.FromModel(l, m.reg);
                if (m.indexes is not null)
                {
                    foreach ((int k, int v) in m.indexes)
                    {
                        r._indexes[k] = v;
                    }
                }
            });
    }
}

namespace Gvx.Sentry.Kernel.Shm
{
    using M = Gvx.Sentry.StateModel.Sentry.Kernel.Shm;

    public sealed partial class Registry
    {
        internal static Registry? Load(ModelLoader l, M.Registry? m) =>
            l.Obj(m, m => new Registry(AuthNS.Load(l, m.userNS)!), (r, m) =>
            {
                r.Reg.FromModel(l, m.reg);
                r._totalPages = m.totalPages;
                r._rmidForced.Store(m.rmidForced.value);
            });
    }
}

namespace Gvx.Sentry.Kernel.Mq
{
    using M = Gvx.Sentry.StateModel.Sentry.Kernel.Mq;

    public sealed partial class Registry
    {
        internal static Registry? Load(ModelLoader l, M.Registry? m) =>
            l.Obj(m, m => new Registry(AuthNS.Load(l, m.userNS)!, (IRegistryImpl)ModelLoad.Iface(l, m.impl)!), static (_, _) => { });
    }
}

namespace Gvx.Sentry.Inet
{
    using M = Gvx.Sentry.StateModel.Sentry.Inet;

    public sealed partial class Namespace
    {
        private Namespace(ModelLoader l)
        {
            _userNS = null!;
        }

        internal static Namespace? Load(ModelLoader l, M.Namespace? m) => l.Obj(m, _ => new Namespace(l), (n, m) =>
        {
            n._inode = Fsimpl.Nsfs.Inode.Load(l, m.inode);
            n._stack = m.stack switch
            {
                null => null,
                StateModel.Sentry.Socket.Netstack.Stack ns => Socket.Netstack.Stack.Load(l, ns),
                StateModel.Sentry.Socket.Hostinet.Stack hs => Socket.Hostinet.Stack.Load(l, hs),
                _ => throw new StateException($"network stack {m.stack.GetType().FullName} is not restored by the port"),
            };
            n._creator = (INetworkStackCreator?)ModelLoad.Iface(l, m.creator);
            n._root = Load(l, m.root);
            n._isRoot = m.isRoot;
            n._userNS = AuthNS.Load(l, m.userNS)!;
            n._abstractSockets.FromModel(l, m.abstractSockets);
            n._netlinkMcastTable = McastTable.Load(l, m.netlinkMcastTable);
            // Go: afterLoad.
            l.AfterLoad(n.RestoreAfterLoad);
        });
    }

    public sealed partial class AbstractSocketNamespace
    {
        internal void FromModel(ModelLoader l, M.AbstractSocketNamespace? m)
        {
            if (m is null)
            {
                return;
            }
            l.Add(m, this);
            if (m.endpoints is null)
            {
                return;
            }
            Init();
            foreach ((ByteString name, M.AbstractEndpoint e) in m.endpoints)
            {
                _endpoints![name] = new AbstractEndpoint(
                    (global::Gvx.Sentry.Socket.Unix.Transport.IBoundEndpoint)ModelLoad.Iface(l, e.ep)!,
                    (Refs.ITryRefCounter)ModelLoad.Iface(l, e.socket)!,
                    e.name);
            }
        }
    }

    public sealed partial class McastTable
    {
        internal static McastTable? Load(ModelLoader l, M.McastTable? m) => l.Obj(m, _ => NewNetlinkMcastTable(), (t, m) =>
        {
            if (m.socks is null)
            {
                return;
            }
            foreach ((long group, Dictionary<object, GoEmpty>? set) in m.socks)
            {
                if (set is { Count: > 0 })
                {
                    throw new StateException("netlink multicast members are not restored by the port");
                }
                t._socks[(int)group] = [];
            }
        });
    }
}

namespace Gvx.Sentry.Socket.Netlink.Port
{
    using M = Gvx.Sentry.StateModel.Sentry.Socket.Netlink.Port;

    public sealed partial class Manager
    {
        /// <summary>Fills this manager, which the kernel holds, from m.</summary>
        internal void FromModel(M.Manager m)
        {
            _ports.Clear();
            if (m.ports is null)
            {
                return;
            }
            foreach ((long proto, Dictionary<int, GoEmpty>? ports) in m.ports)
            {
                _ports[proto] = ports is null ? [] : [.. ports.Keys];
            }
        }
    }
}

namespace Gvx.Sentry.Loader
{
    using M = Gvx.Sentry.StateModel.Sentry.Loader;

    public sealed partial class VDSO
    {
        internal static VDSO? Load(ModelLoader l, M.VDSO? m) => l.Obj(m, m => new VDSO(
            Mm.SpecialMappable.Load(l, m.ParamPage)!,
            Mm.SpecialMappable.Load(l, m.vdso)!,
            (Abi.OS)m.os,
            new Arch.Arch((int)m.arch),
            Array.ConvertAll(m.phdrs.Span.ToArray(), p => new ProgHeader
            {
                Type = (uint)p.Type,
                Flags = p.Flags,
                Off = p.Off,
                Vaddr = p.Vaddr,
                Paddr = p.Paddr,
                Filesz = p.Filesz,
                Memsz = p.Memsz,
                Align = p.Align,
            }),
            // Go computes the offset from the vDSO image of the binary.
            Vdso.SigreturnOffsetOf(VdsoData.Binary)), static (_, _) => { });
    }
}

namespace Gvx.Sentry.Mm
{
    using M = Gvx.Sentry.StateModel.Sentry.Mm;

    public sealed partial class SpecialMappable
    {
        private SpecialMappable(ModelLoader l, M.SpecialMappable m)
        {
            // Go: afterLoad.
            _mf = Pgalloc.MemoryFile.FromContext(l.Ctx)!;
            _fr = new Memmap.FileRange(m.fr.Start, m.fr.End);
            _name = L.Str(m.name);
            _refs.LoadRefs(this, m.SpecialMappableRefs.refCount.value);
        }

        internal static SpecialMappable? Load(ModelLoader l, M.SpecialMappable? m) => l.Obj(m, m => new SpecialMappable(l, m), static (_, _) => { });
    }
}

namespace Gvx.Sentry.Blockdev
{
    using M = Gvx.Sentry.StateModel.Sentry.Blockdev;

    public sealed partial class Registry
    {
        internal static Registry? Load(ModelLoader l, M.Registry? m) => l.Obj(m, _ => new Registry(), (r, m) =>
        {
            if (m.vfs is not null)
            {
                r._vfs = new WeakReference<Vfs.VirtualFilesystem>(l.Inline<Vfs.VirtualFilesystem>(m.vfs));
            }
            foreach (M.Device? dm in m.devices.Span)
            {
                r._devices.Add(Device.Load(l, dm)!);
            }
            // Go: afterLoad.
            l.AfterLoad(r.AfterLoad);
        });
    }

    public sealed partial class Device
    {
        internal static Device? Load(ModelLoader l, M.Device? m) => l.Obj(m, m => new Device(m.sectors, new SectorsHandlerID(m.sectorsHandler))
        {
            Name = L.Str(m.Name),
            Major = m.Major,
            Minor = m.Minor,
            ReadOnly = m.ReadOnly,
            Index = m.index,
        }, (d, m) => d.Stats = Stats.Load(l, m.Stats));
    }

    public sealed partial class Stats
    {
        internal static Stats? Load(ModelLoader l, M.Stats? m) => l.Obj(m, _ => NewStats(null), (st, m) =>
        {
            for (int i = 0; i < st._ops.Length; i++)
            {
                st._ops[i] = new OpCounters { Completed = m.ops[i].completed, Sectors = m.ops[i].sectors, Ticks = m.ops[i].ticks };
            }
            st._inFlight = m.inFlight;
            st._ioTicks = m.ioTicks;
            st._weighted = m.weighted;
            // Go: afterLoad.
            st.SetClock(null);
        });
    }
}
