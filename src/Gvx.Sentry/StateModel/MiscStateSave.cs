// The save side of the stateify code of small Sentry packages: arch,
// usage, ktime, limits, futex, ipc registries, inet, netlink port,
// loader, mm's SpecialMappable, and blockdev. Each partial class converts
// its live object to the state model.

using Gvx.Sentry.StateModel;
using Gvx.State;
using S = Gvx.Sentry.StateModel.ModelSaver;

// The model of arch.Context64 follows the GOARCH of the build: GVX_ARM64
// selects the arm64 form (Gvx.Sentry.csproj, docs/port/arm64-vm.md).
#if GVX_ARM64
namespace Gvx.Sentry.Arch.Arm64
{
    using M = Gvx.Sentry.StateModel.Sentry.Arch;

    public sealed partial class Context64
    {
        internal M.Context64 ToModel(ModelSaver s)
        {
            if (s.TryGet(this, out M.Context64 m))
            {
                return m;
            }
            m = s.Add(this, new M.Context64());
            m.State = StateModel();
            if (sigFPState.Count > 0)
            {
                var sig = new GoSlice<byte>[sigFPState.Count];
                for (int i = 0; i < sig.Length; i++)
                {
                    sig[i] = new GoSlice<byte>(sigFPState[i].Buffer, sigFPState[i].Length);
                }
                m.sigFPState = new GoSlice<GoSlice<byte>>(sig, sig.Length);
            }
            return m;
        }
    }

    public partial class State
    {
        internal M.State StateModel()
        {
            var regs = new StateModel.Abi.Linux.PtraceRegs { Sp = Regs.Sp, Pc = Regs.Pc, Pstate = Regs.Pstate };
            for (int i = 0; i < 31; i++)
            {
                regs.Regs[i] = Regs.Regs[i];
            }
            // The tasks are stopped while the model is encoded, so it shares
            // the buffer (Go's encoder reads the slice in place).
            return new M.State
            {
                Regs = new M.Registers { PtraceRegs = regs, TPIDR_EL0 = Regs.TPIDR_EL0 },
                fpState = new GoSlice<byte>(fpState.Buffer, fpState.Length),
                OrigR0 = OrigR0,
            };
        }
    }
}
#else
namespace Gvx.Sentry.Arch.Amd64
{
    using M = Gvx.Sentry.StateModel.Sentry.Arch;

    public sealed partial class Context64
    {
        internal M.Context64 ToModel(ModelSaver s)
        {
            if (s.TryGet(this, out M.Context64 m))
            {
                return m;
            }
            m = s.Add(this, new M.Context64());
            m.State = StateModel();
            return m;
        }
    }

    public partial class State
    {
        internal M.State StateModel()
        {
            ref readonly Abi.Amd64.PtraceRegs r = ref Regs;
            var regs = new StateModel.Abi.Linux.PtraceRegs
            {
                R15 = r.R15, R14 = r.R14, R13 = r.R13, R12 = r.R12, Rbp = r.Rbp, Rbx = r.Rbx, R11 = r.R11, R10 = r.R10,
                R9 = r.R9, R8 = r.R8, Rax = r.Rax, Rcx = r.Rcx, Rdx = r.Rdx, Rsi = r.Rsi, Rdi = r.Rdi, Orig_rax = r.Orig_rax,
                Rip = r.Rip, Cs = r.Cs, Eflags = r.Eflags, Rsp = r.Rsp, Ss = r.Ss, Fs_base = r.Fs_base, Gs_base = r.Gs_base,
                Ds = r.Ds, Es = r.Es, Fs = r.Fs, Gs = r.Gs,
            };
            // The tasks are stopped while the model is encoded, so it shares
            // the buffer (Go's encoder reads the slice in place).
            return new M.State { Regs = new M.Registers { PtraceRegs = regs }, fpState = new GoSlice<byte>(fpState.Buffer, fpState.Length) };
        }
    }
}
#endif

namespace Gvx.Sentry.Usage
{
    using M = Gvx.Sentry.StateModel.Sentry.Usage;

    public sealed partial class IO
    {
        internal M.IO ToModel(ModelSaver s)
        {
            if (s.TryGet(this, out M.IO m))
            {
                return m;
            }
            m = s.Add(this, new M.IO());
            m.CharsRead = S.U64(CharsRead.Load());
            m.CharsWritten = S.U64(CharsWritten.Load());
            m.ReadSyscalls = S.U64(ReadSyscalls.Load());
            m.WriteSyscalls = S.U64(WriteSyscalls.Load());
            m.BytesRead = S.U64(BytesRead.Load());
            m.BytesWritten = S.U64(BytesWritten.Load());
            m.BytesWriteCancelled = S.U64(BytesWriteCancelled.Load());
            return m;
        }
    }
}

namespace Gvx.Sentry.Ktime
{
    using M = Gvx.Sentry.StateModel.Sentry.Ktime;

    internal static class KtimeModel
    {
        internal static M.Setting ToModel(this Setting v) =>
            new() { Enabled = v.Enabled, Next = new M.Time { ns = v.Next.Nanoseconds() }, Period = v.Period };
    }

    public sealed partial class SampledTimer
    {
        internal M.SampledTimer ToModel(ModelSaver s)
        {
            if (s.TryGet(this, out M.SampledTimer m))
            {
                return m;
            }
            m = s.Add(this, new M.SampledTimer());
            m.clock = s.Iface(_clock);
            m.listener = s.Iface(_listener);
            m.setting = _setting.ToModel();
            m.pauseState = (byte)_pauseState;
            return m;
        }

        /// <summary>The listener, whose model the owner holds inline.</summary>
        internal IListener Listener => _listener;
    }

    public sealed partial class SyntheticTimer
    {
        /// <summary>Fills m, the model of this timer, which its owner holds inline.</summary>
        internal M.SyntheticTimer ToModel(ModelSaver s, M.SyntheticTimer m)
        {
            s.Add(this, m);
            m.clock = _clock.ToModel(s);
            m.listener = s.Iface(_listener);
            m.setting = SettingValue.ToModel();
            if (HeapIndex >= 0)
            {
                _clock.LinkTimerModels(s);
            }
            return m;
        }

        /// <summary>The model of a timer that Go holds by pointer (an interval timer's).</summary>
        internal M.SyntheticTimer ToModel(ModelSaver s) =>
            s.TryGet(this, out M.SyntheticTimer m) ? m : ToModel(s, new M.SyntheticTimer());
    }

    public sealed partial class SyntheticClock
    {
        internal M.SyntheticClock ToModel(ModelSaver s) =>
            s.TryGet(this, out M.SyntheticClock m) ? m : throw new StateException("a synthetic clock outside its owner");

        /// <summary>Fills m, the model of this clock, which its owner holds inline.</summary>
        internal void FillModel(ModelSaver s, M.SyntheticClock m)
        {
            m.now = S.I64(_now.Load());
            lock (Mu)
            {
                // Go's timers set: one segment [t, t+1) per expiration time,
                // holding its timers in the order they were armed.
                var order = new SyntheticTimer[_count];
                Array.Copy(_heap, order, _count);
                Array.Sort(order, static (a, b) => a.Key != b.Key ? a.Key.CompareTo(b.Key) : a.Seq.CompareTo(b.Seq));
                _saveOrder = order;
            }
            LinkTimerModels(s);
        }

        // The armed timers in Go's set order, while a save runs.
        private SyntheticTimer[]? _saveOrder;

        /// <summary>
        /// Builds the timers set of this clock's model from the models of
        /// its armed timers saved so far. Each armed timer's save calls it,
        /// since its owner holds the timer's model.
        /// </summary>
        internal void LinkTimerModels(ModelSaver s)
        {
            if (_saveOrder is null || !s.TryGet(this, out M.SyntheticClock m))
            {
                return;
            }
            var segs = new List<M.SyntheticTimerFlatSegment>();
            M.SyntheticTimer? prev = null;
            foreach (SyntheticTimer t in _saveOrder)
            {
                if (!s.TryGet(t, out M.SyntheticTimer tm))
                {
                    continue;
                }
                tm.syntheticTimerEntry = default;
                if (segs.Count == 0 || segs[^1].Start != t.Key)
                {
                    segs.Add(new M.SyntheticTimerFlatSegment { Start = t.Key, End = t.Key + 1 });
                    prev = null;
                }
                M.SyntheticTimerFlatSegment seg = segs[^1];
                if (prev is null)
                {
                    seg.Value.timers.head = tm;
                }
                else
                {
                    prev.syntheticTimerEntry.next = tm;
                    tm.syntheticTimerEntry.prev = prev;
                }
                seg.Value.timers.tail = tm;
                segs[^1] = seg;
                prev = tm;
            }
            m.timers.root = segs.Count == 0 ? default : segs.ToArray();
        }
    }
}

namespace Gvx.Sentry.Limits
{
    using M = Gvx.Sentry.StateModel.Sentry.Limits;

    public sealed partial class LimitSet
    {
        internal M.LimitSet ToModel(ModelSaver s)
        {
            if (s.TryGet(this, out M.LimitSet m))
            {
                return m;
            }
            m = s.Add(this, new M.LimitSet());
            m.data = [];
            for (int i = 0; i < _data.Length; i++)
            {
                if ((_present & (1u << i)) != 0)
                {
                    m.data[i] = new M.Limit { Cur = _data[i].Cur, Max = _data[i].Max };
                }
            }
            if (_other is not null)
            {
                foreach ((LimitType t, Limit l) in _other)
                {
                    m.data[(long)t] = new M.Limit { Cur = l.Cur, Max = l.Max };
                }
            }
            return m;
        }
    }
}

namespace Gvx.Sentry.Kernel.Futex
{
    using M = Gvx.Sentry.StateModel.Sentry.Kernel.Futex;

    public sealed partial class Manager
    {
        internal M.Manager ToModel(ModelSaver s)
        {
            if (s.TryGet(this, out M.Manager m))
            {
                return m;
            }
            m = s.Add(this, new M.Manager());
            m.sharedBucket = s.TryGet(_sharedBucket, out M.Bucket b) ? b : s.Add(_sharedBucket, new M.Bucket());
            return m;
        }
    }
}

namespace Gvx.Sentry.Kernel.Ipc
{
    using M = Gvx.Sentry.StateModel.Sentry.Kernel.Ipc;

    public sealed partial class Registry
    {
        internal M.Registry ToModel(ModelSaver s)
        {
            if (s.TryGet(this, out M.Registry m))
            {
                return m;
            }
            m = s.Add(this, new M.Registry());
            m.UserNS = UserNS.ToModel(s);
            m.objects = [];
            foreach ((int id, IMechanism mech) in _objects)
            {
                m.objects[id] = Shm.IpcModels.Model(s, mech)
                    ?? throw new StateException($"System V IPC object {mech.GetType().FullName} is not saved by the port");
            }
            m.keysToIDs = new Dictionary<int, int>(_keysToIDs);
            m.lastIDUsed = _lastIDUsed;
            return m;
        }
    }
}

namespace Gvx.Sentry.Kernel.Msgqueue
{
    using M = Gvx.Sentry.StateModel.Sentry.Kernel.Msgqueue;

    public sealed partial class Registry
    {
        internal M.Registry ToModel(ModelSaver s) =>
            s.TryGet(this, out M.Registry m) ? m : FillModel(s, s.Add(this, new M.Registry()));

        private M.Registry FillModel(ModelSaver s, M.Registry m)
        {
            m.reg = Reg.ToModel(s);
            return m;
        }
    }
}

namespace Gvx.Sentry.Kernel.Semaphore
{
    using M = Gvx.Sentry.StateModel.Sentry.Kernel.Semaphore;

    public sealed partial class Registry
    {
        internal M.Registry ToModel(ModelSaver s)
        {
            if (s.TryGet(this, out M.Registry m))
            {
                return m;
            }
            m = s.Add(this, new M.Registry());
            m.reg = Reg.ToModel(s);
            m.indexes = new Dictionary<int, int>(_indexes);
            return m;
        }
    }
}

namespace Gvx.Sentry.Kernel.Shm
{
    using M = Gvx.Sentry.StateModel.Sentry.Kernel.Shm;

    public sealed partial class Registry
    {
        internal M.Registry ToModel(ModelSaver s)
        {
            if (s.TryGet(this, out M.Registry m))
            {
                return m;
            }
            m = s.Add(this, new M.Registry());
            m.userNS = _userNS.ToModel(s);
            m.reg = Reg.ToModel(s);
            m.totalPages = _totalPages;
            m.rmidForced = S.I32(_rmidForced.Load());
            return m;
        }
    }
}

namespace Gvx.Sentry.Kernel.Mq
{
    using M = Gvx.Sentry.StateModel.Sentry.Kernel.Mq;

    public sealed partial class Registry
    {
        internal M.Registry ToModel(ModelSaver s)
        {
            if (s.TryGet(this, out M.Registry m))
            {
                return m;
            }
            m = s.Add(this, new M.Registry());
            m.userNS = _userNS.ToModel(s);
            m.impl = s.Iface(_impl);
            return m;
        }
    }
}

namespace Gvx.Sentry.Inet
{
    using M = Gvx.Sentry.StateModel.Sentry.Inet;

    public sealed partial class Namespace
    {
        internal M.Namespace ToModel(ModelSaver s)
        {
            if (s.TryGet(this, out M.Namespace m))
            {
                return m;
            }
            m = s.Add(this, new M.Namespace());
            m.inode = _inode?.ToModel(s);
            m.stack = _stack switch
            {
                null => null,
                Socket.Netstack.Stack ns => ns.ToModel(s),
                Socket.Hostinet.Stack hs => hs.ToModel(s),
                _ => throw new StateException($"network stack {_stack.GetType().FullName} is not saved by the port"),
            };
            m.creator = s.Iface(_creator);
            m.root = _root?.ToModel(s);
            m.isRoot = _isRoot;
            m.userNS = _userNS.ToModel(s);
            m.abstractSockets = _abstractSockets.ToModel(s);
            m.netlinkMcastTable = _netlinkMcastTable?.ToModel(s);
            return m;
        }
    }

    public sealed partial class AbstractSocketNamespace
    {
        internal M.AbstractSocketNamespace ToModel(ModelSaver s)
        {
            if (s.TryGet(this, out M.AbstractSocketNamespace m))
            {
                return m;
            }
            m = s.Add(this, new M.AbstractSocketNamespace());
            lock (_mu)
            {
                if (_endpoints is null)
                {
                    return m;
                }
                m.endpoints = [];
                foreach ((ByteString name, AbstractEndpoint e) in _endpoints)
                {
                    m.endpoints[name] = new M.AbstractEndpoint { ep = s.Iface(e.Ep), socket = s.Iface(e.Socket), name = e.Name, ns = m };
                }
            }
            return m;
        }
    }

    public sealed partial class McastTable
    {
        internal M.McastTable ToModel(ModelSaver s)
        {
            if (s.TryGet(this, out M.McastTable m))
            {
                return m;
            }
            m = s.Add(this, new M.McastTable());
            m.socks = [];
            foreach ((int group, HashSet<INetlinkSocket> set) in _socks)
            {
                if (set.Count > 0)
                {
                    throw new StateException("netlink multicast members are not saved by the port");
                }
                m.socks[group] = [];
            }
            return m;
        }
    }
}

namespace Gvx.Sentry.Socket.Netlink.Port
{
    using M = Gvx.Sentry.StateModel.Sentry.Socket.Netlink.Port;

    public sealed partial class Manager
    {
        internal M.Manager ToModel(ModelSaver s)
        {
            if (s.TryGet(this, out M.Manager m))
            {
                return m;
            }
            m = s.Add(this, new M.Manager());
            m.ports = [];
            foreach ((long proto, HashSet<int> ports) in _ports)
            {
                m.ports[proto] = S.Set(ports, p => p);
            }
            return m;
        }
    }
}

namespace Gvx.Sentry.Loader
{
    using M = Gvx.Sentry.StateModel.Sentry.Loader;

    public sealed partial class VDSO
    {
        internal M.VDSO ToModel(ModelSaver s)
        {
            if (s.TryGet(this, out M.VDSO m))
            {
                return m;
            }
            m = s.Add(this, new M.VDSO());
            m.ParamPage = ParamPage.ToModel(s);
            m.vdso = Image.ToModel(s);
            m.os = (long)Os;
            m.arch = Arch.Value;
            m.phdrs = Array.ConvertAll(Phdrs, p => new M.ElfProgHeader
            {
                Type = (uint)p.Type,
                Flags = (uint)p.Flags,
                Off = p.Off,
                Vaddr = p.Vaddr,
                Paddr = p.Paddr,
                Filesz = p.Filesz,
                Memsz = p.Memsz,
                Align = p.Align,
            });
            return m;
        }
    }
}

namespace Gvx.Sentry.Mm
{
    using M = Gvx.Sentry.StateModel.Sentry.Mm;

    public sealed partial class SpecialMappable
    {
        internal M.SpecialMappable ToModel(ModelSaver s)
        {
            if (s.TryGet(this, out M.SpecialMappable m))
            {
                return m;
            }
            m = s.Add(this, new M.SpecialMappable());
            m.SpecialMappableRefs = new M.SpecialMappableRefs { refCount = S.I64(_refs.ReadRefs()) };
            m.fr = new StateModel.Sentry.Memmap.FileRange { Start = _fr.Start, End = _fr.End };
            m.name = S.S(_name);
            return m;
        }
    }
}

namespace Gvx.Sentry.Blockdev
{
    using M = Gvx.Sentry.StateModel.Sentry.Blockdev;

    public sealed partial class Registry
    {
        internal M.Registry ToModel(ModelSaver s)
        {
            if (s.TryGet(this, out M.Registry m))
            {
                return m;
            }
            m = s.Add(this, new M.Registry());
            if (_vfs is not null && _vfs.TryGetTarget(out Vfs.VirtualFilesystem? v) && s.TryGet(v, out StateModel.Sentry.Vfs.VirtualFilesystem mv))
            {
                m.vfs = mv;
            }
            lock (_mu)
            {
                var devs = new M.Device?[_devices.Count];
                for (int i = 0; i < devs.Length; i++)
                {
                    devs[i] = _devices[i].ToModel(s);
                }
                // Go keeps a nil slice until the first Add.
                m.devices = devs.Length == 0 ? default : new GoSlice<M.Device?>(devs, devs.Length);
            }
            return m;
        }
    }

    public sealed partial class Device
    {
        internal M.Device ToModel(ModelSaver s)
        {
            if (s.TryGet(this, out M.Device m))
            {
                return m;
            }
            m = s.Add(this, new M.Device());
            m.Name = S.S(Name);
            m.Major = Major;
            m.Minor = Minor;
            m.ReadOnly = ReadOnly;
            m.Stats = Stats?.ToModel(s);
            m.index = Index;
            m.sectors = _sectors;
            m.sectorsHandler = _sectorsHandler.Value;
            return m;
        }
    }

    public sealed partial class Stats
    {
        internal M.Stats ToModel(ModelSaver s)
        {
            if (s.TryGet(this, out M.Stats m))
            {
                return m;
            }
            // Go: beforeSave.
            Update(_clock());
            m = s.Add(this, new M.Stats());
            for (int i = 0; i < _ops.Length; i++)
            {
                m.ops[i] = new M.OpCounters
                {
                    completed = Volatile.Read(ref _ops[i].Completed),
                    sectors = Volatile.Read(ref _ops[i].Sectors),
                    ticks = Volatile.Read(ref _ops[i].Ticks),
                };
            }
            m.inFlight = Volatile.Read(ref _inFlight);
            m.ioTicks = Volatile.Read(ref _ioTicks);
            m.weighted = Volatile.Read(ref _weighted);
            return m;
        }
    }
}
