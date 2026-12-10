// SysV IPC operations of the kernelsave scenarios: the "ipc <op>" lines of
// oracle/kernelgolden/kernel_saveipc_test.go. The attachment addresses are
// kept by scenario, so a restored kernel's tasks use the original's.

using System.Globalization;
using SysvShm = Gvx.Sentry.Kernel.Shm.Shm;
using Errno = Gvx.Errors.Errno;
using KTask = Gvx.Sentry.Kernel.Task;

namespace Gvx.Tests;

/// <summary>Runs the "ipc" lines of the kernelsave scenarios (Go kernelIpcOp).</summary>
internal static class KernelSaveIpc
{
    // The addresses of the attachments of the scenario (Go kernelShmAddrs)
    // and the segment ID of the last shmget (Go kernelShmLastID).
    private static readonly List<Addr> s_addrs = [];
    private static int s_lastID;

    /// <summary>Forgets the attachments; Build calls it for each scenario.</summary>
    public static void Reset()
    {
        s_addrs.Clear();
        s_lastID = 0;
    }

    /// <summary>Runs one ipc operation and prints it and its result.</summary>
    public static void Op(KernelTestFixture f, string line)
    {
        f.Out.Add("> ipc " + line);
        string[] fs = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        long N(int i) => fs[i].StartsWith("0x", StringComparison.Ordinal)
            ? Convert.ToInt64(fs[i][2..], 16)
            : long.Parse(fs[i], CultureInfo.InvariantCulture);
        static string ErrnoText(Errno err) => (-(long)KTask.ExtractErrno(err)).ToString(CultureInfo.InvariantCulture);
        string output = "";
        f.Run(1, t =>
        {
            switch (fs[0])
            {
                case "shmget":
                {
                    int flag = (int)N(3);
                    int key = (int)N(1);
                    Errno err = t.IPCNamespace()!.ShmRegistry().FindOrCreate(t, t.ThreadGroup().ID().Value, key, (ulong)N(2),
                        new Abi.FileMode((ushort)(flag & 0x1FF)), key == Abi.Linux.IPC_PRIVATE, (flag & Abi.Linux.IPC_CREAT) != 0,
                        (flag & Abi.Linux.IPC_EXCL) != 0, out SysvShm? seg);
                    if (err != Errno.NOERRNO)
                    {
                        output = ErrnoText(err);
                        return;
                    }
                    s_lastID = seg!.ID();
                    output = seg.ID().ToString(CultureInfo.InvariantCulture);
                    seg.DecRef(t);
                    break;
                }
                case "shmat":
                {
                    SysvShm? seg = t.IPCNamespace()!.ShmRegistry().FindByID(s_lastID);
                    if (seg is null)
                    {
                        output = "-22";
                        return;
                    }
                    try
                    {
                        Errno err = seg.ConfigureAttach(t, default, default, out Gvx.Sentry.Memmap.MMapOpts? opts);
                        if (err == Errno.NOERRNO)
                        {
                            err = t.MemoryManager()!.MMap(t, opts!, out Addr addr);
                            if (err == Errno.NOERRNO)
                            {
                                s_addrs.Add(addr);
                                output = (s_addrs.Count - 1).ToString(CultureInfo.InvariantCulture);
                                return;
                            }
                        }
                        output = ErrnoText(err);
                    }
                    finally
                    {
                        seg.DecRef(t);
                    }
                    break;
                }
                case "poke":
                {
                    byte[] b = Convert.FromHexString(fs[2]);
                    Errno err = t.CopyOutBytes(s_addrs[(int)N(1)], b, out _);
                    output = err == Errno.NOERRNO ? "0" : ErrnoText(err);
                    break;
                }
                case "peek":
                {
                    byte[] b = new byte[N(2)];
                    Errno err = t.CopyInBytes(s_addrs[(int)N(1)], b, out _);
                    output = err == Errno.NOERRNO ? Convert.ToHexStringLower(b) : ErrnoText(err);
                    break;
                }
                case "semget":
                {
                    int flag = (int)N(3);
                    int key = (int)N(1);
                    Errno err = t.IPCNamespace()!.SemaphoreRegistry().FindOrCreate(t, key, (int)N(2), new Abi.FileMode((ushort)(flag & 0x1FF)),
                        key == Abi.Linux.IPC_PRIVATE, (flag & Abi.Linux.IPC_CREAT) != 0, (flag & Abi.Linux.IPC_EXCL) != 0, out Gvx.Sentry.Kernel.Semaphore.Set? set);
                    output = err != Errno.NOERRNO ? ErrnoText(err) : set!.ID().ToString(CultureInfo.InvariantCulture);
                    break;
                }
                case "semop":
                {
                    Gvx.Sentry.Kernel.Semaphore.Set set = t.IPCNamespace()!.SemaphoreRegistry().FindByID((int)N(1))!;
                    Abi.Sembuf[] ops = [new Abi.Sembuf { SemNum = (ushort)N(2), SemOp = (short)N(3), SemFlg = (short)Abi.Linux.IPC_NOWAIT }];
                    Errno err = set.ExecuteOps(t, ops, t.Credentials(), t.ThreadGroup().ID().Value, out _, out _);
                    output = err == Errno.NOERRNO ? "0" : ErrnoText(err);
                    break;
                }
                case "semset":
                {
                    Gvx.Sentry.Kernel.Semaphore.Set set = t.IPCNamespace()!.SemaphoreRegistry().FindByID((int)N(1))!;
                    Errno err = set.SetVal(t, (int)N(2), (short)N(3), t.Credentials(), t.ThreadGroup().ID().Value);
                    output = err == Errno.NOERRNO ? "0" : ErrnoText(err);
                    break;
                }
                case "semget1":
                {
                    Gvx.Sentry.Kernel.Semaphore.Set set = t.IPCNamespace()!.SemaphoreRegistry().FindByID((int)N(1))!;
                    Errno err = set.GetVal((int)N(2), t.Credentials(), out short v);
                    if (err == Errno.NOERRNO)
                    {
                        err = set.GetPID((int)N(2), t.Credentials(), out int pid);
                        if (err == Errno.NOERRNO)
                        {
                            output = string.Create(CultureInfo.InvariantCulture, $"{v} {pid}");
                            break;
                        }
                    }
                    output = ErrnoText(err);
                    break;
                }
                case "msgget":
                {
                    int flag = (int)N(2);
                    int key = (int)N(1);
                    Errno err = t.IPCNamespace()!.MsgqueueRegistry().FindOrCreate(t, key, new Abi.FileMode((ushort)(flag & 0x1FF)),
                        key == Abi.Linux.IPC_PRIVATE, (flag & Abi.Linux.IPC_CREAT) != 0, (flag & Abi.Linux.IPC_EXCL) != 0, out Gvx.Sentry.Kernel.Msgqueue.Queue? q);
                    output = err != Errno.NOERRNO ? ErrnoText(err) : q!.ID().ToString(CultureInfo.InvariantCulture);
                    break;
                }
                case "msgsnd":
                {
                    Errno err = t.IPCNamespace()!.MsgqueueRegistry().FindByID((int)N(1), out Gvx.Sentry.Kernel.Msgqueue.Queue? q);
                    if (err == Errno.NOERRNO)
                    {
                        err = q!.Send(t, new Gvx.Sentry.Kernel.Msgqueue.Message(N(2), Convert.FromHexString(fs[3])), false, t.ThreadGroup().ID().Value);
                    }
                    output = err == Errno.NOERRNO ? "0" : ErrnoText(err);
                    break;
                }
                case "msgrcv":
                {
                    Errno err = t.IPCNamespace()!.MsgqueueRegistry().FindByID((int)N(1), out Gvx.Sentry.Kernel.Msgqueue.Queue? q);
                    Gvx.Sentry.Kernel.Msgqueue.Message? m = null;
                    if (err == Errno.NOERRNO)
                    {
                        err = q!.Receive(t, N(2), (ulong)N(3), Abi.Linux.IPC_NOWAIT, t.ThreadGroup().ID().Value, out m);
                    }
                    output = err == Errno.NOERRNO ? string.Create(CultureInfo.InvariantCulture, $"{m!.Type} {Convert.ToHexStringLower(m.Text)}") : ErrnoText(err);
                    break;
                }
                case "msgstat":
                {
                    Errno err = t.IPCNamespace()!.MsgqueueRegistry().FindByID((int)N(1), out Gvx.Sentry.Kernel.Msgqueue.Queue? q);
                    Abi.MsqidDS ds = default;
                    if (err == Errno.NOERRNO)
                    {
                        err = q!.Stat(t, out ds);
                    }
                    output = err == Errno.NOERRNO
                        ? string.Create(CultureInfo.InvariantCulture, $"qnum={ds.MsgQnum} cbytes={ds.MsgCbytes} qbytes={ds.MsgQbytes} lspid={ds.MsgLspid} lrpid={ds.MsgLrpid}")
                        : ErrnoText(err);
                    break;
                }
                default:
                    throw new InvalidOperationException($"unknown ipc op {line}");
            }
        });
        f.Out.Add("= " + output);
    }
}
