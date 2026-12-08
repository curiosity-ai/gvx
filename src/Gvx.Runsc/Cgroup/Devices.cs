// Port of runsc/cgroup/devices.go and devices_unsafe.go: device access
// rules, through the devices controller in cgroup v1 and a
// BPF_PROG_TYPE_CGROUP_DEVICE filter in cgroup v2.

using System.Buffers.Binary;
using System.Globalization;
using System.Text;
using Gvx.Errors;
using Gvx.Host;
using Gvx.Interop;
using Gvx.Specs;
using LinuxAbi = Gvx.Abi.Linux;

namespace Gvx.Runsc.Cgroup;

/// <summary>One device access rule (Go: DeviceRule).</summary>
[GoName("cgroup.DeviceRule")]
public sealed class DeviceRule : GoStruct
{
    /// <summary>Matches any major or minor number.</summary>
    public const long DeviceAny = -1;

    /// <summary>"c" for character devices or "b" for block devices.</summary>
    [Json("type")] public string Type = "";

    /// <summary>The major number, or DeviceAny.</summary>
    [Json("major")] public long Major;

    /// <summary>The minor number, or DeviceAny.</summary>
    [Json("minor")] public long Minor;

    /// <summary>A combination of "r", "w", and "m".</summary>
    [Json("access")] public string Access = "";

    /// <summary>The devices.allow form, such as "c 1:3 rwm".</summary>
    public override string ToString()
    {
        static string Num(long n) => n == DeviceAny ? "*" : n.ToString(CultureInfo.InvariantCulture);
        return $"{Type} {Num(Major)}:{Num(Minor)} {Access}";
    }
}

/// <summary>The device filter state kept in an xattr of the cgroup (Go: deviceState).</summary>
[GoName("cgroup.deviceState")]
public sealed class DeviceState : GoStruct
{
    /// <summary>The rules the filter allows.</summary>
    [Json("rules")] public List<DeviceRule>? Rules;

    /// <summary>The ID of the attached filter, or 0.</summary>
    [Json("filter")] public uint Filter;
}

/// <summary>One eBPF instruction (Go: insn).</summary>
/// <param name="Op">The opcode.</param>
/// <param name="Reg">The destination register in the low nibble, the source in the high one.</param>
/// <param name="Off">The jump offset.</param>
/// <param name="Imm">The immediate.</param>
public readonly record struct Insn(byte Op, byte Reg, short Off, int Imm)
{
    /// <summary>Whether the instruction is a JNE jump.</summary>
    public bool IsJump => (Op & 0x07) == Devices.BPF_JMP && (Op & 0xf0) == Devices.BPF_JNE;
}

/// <summary>Device rule helpers of runsc/cgroup.</summary>
public static class Devices
{
    /// <summary>The xattr of a v2 cgroup that holds its DeviceState.</summary>
    public const string DevicesXattr = "trusted.gvisor.devices";

    internal const byte BPF_LDX = 0x01;
    internal const byte BPF_ALU = 0x04;
    internal const byte BPF_JMP = 0x05;
    internal const byte BPF_W = 0x00;
    internal const byte BPF_MEM = 0x60;
    internal const byte BPF_K = 0x00;
    internal const byte BPF_X = 0x08;
    internal const byte BPF_AND = 0x50;
    internal const byte BPF_RSH = 0x70;
    internal const byte BPF_MOV = 0xb0;
    internal const byte BPF_JNE = 0x50;
    internal const byte BPF_EXIT = 0x90;

    private const int BPF_DEVCG_ACC_MKNOD = 1;
    private const int BPF_DEVCG_ACC_READ = 2;
    private const int BPF_DEVCG_ACC_WRITE = 4;
    private const int BPF_DEVCG_DEV_BLOCK = 1;
    private const int BPF_DEVCG_DEV_CHAR = 2;

    private const int BPF_PROG_LOAD = 5;
    private const int BPF_PROG_ATTACH = 8;
    private const int BPF_PROG_GET_FD_BY_ID = 13;
    private const int BPF_OBJ_GET_INFO_BY_FD = 15;
    private const uint BPF_F_REPLACE = 4;

    private const byte R0 = 0, R1 = 1, R2 = 2, R3 = 3, R4 = 4, R5 = 5;

    private static Insn Ldxw(byte dst, byte src, short off) => new((byte)(BPF_LDX | BPF_MEM | BPF_W), (byte)(dst | src << 4), off, 0);

    private static Insn Alu32(byte op, byte dst, int imm) => new((byte)(BPF_ALU | op | BPF_K), dst, 0, imm);

    private static Insn Mov32(byte dst, byte src) => new((byte)(BPF_ALU | BPF_MOV | BPF_X), (byte)(dst | src << 4), 0, 0);

    private static Insn JneImm(byte dst, int imm) => new((byte)(BPF_JMP | BPF_JNE | BPF_K), dst, 0, imm);

    private static Insn JneReg(byte dst, byte src) => new((byte)(BPF_JMP | BPF_JNE | BPF_X), (byte)(dst | src << 4), 0, 0);

    private static readonly Insn s_exit = new((byte)(BPF_JMP | BPF_EXIT), 0, 0, 0);

    /// <summary>
    /// Compiles rules to a cgroup device program that returns 1 for an
    /// access a rule allows and 0 otherwise. Throws for a bad rule.
    /// </summary>
    public static List<Insn> DeviceFilter(List<DeviceRule>? rules)
    {
        // The context is struct bpf_cgroup_dev_ctx {access_type, major, minor}:
        // r2 holds the device type, r3 the access, r4 major, r5 minor.
        var prog = new List<Insn>
        {
            Ldxw(R2, R1, 0),
            Alu32(BPF_AND, R2, 0xffff),
            Ldxw(R3, R1, 0),
            Alu32(BPF_RSH, R3, 16),
            Ldxw(R4, R1, 4),
            Ldxw(R5, R1, 8),
        };
        const int AllAccess = BPF_DEVCG_ACC_READ | BPF_DEVCG_ACC_WRITE | BPF_DEVCG_ACC_MKNOD;
        foreach (DeviceRule r in rules ?? [])
        {
            int typ = r.Type switch
            {
                "c" => BPF_DEVCG_DEV_CHAR,
                "b" => BPF_DEVCG_DEV_BLOCK,
                _ => throw new RunscException($"invalid device type in rule {GoText.Quote(r.ToString())}"),
            };
            int access = 0;
            foreach (Rune c in r.Access.EnumerateRunes())
            {
                access |= c.Value switch
                {
                    'r' => BPF_DEVCG_ACC_READ,
                    'w' => BPF_DEVCG_ACC_WRITE,
                    'm' => BPF_DEVCG_ACC_MKNOD,
                    _ => throw new RunscException($"invalid device access in rule {GoText.Quote(r.ToString())}"),
                };
            }
            if (access == 0 || r.Major > int.MaxValue || r.Minor > int.MaxValue)
            {
                throw new RunscException($"invalid device rule {GoText.Quote(r.ToString())}");
            }
            // Each block jumps past its end to the next block on a mismatch.
            var block = new List<Insn> { JneImm(R2, typ) };
            if (access != AllAccess)
            {
                // The requested access must be a subset of the rule's.
                block.Add(Mov32(R1, R3));
                block.Add(Alu32(BPF_AND, R1, access));
                block.Add(JneReg(R1, R3));
            }
            if (r.Major != DeviceRule.DeviceAny)
            {
                block.Add(JneImm(R4, (int)r.Major));
            }
            if (r.Minor != DeviceRule.DeviceAny)
            {
                block.Add(JneImm(R5, (int)r.Minor));
            }
            block.Add(Alu32(BPF_MOV, R0, 1));
            block.Add(s_exit);
            for (int i = 0; i < block.Count; i++)
            {
                if (block[i].IsJump)
                {
                    block[i] = block[i] with { Off = (short)(block.Count - 1 - i) };
                }
            }
            prog.AddRange(block);
        }
        prog.Add(Alu32(BPF_MOV, R0, 0));
        prog.Add(s_exit);
        return prog;
    }

    /// <summary>The rules of rules that allowed does not hold, in order.</summary>
    public static List<DeviceRule>? MissingDeviceRules(List<DeviceRule>? allowed, List<DeviceRule>? rules)
    {
        List<DeviceRule>? missing = null;
        foreach (DeviceRule r in rules ?? [])
        {
            if (!(allowed?.Any(a => a.DeepEquals(r)) ?? false))
            {
                (missing ??= []).Add(r);
            }
        }
        return missing;
    }

    // AllowDevices of cgroup v1 writes the devices controller files.
    internal static void AllowDevicesV1(CgroupV1 c, List<DeviceRule> rules)
    {
        string path = c.MakePath("devices");
        int dir;
        try
        {
            dir = GoOs.Open(path, 0, 0);
        }
        catch (GoPathError e) when (e.Err == Errno.ENOENT)
        {
            throw new RunscException($"devices cgroup controller is not mounted, so the sandbox cannot be confined: {e.Message}", e);
        }
        try
        {
            // Serialize with other runsc processes that share the cgroup.
            Errno ferr = Flock(dir, LinuxAbi.LOCK_EX);
            if (ferr != Errno.NOERRNO)
            {
                throw new RunscException($"locking cgroup: {ferr.SyscallMessage()}", new GoSyscallError(ferr));
            }
            try
            {
                string list = Cgroup.GetValue(path, "devices.list");
                // "a *:* rwm" means the cgroup allows everything; deny it first.
                if (list.StartsWith("a ", StringComparison.Ordinal))
                {
                    Cgroup.SetValue(path, "devices.deny", "a");
                }
                foreach (DeviceRule r in rules)
                {
                    Cgroup.SetValue(path, "devices.allow", r.ToString());
                }
            }
            finally
            {
                Flock(dir, LinuxAbi.LOCK_UN);
            }
        }
        finally
        {
            Posix.Close(dir);
        }
    }

    private static Errno Flock(int fd, int how) => HostErrno.FromResult(Posix.Syscall6(Sysno.Flock, (ulong)fd, (ulong)how, 0, 0, 0, 0));

    // AllowDevices of cgroup v2 replaces the device filter of the cgroup with
    // one that also allows rules, and records the rules in an xattr.
    internal static void AllowDevicesV2(string cgroupPath, List<DeviceRule> rules)
    {
        int target = GoOs.Open(cgroupPath, 0, 0);
        try
        {
            Errno ferr = Flock(target, LinuxAbi.LOCK_EX);
            if (ferr != Errno.NOERRNO)
            {
                throw new RunscException($"locking cgroup: {ferr.SyscallMessage()}", new GoSyscallError(ferr));
            }
            try
            {
                DeviceState state = ReadDeviceState(target);
                List<DeviceRule>? missing = MissingDeviceRules(state.Rules, rules);
                if (state.Filter != 0 && missing is null)
                {
                    return;
                }
                (state.Rules ??= []).AddRange(missing ?? []);
                List<Insn> insns = DeviceFilter(state.Rules);
                long prog = BpfProgLoad(insns);
                if (prog < 0)
                {
                    Errno e = HostErrno.FromResult(prog);
                    throw new RunscException($"loading device filter: {e.SyscallMessage()}", new GoSyscallError(e));
                }
                try
                {
                    Span<byte> info = stackalloc byte[8];
                    long r = Posix.BpfObjGetInfo(BPF_OBJ_GET_INFO_BY_FD, (int)prog, info);
                    if (r < 0)
                    {
                        Errno e = HostErrno.FromResult(r);
                        throw new RunscException($"identifying device filter: {e.SyscallMessage()}", new GoSyscallError(e));
                    }
                    uint id = BinaryPrimitives.ReadUInt32LittleEndian(info[4..]);
                    ReplaceDeviceFilter(target, (int)prog, state.Filter);
                    state.Filter = id;
                }
                finally
                {
                    Posix.Close((int)prog);
                }
                byte[] data = SpecJson.Marshal(state);
                int sr = Posix.Fsetxattr(target, GoOs.CString(DevicesXattr), data, 0);
                if (sr < 0)
                {
                    Errno e = HostErrno.FromResult(sr);
                    throw new GoSyscallError(e);
                }
            }
            finally
            {
                Flock(target, LinuxAbi.LOCK_UN);
            }
        }
        finally
        {
            Posix.Close(target);
        }
    }

    private static DeviceState ReadDeviceState(int fd)
    {
        var state = new DeviceState();
        byte[] name = GoOs.CString(DevicesXattr);
        long size = Posix.Fgetxattr(fd, name, default);
        Errno err = HostErrno.FromResult(size);
        if (err == Errno.ENODATA)
        {
            return state;
        }
        if (err != Errno.NOERRNO)
        {
            throw new RunscException($"reading {DevicesXattr}: {err.SyscallMessage()}", new GoSyscallError(err));
        }
        byte[] data = new byte[size];
        size = Posix.Fgetxattr(fd, name, data);
        if (size < 0)
        {
            err = HostErrno.FromResult(size);
            throw new RunscException($"reading {DevicesXattr}: {err.SyscallMessage()}", new GoSyscallError(err));
        }
        if (SpecJson.Unmarshal(data.AsSpan(0, (int)size), state) is { } jerr)
        {
            throw new RunscException($"parsing {DevicesXattr}: {jerr}");
        }
        return state;
    }

    private static void ReplaceDeviceFilter(int target, int prog, uint old)
    {
        int replace = -1;
        try
        {
            if (old != 0)
            {
                Span<byte> idAttr = stackalloc byte[4];
                BinaryPrimitives.WriteUInt32LittleEndian(idAttr, old);
                long fd = Posix.Bpf(BPF_PROG_GET_FD_BY_ID, idAttr);
                if (fd < 0)
                {
                    Errno e = HostErrno.FromResult(fd);
                    throw new RunscException($"opening old device filter: {e.SyscallMessage()}", new GoSyscallError(e));
                }
                replace = (int)fd;
            }
            // struct {target_fd, attach_bpf_fd, attach_type, attach_flags, replace_bpf_fd}.
            Span<byte> attr = stackalloc byte[20];
            BinaryPrimitives.WriteUInt32LittleEndian(attr, (uint)target);
            BinaryPrimitives.WriteUInt32LittleEndian(attr[4..], (uint)prog);
            BinaryPrimitives.WriteUInt32LittleEndian(attr[8..], (uint)LinuxAbi.BPF_CGROUP_DEVICE);
            uint flags = LinuxAbi.BPF_F_ALLOW_MULTI;
            if (replace >= 0)
            {
                flags |= BPF_F_REPLACE;
                BinaryPrimitives.WriteUInt32LittleEndian(attr[16..], (uint)replace);
            }
            BinaryPrimitives.WriteUInt32LittleEndian(attr[12..], flags);
            long r = Posix.Bpf(BPF_PROG_ATTACH, attr);
            if (r < 0)
            {
                Errno e = HostErrno.FromResult(r);
                throw new RunscException($"attaching device filter: {e.SyscallMessage()}", new GoSyscallError(e));
            }
        }
        finally
        {
            if (replace >= 0)
            {
                Posix.Close(replace);
            }
        }
    }

    private static long BpfProgLoad(List<Insn> insns)
    {
        byte[] code = new byte[insns.Count * 8];
        for (int i = 0; i < insns.Count; i++)
        {
            Span<byte> b = code.AsSpan(i * 8, 8);
            b[0] = insns[i].Op;
            b[1] = insns[i].Reg;
            BinaryPrimitives.WriteInt16LittleEndian(b[2..], insns[i].Off);
            BinaryPrimitives.WriteInt32LittleEndian(b[4..], insns[i].Imm);
        }
        while (true)
        {
            long fd = Posix.BpfProgLoad(BPF_PROG_LOAD, (uint)LinuxAbi.BPF_PROG_TYPE_CGROUP_DEVICE, code, 8, "Apache\0"u8);
            if (HostErrno.FromResult(fd) != Errno.EAGAIN)
            {
                return fd;
            }
        }
    }
}
