// Port of pkg/abi/linux/ptrace_amd64.go and ptrace_arm64.go.

namespace Gvx.Abi.Amd64
{
    public partial struct PtraceRegs
    {
        /// <summary>Returns the instruction pointer.</summary>
        public readonly ulong InstructionPointer() => Rip;

        /// <summary>Returns the stack pointer.</summary>
        public readonly ulong StackPointer() => Rsp;

        /// <summary>Sets the stack pointer.</summary>
        public void SetStackPointer(ulong sp) => Rsp = sp;
    }
}

namespace Gvx.Abi.Arm64
{
    public partial struct PtraceRegs
    {
        /// <summary>Returns the instruction pointer.</summary>
        public readonly ulong InstructionPointer() => Pc;

        /// <summary>Returns the stack pointer.</summary>
        public readonly ulong StackPointer() => Sp;

        /// <summary>Sets the stack pointer.</summary>
        public void SetStackPointer(ulong sp) => Sp = sp;
    }
}
