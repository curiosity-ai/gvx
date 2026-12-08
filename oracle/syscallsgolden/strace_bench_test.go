package syscallsgolden

import (
	"fmt"
	"testing"
	_ "unsafe" // for go:linkname

	"z.gfire.dev/gvx/pkg/abi"
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/strace"
)

// The syscall dispatch and strace's argument formatter are unexported; the
// benchmarks reach them directly, as the C# twins do.
//
//go:linkname taskExecuteSyscall z.gfire.dev/gvx/pkg/sentry/kernel.(*Task).executeSyscall
func taskExecuteSyscall(t *kernel.Task, sysno uintptr, args arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error)

//go:linkname stracePre z.gfire.dev/gvx/pkg/sentry/strace.(*SyscallInfo).pre
func stracePre(i *strace.SyscallInfo, t *kernel.Task, args arch.SyscallArguments, maximumBlobSize uint) []string

// BenchmarkStrace measures the strace hooks: a getpid through the kernel's
// syscall dispatch with strace disabled (compare Syscalls/Getpid), and the
// entry line of a typical openat. C# twins: bench/Gvx.Benchmarks/StraceBench.cs.
func BenchmarkStrace(b *testing.B) {
	t := syscallsBenchSetup(b)
	b.Run("SyscallEntryDisabled", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			for j := 0; j < 1024; j++ {
				taskExecuteSyscall(t, 39, arch.SyscallArguments{})
			}
		}
	})
	m, ok := strace.Lookup(abi.Linux, arch.AMD64)
	if !ok {
		b.Fatal("no amd64 strace table")
	}
	info := m[257]
	// openat(AT_FDCWD, "/bench", O_RDONLY|O_CLOEXEC, 0).
	args := sysArgs(^uintptr(99), scratchAddr, linux.O_RDONLY|linux.O_CLOEXEC, 0)
	b.Run("FormatOpenat", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			out := stracePre(&info, t, args, strace.LogMaximumSize)
			_ = fmt.Sprintf("%s E %s(%s, %s, %s, %s)", t.Name(), "openat", out[0], out[1], out[2], out[3])
		}
	})
}
