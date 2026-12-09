package main

import (
	"path/filepath"
)

func init() { registerGolden("slimvm", goldenSlimvm) }

// slimvmShadowFiles are the linux/amd64 files of pkg/sentry/platform/slimvm.
var slimvmShadowFiles = []string{
	"address_space.go", "address_space_x86.go", "allocator.go", "bluepill.go", "bluepill_amd64.go",
	"bluepill_amd64_unsafe.go", "bluepill_fault.go", "bluepill_unsafe.go", "context.go", "filters_amd64.go",
	"machine.go", "machine_amd64.go", "machine_amd64_unsafe.go", "machine_unsafe.go", "pcids_x86.go",
	"physical_map.go", "physical_map_amd64.go", "slimvm.go", "slimvm_amd64.go", "slimvm_amd64_unsafe.go",
	"slimvm_const.go", "slimvm_const_amd64.go",
}

// goldenSlimvm writes slimvm.txt: pkg/sentry/platform/slimvm on linux/amd64
// against a scripted /dev/slimvm. Every host system call of the package goes
// through emHost (oracle/slimvmshadow/host.go), which answers from scenario
// scripts and prints one line per call. The guest side (bluepill entry,
// ring0 SwitchToUser, MSR writes, halt) is scripted too. See
// oracle/slimvmshadow/emit.go for the scenarios; the C# replay is
// tests/Gvx.Tests/SlimvmGoldenTests.cs.
func goldenSlimvm(dir string) error {
	return runOSShadow(slimvmShadow(), filepath.Join(dir, "slimvm.txt"))
}

func slimvmShadow() osShadow {
	return osShadow{
		src:   "pkg/sentry/platform/slimvm",
		pkg:   "slimvm",
		files: slimvmShadowFiles,
		drop: []string{
			"bluepill", "sighandler", "addrOfSighandler", "throw", "entersyscall", "exitsyscall",
			"bluepill_unsafe.go:init",
		},
		replaceAll: [][2]string{
			{"hostsyscall.", "emHost."},
			{"syscall.Syscall6(", "emHost.Syscall6("},
			{"syscall.Tgkill(", "emHost.Tgkill("},
			{"syscall.Getpid()", "emHost.Getpid()"},
			{"hosttid.Current()", "emHost.Tid()"},
			{"gomaxprocs.Base()", "emHost.Gomaxprocs()"},
			{"cpuid.HostFeatureSet()", "emHost.FeatureSet()"},
			{"ring0.ReadCR2()", "emHost.ReadCR2()"},
			{"ring0.AddrOfStart()", "emHost.AddrOfStart()"},
			{"ring0.SetCPUIDFaulting(true)", "emHost.SetCPUIDFaulting(true)"},
			{"ring0.HaltAndWriteFSBase(regs)", "emHost.Halt(regs)"},
			{"c.CPU.SwitchToUser(switchOpts)", "emHost.SwitchToUser(c, switchOpts)"},
			{"code, user := c.ErrorCode()", "code, user := emHost.ErrorCode(c)"},
			{"sighandling.ReplaceSignalHandler(bluepillSignal, addrOfSighandler(), &savedHandler)", "emHost.ReplaceSignalHandler(bluepillSignal)"},
		},
		rewrite: map[string][][2]string{
			"machine.go": {
				{"m.kernel.Init(m.maxVCPUs)", "m.kernel.Init(m.maxVCPUs)\n\temKernelRanges(&m.kernel)"},
			},
		},
		emitDir: "slimvmshadow",
		module:  "z.gfire.dev/gvx/slimvmshadow",
	}
}
