package main

import "path/filepath"

func init() { registerGolden("kvm", goldenKvm) }

// kvmShadowFiles are the linux/amd64 files of pkg/sentry/platform/kvm that
// the shadow compiles. machine_nocgo_xplat.go and machine_cgo.go stay out:
// their init reads the host CPU; the emitter sets the same globals.
var kvmShadowFiles = []string{
	"address_space.go", "address_space_amd64.go", "atomicptr_machine_unsafe.go",
	"bluepill.go", "bluepill_allocator.go", "bluepill_amd64.go", "bluepill_amd64_unsafe.go",
	"bluepill_fault.go", "bluepill_unsafe.go", "config.go", "context.go", "filters.go",
	"filters_amd64.go", "ioeventfd.go", "ioeventfd_unsafe.go", "kvm.go", "kvm_amd64.go",
	"kvm_amd64_unsafe.go", "kvm_const.go", "kvm_const_amd64.go", "kvm_profiling_fake.go",
	"machine.go", "machine_amd64.go", "machine_amd64_unsafe.go", "machine_unsafe.go",
	"mmap_defer_amd64_nocgo_xplat.go", "mmap_slots_xplat.go", "mmapfilter_precompiled.go",
	"physical_map.go", "physical_map_amd64.go", "seccomp_mmap_unsafe.go", "vdso.go",
	"vdso_amd64.go", "vdso_stub_amd64.go", "vdso_unsafe.go", "virtual_map.go",
}

// goldenKvm writes kvm.txt: the host side of pkg/sentry/platform/kvm on
// linux/amd64 against a scripted /dev/kvm. Every host system call of the
// package goes through emHost (oracle/kvmshadow/host.go), which answers from
// scenario scripts and prints one line per call. The guest side (bluepill
// entry, ring0 SwitchToUser, the debug registers) is scripted too. See
// oracle/kvmshadow/emit.go for the scenarios; the C# replay is
// tests/Gvx.Tests/KvmGoldenTests.cs.
func goldenKvm(dir string) error {
	return runOSShadow(osShadow{
		src:   "pkg/sentry/platform/kvm",
		pkg:   "kvm",
		files: kvmShadowFiles,
		drop: []string{
			"sighandler", "dieTrampoline", "addrOfSighandler", "addrOfDieTrampoline", "bluepill.go:init",
			"addrOfBluepillUserHandler", "getcs", "currentCPU", "bluepill", "throw",
			"sigsysHandler", "addrOfSigsysHandler", "rdDR6", "wrDR6", "rdfsbase", "rdgsbase",
			"entersyscall", "exitsyscall", "seccompMmapRules",
		},
		replaceAll: [][2]string{
			{"hostsyscall.", "emHost."},
			{"unix.Syscall(", "emHost.Syscall("},
			{"unix.Syscall6(", "emHost.Syscall6("},
			{"unix.Tgkill(", "emHost.Tgkill("},
			{"unix.Close(", "emHost.Close("},
			{"unix.Getpid()", "emHost.Getpid()"},
			{"unix.Seek(", "emHost.Seek("},
			{"unix.Read(", "emHost.Read("},
			{"hosttid.Current()", "emHost.Tid()"},
			{"ktime.Rdtsc()", "emHost.Rdtsc()"},
			{"gomaxprocs.Base()", "emHost.Gomaxprocs()"},
			{"cpuid.HostFeatureSet()", "emHost.FeatureSet()"},
			{`os.Open("/proc/self/maps")`, "emHost.OpenMaps()"},
			{"ring0.ReadCR2()", "emHost.ReadCR2()"},
			{"ring0.AddrOfStart()", "emHost.AddrOfStart()"},
			{"c.CPU.SwitchToUser(switchOpts)", "emHost.SwitchToUser(c, switchOpts)"},
			{"code, user := c.ErrorCode()", "code, user := emHost.ErrorCode(c)"},
			{"sighandling.ReplaceSignalHandler(unix.SIGSYS, addrOfSigsysHandler(), &savedSigsysHandler)", "emHost.ReplaceSigsys()"},
		},
		rewrite: map[string][][2]string{
			"machine.go": {
				{"m.kernel.Init(m.maxVCPUs)", "m.kernel.Init(m.maxVCPUs)\n\temKernelRanges(&m.kernel)"},
				{"m.kernel.PageTables = pagetables.NewWithUpper(newAllocator(), m.upperSharedPageTables, ring0.KernelStartAddress)",
					"m.kernel.PageTables = pagetables.NewWithUpper(newAllocator(), m.upperSharedPageTables, ring0.KernelStartAddress)\n\temTables = append(emTables, emTable{\"kernel\", m.kernel.PageTables})"},
			},
		},
		emitDir: "kvmshadow",
		module:  "z.gfire.dev/gvx/kvmshadow",
	}, filepath.Join(dir, "kvm.txt"))
}
