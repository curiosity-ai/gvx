package main

import "path/filepath"

func init() { registerGolden("hvf", goldenHvf) }

// goldenHvf writes hvf.txt: the host-independent logic of
// pkg/sentry/platform/hvf (exit decoding, the EL1 vector page, the CommPage
// layout, framework error text, hand-off budgets, and the guest counter
// calibration over a scripted probe). The engine itself calls
// Hypervisor.framework on every path and runs only on darwin/arm64, so the
// shadow keeps the files and declarations that do not, and emitter
// oracle/hvfshadow/emit.go supplies the counter reads and a vmState with the
// counter fields. The shadow drops declarations that call the framework or
// need the arm64 page tables.
func goldenHvf(dir string) error {
	return runOSShadow(osShadow{
		src: "pkg/sentry/platform/hvf",
		pkg: "hvf",
		files: []string{
			"exit.go", "exit_arm64.go", "bluepill_arm64.go", "comm_arm64.go", "sysreg_arm64.go",
			"host_darwin_arm64.go", "hv_darwin.go", "kernel_darwin_arm64.go", "vdso_counter_darwin_arm64.go",
			"worker_darwin.go",
		},
		drop: []string{
			// hv_darwin.go: the dlopen trampolines and the framework calls.
			"darwinSyscall6", "darwinRawSyscall6", "dlopenTrampoline", "addrOfDlopen", "dlsymTrampoline", "addrOfDlsym",
			"hvSymbols", "symOnce", "symTab", "symErr", "loadSymbols", "FrameworkSymbolsLoaded",
			"hvVMCreate", "hvVMDestroy", "hvVMMap", "hvVMUnmap",
			// kernel_darwin_arm64.go: the TTBR1 tree needs the arm64 page tables.
			"kernelComm", "kernelMap", "kernelPageKind", "kernelCode", "kernelData",
			"kernelMap.ttbr1", "vmState.initKernel", "kernelMap.mapPage",
			// vdso_counter_darwin_arm64.go: the probe of a real vCPU.
			"hvCounterProbe", "hvCounterProbe.getVTimerOffset", "hvCounterProbe.setVTimerOffset",
			"hvCounterProbe.sampleGuestCNTVCT", "vmState.configureProbeVCPU", "vmState.calibrateCounter",
			"vcpuWorker.verifyCounter", "vcpuWorker.checkCounterAfterWake",
			// worker_darwin.go: everything but the hand-off budgets.
			"activeHandoffPolicy", "handoffPolicyChecked", "handoffRefreshTicks", "init", "refreshHandoffPolicy",
			"switchReq", "contextHW", "contextHW.init", "contextHW.cancel", "vcpuWorker", "vcpuWorker.cancel",
			"vcpuWorker.quiesce", "vcpuWorker.awaitExit", "vcpuWorker.submit", "vcpuWorker.failPending",
			"vcpuWorker.poke", "vcpuWorker.spinWaitRequest", "vcpuWorker.spinWaitRequestFrom", "vcpuWorker.nextRequest",
			"vcpuWorker.nextRequestWith", "switchReq.spinWaitDone", "switchReq.spinWaitDoneFrom", "switchReq.await",
			"switchReq.awaitWith", "switchReq.finish", "vcpuWorker.run", "errInterruptedWait", "workerGrant",
			"workerWaiter", "workerPool", "workerPool.init", "workerPool.record", "workerPool.raiseHighSlot",
			"workerPool.tryClaimForPT", "workerPool.tryClaimFast", "workerPool.drainWaitersLocked",
			"workerPool.wakeWaiters", "workerPool.acquire", "workerPool.cancelWait", "workerPool.release",
			"workerPool.registerStarted", "workerPool.start", "workerPool.stop", "workerPool.quiesce",
			"workerPool.memoryBarrier", "vmState.memoryBarrier", "vmState.quiesce", "vmState.retire",
			"vmState.concurrency", "workerPool.startedCount", "vmState.switchContext",
		},
		// The oracle host is amd64, whose pkg/hostarch lacks the arm64 ESR
		// decoder and untags no address; hvfshadow/emit.go copies both from
		// hostarch_arm64.go.
		rewrite: map[string][][2]string{
			"exit_arm64.go": {
				{"hostarch.UntaggedUserAddr(hostarch.Addr(va))", "hvfUntaggedUserAddr(hostarch.Addr(va))"},
				{"hostarch.ESRAccessType(syndrome)", "hvfESRAccessType(syndrome)"},
			},
		},
		emitDir: "hvfshadow",
	}, filepath.Join(dir, "hvf.txt"))
}
