package main

// Golden data for the sandbox-side setup of runsc/cmd/sentry/sentrycmd: the
// chroot (setUpChroot, setupMinimalProcfs, tpuProxyUpdateChroot) and the boot
// command up to its re-exec or the loader. The emitter (oracle/sentrycmdshadow)
// runs inside a copy of the package whose host calls are rewritten to
// recorders, so the golden holds the syscall plan Go makes.

import "path/filepath"

func init() { registerGolden("sentrycmd", goldenSentrycmd) }

func goldenSentrycmd(dir string) error {
	chroot := [][2]string{
		{"specutils.SafeSetupAndMount(src, chrootDst, typ, flags, \"/proc\")", "recSafeSetupAndMount(src, chrootDst, typ, flags, \"/proc\")"},
		{"return specutils.SafeMount(\"\", filepath.Join(chroot, dst), \"\",", "return recSafeMount(\"\", filepath.Join(chroot, dst), \"\","},
		{"os.Mkdir(procRoot, 0755)", "recMkdir(procRoot, 0755)"},
		{"specutils.SafeMount(\"runsc-proc\", procRoot", "recSafeMount(\"runsc-proc\", procRoot"},
		{"os.Mkdir(filepath.Join(chroot, d), 0755)", "recMkdir(filepath.Join(chroot, d), 0755)"},
		{"sandboxsetup.CopyFile(filepath.Join(chroot, f), f)", "recCopyFile(filepath.Join(chroot, f), f)"},
		{"os.Symlink(procSubmountDir+\"/self\"", "recSymlink(procSubmountDir+\"/self\""},
		{"os.Symlink(procSubmountDir+\"/cpuinfo\"", "recSymlink(procSubmountDir+\"/cpuinfo\""},
		{"os.Chmod(procRoot, 0o111)", "recChmod(procRoot, 0o111)"},
		{"chroot := os.TempDir()", "chroot := recTempDir()"},
		{"specutils.SafeMount(\"\", \"/\", \"\"", "recSafeMount(\"\", \"/\", \"\""},
		{"specutils.SafeMount(\"runsc-root\", chroot", "recSafeMount(\"runsc-root\", chroot"},
		{"os.Mkdir(filepath.Join(chroot, \"etc\"), 0755)", "recMkdir(filepath.Join(chroot, \"etc\"), 0755)"},
		{"sandboxsetup.CopyFile(filepath.Join(chroot, \"etc/localtime\"), \"/etc/localtime\")", "recCopyFile(filepath.Join(chroot, \"etc/localtime\"), \"/etc/localtime\")"},
		{"tpuProxyUpdateChroot(\"/\", chroot, spec, conf)", "tpuProxyUpdateChroot(recTPUHostRoot, chroot, spec, conf)"},
		{"if err := specutils.SafeMount(\"\", chroot, \"\",", "if err := recSafeMount(\"\", chroot, \"\","},
		{"return sandboxsetup.PivotRoot(chroot)", "return recPivotRoot(chroot)"},
		{"\t\"z.gfire.dev/gvx/runsc/cmd/sandboxsetup\"\n", "\t_ \"z.gfire.dev/gvx/runsc/cmd/sandboxsetup\"\n"},
	}
	bootRw := [][2]string{
		{"\n\t\tif err := unix.Prctl(", "\n\t\tif err := recPrctl("},
		{"\n\t\t\tif err := unix.Prctl(", "\n\t\t\tif err := recPrctl("},
		{"sandboxsetup.SyncUsernsForRootless(", "recSyncUsernsForRootless("},
		{"sandboxsetup.ExecProcUmounter(umounter)", "recExecProcUmounter(umounter)"},
		{"unix.RawSyscall(unix.SYS_FCNTL, w.Fd(), unix.F_SETFD, 0)", "recClearCloexec(w.Fd())"},
		{"sandboxsetup.CallSelfAsNobody(args)", "recCallSelfAsNobody(args)"},
		{"curCaps, err := capability.NewPid2(0)", "curCaps, err := recNewPid2(0)"},
		{"sandboxsetup.SetCapsAndCallSelf(args, caps)", "recSetCapsAndCallSelf(args, caps)"},
		{"sandboxsetup.ApplyCapsAllThreads(caps, timer)", "recApplyCapsAllThreads(caps, timer)"},
		{"unix.Setrlimit(unix.RLIMIT_NOFILE, &rlimit)", "recSetrlimit(unix.RLIMIT_NOFILE, &rlimit)"},
		{"unix.Umask(0)", "recUmask(0)"},
		{"unix.Open(procSelfFDPath,", "recOpen(procSelfFDPath,"},
		{"l, err := boot.New(bootArgs)", "l, err := recBootNew(bootArgs)"},
	}
	return runschostShadow(runschostShadowSpec{
		src:     "runsc/cmd/sentry/sentrycmd",
		pkg:     "sentrycmd",
		emitDir: "sentrycmdshadow",
		rewrite: map[string][][2]string{"chroot.go": chroot, "boot.go": bootRw},
		env:     []string{"CGO_ENABLED=1"},
	}, filepath.Join(dir, "sentrycmd.txt"))
}
