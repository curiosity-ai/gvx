package main

// Golden data for the gofer command (runsc/cmd/gofer.go): Gofer.Execute up to
// its re-exec or its lisafs server. The emitter (oracle/gofercmdshadow) runs
// inside a copy of package cmd whose host calls in gofer.go are rewritten to
// recorders, so the golden holds the plan Go makes: the root setup, the
// /proc unmounter, the re-exec argv and capabilities, the chroot, the seccomp
// options, and each lisafs connection with its fsgofer configuration.

import "path/filepath"

func init() { registerGolden("gofercmd", goldenGoferCmd) }

func goldenGoferCmd(dir string) error {
	rw := [][2]string{
		{"sandboxsetup.SyncUsernsForRootless(g.usernsFD, uid, gid)", "recSyncUsernsForRootless(g.usernsFD, uid, gid)"},
		{"unet.NewSocket(g.goferToHostRPCFD)", "recNewRPCSocket(g.goferToHostRPCFD)"},
		{"goferToHostRPC.Close()", "recCloseRPC(goferToHostRPC)"},
		{"umounter = openProcUmounter()", "umounter = recOpenProcUmounter()"},
		{"sandboxsetup.SetupRootFS(spec, conf, g.mountConfs, g.devIoFD, mountOpener, g.syncFDs.syncChroot, containerID, g.bundleDir)", "recSetupRootFS(spec, conf, g.mountConfs, g.devIoFD, mountOpener, g.syncFDs.syncChroot, containerID, g.bundleDir)"},
		{"sandboxsetup.ExecProcUmounter(umounter)", "recExecProcUmounter(umounter)"},
		{"unix.RawSyscall(unix.SYS_FCNTL, w.Fd(), unix.F_SETFD, 0)", "recClearCloexec(w.Fd())"},
		{"sandboxsetup.SetCapsAndCallSelf(args, capsToApply)", "recSetCapsAndCallSelf(args, capsToApply)"},
		{"sandboxsetup.ResolveMounts(conf, spec.Mounts, root, g.mountConfs)", "recResolveMounts(conf, spec.Mounts, root, g.mountConfs)"},
		// The goroutine runs inline so that its record has a fixed place.
		{"go func() {\n\t\tif err := sandboxsetup.WriteMounts(g.mountsFD, resolved)", "func() {\n\t\tif err := recWriteMounts(g.mountsFD, resolved)"},
		{"unix.Umask(0)", "recUmask(0)"},
		{"fsgofer.OpenProcSelfFD(procFDPath)", "recOpenProcSelfFD(procFDPath)"},
		{"fsgofer.ProcSelfFD()", "recProcSelfFD()"},
		{"specutils.SetgroupsAllowed()", "recSetgroupsAllowed()"},
		{"sandboxsetup.ResolveThreadCaps(capsToApply, nil)", "recResolveThreadCaps(capsToApply, nil)"},
		{"resolvedCaps.Apply(nil)", "recApplyCaps(resolvedCaps)"},
		{"sandboxsetup.UmountProcInProcess()", "recUmountProcInProcess()"},
		{"sandboxsetup.UmountProc(g.procMountFD)", "recUmountProc(g.procMountFD)"},
		{"unix.Setrlimit(unix.RLIMIT_NOFILE, &rlimit)", "recSetrlimit(unix.RLIMIT_NOFILE, &rlimit)"},
		{"unix.Chroot(root)", "recChroot(root)"},
		{"unix.Chdir(\"/\")", "recChdir(\"/\")"},
		{"syscall.Setgroups(nil)", "recSetgroups(nil)"},
		{"unix.Getuid()", "recGetuid()"},
		{"unix.Geteuid()", "recGeteuid()"},
		{"unix.Getgid()", "recGetgid()"},
		{"unix.Getegid()", "recGetegid()"},
		{"unix.Getgroups()", "recGetgroups()"},
		{"filter.Install(opts)", "recInstall(opts)"},
		{"fsgofer.NewConnectionImpl(connConf)", "recNewConnectionImpl(connConf)"},
		{"sandboxsetup.NewSocket(cfg.ioFD)", "recNewSocket(cfg.ioFD)"},
		{"server.CreateConnection(sock, cfg.mountPath, connOpts, connImpl)", "recCreateConnection(server, sock, cfg.mountPath, connOpts, connImpl)"},
		{"server.StartConnection(conn)", "recStartConnection(server, conn)"},
		{"\t\"syscall\"\n", "\t_ \"syscall\"\n"},
		{"\t\"z.gfire.dev/gvx/pkg/unet\"\n", "\t_ \"z.gfire.dev/gvx/pkg/unet\"\n"},
	}
	return runschostShadow(runschostShadowSpec{
		src:     "runsc/cmd",
		pkg:     "cmd",
		emitDir: "gofercmdshadow",
		rewrite: map[string][][2]string{"gofer.go": rw},
		env:     []string{"CGO_ENABLED=1"},
	}, filepath.Join(dir, "gofercmd.txt"))
}
