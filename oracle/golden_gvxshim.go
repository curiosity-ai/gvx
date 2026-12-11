package main

// Golden data for the host-independent core of internal/gvxshim
// (tests/golden/gvxshim). Two shadow builds run oracle/gvxshimshadow/emit.go:
// unix.txt with platform_unix.go and windows.txt with platform_windows.go,
// each with its host calls dropped. Both use Linux path rules for the
// bundle check, as the shadow runs on Linux. service.txt comes from a third
// build that adds service.go and runs oracle/gvxshimsvcshadow/emit.go.
// winlog.txt comes from a fourth that adds log_windows.go and runs
// oracle/gvxshimwinlogshadow/emit.go over a Unix listener.

import (
	"path/filepath"
)

func init() { registerGolden("gvxshim", goldenGvxshim) }

var gvxshimCommonFiles = []string{"types.go", "control.go", "state.go", "replybarrier.go", "log_common.go", "platform_common.go"}

var gvxshimCommonDrop = []string{
	"readRecord", "publishRecord", "admitDelete", "deleteAdmission.Close", "revalidateAdmission", "openDiagnostics",
	"canonicalBundle", "pinInitial", "pinChild", "validatePinned", "verifyChild", "openPaths", "instancePaths.Revalidate",
	"expectedSnapshotWithoutPointers", "closePinned", "instancePaths.Close", "inspectEntry", "openPrivateFile", "createRecordTemp",
	"createDiagnostics", "openLock", "lock", "ownedLock.Close", "removeOwned",
}

func goldenGvxshim(dir string) error {
	unixDrop := append(append([]string{}, gvxshimCommonDrop...),
		"currentOwner", "platformInfoIdentity", "platformValidateInfo", "validateFile", "validateBundle", "platformOpenInitial",
		"platformOpenRelative", "platformMkdir", "platformEntryIdentity", "platformRemove", "platformOpenEndpoints",
		"platformRevalidateEndpoints", "prepareEndpointDir", "removeEndpointDir", "tryLock", "unlock", "configureChild",
		"ownerListener", "ownerListener.Accept", "listenLocal", "dialLocal", "platformRootIdentity", "systemTemporary",
		"pinSystemTemporary", "absentEndpoints", "authorizePeerWith", "finishPinnedSocket", "boundSocketReference", "removeBoundSocket")
	if err := runOSShadow(osShadow{
		src:     "internal/gvxshim",
		pkg:     "gvxshim",
		files:   append(append([]string{}, gvxshimCommonFiles...), "platform_unix.go"),
		drop:    unixDrop,
		emitDir: "gvxshimshadow",
	}, filepath.Join(dir, "unix.txt")); err != nil {
		return err
	}
	if err := runOSShadow(osShadow{
		src:     "internal/gvxshim",
		pkg:     "gvxshim",
		files:   append(append([]string{}, gvxshimCommonFiles...), "platform_unix.go", "service.go"),
		drop:    unixDrop,
		emitDir: "gvxshimsvcshadow",
	}, filepath.Join(dir, "service.txt")); err != nil {
		return err
	}
	winDrop := append(append([]string{}, gvxshimCommonDrop...),
		"currentOwner", "protectedDACL", "windowsPathError", "platformOpenInitial", "nativeRelative", "platformOpenRelative",
		"platformMkdir", "windowsFileIdentity", "platformRootIdentity", "platformValidateInfo", "validateWindowsSecurity",
		"validateFile", "validateBundle", "platformEntryIdentity", "platformRemove", "platformOpenEndpoints",
		"platformRevalidateEndpoints", "prepareEndpointDir", "removeEndpointDir", "tryLock", "unlock", "configureChild",
		"listenProtectedPipe", "listenLocal", "dialLocal", "waitNamedPipe", "absentEndpoints")
	if err := runOSShadow(osShadow{
		src:     "internal/gvxshim",
		pkg:     "gvxshim",
		files:   append(append([]string{}, gvxshimCommonFiles...), "platform_windows.go"),
		drop:    winDrop,
		emitDir: "gvxshimshadow",
	}, filepath.Join(dir, "windows.txt")); err != nil {
		return err
	}
	// winlog.txt: the sink of log_windows.go over a Unix listener.
	return runOSShadow(osShadow{
		src:     "internal/gvxshim",
		pkg:     "gvxshim",
		files:   append(append([]string{}, gvxshimCommonFiles...), "platform_unix.go", "log_windows.go", "pipe_listener_windows.go"),
		drop:    append(append([]string{}, unixDrop...), "log_windows.go:openLog"),
		emitDir: "gvxshimwinlogshadow",
	}, filepath.Join(dir, "winlog.txt"))
}
