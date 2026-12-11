package main

// Golden data for runsc/boot. The emitter runs inside a copy of the package
// (oracle/bootshadow) so it reaches the unexported loader helpers:
// createProcessArgs, getRootCredentials, compileMounts, prepareMounts,
// getMountNameAndOptions, containerHostFSAccess, the sandbox netstack
// creator, and Network.CreateLinksAndRoutes. The package imports the tree's
// internal packages, so the copy is a temporary module under z.gfire.dev/gvx.

import "path/filepath"

func init() { registerGolden("runscboot", goldenRunscBoot) }

func goldenRunscBoot(dir string) error {
	return runInternalShadow("runsc/boot", "boot", "bootshadow", "z.gfire.dev/gvx/bootshadow", filepath.Join(dir, "boot.txt"))
}
