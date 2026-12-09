package main

// Golden data for pkg/sentry/fsimpl/hostfs/dirlinks.go. NTFS reports one
// link for every directory, so hostfs counts subdirectories there. The
// workspace option countDirLinks turns the count on for any host, so the
// step runs oracle/hostfsdirlinksshadow/emit.go in the hostfs shadow module
// (golden_hostfsshadow.go) on Linux. tests/Gvx.Tests/HostfsDirLinksGoldenTests.cs
// replays it with WorkspaceOptions.CountDirLinks.

import "path/filepath"

func init() { registerGolden("hostfsdirlinks", goldenHostfsDirLinks) }

func goldenHostfsDirLinks(dir string) error {
	return hostfsShadowRun("hostfsdirlinksshadow", filepath.Join(dir, "dirlinks.txt"))
}
