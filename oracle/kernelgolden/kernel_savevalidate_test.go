package kernelgolden

// The kernelsave scenario gofervalidate: a gofer mount of the memfs fixture
// with cache=remote_revalidating, whose cached metadata is not
// authoritative, and two files held open whose data the server changes
// after the client cached their metadata. The save passes
// vfs.PrepareSaveOptions.ValidateMetadata, as pkg/sentry/state does for
// SaveOpts.ValidateMetadata, so the gofer's PrepareSave refreshes the
// files' sizes and times from the server before the save writes them. The
// restore reads the files through their fds and stats them.
func init() {
	kernelSaveScenarios = append(kernelSaveScenarios, kernelSaveCase{"gofervalidate", []string{
		"gofer rmount",
		"fs open 0 dir 0x10000",
		"fs open 0 file 0",
		"fs open 0 dir/f2 0",
		"fs stat 0 f2",
		"fs stat 0 ../file",
		"gofer touch 0 file 7a7a7a",
		"gofer touch 0 dir/f2 6e6577206c6f6e67657220646174612121",
		"gofer savevalidate",
	}, []string{
		"sock fread 1 32",
		"sock fread 2 32",
		"fs stat 0 f2",
		"fs stat 0 ../file",
	}})
}
