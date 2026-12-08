package main

// goldenPgallochost pins the Windows and macOS backings of pkg/sentry/pgalloc
// that can run on the oracle host:
//
//   - consts.txt: the Win32 and Darwin constants that the backings pass to
//     the host, read by type-checking the packages for each GOOS.
//   - shadow.txt: the pure logic of memory_file_windows.go,
//     residency_windows.go, and memory_file_darwin.go, run in a copy of the
//     package (pgallochostshadow).
//
// The host calls themselves run in oracle/hostgolden on each CI runner.

import (
	"bufio"
	"fmt"
	"go/constant"
	"go/types"
	"os"
	"path/filepath"

	"golang.org/x/tools/go/packages"
)

func init() { registerGolden("pgallochost", goldenPgallochost) }

var pgallochostConsts = []struct {
	goos, pkg string
	names     []string
}{
	{"darwin", "./internal/xsys/unix", []string{"MADV_FREE", "MADV_FREE_REUSABLE", "MADV_ZERO", "MADV_POPULATE_READ", "MADV_POPULATE_WRITE", "MADV_HUGEPAGE", "MADV_NOHUGEPAGE",
		"MINCORE_INCORE", "MINCORE_MODIFIED", "MINCORE_MODIFIED_OTHER", "MINCORE_PAGED_OUT", "MAP_ANON", "MAP_PRIVATE", "MAP_SHARED", "PROT_READ", "PROT_WRITE",
		"EINVAL", "ENOTSUP", "F_PUNCHHOLE", "MincorePageSize"}},
	{"darwin", "./pkg/sentry/pgalloc", []string{"darwinAnonCommitMask"}},
	{"windows", "./pkg/sentry/pgalloc", []string{"winSecReserve", "winMemDecommit", "winMemReset"}},
	{"windows", "golang.org/x/sys/windows", []string{"MEM_COMMIT", "MEM_RESERVE", "MEM_RELEASE", "PAGE_READWRITE", "FILE_MAP_WRITE", "FILE_MAP_READ",
		"ERROR_INVALID_PARAMETER", "ERROR_NOT_ENOUGH_MEMORY", "ERROR_OUTOFMEMORY", "ERROR_COMMITMENT_LIMIT", "ERROR_WORKING_SET_QUOTA",
		"ERROR_INVALID_ADDRESS", "ERROR_NEGATIVE_SEEK", "ERROR_ACCESS_DENIED", "ERROR_INVALID_HANDLE", "ERROR_FILE_NOT_FOUND", "ERROR_DISK_FULL",
		"ERROR_USER_MAPPED_FILE", "ERROR_NOT_SUPPORTED", "ERROR_CALL_NOT_IMPLEMENTED"}},
	{"windows", "./internal/xsys/unix", []string{"MADV_POPULATE_READ", "MADV_POPULATE_WRITE", "MADV_HUGEPAGE", "MADV_NOHUGEPAGE",
		"ENOMEM", "EINVAL", "EACCES", "EBADF", "ENOENT", "ENOSPC", "EBUSY", "ENOTSUP"}},
}

func goldenPgallochost(dir string) error {
	ref := filepath.Join("..", ".references")
	type row struct {
		key string
		v   int64
	}
	var rows []row
	for _, c := range pgallochostConsts {
		vals, err := pgallochostConstsOf(ref, c.pkg, c.goos, c.names)
		if err != nil {
			return err
		}
		for _, n := range c.names {
			rows = append(rows, row{c.goos + " " + filepath.Base(c.pkg) + " " + n, vals[n]})
		}
	}
	if err := createText(filepath.Join(dir, "consts.txt"), func(w *bufio.Writer) {
		for _, r := range rows {
			fmt.Fprintf(w, "%s %d\n", r.key, r.v)
		}
	}); err != nil {
		return err
	}
	return runOSShadow(osShadow{
		src: "pkg/sentry/pgalloc",
		pkg: "pgalloc",
		files: []string{"alloc_aligned_xplat.go", "amfl_list.go", "amfls_mutex.go", "apfl_mutex.go", "apfs_mutex.go",
			"apl_unloaded_set.go", "context.go", "debug.go", "destroy_status_xplat.go", "evictable_range.go",
			"evictable_range_set.go", "hostwrite_observe_xplat.go", "memacct_set.go", "memory_file_mutex.go",
			"memory_file_non_darwin_xplat.go", "memory_file_xplat.go", "pgalloc.go", "pgalloc_state_autogen.go",
			"pgalloc_unsafe.go", "pgalloc_unsafe_state_autogen.go", "save_restore.go", "save_restore_xplat.go",
			"unfree_set.go", "unwaste_set.go", "usage_scan_xplat.go", "usage_stats_xplat.go",
			"residency_windows.go", "memory_file_windows.go", "memory_file_darwin.go"},
		drop: []string{
			// memory_file_xplat.go: the Windows type comes from the emitter.
			"memory_file_xplat.go:windowsBacking",
			// memory_file_windows.go: everything that reaches Win32.
			"memory_file_windows.go:modKernel32Pg", "memory_file_windows.go:procDiscardVirtualMemory",
			"memory_file_windows.go:nextWinMemFileID", "memory_file_windows.go:windowsBacking",
			"memory_file_windows.go:NewDefaultMemoryFile", "memory_file_windows.go:AllocateSharedPages",
			"memory_file_windows.go:RemapSharedPages", "memory_file_windows.go:DecommitSharedPages",
			"memory_file_windows.go:ReleaseSharedPages", "memory_file_windows.go:MemoryFile.truncateBackingFile",
			"memory_file_windows.go:MemoryFile.extendBackingChunksLocked",
			"memory_file_windows.go:MemoryFile.unmapBackingChunks", "memory_file_windows.go:MemoryFile.ChunkSection",
			"memory_file_windows.go:MemoryFile.commitFile", "memory_file_windows.go:MemoryFile.commitRange",
			"memory_file_windows.go:MemoryFile.expandReleaseRangeLocked", "memory_file_windows.go:resetSectionPages",
			"memory_file_windows.go:MemoryFile.decommitRange", "memory_file_windows.go:MemoryFile.decommitOnDestroyLocked",
			"memory_file_windows.go:decommitCommittedSubregions", "memory_file_windows.go:MemoryFile.decommitReleasedRange",
			"memory_file_windows.go:MemoryFile.totalUsage",
			// memory_file_darwin.go: everything that reaches Darwin calls.
			"memory_file_darwin.go:_", "memory_file_darwin.go:init", "memory_file_darwin.go:NewDefaultMemoryFile",
			"memory_file_darwin.go:AllocateSharedPages", "memory_file_darwin.go:RemapSharedPages",
			"memory_file_darwin.go:DecommitSharedPages", "memory_file_darwin.go:ReleaseSharedPages",
			"memory_file_darwin.go:MemoryFile.usesAnonBacking", "memory_file_darwin.go:MemoryFile.extendAnonChunksLocked",
			"memory_file_darwin.go:MemoryFile.commitAnonFile", "memory_file_darwin.go:madvZeroDisabled",
			"memory_file_darwin.go:MemoryFile.decommitAnonWholeHostPages",
		},
		rewrite: map[string][][2]string{
			"memory_file_windows.go": {
				{"func alignSmallAllocRange(", "func winAlignSmallAllocRange("},
			},
			"memory_file_darwin.go": {
				{"func (f *MemoryFile) normalizeResidentBuf(buf []byte) {\n\tif !f.usesAnonBacking() {", "func (f *MemoryFile) darwinNormalizeResidentBuf(buf []byte) {\n\tif false {"},
				{"unix.MINCORE_MODIFIED | unix.MINCORE_MODIFIED_OTHER | unix.MINCORE_PAGED_OUT", "shadowMincoreModified | shadowMincoreModifiedOther | shadowMincorePagedOut"},
				{"hostPage := unix.Getpagesize()", "hostPage := shadowHostPage"},
				{"if err := mincore(sub, vec[:n]); err != nil {", "if err := shadowMincore(sub, vec[:n]); err != nil {"},
				{"unix.MINCORE_INCORE|unix.MINCORE_PAGED_OUT", "shadowMincoreIncore|shadowMincorePagedOut"},
			},
		},
		emitDir: "pgallochostshadow",
		module:  "z.gfire.dev/gvx/pgallochostshadow",
	}, filepath.Join(dir, "shadow.txt"))
}

// pgallochostConstsOf is syserrhostConsts with the package type-checked from
// source, so unexported constants are visible too.
func pgallochostConstsOf(dir, pattern, goos string, names []string) (map[string]int64, error) {
	cfg := &packages.Config{
		Mode: packages.NeedTypes | packages.NeedName | packages.NeedSyntax | packages.NeedImports,
		Dir:  dir,
		Env:  append(os.Environ(), "GOOS="+goos, "GOARCH=amd64", "CGO_ENABLED=0"),
	}
	pkgs, err := packages.Load(cfg, pattern)
	if err != nil {
		return nil, err
	}
	if len(pkgs) != 1 || len(pkgs[0].Errors) > 0 {
		return nil, fmt.Errorf("load %s for %s: %v", pattern, goos, pkgs[0].Errors)
	}
	out := map[string]int64{}
	for _, n := range names {
		obj, ok := pkgs[0].Types.Scope().Lookup(n).(*types.Const)
		if !ok {
			return nil, fmt.Errorf("%s: %s is not a constant on %s", pattern, n, goos)
		}
		v, ok := constant.Int64Val(constant.ToInt(obj.Val()))
		if !ok {
			return nil, fmt.Errorf("%s: %s is not an integer", pattern, n)
		}
		out[n] = v
	}
	return out, nil
}
