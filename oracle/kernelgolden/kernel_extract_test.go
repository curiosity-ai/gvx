package kernelgolden

// Golden data for Kernel.ExtractRootfsUpperLayer: the partial restore that
// runsc's restorer runs in its extract mode. The fixture's root is a tmpfs,
// which serializes itself; tests/Gvx.Tests/KernelExtractGoldenTests.cs
// replays the same scenarios.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/memutil"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/pgalloc"
	"z.gfire.dev/gvx/pkg/sentry/usage"
)

// kernelExtractScenarios names the save scenarios whose checkpoints the
// extract golden loads.
var kernelExtractScenarios = []string{"init", "procfs"}

// TestGoldenKernelSaveExtract writes, for each scenario, the result of
// ExtractRootfsUpperLayer on its checkpoint to
// $GVX_GOLDEN_KERNELSAVE/extract.txt: "<name>: <error>" or
// "<name>: ok <bytes> <sha256>" of the tar archive.
func TestGoldenKernelSaveExtract(t *testing.T) {
	dir := os.Getenv("GVX_GOLDEN_KERNELSAVE")
	if dir == "" {
		t.Skip("GVX_GOLDEN_KERNELSAVE is not set")
	}
	oldLocal := time.Local
	time.Local = time.UTC
	defer func() { time.Local = oldLocal }()
	var out bytes.Buffer
	for _, name := range kernelExtractScenarios {
		var script []string
		for _, sc := range kernelSaveScenarios {
			if sc.name == name {
				script = sc.script
			}
		}
		kernelBubble(t, func(t *testing.T) {
			f, state := kernelSaveScenario(t, script, kernelSaveNet[name])
			fd, err := memutil.CreateMemFD("kernel-golden-extract", 0)
			if err != nil {
				t.Fatalf("CreateMemFD: %v", err)
			}
			mf, err := pgalloc.NewMemoryFile(os.NewFile(uintptr(fd), "kernel-golden-extract"), pgalloc.MemoryFileOpts{Accounting: usage.NewMemoryLocked()})
			if err != nil {
				t.Fatalf("NewMemoryFile: %v", err)
			}
			k := &kernel.Kernel{Platform: f.plat}
			k.SetMemoryFile(mf)
			tarFile, err := os.Create(filepath.Join(t.TempDir(), "upper.tar"))
			if err != nil {
				t.Fatalf("Create: %v", err)
			}
			defer tarFile.Close()
			err = k.ExtractRootfsUpperLayer(kernelRestoreContext(f, k.SupervisorContext()), bytes.NewReader(state), nil, nil, f.clocks, tarFile)
			if err != nil {
				fmt.Fprintf(&out, "%s: %v\n", name, err)
				return
			}
			b, err := os.ReadFile(tarFile.Name())
			if err != nil {
				t.Fatalf("ReadFile: %v", err)
			}
			sum := sha256.Sum256(b)
			fmt.Fprintf(&out, "%s: ok %d %s\n", name, len(b), hex.EncodeToString(sum[:]))
		})
	}
	if err := os.WriteFile(filepath.Join(dir, "extract.txt"), out.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
}
