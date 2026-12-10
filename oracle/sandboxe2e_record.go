package main

// `oracle sandboxe2e-record KIT OUT [CASE,...]` runs the cases of the
// sandboxe2e and bwrape2e steps with the Go runsc of a prebuilt kit and
// writes OUT/sandboxe2e/cases.jsonl and OUT/bwrape2e/cases.jsonl in the
// golden format. It records the Go results on a host whose architecture
// differs from the committed linux/amd64 goldens: scripts/arm64-vm.sh runs
// an arm64 build of the oracle in an arm64 VM, and SandboxE2ETests reads
// the result through GVX_SANDBOX_E2E_GOLDEN (docs/port/arm64-vm.md). Each
// case runs once; a case whose run fails is reported and left out.
//
// The oracle main package does not build for arm64 (its amd64 goldens use
// amd64 types), so `go run . sandboxe2e-recorder OUT` builds the recorder
// alone for GVX_E2E_GOARCH: it copies the files of the sandbox steps into a
// temporary package of the oracle module with a small main.

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// recorderMain is the main file of the recorder build. The kit is prebuilt,
// so the kit builder's helpers are stubs.
const recorderMain = `package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
)

func registerGolden(string, func(string) error) {}

func runsccmdBuild(string, string) error { return errors.New("the recorder uses a prebuilt kit") }

func runNested(cmd *exec.Cmd) error { return cmd.Run() }

func main() {
	var err error
	switch {
	case len(os.Args) >= 3 && os.Args[1] == "container-images":
		err = genContainerImages(os.Args[2], os.Args[3:])
	case len(os.Args) >= 5 && os.Args[1] == "containere2e-run":
		err = genContainerE2ERun(os.Args[2], os.Args[3], os.Args[4], os.Args[5:])
	case len(os.Args) >= 3 && os.Args[1] != "container-images" && os.Args[1] != "containere2e-run":
		err = genSandboxE2ERecord(os.Args[1], os.Args[2], os.Args[3:])
	default:
		fmt.Fprintln(os.Stderr, "usage: sandboxe2e-record <kit> <out> [case,...]\n"+
			"       sandboxe2e-record container-images <cache> [name...]\n"+
			"       sandboxe2e-record containere2e-run <kit> <images> <runtimes> [case...]")
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
`

// genSandboxE2ERecorder builds the recorder for GVX_E2E_GOARCH into out. It
// also carries the container harness: `container-images` and
// `containere2e-run` (with GVX_CONTAINER_ARCH and CT_REFERENCE).
func genSandboxE2ERecorder(out string) error {
	oracleDir, err := os.Getwd()
	if err != nil {
		return err
	}
	abs, err := filepath.Abs(out)
	if err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(oracleDir, "shadow_tmp_")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	for _, f := range []string{"golden_sandboxe2e.go", "golden_bwrape2e.go", "sandboxe2e_record.go",
		"golden_containere2e.go", "containere2e_workloads.go", "containerimages.go"} {
		b, err := os.ReadFile(filepath.Join(oracleDir, f))
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(tmp, f), b, 0o644); err != nil {
			return err
		}
	}
	if err := os.WriteFile(filepath.Join(tmp, "main.go"), []byte(recorderMain), 0o644); err != nil {
		return err
	}
	cmd := exec.Command("go", "build", "-trimpath", "-buildvcs=false", "-o", abs, "./"+filepath.Base(tmp))
	cmd.WaitDelay = time.Minute
	cmd.Dir = oracleDir
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+e2eGoArch())
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := runNested(cmd); err != nil {
		return fmt.Errorf("building the recorder: %v: %s", err, stderr.String())
	}
	return nil
}

// genSandboxE2ERecord is the recorder; it runs in that build only.
func genSandboxE2ERecord(kit, out string, only []string) error {
	kit, err := filepath.Abs(kit)
	if err != nil {
		return err
	}
	want := map[string]bool{}
	for _, a := range only {
		for _, n := range strings.Split(a, ",") {
			if n != "" {
				want[n] = true
			}
		}
	}
	runsc := filepath.Join(kit, "go", "runsc")
	tmp, err := os.MkdirTemp("", "sandboxe2e_record_")
	if err != nil {
		return err
	}
	defer e2eRemoveAll(tmp)
	if err := os.Chmod(tmp, 0o755); err != nil {
		return err
	}
	failed := 0
	for _, set := range []struct {
		step  string
		cases []e2eCase
	}{{"sandboxe2e", e2eCases()}, {"bwrape2e", bwrapE2ECases()}} {
		dir := filepath.Join(out, set.step)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
		f, err := os.Create(filepath.Join(dir, "cases.jsonl"))
		if err != nil {
			return err
		}
		w := bufio.NewWriter(f)
		for _, c := range set.cases {
			if len(want) > 0 && !want[c.Name] {
				continue
			}
			r := c
			if err := e2eRun(&r, runsc, kit, tmp); err != nil {
				fmt.Fprintf(os.Stderr, "sandboxe2e-record: %s: %v\n", c.Name, err)
				failed++
				continue
			}
			b, err := json.Marshal(r)
			if err != nil {
				f.Close()
				return err
			}
			w.Write(b)
			w.WriteByte('\n')
			// Flush each case, so an interrupted run leaves whole lines.
			if err := w.Flush(); err != nil {
				f.Close()
				return err
			}
			fmt.Fprintf(os.Stderr, "sandboxe2e-record: %s: exit %d\n", c.Name, r.Exit)
		}
		if err := w.Flush(); err != nil {
			f.Close()
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
	}
	if failed > 0 {
		return fmt.Errorf("%d cases failed to run", failed)
	}
	return nil
}
