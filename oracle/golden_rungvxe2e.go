package main

// Whole-system golden data of the rungvx CLI: the Go rungvx binary
// (cmd/rungvx) runs a fixed sequence of commands against a kit: help text,
// an image archive loaded into a layer cache, sandboxes started from a static
// binary and from the image, and exec, cp, inspect, and stop against a
// sandbox that runs in the background. tests/Gvx.Tests/RungvxE2ETests.cs runs
// the C# rungvx (tools/Gvx.Rungvx.Cli) through the same sequence on the same
// kit and compares.
//
// Every command runs through `unshare -m --propagation private`: a sandbox
// must never boot in the mount namespace of the session. Running sandboxes
// needs root on a Linux amd64 host; any other host keeps the committed data.
//
// `go run . rungvx-kit DIR` builds the kit: the gvxboot kit (the probe and
// its root file system layer), the Go rungvx (DIR/go/rungvx), and an OCI
// image archive of the layer (DIR/image.tar).
//
// steps.jsonl holds one step per line. A step whose args start with "@" is
// a harness action: "@bg" starts the rest of the args in the background and
// waits for the control socket that "--control-socket" names; "@wait" waits
// for the background run and records its outputs; "@sleep MS" waits;
// "@registry ADDR" starts the kit's registry (oracle/rungvxregistry,
// DIR/registry) on ADDR for the push steps; "@cat FILE" prints a host
// file; "@reset DIR" empties a kit directory. The sequence runs twice; the step
// fails when the runs differ.

import (
	"archive/tar"
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func init() { registerGolden("rungvxe2e", goldenRungvxE2E) }

type rungvxStep struct {
	Args   []string `json:"args"`
	Stdin  string   `json:"stdin,omitempty"`
	Exit   int      `json:"exit"`
	Stdout string   `json:"stdout"`
	Stderr string   `json:"stderr"`
}

// rungvxSteps is the command sequence. $KIT names the kit directory.
func rungvxSteps() [][]string {
	cache := "$KIT/state/cache"
	sock := "$KIT/state/ctl.sock"
	ckSock := "$KIT/state/ck.sock"
	return [][]string{
		{"@reset", "state"},
		{"--help"},
		{"help", "images"},
		{"help", "cp"},
		{"bogus-command"},
		{"images", "-cache-dir", cache},
		{"load", "-i", "$KIT/image.tar", "-cache-dir", cache},
		{"images", "-cache-dir", cache, "--format", "{{.Repository}}:{{.Tag}} {{.ID}} {{.Size}}"},
		{"images", "-q", "-cache-dir", cache},
		{"inspect", "-cache-dir", cache, "-f", "{{.Architecture}} {{.Os}} {{json .Config.Entrypoint}}", "e2e:latest"},
		{"run", "--bin", "$KIT/sandboxprobe", "--", "exit", "3", "to", "stderr"},
		{"run", "--bin", "$KIT/sandboxprobe", "-e", "X=1", "--", "identity"},
		{"run", "-image", "e2e:latest", "-cache-dir", cache, "-pull", "never", "--", "/sandboxprobe", "exit", "0", "from-image"},
		{"run", "-image", "$KIT/image.tar", "-cache-dir", cache, "--", "/sandboxprobe", "rootfs-read"},
		{"@bg", "run", "--control-socket", sock, "--bin", "$KIT/sandboxprobe", "--", "child", "sleep", "30"},
		{"exec", "-S", sock, "--", "/bin/app", "child", "echo", "hello"},
		{"exec", "-S", sock, "--", "/nonexistent"},
		{"cp", "-S", sock, "$KIT/hostdir/file.txt", ":/tmp/copied.txt"},
		{"exec", "-S", sock, "--", "/bin/app", "fs", "cat:/tmp/copied.txt", "mode:/tmp/copied.txt"},
		{"cp", "-S", sock, ":/tmp/copied.txt", "$KIT/state/out.txt"},
		{"@cat", "$KIT/state/out.txt"},
		{"sandbox", "inspect", "-S", sock, "-f", "{{.State}} {{.Platform}} {{.Architecture}} {{.NetworkMode}}"},
		{"mount", "ls", "-S", sock, "--format", "{{.Target}} {{.Type}}"},
		{"stop", "-S", sock, "-t", "1s"},
		{"@wait"},
		// Checkpoint a running probe into a bundle, which stops it, then
		// restore the bundle in new processes.
		{"@bg", "run", "--control-socket", ckSock, "--checkpoint-dir", "$KIT/state/ckpt", "--bin", "$KIT/sandboxprobe", "--", "ckp"},
		{"@sleep", "2000"},
		{"checkpoint", "-S", ckSock, "-checkpoint-dir", "$KIT/state/other"},
		{"checkpoint", "-S", ckSock},
		{"@wait"},
		{"@sleep", "1500"},
		{"restore", "-checkpoint-dir", "$KIT/state/ckpt", "--bin", "$KIT/sandboxprobe"},
		{"restore", "-checkpoint-dir", "$KIT/state/ckpt", "-image", "e2e:latest", "-cache-dir", cache, "-pull", "never"},
		{"restore", "-checkpoint-dir", "$KIT/state/missing", "--bin", "$KIT/sandboxprobe"},
		// Push the loaded image to the kit's registry: kept blobs upload, a
		// second push finds them, and a cache without kept blobs fails.
		{"@registry", "127.0.0.1:5999"},
		{"load", "-q", "-i", "$KIT/image.tar", "-cache-dir", "$KIT/state/pcache", "-keep-blobs"},
		{"push", "-cache-dir", "$KIT/state/pcache", "--registry-url", "http://127.0.0.1:5999", "e2e:latest", "127.0.0.1:5999/e2e:v1"},
		{"push", "-cache-dir", "$KIT/state/pcache", "--registry-url", "http://127.0.0.1:5999", "e2e:latest", "127.0.0.1:5999/copy:v2"},
		{"push", "-q", "-cache-dir", "$KIT/state/pcache", "--registry-url", "http://127.0.0.1:5999", "e2e:latest", "127.0.0.1:5999/e2e:v1"},
		{"push", "-cache-dir", cache, "--registry-url", "http://127.0.0.1:5999", "e2e:latest", "127.0.0.1:5999/nokeep:v1"},
	}
}

func goldenRungvxE2E(dir string) error {
	keep := func(reason string) error {
		fmt.Fprintf(os.Stderr, "rungvxe2e: skipped, keeping the committed data: %s\n", reason)
		return copyDir(filepath.Join("..", "tests", "golden", "rungvxe2e"), dir)
	}
	if os.Getenv("GVX_SANDBOXE2E_SKIP") != "" {
		return keep("GVX_SANDBOXE2E_SKIP is set")
	}
	if os.Geteuid() != 0 {
		return keep("booting a sandbox needs root")
	}
	if _, err := exec.LookPath("unshare"); err != nil {
		return keep("no unshare(1)")
	}
	tmp, err := os.MkdirTemp("", "rungvxe2e_")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	kit := filepath.Join(tmp, "kit")
	if err := buildRungvxKit(kit); err != nil {
		return err
	}
	rungvx := filepath.Join(kit, "go", "rungvx")
	pre, err := rungvxRunOnce([]string{"run", "--bin", "$KIT/sandboxprobe", "--", "exit", "3"}, "", rungvx, kit)
	if err != nil {
		return err
	}
	if pre.Exit != 3 {
		return keep(fmt.Sprintf("rungvx cannot boot a sandbox here (exit %d): %s", pre.Exit, pre.Stderr))
	}
	first, err := rungvxRunSteps(rungvx, kit)
	if err != nil {
		return err
	}
	second, err := rungvxRunSteps(rungvx, kit)
	if err != nil {
		return err
	}
	out, err := os.Create(filepath.Join(dir, "steps.jsonl"))
	if err != nil {
		return err
	}
	w := bufio.NewWriter(out)
	for i := range first {
		a, _ := json.Marshal(first[i])
		b, _ := json.Marshal(second[i])
		if !bytes.Equal(a, b) {
			out.Close()
			return fmt.Errorf("rungvxe2e: two runs differ:\n%s\n%s", a, b)
		}
		w.Write(a)
		w.WriteByte('\n')
	}
	if err := w.Flush(); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

// rungvxRunSteps runs the sequence once.
func rungvxRunSteps(rungvx, kit string) ([]rungvxStep, error) {
	var steps []rungvxStep
	var bg *exec.Cmd
	var bgOut, bgErr bytes.Buffer
	defer func() {
		if bg != nil && bg.ProcessState == nil {
			_ = bg.Process.Kill()
			_ = bg.Wait()
		}
	}()
	var reg *exec.Cmd
	defer func() {
		if reg != nil {
			_ = reg.Process.Kill()
			_ = reg.Wait()
		}
	}()
	for _, args := range rungvxSteps() {
		st := rungvxStep{Args: args}
		switch args[0] {
		case "@registry":
			reg = exec.Command(filepath.Join(kit, "registry"), args[1])
			if err := reg.Start(); err != nil {
				return nil, err
			}
			deadline := time.Now().Add(30 * time.Second)
			for {
				c, err := net.Dial("tcp", args[1])
				if err == nil {
					c.Close()
					break
				}
				if time.Now().After(deadline) {
					return nil, fmt.Errorf("rungvxe2e: registry %s did not start: %v", args[1], err)
				}
				time.Sleep(20 * time.Millisecond)
			}
		case "@reset":
			if err := os.RemoveAll(filepath.Join(kit, args[1])); err != nil {
				return nil, err
			}
			if err := os.MkdirAll(filepath.Join(kit, args[1]), 0o755); err != nil {
				return nil, err
			}
		case "@sleep":
			ms, _ := strconv.Atoi(args[1])
			time.Sleep(time.Duration(ms) * time.Millisecond)
		case "@cat":
			b, err := os.ReadFile(strings.ReplaceAll(args[1], "$KIT", kit))
			if err != nil {
				st.Exit, st.Stderr = 1, strings.ReplaceAll(err.Error(), kit, "$KIT")
			}
			st.Stdout = string(b)
		case "@bg":
			bgOut.Reset()
			bgErr.Reset()
			bg = rungvxCommand(args[1:], rungvx, kit)
			bg.Stdout, bg.Stderr = &bgOut, &bgErr
			bg.Stdin = strings.NewReader("")
			if err := bg.Start(); err != nil {
				return nil, err
			}
			sock := ""
			for i, a := range args {
				if a == "--control-socket" && i+1 < len(args) {
					sock = strings.ReplaceAll(args[i+1], "$KIT", kit)
				}
			}
			deadline := time.Now().Add(time.Minute)
			for {
				if _, err := os.Stat(sock); err == nil {
					break
				}
				if time.Now().After(deadline) {
					return nil, fmt.Errorf("rungvxe2e: control socket %s did not appear; stderr: %s", sock, bgErr.String())
				}
				time.Sleep(20 * time.Millisecond)
			}
		case "@wait":
			done := make(chan error, 1)
			go func() { done <- bg.Wait() }()
			var err error
			select {
			case err = <-done:
			case <-time.After(2 * time.Minute):
				_ = bg.Process.Kill()
				<-done
				return nil, fmt.Errorf("rungvxe2e: background run timed out; stderr: %s", bgErr.String())
			}
			var ee *exec.ExitError
			if errors.As(err, &ee) {
				st.Exit = ee.ExitCode()
			} else if err != nil {
				return nil, err
			}
			st.Stdout = strings.ReplaceAll(bgOut.String(), kit, "$KIT")
			st.Stderr = strings.ReplaceAll(bgErr.String(), kit, "$KIT")
		default:
			r, err := rungvxRunOnce(args, "", rungvx, kit)
			if err != nil {
				return nil, err
			}
			st = r
		}
		steps = append(steps, st)
	}
	return steps, nil
}

// rungvxCommand is rungvx with args in a private mount namespace and a fixed
// environment; the layer cache defaults live below HOME.
func rungvxCommand(args []string, rungvx, kit string) *exec.Cmd {
	argv := []string{"-m", "--propagation", "private", "--", rungvx}
	for _, a := range args {
		argv = append(argv, strings.ReplaceAll(a, "$KIT", kit))
	}
	cmd := exec.Command("unshare", argv...)
	cmd.WaitDelay = time.Minute
	cmd.Dir = kit
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "TZ=UTC", "HOME=" + filepath.Join(kit, "home"), "XDG_RUNTIME_DIR=" + filepath.Join(kit, "run")}
	return cmd
}

// rungvxRunOnce runs one command and returns its outputs with kit paths as
// $KIT.
func rungvxRunOnce(args []string, stdinText, rungvx, kit string) (rungvxStep, error) {
	st := rungvxStep{Args: args, Stdin: stdinText}
	cmd := rungvxCommand(args, rungvx, kit)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	// An empty pipe, as the C# test gives, rather than /dev/null.
	cmd.Stdin = strings.NewReader(stdinText)
	if err := cmd.Start(); err != nil {
		return st, err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	var err error
	select {
	case err = <-done:
	case <-time.After(2 * time.Minute):
		_ = cmd.Process.Kill()
		<-done
		return st, fmt.Errorf("rungvxe2e: %v timed out; stderr: %s", args, stderr.String())
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		st.Exit = ee.ExitCode()
	} else if err != nil {
		return st, err
	}
	st.Stdout = strings.ReplaceAll(stdout.String(), kit, "$KIT")
	st.Stderr = strings.ReplaceAll(stderr.String(), kit, "$KIT")
	return st, nil
}

// genRungvxKit is `go run . rungvx-kit DIR`.
func genRungvxKit(dir string) error { return buildRungvxKit(dir) }

// buildRungvxKit builds the gvxboot kit, the Go rungvx, and the image archive.
func buildRungvxKit(kit string) error {
	if err := buildGvxBootKit(kit); err != nil {
		return err
	}
	for _, d := range []string{"run", "state"} {
		if err := os.MkdirAll(filepath.Join(kit, d), 0o755); err != nil {
			return err
		}
	}
	oracleDir, err := os.Getwd()
	if err != nil {
		return err
	}
	cmd := exec.Command("go", "build", "-trimpath", "-buildvcs=false", "-o", filepath.Join(kit, "go", "rungvx"), "z.gfire.dev/gvx/cmd/rungvx")
	cmd.WaitDelay = time.Minute
	cmd.Dir = oracleDir
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH=amd64")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := runNested(cmd); err != nil {
		return fmt.Errorf("building rungvx: %v: %s", err, stderr.String())
	}
	cmd = exec.Command("go", "build", "-trimpath", "-buildvcs=false", "-o", filepath.Join(kit, "registry"), "./rungvxregistry")
	cmd.WaitDelay = time.Minute
	cmd.Dir = oracleDir
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	stderr.Reset()
	cmd.Stderr = &stderr
	if err := runNested(cmd); err != nil {
		return fmt.Errorf("building rungvxregistry: %v: %s", err, stderr.String())
	}
	layer, err := os.ReadFile(filepath.Join(kit, "rootfs.tar"))
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(kit, "image.tar"), rungvxImageArchive(layer), 0o644)
}

// rungvxImageArchive wraps one uncompressed layer into an OCI image layout
// archive named e2e:latest.
func rungvxImageArchive(layer []byte) []byte {
	digest := func(b []byte) string {
		sum := sha256.Sum256(b)
		return "sha256:" + hex.EncodeToString(sum[:])
	}
	config, _ := json.Marshal(map[string]any{
		"created":      "2020-01-02T03:04:05Z",
		"architecture": "amd64",
		"os":           "linux",
		"config":       map[string]any{"Entrypoint": []string{"/sandboxprobe"}, "Env": []string{"PATH=/usr/bin:/bin"}},
		"rootfs":       map[string]any{"type": "layers", "diff_ids": []string{digest(layer)}},
	})
	manifest, _ := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"mediaType":     "application/vnd.oci.image.manifest.v1+json",
		"config":        map[string]any{"mediaType": "application/vnd.oci.image.config.v1+json", "digest": digest(config), "size": len(config)},
		"layers":        []any{map[string]any{"mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": digest(layer), "size": len(layer)}},
	})
	index, _ := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"manifests": []any{map[string]any{
			"mediaType":   "application/vnd.oci.image.manifest.v1+json",
			"digest":      digest(manifest),
			"size":        len(manifest),
			"annotations": map[string]string{"io.containerd.image.name": "docker.io/library/e2e:latest", "org.opencontainers.image.ref.name": "latest"},
		}},
	})
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	add := func(name string, data []byte) {
		_ = tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(data)), ModTime: time.Unix(1577934245, 0)})
		_, _ = tw.Write(data)
	}
	add("oci-layout", []byte(`{"imageLayoutVersion":"1.0.0"}`))
	add("index.json", index)
	for _, b := range [][]byte{config, manifest, layer} {
		add("blobs/sha256/"+strings.TrimPrefix(digest(b), "sha256:"), b)
	}
	_ = tw.Close()
	return buf.Bytes()
}
