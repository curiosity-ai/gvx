package main

// genX86asmCS writes the C# tables of golang.org/x/arch/x86/x86asm, the
// decoder that the systrap patchers use. The tables are unexported, so the
// generator runs oracle/x86asmshadow/emit.go inside a copy of the package
// (runPackageShadow), taken from the module cache at the version that
// .references/go.mod requires.

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// x86asmModuleDir returns the module cache directory of golang.org/x/arch.
func x86asmModuleDir() (string, error) {
	mod, err := os.ReadFile(filepath.Join("..", ".references", "go.mod"))
	if err != nil {
		return "", err
	}
	m := regexp.MustCompile(`(?m)^\s*golang\.org/x/arch (v\S+)`).FindSubmatch(mod)
	if m == nil {
		return "", fmt.Errorf(".references/go.mod does not require golang.org/x/arch")
	}
	cmd := exec.Command("go", "env", "GOMODCACHE")
	cmd.WaitDelay = time.Minute
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := runNested(cmd); err != nil {
		return "", err
	}
	dir := filepath.Join(strings.TrimSpace(out.String()), "golang.org", "x", "arch@"+string(m[1]))
	if _, err := os.Stat(dir); err != nil {
		// Fetch the module into the cache.
		dl := exec.Command("go", "mod", "download", "golang.org/x/arch@"+string(m[1]))
		dl.WaitDelay = time.Minute
		dl.Dir = filepath.Join("..", ".references")
		if err := runNested(dl); err != nil {
			return "", fmt.Errorf("download golang.org/x/arch: %w", err)
		}
	}
	return dir, nil
}

func genX86asmCS(outDir string) error {
	dir, err := x86asmModuleDir()
	if err != nil {
		return err
	}
	refs, err := filepath.Abs(filepath.Join("..", ".references"))
	if err != nil {
		return err
	}
	rel, err := filepath.Rel(refs, filepath.Join(dir, "x86", "x86asm"))
	if err != nil {
		return err
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return err
	}
	abs, err := filepath.Abs(outDir)
	if err != nil {
		return err
	}
	return runPackageShadow(rel, "x86asm", "x86asmshadow", abs)
}
