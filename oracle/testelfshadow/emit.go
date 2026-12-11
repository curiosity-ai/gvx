//go:build ignore

// Emitter for the ELF fixtures of the loader golden step. oracle/golden_loader.go
// copies it next to the sources of internal/testelf into a temporary main
// package (runPackageShadow), because the oracle module may not import an
// internal package of the tree. It writes one line per fixture: the name and
// the image in hex.

package main

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"os"
)

func main() {
	f, err := os.Create(os.Args[1])
	if err != nil {
		panic(err)
	}
	w := bufio.NewWriter(f)
	add := func(name string, img []byte, err error) {
		if err != nil {
			panic(fmt.Sprintf("%s: %v", name, err))
		}
		fmt.Fprintf(w, "%s %s\n", name, hex.EncodeToString(img))
	}
	for _, a := range []string{"amd64", "arm64"} {
		img, err := BuildGuestELF64(a, 7, "hello\n")
		add("static_"+a, img, err)
		img, err = BuildGuestELF64At(a, 0x10000000, 0, "")
		add("at_"+a, img, err)
		img, err = BuildDynamicGuestELF64(a, 3, "dyn\n")
		add("dyn_"+a, img, err)
		img, err = BuildGuestCatELF64(a)
		add("cat_"+a, img, err)
		img, err = BuildGuestWriteFileELF64(a, "/tmp/out", "data")
		add("write_"+a, img, err)
		img, err = BuildGuestHTTPServerELF64(a, 8080, "/srv/index.html", "/ws/out", "x")
		add("http_"+a, img, err)
		img, err = BuildGuestForkELF64(a)
		add("fork_"+a, img, err)
	}
	img, err := BuildSharedPageGuestELF64(0x400000)
	add("shared_arm64", img, err)
	if _, err := BuildGuestELF64("riscv64", 0, ""); err == nil {
		panic("riscv64 accepted")
	}
	if err := w.Flush(); err != nil {
		panic(err)
	}
	if err := f.Close(); err != nil {
		panic(err)
	}
}
