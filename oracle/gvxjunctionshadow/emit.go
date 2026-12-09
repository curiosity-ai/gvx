//go:build ignore

package main

// Emitter of the gvxhost golden step for buildMountPointReparseData of
// pkg/gvx/volume_dir_link_windows.go. The shadow replaces "windows." with
// "fwin_" (constants generated from golang.org/x/sys/windows) and makes
// filepath.Abs and filepath.Clean identities, because the oracle host has
// Unix path rules; the inputs are absolute, clean Windows paths.
//
//	junction <q target> err=<q> data=<hex>

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
)

func shadowAbs(p string) (string, error) { return p, nil }

func shadowClean(p string) string { return p }

func main() {
	f, err := os.Create(os.Args[1])
	if err != nil {
		panic(err)
	}
	w := bufio.NewWriter(f)
	accent := string(rune(0xe9))
	kanji := string([]rune{0x65e5, 0x672c})
	astral := string(rune(0x1f600))
	targets := []string{
		`C:\gvx\volumes`,
		`C:\`,
		`D:\data\` + "donn" + accent + "es" + `\` + kanji,
		`C:\emoji\` + astral,
		`\\?\C:\long\path`,
		`\\?\UNC\server\share\vols`,
		`\\?\unc\server\share`,
		`\\server\share\vols`,
		"C:\\nul\x00byte",
		`C:\` + strings.Repeat("a", 4080),
		`C:\` + strings.Repeat("b", 4100),
		`C:\` + strings.Repeat("c", 40000),
	}
	for _, t := range targets {
		data, err := buildMountPointReparseData(t)
		e := ""
		if err != nil {
			e = err.Error()
		}
		fmt.Fprintf(w, "junction %q err=%q data=%s\n", t, e, hex.EncodeToString(data))
	}
	if err := w.Flush(); err != nil {
		panic(err)
	}
	if err := f.Close(); err != nil {
		panic(err)
	}
}
