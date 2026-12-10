//go:build linux

package main

// The filesystem checkpoint probe: `sandboxprobe fsckp [trigger]` changes
// the root file system (the upper layer of the rootfs overlay, which a
// filesystem checkpoint saves): it writes files, a multi-page file, a
// directory, and a symbolic link, changes a mode, and removes a file of the
// lower layer. It prints "written". Without arguments it then waits to be
// checkpointed and killed. With "trigger" it starts the checkpoint itself
// through /proc/gvisor/fscheckpoint, prints the result, and exits.
//
// `sandboxprobe fsckp-check` (fsckpCheck) prints what a restored
// container sees.

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// fsckpBig is the multi-page file: three pages and a tail.
func fsckpBig() []byte {
	b := make([]byte, 3*4096+123)
	for i := range b {
		b[i] = byte(i*13 + i/4096)
	}
	return b
}

func fsckpMust(what string, err error) {
	if err != nil {
		fmt.Println("FAIL", what+":", fsckpErr(err))
		os.Exit(1)
	}
}

// fsckpWrite makes the changes that fsckpCheck reports.
func fsckpWrite() {
	must := fsckpMust
	must("mkdir", os.MkdirAll("/fsckp/sub", 0o755))
	must("write a", os.WriteFile("/fsckp/a.txt", []byte("rootfs-before-fscheckpoint\n"), 0o644))
	must("write b", os.WriteFile("/fsckp/sub/b.txt", []byte("nested file\n"), 0o644))
	must("chmod b", os.Chmod("/fsckp/sub/b.txt", 0o600))
	must("write big", os.WriteFile("/fsckp/big.bin", fsckpBig(), 0o644))
	must("symlink", os.Symlink("a.txt", "/fsckp/link"))
	must("remove lower", os.Remove("/data/hello.txt"))
	must("append lower", appendFile("/data/dir/new.txt", "created in a lower directory\n"))
}

func fsckpProbe(args []string) {
	trigger := len(args) > 0 && args[0] == "trigger"
	must := fsckpMust
	fsckpWrite()
	fmt.Println("written")
	os.Stdout.Sync()
	if !trigger {
		for {
			time.Sleep(time.Hour)
		}
	}
	f, err := os.OpenFile("/proc/gvisor/fscheckpoint", os.O_RDWR, 0)
	must("open fscheckpoint", err)
	var st unix.Stat_t
	must("fstat fscheckpoint", unix.Fstat(int(f.Fd()), &st))
	fmt.Printf("fscheckpoint mode %o\n", st.Mode)
	_, err = f.Write([]byte("2"))
	fmt.Println("write 2:", fsckpErr(err))
	_, err = f.Write([]byte("1\n"))
	fmt.Println("write 1:", fsckpErr(err))
	_, err = f.Write([]byte("1"))
	fmt.Println("write again:", fsckpErr(err))
	b, err := io.ReadAll(f)
	fmt.Printf("result %q %s\n", b, fsckpErr(err))
	f.Close()
}

func appendFile(path, text string) error {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	_, err = f.WriteString(text)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// fsckpCheck prints the state that fsckpProbe left, as a restored
// container sees it.
func fsckpCheck() {
	for _, p := range []string{"/fsckp/a.txt", "/fsckp/sub/b.txt", "/data/dir/new.txt", "/data/hello.txt"} {
		b, err := os.ReadFile(p)
		fmt.Printf("cat %s: %q %s\n", p, b, fsckpErr(err))
	}
	for _, p := range []string{"/fsckp", "/fsckp/sub", "/fsckp/sub/b.txt", "/fsckp/big.bin", "/fsckp/link"} {
		fi, err := os.Lstat(p)
		if err != nil {
			fmt.Printf("lstat %s: %s\n", p, fsckpErr(err))
			continue
		}
		if fi.Mode().IsRegular() {
			fmt.Printf("lstat %s: %v size %d\n", p, fi.Mode(), fi.Size())
		} else {
			fmt.Printf("lstat %s: %v\n", p, fi.Mode())
		}
	}
	target, err := os.Readlink("/fsckp/link")
	fmt.Printf("readlink: %q %s\n", target, fsckpErr(err))
	b, err := os.ReadFile("/fsckp/big.bin")
	sum := sha256.Sum256(b)
	want := sha256.Sum256(fsckpBig())
	fmt.Printf("big: %d bytes, sha256 %s, matches %t %s\n", len(b), hex.EncodeToString(sum[:8]), sum == want, fsckpErr(err))
	for _, d := range []string{"/fsckp", "/data", "/data/dir"} {
		ents, err := os.ReadDir(d)
		names := ""
		for _, e := range ents {
			names += " " + e.Name()
		}
		fmt.Printf("ls %s:%s %s\n", d, names, fsckpErr(err))
	}
}

// fsckpErr describes err, or "ok".
func fsckpErr(err error) string {
	if err == nil {
		return "ok"
	}
	return describe(err)
}
