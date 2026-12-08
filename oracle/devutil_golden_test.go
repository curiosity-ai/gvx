package main

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"

	"golang.org/x/sys/unix"

	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/devutil"
	"z.gfire.dev/gvx/pkg/errors"
	"z.gfire.dev/gvx/pkg/lisafs"
	"z.gfire.dev/gvx/pkg/unet"
	fsgofer "z.gfire.dev/gvx/runsc/gofer/fs"
)

// devutilTree builds a small /dev-like tree under root.
func devutilTree(t *testing.T, root string) {
	files := map[string]string{
		"null":                    "",
		"zero":                    "0",
		"dri/card0":               "card",
		"dri/renderD128":          "render",
		"net/tun":                 "tun",
		"nvidia-caps/nvidia-cap1": "cap",
	}
	for name, data := range files {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(data), 0o666); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("pts/ptmx", filepath.Join(root, "ptmx")); err != nil {
		t.Fatal(err)
	}
}

// TestGoldenDevutil records the conversations of the Go devutil.GoferClient
// with the Go gofer server (runsc/gofer/fs) serving a /dev-like tree,
// through a relay that normalizes host-dependent response fields as
// TestGoldenLisafs does. In the second scenario the relay donates a host
// FD of the tree with the mount response, so the client takes its host
// paths. GVX_GOLDEN_DEVUTIL names the output directory.
//
// conversation.txt:
//
//	scenario <name>
//	req <hex>              a request frame (header and payload)
//	resp <nfds> <hex>      the normalized response frame and its FD count
//	res <op> <result>      what the client API returned
func TestGoldenDevutil(t *testing.T) {
	dir := os.Getenv("GVX_GOLDEN_DEVUTIL")
	if dir == "" {
		t.Skip("GVX_GOLDEN_DEVUTIL not set")
	}
	root := t.TempDir()
	devutilTree(t, root)
	if err := fsgofer.OpenProcSelfFD("/proc/self/fd"); err != nil {
		t.Fatal(err)
	}
	var (
		linesMu sync.Mutex
		lines   []string
	)
	out := func(format string, a ...any) {
		linesMu.Lock()
		defer linesMu.Unlock()
		lines = append(lines, fmt.Sprintf(format, a...))
	}
	errText := func(err error) string {
		if err == nil {
			return "ok"
		}
		if e, ok := err.(unix.Errno); ok {
			return fmt.Sprintf("errno_%d", int(e))
		}
		// The port has one errno type for host and linuxerr errors.
		if e, ok := err.(*errors.Error); ok {
			return fmt.Sprintf("errno_%d", int(e.Errno()))
		}
		return strings.ReplaceAll(err.Error(), " ", "_")
	}
	ctx := context.Background()

	for _, donate := range []bool{false, true} {
		name := "rpc"
		if donate {
			name = "host"
		}
		out("scenario %s", name)
		clientSock, relayClient, err := unet.SocketPair(false)
		if err != nil {
			t.Fatal(err)
		}
		relayServer, serverSock, err := unet.SocketPair(false)
		if err != nil {
			t.Fatal(err)
		}
		server := lisafs.NewServer()
		conn, err := server.CreateConnection(serverSock, root, fsgofer.ConnectionOpts(false), fsgofer.NewConnectionImpl(&fsgofer.Config{
			RUID: os.Getuid(), EUID: os.Geteuid(), RGID: os.Getgid(), EGID: os.Getegid(),
		}))
		if err != nil {
			t.Fatal(err)
		}
		server.StartConnection(conn)
		z := &lisafsNormalizer{inos: map[uint64]uint64{}, uid: uint32(os.Getuid()), gid: uint32(os.Getgid())}
		relayDone := make(chan struct{})
		go func() {
			defer close(relayDone)
			for {
				req, _, err := lisafsReadMsg(relayClient, 0)
				if err != nil {
					relayServer.Shutdown()
					return
				}
				out("req %s", hex.EncodeToString(req))
				if err := lisafsWriteMsg(relayServer, req, nil); err != nil {
					return
				}
				resp, fds, err := lisafsReadMsg(relayServer, 4)
				if err != nil {
					return
				}
				mid := lisafs.MID(binary.LittleEndian.Uint16(resp[4:]))
				z.fix(mid, resp[8:])
				if donate && mid == lisafs.Mount {
					d, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY, 0)
					if err != nil {
						panic(err)
					}
					fds = append(fds, d)
				}
				out("resp %d %s", len(fds), hex.EncodeToString(resp))
				if err := lisafsWriteMsg(relayClient, resp, fds); err != nil {
					return
				}
				for _, fd := range fds {
					unix.Close(fd)
				}
			}
		}()

		fd, err := clientSock.Release()
		if err != nil {
			t.Fatal(err)
		}
		g, err := devutil.NewGoferClient(ctx, "cont", fd)
		out("res new %s", errText(err))
		if err != nil {
			t.Fatal(err)
		}
		out("res name %s", g.ContainerName())
		names, err := g.DirentNames(ctx)
		sort.Strings(names)
		out("res names %s %s", errText(err), strings.Join(names, ","))
		for _, op := range []struct {
			path  string
			flags uint32
		}{
			{"null", unix.O_RDWR},
			{"dri/card0", unix.O_RDONLY | unix.O_NONBLOCK | unix.O_CLOEXEC},
			{"net/tun", unix.O_WRONLY},
			{"missing", unix.O_RDONLY},
			{"dri/missing", unix.O_RDONLY},
			{"nvidia-caps/nvidia-cap1/x", unix.O_RDONLY},
			{"ptmx", unix.O_RDONLY},
			{"dri", unix.O_RDONLY},
			{"dri", unix.O_RDWR},
			{"zero/", unix.O_RDONLY},
			{"nvidia-caps//nvidia-cap1/", unix.O_RDWR},
		} {
			hostFD, err := g.OpenAt(ctx, op.path, op.flags)
			ok := err == nil && hostFD >= 0
			if err == nil {
				unix.Close(hostFD)
			}
			out("res open %s %x %s %v", op.path, op.flags, errText(err), ok)
		}
		g.Close()
		<-relayDone
	}
	if err := os.WriteFile(filepath.Join(dir, "conversation.txt"), []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}
