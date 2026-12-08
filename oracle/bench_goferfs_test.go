package main

// Go side of the gofer server comparison. The C# twins live in
// bench/Gvx.Benchmarks/GoferFsBench.cs under the same names.

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"

	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/lisafs"
	"z.gfire.dev/gvx/pkg/unet"
	fsgofer "z.gfire.dev/gvx/runsc/gofer/fs"
)

// goferfsBenchClient serves a temporary tree with the Go gofer server and
// returns a client with started channels and its root FD. The tree holds
// dir/file with 8192 bytes.
func goferfsBenchClient(b *testing.B) (*lisafs.Client, lisafs.ClientFD, func()) {
	root := b.TempDir()
	if err := os.Mkdir(filepath.Join(root, "dir"), 0o755); err != nil {
		b.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "dir", "file"), make([]byte, 8192), 0o644); err != nil {
		b.Fatal(err)
	}
	if fsgofer.ProcSelfFD() < 0 {
		if err := fsgofer.OpenProcSelfFD("/proc/self/fd"); err != nil {
			b.Fatal(err)
		}
	}
	server := lisafs.NewServer()
	clientSock, serverSock, err := unet.SocketPair(false)
	if err != nil {
		b.Fatal(err)
	}
	conn, err := server.CreateConnection(serverSock, root, fsgofer.ConnectionOpts(false), fsgofer.NewConnectionImpl(&fsgofer.Config{}))
	if err != nil {
		b.Fatal(err)
	}
	server.StartConnection(conn)
	client, rootIno, _, err := lisafs.NewClient(clientSock)
	if err != nil {
		b.Fatal(err)
	}
	if err := client.StartChannels(); err != nil {
		b.Fatal(err)
	}
	return client, client.NewFD(rootIno.ControlFD), func() {
		client.Close()
		server.Wait()
		server.Destroy()
	}
}

// BenchmarkGoferFs measures round trips from the lisafs client to the Go
// gofer server over a flipcall channel: a 4096-byte PRead of a host file,
// and a WalkStat of two path components.
func BenchmarkGoferFs(b *testing.B) {
	b.Run("PRead", func(b *testing.B) {
		client, rootFD, done := goferfsBenchClient(b)
		defer done()
		ctx := context.Background()
		status, inodes, err := rootFD.WalkMultiple(ctx, []string{"dir", "file"})
		if err != nil || status != lisafs.WalkSuccess {
			b.Fatal(status, err)
		}
		fileFD := client.NewFD(inodes[1].ControlFD)
		openID, hostFD, err := fileFD.OpenAt(ctx, unix.O_RDONLY)
		if err != nil {
			b.Fatal(err)
		}
		if hostFD >= 0 {
			unix.Close(hostFD)
		}
		openFD := client.NewFD(openID)
		buf := make([]byte, 4096)
		for b.Loop() {
			if n, err := openFD.Read(ctx, buf, 0); err != nil || n != 4096 {
				b.Fatal(n, err)
			}
		}
	})
	b.Run("WalkStat", func(b *testing.B) {
		_, rootFD, done := goferfsBenchClient(b)
		defer done()
		ctx := context.Background()
		names := []string{"dir", "file"}
		for b.Loop() {
			if stats, err := rootFD.WalkStat(ctx, names); err != nil || len(stats) != 2 {
				b.Fatal(len(stats), err)
			}
		}
	})
}
