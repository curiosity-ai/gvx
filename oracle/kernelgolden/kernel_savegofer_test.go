package kernelgolden

// Gofer mounts of the kernelsave scenarios ("gofer <op>" lines of
// kernel_save_test.go). They run on task 1 and print their results.
//
//	gofer mount   serve a new memfs tree (newMemServerFS) over a lisafs
//	              connection and mount the gofer client on it, disconnected,
//	              with the unique ID "/gofer<n>"; print the index of the
//	              mount among the fixture's "fs mount" mounts
//
// The memfs fixture is lisafs_memfs_copy_test.go, which scripts/gen.sh
// copies from oracle/lisafs_memfs_test.go; its C# twin is
// tests/Gvx.Tests/LisafsMemFS.cs. The client end of each connection sits at
// host fd 4200+n. A restore connects a new lisafs server to the same memfs
// tree, at host fd 4300+n, as runsc's restore connects new gofers to the
// unchanged host directories. The servers run outside the synctest bubble:
// their goroutines wait in host system calls, which a bubble cannot wait
// out. The client's watchdog goroutine waits in ppoll inside the bubble, so
// synctest.Wait cannot return while a client is live: quiesce polls the
// tasks instead (kernelGoferActive), and the scenario ends by shutting the
// server sockets down (kernelGoferShutdown), which ends the watchdogs.
// tests/Gvx.Tests/KernelSaveGofer.cs is the C# twin.

import (
	"fmt"
	"strconv"
	"sync"

	"golang.org/x/sys/unix"

	"z.gfire.dev/gvx/pkg/lisafs"
	"z.gfire.dev/gvx/pkg/sentry/checkpoint"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/gofer"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/unet"
)

// kernelGoferMount is one gofer mount of a fixture.
type kernelGoferMount struct {
	srv      *memFS
	uniqueID checkpoint.ResourceID
}

// kernelGoferMounts holds the gofer mounts of each fixture, in "gofer
// mount" order.
var kernelGoferMounts = map[*kernelFixture][]kernelGoferMount{}

// kernelGoferReqs asks the server goroutine, which runs outside the
// bubbles, for a connection to a tree; kernelGoferFDs returns the client
// fd. Both channels are made outside the bubbles too.
var (
	kernelGoferReqs chan *memFS
	kernelGoferFDs  chan int
)

// kernelGoferSocks holds the server sockets of the live connections.
var (
	kernelGoferMu    sync.Mutex
	kernelGoferSocks []*unet.Socket
)

// kernelGoferActive is true while a gofer client of the current bubble
// may be live.
var kernelGoferActive bool

// kernelGoferShutdown shuts down the server sockets of every connection,
// which ends the clients' watchdog goroutines.
func kernelGoferShutdown() {
	kernelGoferMu.Lock()
	socks := kernelGoferSocks
	kernelGoferSocks = nil
	kernelGoferMu.Unlock()
	for _, s := range socks {
		s.Shutdown()
	}
	kernelGoferActive = false
}

// kernelStartGoferServer starts the goroutine that connects lisafs servers.
func kernelStartGoferServer() {
	if kernelGoferReqs != nil {
		return
	}
	kernelGoferReqs = make(chan *memFS)
	kernelGoferFDs = make(chan int)
	go func() {
		for srv := range kernelGoferReqs {
			server := lisafs.NewServer()
			clientSock, serverSock, err := unet.SocketPair(false)
			if err != nil {
				panic(err)
			}
			conn, err := server.CreateConnection(serverSock, "/", lisafs.ConnectionOpts{}, &memConnImpl{fs: srv, maxSize: 1 << 20, supported: memAllMIDs()})
			if err != nil {
				panic(err)
			}
			kernelGoferMu.Lock()
			kernelGoferSocks = append(kernelGoferSocks, serverSock)
			kernelGoferMu.Unlock()
			server.StartConnection(conn)
			fd, err := clientSock.Release()
			if err != nil {
				panic(err)
			}
			kernelGoferFDs <- fd
		}
	}()
}

// kernelGoferConnect returns a client fd, pinned at to, of a new
// connection to srv.
func kernelGoferConnect(f *kernelFixture, srv *memFS, to int) int {
	kernelGoferActive = true
	kernelGoferReqs <- srv
	return kernelHostPin(f, <-kernelGoferFDs, to)
}

// kernelGoferOp runs one "gofer" operation.
func kernelGoferOp(f *kernelFixture, line string) {
	fmt.Fprintf(f.w, "> gofer %s\n", line)
	if line != "mount" {
		f.t.Fatalf("unknown gofer op %q", line)
	}
	vfsObj := f.k.VFS()
	if !kernelFSTypes[f][gofer.Name] {
		if kernelFSTypes[f] == nil {
			kernelFSTypes[f] = map[string]bool{}
		}
		kernelFSTypes[f][gofer.Name] = true
		vfsObj.MustRegisterFilesystemType(gofer.Name, &gofer.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{})
	}
	n := len(kernelGoferMounts[f])
	m := kernelGoferMount{srv: newMemServerFS(), uniqueID: checkpoint.ResourceID{Path: fmt.Sprintf("/gofer%d", n)}}
	fd := kernelGoferConnect(f, m.srv, 4200+n)
	kernelGoferMounts[f] = append(kernelGoferMounts[f], m)
	var out string
	f.run(1, func(t *kernel.Task) {
		mnt, err := vfsObj.MountDisconnected(t, t.Credentials(), "", gofer.Name, &vfs.MountOptions{
			GetFilesystemOptions: vfs.GetFilesystemOptions{
				InternalMount: true,
				Data:          fmt.Sprintf("trans=fd,rfdno=%d,wfdno=%d", fd, fd),
				InternalData:  gofer.InternalFilesystemOptions{UniqueID: m.uniqueID},
			},
		})
		if err != nil {
			unix.Close(fd)
			out = strconv.FormatInt(kernelErrno(err), 10)
			return
		}
		kernelMounts[f] = append(kernelMounts[f], mnt)
		out = strconv.Itoa(len(kernelMounts[f]) - 1)
	})
	fmt.Fprintf(f.w, "= %s\n", out)
}

// kernelGoferRestoreFDs adds a new connection to the tree of each of f's
// gofer mounts to fdmap.
func kernelGoferRestoreFDs(f *kernelFixture, fdmap map[checkpoint.ResourceID]int) {
	for i, m := range kernelGoferMounts[f] {
		fdmap[m.uniqueID] = kernelGoferConnect(f, m.srv, 4300+i)
	}
}
