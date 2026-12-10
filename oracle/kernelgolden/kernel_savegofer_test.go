package kernelgolden

// Gofer mounts of the kernelsave scenarios ("gofer <op>" lines of
// kernel_save_test.go). They run on task 1 and print their results.
//
//	gofer mount   serve a new memfs tree (newMemServerFS) over a lisafs
//	              connection and mount the gofer client on it, disconnected,
//	              with the unique ID "/gofer<n>"; print the index of the
//	              mount among the fixture's "fs mount" mounts
//	gofer dmount  serve a new host directory (kernelGoferHostTree) with the
//	              real gofer server (runsc/gofer/fs), which donates the
//	              mount point's host FD, and mount the client on it in
//	              directfs mode with virtual inode numbers; print as mount
//	gofer rmount  mount as "mount" does, with cache=remote_revalidating, so
//	              the client's cached metadata is not authoritative
//	gofer touch <n> <path> <hex>
//	              replace the data of a file of the n-th mount's memfs tree
//	              on the server side, which ticks its mtime and ctime
//	gofer savevalidate
//	              save the fixture with vfs.PrepareSaveOptions.
//	              ValidateMetadata (kernelGoferValidate)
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
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"sync"

	"os"
	"path/filepath"

	"golang.org/x/sys/unix"

	"z.gfire.dev/gvx/pkg/lisafs"
	"z.gfire.dev/gvx/pkg/sentry/checkpoint"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/gofer"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/unet"
	"z.gfire.dev/gvx/runsc/config"
	fsgofer "z.gfire.dev/gvx/runsc/gofer/fs"
)

// kernelGoferMount is one gofer mount of a fixture.
type kernelGoferMount struct {
	srv      kernelGoferSrv
	uniqueID checkpoint.ResourceID
}

// kernelGoferSrv names the tree a connection serves: a memfs tree, or a
// host directory.
type kernelGoferSrv struct {
	mem  *memFS
	host string
}

// kernelGoferHostTree makes the host directory of a "gofer dmount" under
// dir: hfile (0644, "hostdata"), hdir (0755), and hdir/inner (0600, "in").
// tests/Gvx.Tests/KernelSaveGofer.cs makes the same tree.
func kernelGoferHostTree(f *kernelFixture, dir string) string {
	root := filepath.Join(dir, "goferhost")
	mk := func(err error) {
		if err != nil {
			f.t.Fatalf("host tree: %v", err)
		}
	}
	mk(os.Mkdir(root, 0o755))
	mk(os.WriteFile(filepath.Join(root, "hfile"), []byte("hostdata"), 0o644))
	mk(os.Mkdir(filepath.Join(root, "hdir"), 0o755))
	mk(os.WriteFile(filepath.Join(root, "hdir", "inner"), []byte("in"), 0o600))
	for _, c := range []struct {
		path string
		mode os.FileMode
	}{{"", 0o755}, {"hfile", 0o644}, {"hdir", 0o755}, {"hdir/inner", 0o600}} {
		mk(os.Chmod(filepath.Join(root, c.path), c.mode))
	}
	return root
}

// kernelGoferMounts holds the gofer mounts of each fixture, in "gofer
// mount" order.
var kernelGoferMounts = map[*kernelFixture][]kernelGoferMount{}

// kernelGoferReqs asks the server goroutine, which runs outside the
// bubbles, for a connection to a tree; kernelGoferFDs returns the client
// fd. Both channels are made outside the bubbles too.
var (
	kernelGoferReqs chan kernelGoferSrv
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
	kernelGoferReqs = make(chan kernelGoferSrv)
	kernelGoferFDs = make(chan int)
	go func() {
		for srv := range kernelGoferReqs {
			server := lisafs.NewServer()
			clientSock, serverSock, err := unet.SocketPair(false)
			if err != nil {
				panic(err)
			}
			var conn *lisafs.Connection
			if srv.mem != nil {
				conn, err = server.CreateConnection(serverSock, "/", lisafs.ConnectionOpts{}, &memConnImpl{fs: srv.mem, maxSize: 1 << 20, supported: memAllMIDs()})
			} else {
				impl := fsgofer.NewConnectionImpl(&fsgofer.Config{
					HostUDS:            config.HostUDSAll,
					HostFifo:           config.HostFifoOpen,
					RUID:               os.Getuid(),
					EUID:               os.Geteuid(),
					RGID:               os.Getgid(),
					EGID:               os.Getegid(),
					Groups:             []int{0},
					DonateMountPointFD: true,
				})
				conn, err = server.CreateConnection(serverSock, srv.host, fsgofer.ConnectionOpts(false), impl)
			}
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
func kernelGoferConnect(f *kernelFixture, srv kernelGoferSrv, to int) int {
	kernelGoferActive = true
	kernelGoferReqs <- srv
	return kernelHostPin(f, <-kernelGoferFDs, to)
}

// kernelGoferValidate names the fixtures whose saves validate metadata.
var kernelGoferValidate = map[*kernelFixture]bool{}

// kernelGoferTouch replaces the data of a file of a memfs tree, as a change
// on the host behind the gofer would.
func kernelGoferTouch(f *kernelFixture, args string) {
	a := strings.Fields(args)
	if len(a) != 3 {
		f.t.Fatalf("gofer touch %q", args)
	}
	n, err := strconv.Atoi(a[0])
	if err != nil {
		f.t.Fatal(err)
	}
	data, err := hex.DecodeString(a[2])
	if err != nil {
		f.t.Fatal(err)
	}
	m := kernelGoferMounts[f][n].srv.mem
	m.mu.Lock()
	defer m.mu.Unlock()
	i := m.root
	for _, p := range strings.Split(a[1], "/") {
		i = i.children[p]
	}
	i.data = data
	t := m.tick()
	i.mtime, i.ctime = t, t
}

// kernelGoferOp runs one "gofer" operation.
func kernelGoferOp(f *kernelFixture, line string) {
	fmt.Fprintf(f.w, "> gofer %s\n", line)
	if rest, ok := strings.CutPrefix(line, "touch "); ok {
		kernelGoferTouch(f, rest)
		return
	}
	if line == "savevalidate" {
		kernelGoferValidate[f] = true
		return
	}
	if line != "mount" && line != "dmount" && line != "rmount" {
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
	m := kernelGoferMount{uniqueID: checkpoint.ResourceID{Path: fmt.Sprintf("/gofer%d", n)}}
	data := ""
	if line == "mount" || line == "rmount" {
		m.srv.mem = newMemServerFS()
		if line == "rmount" {
			data = ",cache=remote_revalidating"
		}
	} else {
		m.srv.host = kernelGoferHostTree(f, f.t.TempDir())
		if fsgofer.ProcSelfFD() < 0 {
			if err := fsgofer.OpenProcSelfFD("/proc/self/fd"); err != nil {
				f.t.Fatalf("OpenProcSelfFD: %v", err)
			}
		}
		gofer.SetProcSelfFD(fsgofer.ProcSelfFD())
		data = ",virtual_inode_numbers,directfs"
	}
	fd := kernelGoferConnect(f, m.srv, 4200+n)
	kernelGoferMounts[f] = append(kernelGoferMounts[f], m)
	var out string
	f.run(1, func(t *kernel.Task) {
		mnt, err := vfsObj.MountDisconnected(t, t.Credentials(), "", gofer.Name, &vfs.MountOptions{
			GetFilesystemOptions: vfs.GetFilesystemOptions{
				InternalMount: true,
				Data:          fmt.Sprintf("trans=fd,rfdno=%d,wfdno=%d", fd, fd) + data,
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

// kernelGoferHostMask names the saved fields of a directfs mount that the
// host gives: the host identity of each file, its times, block size, size,
// and link count (directories differ by host file system), and the host
// FDs of the inodes and their mappable files.
// A golden stream is kept while only these fields change.
func kernelGoferHostMask(typ, field string) bool {
	switch typ {
	case "pkg/sentry/fsimpl/gofer.inoKey":
		return true
	case "pkg/sentry/fsimpl/gofer.inode":
		switch field {
		case "atime", "mtime", "ctime", "btime", "btimeValid", "blockSize", "size", "nlink":
			return true
		}
	case "pkg/sentry/fsimpl/gofer.directfsInode":
		return field == "controlFD"
	case "pkg/sentry/fsutil.MmapCachedFile":
		return field == "fd"
	}
	return false
}

// kernelGoferRestoreFDs adds a new connection to the tree of each of f's
// gofer mounts to fdmap.
func kernelGoferRestoreFDs(f *kernelFixture, fdmap map[checkpoint.ResourceID]int) {
	for i, m := range kernelGoferMounts[f] {
		fdmap[m.uniqueID] = kernelGoferConnect(f, m.srv, 4300+i)
	}
}
