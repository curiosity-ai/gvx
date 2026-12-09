package kernelgolden

// sentryprocfs/procfs.txt mounts the real proc and sysfs file systems in a
// kernel built by newKernelFixtureOpts, with a few tasks, mappings, open
// files, and a test network stack, and prints the listing and contents of
// every file. The kernel uses fixed clocks, a fixed CPU feature set, and a
// deterministic random source, so that addresses and times do not depend on
// the host.
// tests/Gvx.Tests/SentryProcfsGoldenTests.cs replays the same steps against
// the C# kernel and compares the output.
//
// Output lines:
//
//	# <step>                                 a step of the scenario
//	d <path> n=<count> inos=<sorted inos>    a directory; inos are those of its entries
//	e <path> <type> <mode> <nlink> <uid> <gid> [rdev]   an entry (lstat)
//	l <path> -> <target> | err <errno>       a symlink target
//	f <path> err <errno>                     a file that cannot be opened or read
//	r <path>                                 a text file, followed by its lines
//	| <line>                                 a line of a text file
//	\ no newline                             the text did not end with a newline
//	q <path> <quoted>                        a file with non-text bytes
//	w <path> <data> = <n> | err <errno>      a write
//
// Directory entry inode numbers are printed as a sorted set because Go
// populates some directories from maps, which assigns inode numbers in map
// order. Fields that depend on CPU time accounting (driven by a host timer)
// and on the Go runtime are replaced by N; see procfsNormalize.

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/cpuid"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/rand"
	"z.gfire.dev/gvx/pkg/rdma"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/proc"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/sys"
	"z.gfire.dev/gvx/pkg/sentry/inet"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	sentrytime "z.gfire.dev/gvx/pkg/sentry/time"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

// procfsMono and procfsReal are the fixed clock readings, in nanoseconds.
const (
	procfsMono = 7_250_000_000
	procfsReal = 1_700_000_000_123_456_789
)

// procfsClocks is a sentrytime.Clocks whose readings never change.
type procfsClocks struct{}

func (procfsClocks) Update(bool) sentrytime.UpdateResult {
	p := func(base int64) sentrytime.Parameters {
		return sentrytime.Parameters{BaseRef: sentrytime.ReferenceNS(base), Frequency: 1_000_000_000}
	}
	return sentrytime.UpdateResult{Monotonic: p(procfsMono), MonotonicOk: true, Realtime: p(procfsReal), RealtimeOk: true}
}

func (procfsClocks) GetTime(id sentrytime.ClockID) (int64, error) {
	if id == sentrytime.Realtime {
		return procfsReal, nil
	}
	return procfsMono, nil
}

func (procfsClocks) MonotonicRawEnabled() bool { return false }

func (procfsClocks) TSCSnapshot() (sentrytime.TSCSnapshot, bool) {
	return sentrytime.TSCSnapshot{}, false
}

// procfsRandReader is a deterministic replacement for rand.Reader: the
// little-endian outputs of splitmix64 seeded with 1.
type procfsRandReader struct {
	state uint64
	buf   [8]byte
	n     int
}

func (r *procfsRandReader) Read(p []byte) (int, error) {
	for i := range p {
		if r.n == 0 {
			r.state += 0x9e3779b97f4a7c15
			z := r.state
			z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
			z = (z ^ (z >> 27)) * 0x94d049bb133111eb
			z ^= z >> 31
			binary.LittleEndian.PutUint64(r.buf[:], z)
			r.n = 8
		}
		p[i] = r.buf[8-r.n]
		r.n--
	}
	return len(p), nil
}

// procfsFeatureSet is a fixed Intel feature set without XSAVE.
func procfsFeatureSet() cpuid.FeatureSet {
	return cpuid.Static{
		{Eax: 0}:          {Eax: 0xd, Ebx: 0x756e6547, Ecx: 0x6c65746e, Edx: 0x49656e69},
		{Eax: 1}:          {Eax: 0x000906ea, Ebx: 0x00040800, Ecx: 0x02982203, Edx: 0x07888111},
		{Eax: 7}:          {},
		{Eax: 0x80000000}: {Eax: 0x80000008},
		{Eax: 0x80000001}: {Ecx: 0x1, Edx: 0x20100800},
		{Eax: 0x80000008}: {Eax: 0x3027},
	}.ToFeatureSet()
}

// procfsNetns returns a root network namespace over a test stack with one
// link.
func procfsNetns(userNS *auth.UserNamespace) *inet.Namespace {
	s := inet.NewTestStack()
	s.InterfacesMap[2] = inet.Interface{
		DeviceType: linux.ARPHRD_ETHER,
		Flags:      linux.IFF_UP | linux.IFF_RUNNING | linux.IFF_BROADCAST | linux.IFF_MULTICAST,
		Name:       "eth0",
		Addr:       []byte{0x02, 0x42, 0xac, 0x11, 0x00, 0x02},
		MTU:        1500,
	}
	s.InterfaceAddrsMap[2] = []inet.InterfaceAddr{
		{Family: linux.AF_INET, PrefixLen: 16, Addr: []byte{172, 17, 0, 2}},
		{Family: linux.AF_INET6, PrefixLen: 64, Flags: 0x80, Addr: []byte{0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0x42, 0xac, 0xff, 0xfe, 0x11, 0, 2}},
	}
	s.RouteList = []inet.Route{
		{Family: linux.AF_INET, Table: linux.RT_TABLE_MAIN, Type: linux.RTN_UNICAST, OutputInterface: 2, GatewayAddr: []byte{172, 17, 0, 1}, Priority: 100},
		{Family: linux.AF_INET, DstLen: 16, Table: linux.RT_TABLE_MAIN, Type: linux.RTN_UNICAST, OutputInterface: 2, DstAddr: []byte{172, 17, 0, 0}},
		{Family: linux.AF_INET, DstLen: 32, Table: linux.RT_TABLE_LOCAL, Type: linux.RTN_LOCAL, OutputInterface: 2, DstAddr: []byte{172, 17, 0, 2}},
		{Family: linux.AF_INET6, DstLen: 64, Table: linux.RT_TABLE_MAIN, Type: linux.RTN_UNICAST, OutputInterface: 2},
	}
	s.SupportsIPv6Flag = true
	s.TCPRecvBufSize = inet.TCPBufferSize{Min: 4096, Default: 131072, Max: 6291456}
	s.TCPSendBufSize = inet.TCPBufferSize{Min: 4096, Default: 16384, Max: 4194304}
	s.TCPSACKFlag = true
	return inet.NewRootNamespace(s, nil, userNS)
}

// procfsSetup creates the mount points and a data file before init starts.
func procfsSetup(ctx context.Context, vfsObj *vfs.VirtualFilesystem, creds *auth.Credentials, root vfs.VirtualDentry) {
	for _, d := range []string{"/proc", "/sys", "/tmp"} {
		pop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(d)}
		if err := vfsObj.MkdirAt(ctx, creds, pop, &vfs.MkdirOptions{Mode: 0o755}); err != nil {
			panic(fmt.Sprintf("MkdirAt(%s): %v", d, err))
		}
	}
	pop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("/tmp/data")}
	fd, err := vfsObj.OpenAt(ctx, creds, pop, &vfs.OpenOptions{Flags: linux.O_CREAT | linux.O_WRONLY, Mode: 0o644})
	if err != nil {
		panic(fmt.Sprintf("OpenAt: %v", err))
	}
	data := bytes.Repeat([]byte("procfs golden data\n"), 512)
	if _, err := fd.Write(ctx, usermem.BytesIOSequence(data), vfs.WriteOptions{}); err != nil {
		panic(fmt.Sprintf("Write: %v", err))
	}
	fd.DecRef(ctx)
}

// procfsErrno returns the errno of err.
func procfsErrno(err error) int {
	return int(kernel.ExtractErrno(err, -1))
}

// procfsDumper prints file system trees as seen by one task.
type procfsDumper struct {
	f *kernelFixture
	w *bufio.Writer
	// noIno leaves inode numbers out of walks, for trees built in map order.
	noIno bool
}

func (d *procfsDumper) pop(t *kernel.Task, path string, follow bool) (*vfs.PathOperation, func()) {
	root := t.FSContext().RootDirectory()
	return &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(path), FollowFinalSymlink: follow}, func() { root.DecRef(t) }
}

func procfsType(mode uint16) string {
	switch mode & linux.S_IFMT {
	case linux.S_IFDIR:
		return "dir"
	case linux.S_IFLNK:
		return "lnk"
	case linux.S_IFREG:
		return "reg"
	case linux.S_IFCHR:
		return "chr"
	case linux.S_IFBLK:
		return "blk"
	case linux.S_IFIFO:
		return "fifo"
	case linux.S_IFSOCK:
		return "sock"
	}
	return "?"
}

// procfsTaskStat matches the CPU time fields of /proc/[pid]/stat.
var procfsTaskStat = regexp.MustCompile(`^/proc/(self|thread-self|[0-9]+)(/task/[0-9]+)?/stat$`)

// procfsNormalize replaces the parts of a file that depend on host timers,
// the host CPU frequency, or the language runtime by N.
func procfsNormalize(path string, data []byte) []byte {
	digits := regexp.MustCompile(`[0-9]+`)
	switch {
	case procfsTaskStat.MatchString(path):
		fs := strings.Split(string(data), " ")
		// utime, stime, cutime, cstime (fields 14 to 17).
		for i := 13; i < 17 && i < len(fs); i++ {
			fs[i] = "N"
		}
		return []byte(strings.Join(fs, " "))
	case path == "/proc/stat":
		lines := strings.Split(string(data), "\n")
		for i, l := range lines {
			if strings.HasPrefix(l, "cpu") {
				name, rest, _ := strings.Cut(l, " ")
				lines[i] = name + " " + digits.ReplaceAllString(rest, "N")
			}
		}
		return []byte(strings.Join(lines, "\n"))
	case path == "/proc/sentry-meminfo":
		return regexp.MustCompile(`:\s*[0-9]+`).ReplaceAllLiteral(data, []byte(": N"))
	case path == "/proc/cpuinfo":
		lines := strings.Split(string(data), "\n")
		for i, l := range lines {
			if strings.HasPrefix(l, "cpu MHz") || strings.HasPrefix(l, "bogomips") {
				name, _, _ := strings.Cut(l, ":")
				lines[i] = name + ": N"
			}
		}
		return []byte(strings.Join(lines, "\n"))
	case strings.HasSuffix(path, "/status"):
		lines := strings.Split(string(data), "\n")
		for i, l := range lines {
			if strings.HasPrefix(l, "voluntary_ctxt_switches:") {
				lines[i] = "voluntary_ctxt_switches:\tN"
			}
		}
		return []byte(strings.Join(lines, "\n"))
	}
	return data
}

func procfsIsText(data []byte) bool {
	for _, b := range data {
		if b != '\n' && b != '\t' && (b < 0x20 || b > 0x7e) {
			return false
		}
	}
	return true
}

// printData prints the contents of path.
func (d *procfsDumper) printData(path string, data []byte) {
	data = procfsNormalize(path, data)
	if !procfsIsText(data) {
		fmt.Fprintf(d.w, "q %s %s\n", path, strconv.Quote(string(data)))
		return
	}
	fmt.Fprintf(d.w, "r %s\n", path)
	if len(data) == 0 {
		return
	}
	text := string(data)
	nl := strings.HasSuffix(text, "\n")
	text = strings.TrimSuffix(text, "\n")
	for _, l := range strings.Split(text, "\n") {
		fmt.Fprintf(d.w, "| %s\n", l)
	}
	if !nl {
		fmt.Fprintf(d.w, "\\ no newline\n")
	}
}

// read prints the contents of the file at path.
func (d *procfsDumper) read(t *kernel.Task, path string) {
	vfsObj := t.Kernel().VFS()
	pop, done := d.pop(t, path, true)
	defer done()
	fd, err := vfsObj.OpenAt(t, t.Credentials(), pop, &vfs.OpenOptions{Flags: linux.O_RDONLY})
	if err != nil {
		fmt.Fprintf(d.w, "f %s err %d\n", path, procfsErrno(err))
		return
	}
	defer fd.DecRef(t)
	var data []byte
	buf := make([]byte, 4096)
	for {
		n, err := fd.Read(t, usermem.BytesIOSequence(buf), vfs.ReadOptions{})
		data = append(data, buf[:n]...)
		if err == io.EOF || (err == nil && n == 0) {
			break
		}
		if err != nil {
			fmt.Fprintf(d.w, "f %s err %d\n", path, procfsErrno(err))
			return
		}
	}
	d.printData(path, data)
}

// readlink prints the target of the symlink at path.
func (d *procfsDumper) readlink(t *kernel.Task, path string) {
	pop, done := d.pop(t, path, false)
	defer done()
	target, err := t.Kernel().VFS().ReadlinkAt(t, t.Credentials(), pop)
	if err != nil {
		fmt.Fprintf(d.w, "l %s err %d\n", path, procfsErrno(err))
		return
	}
	fmt.Fprintf(d.w, "l %s -> %s\n", path, target)
}

// stat prints the entry line of path and returns its mode.
func (d *procfsDumper) stat(t *kernel.Task, path string) (linux.Statx, bool) {
	pop, done := d.pop(t, path, false)
	defer done()
	st, err := t.Kernel().VFS().StatAt(t, t.Credentials(), pop, &vfs.StatOptions{Mask: linux.STATX_BASIC_STATS})
	if err != nil {
		fmt.Fprintf(d.w, "e %s err %d\n", path, procfsErrno(err))
		return st, false
	}
	fmt.Fprintf(d.w, "e %s %s %04o %d %d %d", path, procfsType(st.Mode), st.Mode&0o7777, st.Nlink, st.UID, st.GID)
	if st.Mode&linux.S_IFMT == linux.S_IFCHR || st.Mode&linux.S_IFMT == linux.S_IFBLK {
		fmt.Fprintf(d.w, " %d:%d", st.RdevMajor, st.RdevMinor)
	}
	fmt.Fprintln(d.w)
	return st, true
}

// list returns the sorted names in the directory at path.
func (d *procfsDumper) list(t *kernel.Task, path string) ([]string, error) {
	pop, done := d.pop(t, path, true)
	defer done()
	fd, err := t.Kernel().VFS().OpenAt(t, t.Credentials(), pop, &vfs.OpenOptions{Flags: linux.O_RDONLY | linux.O_DIRECTORY})
	if err != nil {
		return nil, err
	}
	defer fd.DecRef(t)
	var names []string
	err = fd.IterDirents(t, vfs.IterDirentsCallbackFunc(func(dirent vfs.Dirent) error {
		if dirent.Name != "." && dirent.Name != ".." {
			names = append(names, dirent.Name)
		}
		return nil
	}))
	sort.Strings(names)
	return names, err
}

// walk prints the tree at path, skipping the paths in skip.
func (d *procfsDumper) walk(t *kernel.Task, path string, skip map[string]bool) {
	names, err := d.list(t, path)
	if err != nil {
		fmt.Fprintf(d.w, "d %s err %d\n", path, procfsErrno(err))
		return
	}
	var inos []uint64
	type entry struct {
		path string
		st   linux.Statx
	}
	var entries []entry
	var lines bytes.Buffer
	saved := d.w
	d.w = bufio.NewWriter(&lines)
	for _, name := range names {
		p := path + "/" + name
		if path == "/" {
			p = "/" + name
		}
		if skip[p] {
			continue
		}
		st, ok := d.stat(t, p)
		if !ok {
			continue
		}
		inos = append(inos, st.Ino)
		entries = append(entries, entry{p, st})
	}
	d.w.Flush()
	d.w = saved
	sort.Slice(inos, func(i, j int) bool { return inos[i] < inos[j] })
	var is []string
	for _, i := range inos {
		is = append(is, strconv.FormatUint(i, 10))
	}
	if d.noIno {
		fmt.Fprintf(d.w, "d %s n=%d\n", path, len(names))
	} else {
		fmt.Fprintf(d.w, "d %s n=%d inos=%s\n", path, len(names), strings.Join(is, ","))
	}
	d.w.Write(lines.Bytes())
	for _, e := range entries {
		switch e.st.Mode & linux.S_IFMT {
		case linux.S_IFDIR:
			d.walk(t, e.path, skip)
		case linux.S_IFLNK:
			d.readlink(t, e.path)
		case linux.S_IFREG:
			if e.st.Mode&0o444 == 0 {
				continue
			}
			d.read(t, e.path)
		}
	}
}

// write writes data to the file at path and prints the result.
func (d *procfsDumper) write(t *kernel.Task, path, data string) {
	pop, done := d.pop(t, path, true)
	defer done()
	fd, err := t.Kernel().VFS().OpenAt(t, t.Credentials(), pop, &vfs.OpenOptions{Flags: linux.O_WRONLY})
	if err != nil {
		fmt.Fprintf(d.w, "w %s %q err %d\n", path, data, procfsErrno(err))
		return
	}
	defer fd.DecRef(t)
	n, err := fd.Write(t, usermem.BytesIOSequence([]byte(data)), vfs.WriteOptions{})
	if err != nil {
		fmt.Fprintf(d.w, "w %s %q err %d\n", path, data, procfsErrno(err))
		return
	}
	fmt.Fprintf(d.w, "w %s %q = %d\n", path, data, n)
}

// procfsWrites are the files the scenario writes, with the data written.
var procfsWrites = [][2]string{
	{"/proc/self/comm", "renamed-init-with-a-long-name"},
	{"/proc/self/oom_score_adj", "-500\n"},
	{"/proc/self/oom_score_adj", "1001"},
	{"/proc/self/coredump_filter", "0x7f"},
	{"/proc/self/coredump_filter", "bogus"},
	{"/proc/2/comm", "x"},
	{"/proc/sys/kernel/yama/ptrace_scope", "2"},
	{"/proc/sys/kernel/yama/ptrace_scope", "7"},
	{"/proc/sys/kernel/keys/maxkeys", "300"},
	{"/proc/sys/kernel/keys/maxkeys", "0"},
	{"/proc/sys/kernel/panic", "5"},
	{"/proc/sys/kernel/printk", "7 4"},
	{"/proc/sys/kernel/printk_devkmsg", "off\n"},
	{"/proc/sys/kernel/dmesg_restrict", "1"},
	{"/proc/sys/vm/overcommit_memory", "3"},
	{"/proc/sys/vm/overcommit_memory", "1"},
	{"/proc/sys/fs/nr_open", "4096"},
	{"/proc/sys/fs/nr_open", "1"},
	{"/proc/sys/fs/mount-max", "1000"},
	{"/proc/sys/user/max_user_namespaces", "77"},
	{"/proc/sys/net/ipv4/tcp_sack", "0"},
	{"/proc/sys/net/ipv4/tcp_rmem", "8192 65536"},
	{"/proc/sys/net/ipv4/tcp_wmem", "1 2 3 4"},
	{"/proc/sys/net/ipv4/tcp_recovery", "1"},
	{"/proc/sys/net/ipv4/ip_local_port_range", "1000 2000"},
	{"/proc/sys/net/ipv4/ip_local_port_range", "1000 70000"},
	{"/proc/sys/net/ipv4/conf/all/route_localnet", "1"},
	{"/proc/sys/net/ipv6/conf/all/keep_addr_on_down", "1"},
	{"/proc/sys/net/ipv6/conf/default/forwarding", "1"},
	{"/proc/sys/net/ipv6/conf/default/forwarding", "2"},
	{"/proc/sys/net/bridge/bridge-nf-call-iptables", "5"},
	{"/proc/sys/net/ipv4/conf/eth0/accept_redirects", "0"},
	{"/sys/module/nf_conntrack/parameters/hashsize", "1024\n"},
	{"/sys/module/nf_conntrack/parameters/hashsize", "0"},
}

// procfsRereads are the files read again after the writes.
var procfsRereads = []string{
	"/proc/self/comm",
	"/proc/self/oom_score_adj",
	"/proc/self/coredump_filter",
	"/proc/self/stat",
	"/proc/2/comm",
	"/proc/sys/kernel/yama/ptrace_scope",
	"/proc/sys/kernel/keys/maxkeys",
	"/proc/sys/kernel/panic",
	"/proc/sys/kernel/printk",
	"/proc/sys/kernel/printk_devkmsg",
	"/proc/sys/kernel/dmesg_restrict",
	"/proc/sys/vm/overcommit_memory",
	"/proc/sys/fs/nr_open",
	"/proc/sys/fs/mount-max",
	"/proc/sys/user/max_user_namespaces",
	"/proc/sys/net/ipv4/tcp_sack",
	"/proc/sys/net/ipv4/tcp_rmem",
	"/proc/sys/net/ipv4/tcp_wmem",
	"/proc/sys/net/ipv4/tcp_recovery",
	"/proc/sys/net/ipv4/ip_local_port_range",
	"/proc/sys/net/ipv4/conf/all/route_localnet",
	"/proc/sys/net/ipv6/conf/all/keep_addr_on_down",
	"/proc/sys/net/ipv6/conf/default/forwarding",
	"/proc/sys/net/bridge/bridge-nf-call-iptables",
	"/sys/module/nf_conntrack/parameters/hashsize",
}

// procfsSelfFiles are read by each task to show the per-reader views.
var procfsSelfFiles = []string{
	"/proc/self",
	"/proc/thread-self",
	"/proc/self/stat",
	"/proc/self/status",
	"/proc/thread-self/stat",
	"/proc/loadavg",
}

// procfsMount mounts proc and sysfs from task 1.
func procfsMount(f *kernelFixture) {
	f.run(1, func(t *kernel.Task) {
		vfsObj := t.Kernel().VFS()
		vfsObj.MustRegisterFilesystemType(proc.Name, &proc.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
		vfsObj.MustRegisterFilesystemType(sys.Name, &sys.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
		root := t.FSContext().RootDirectory()
		defer root.DecRef(t)
		for _, m := range [][2]string{{"/proc", proc.Name}, {"/sys", sys.Name}} {
			pop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(m[0])}
			if _, err := vfsObj.MountAt(t, t.Credentials(), "none", pop, m[1], &vfs.MountOptions{}); err != nil {
				f.t.Fatalf("MountAt(%s): %v", m[0], err)
			}
		}
	})
}

// procfsOpenData opens /tmp/data in task 1 and maps it.
func procfsOpenData(f *kernelFixture) {
	f.run(1, func(t *kernel.Task) {
		vfsObj := t.Kernel().VFS()
		root := t.FSContext().RootDirectory()
		defer root.DecRef(t)
		pop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("/tmp/data")}
		fd, err := vfsObj.OpenAt(t, t.Credentials(), pop, &vfs.OpenOptions{Flags: linux.O_RDWR | linux.O_APPEND})
		if err != nil {
			f.t.Fatalf("OpenAt: %v", err)
		}
		defer fd.DecRef(t)
		f.names[fd] = "data"
		if _, err := t.NewFDFrom(0, fd, kernel.FDFlags{CloseOnExec: true}); err != nil {
			f.t.Fatalf("NewFDFrom: %v", err)
		}
		opts := memmap.MMapOpts{
			Length:   2 * hostarch.PageSize,
			Offset:   hostarch.PageSize,
			Private:  false,
			Perms:    hostarch.Read,
			MaxPerms: hostarch.AnyAccess,
		}
		if err := fd.ConfigureMMap(t, &opts); err != nil {
			f.t.Fatalf("ConfigureMMap: %v", err)
		}
		if _, err := t.MemoryManager().MMap(t, opts); err != nil {
			f.t.Fatalf("MMap: %v", err)
		}
		// Touch a page of the anonymous stack so that the RSS is not zero.
		var b [8]byte
		if _, err := t.CopyOutBytes(hostarch.Addr(t.Arch().Stack()-4096), b[:]); err != nil {
			f.t.Fatalf("CopyOutBytes: %v", err)
		}
	})
}

// procfsTreeSkip are paths not walked: /proc/sys is walked on its own.
var procfsTreeSkip = map[string]bool{"/proc/sys": true}

func (d *procfsDumper) step(name string) {
	fmt.Fprintf(d.w, "# %s\n", name)
}

func TestGoldenProcfs(t *testing.T) {
	dir := os.Getenv("GVX_GOLDEN_SENTRYPROCFS")
	if dir == "" {
		t.Skip("GVX_GOLDEN_SENTRYPROCFS is not set")
	}
	rand.Reader = &procfsRandReader{state: 1}
	file, err := os.Create(filepath.Join(dir, "procfs.txt"))
	if err != nil {
		t.Fatal(err)
	}
	w := bufio.NewWriter(file)
	// The fixture prints the task states of the operations; keep them out
	// of procfs.txt.
	f := newKernelFixtureOpts(t, bufio.NewWriter(io.Discard), kernelFixtureOpts{
		featureSet: func() *cpuid.FeatureSet { fs := procfsFeatureSet(); return &fs }(),
		clocks:     procfsClocks{},
		netns:      procfsNetns,
		argv:       []string{"/init", "--flag", "arg with space"},
		envv:       []string{"HOME=/", "TERM=linux", "PATH=/bin:/usr/bin"},
		setup:      procfsSetup,
	})
	f.k.SetReportedMemory(8 << 30)
	d := &procfsDumper{f: f, w: w}
	procfsMount(f)
	procfsOpenData(f)
	f.op("pipe 1")
	f.op("fork 1")
	f.op("clone 1 0x50f00 1")
	f.op("setsid 2")
	f.run(2, func(t *kernel.Task) { t.SetName("child") })
	f.op("sigaction 1 10 h 0x0 0x0")
	f.op("sigaction 1 13 ign 0x0 0x0")
	f.op("sigmask 1 0x4000")
	f.quiesce()

	d.step("tree /proc from 1")
	f.run(1, func(t *kernel.Task) { d.walk(t, "/proc", procfsTreeSkip) })
	d.step("tree /proc/sys from 1")
	f.run(1, func(t *kernel.Task) { d.walk(t, "/proc/sys", nil) })
	d.step("tree /sys from 1")
	f.run(1, func(t *kernel.Task) { d.walk(t, "/sys", nil) })
	for _, tid := range []int{2, 3} {
		d.step(fmt.Sprintf("self from %d", tid))
		f.run(tid, func(t *kernel.Task) {
			for _, p := range procfsSelfFiles {
				if p == "/proc/self" || p == "/proc/thread-self" {
					d.readlink(t, p)
				} else {
					d.read(t, p)
				}
			}
		})
	}
	d.step("errors from 1")
	f.run(1, func(t *kernel.Task) {
		for _, p := range []string{"/proc/99", "/proc/01", "/proc/1/fd/99", "/proc/1/task/2", "/proc/1/fdinfo/x", "/sys/devices/system/cpu/cpu9", "/sys/class/net/eth1"} {
			d.stat(t, p)
		}
		d.read(t, "/proc/1/mem")
	})
	d.step("writes from 1")
	f.run(1, func(t *kernel.Task) {
		for _, w := range procfsWrites {
			d.write(t, w[0], w[1])
		}
		for _, p := range procfsRereads {
			d.read(t, p)
		}
	})
	d.step("exits")
	f.op("exit 3 0")
	f.op("exitgroup 2 5")
	f.quiesce()
	f.run(1, func(t *kernel.Task) {
		d.walk(t, "/proc/1/task", nil)
		for _, p := range []string{"/proc/2/stat", "/proc/2/status", "/proc/2/cmdline", "/proc/2/maps", "/proc/2/cgroup", "/proc/2/oom_score_adj", "/proc/1/task/3/stat", "/proc/loadavg"} {
			d.read(t, p)
		}
		d.readlink(t, "/proc/2/exe")
		d.readlink(t, "/proc/2/cwd")
	})
	f.op("wait 1 2 0x0")
	f.quiesce()
	f.run(1, func(t *kernel.Task) {
		d.stat(t, "/proc/2")
		d.read(t, "/proc/2/stat")
		names, err := d.list(t, "/proc")
		if err != nil {
			fmt.Fprintf(d.w, "ls /proc err %d\n", procfsErrno(err))
		}
		fmt.Fprintf(d.w, "ls /proc %s\n", strings.Join(names, " "))
	})
	procfsTopologies(f, d)
	procfsRDMA(f, d)
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	f.op("killall 0")
}

// procfsTopologyCases are the extension topologies of sysfs (ext_xplat.go)
// that procfsTopologies mounts over /sys, in order; the last one succeeds.
func procfsTopologyCases() (cases [][]sys.TopologyAddition, errs []string) {
	file := func(name, content string) sys.NodeSpec {
		return sys.NodeSpec{Name: name, Kind: sys.NodeFile, Content: content}
	}
	dir := func(name string, children ...sys.NodeSpec) sys.NodeSpec {
		return sys.NodeSpec{Name: name, Kind: sys.NodeDir, Children: children}
	}
	cases = append(cases,
		[]sys.TopologyAddition{{Class: []sys.NodeSpec{dir("ext", file("dup", "1\n"))}}, {Class: []sys.NodeSpec{dir("ext", file("dup", "2\n"))}}},
		[]sys.TopologyAddition{{Class: []sys.NodeSpec{file("ext", "x"), dir("ext")}}},
		[]sys.TopologyAddition{{Bus: []sys.NodeSpec{file("a/b", "")}}},
		[]sys.TopologyAddition{{DevChar: []sys.NodeSpec{{Name: "1:1", Kind: sys.NodeSymlink, Target: "/abs"}}}},
		[]sys.TopologyAddition{{Devices: []sys.NodeSpec{{Name: "f", Kind: sys.NodeFile, Children: []sys.NodeSpec{file("c", "")}}}}},
		[]sys.TopologyAddition{{Devices: []sys.NodeSpec{{Name: "k", Kind: sys.NodeKind(9)}}}},
		[]sys.TopologyAddition{{Class: []sys.NodeSpec{dir("net")}}},
	)
	alloc := sys.NewSlotAllocator()
	var adds []sys.TopologyAddition
	for i, cls := range []string{"drm", "drm", "misc"} {
		slot, err := alloc.AllocatePCISlot()
		if err != nil {
			errs = append(errs, err.Error())
		}
		add, err := sys.VirtioPCIDeviceTopology(sys.VirtioPCIDeviceSpec{
			PCISlot: slot, VirtioName: alloc.AllocateVirtioIndex(), VendorID: 0x1af4, DeviceID: 0x1050 + uint16(i),
			SubVendorID: 0x1af4, SubDeviceID: 0x1100, Revision: uint8(i + 1), ClassCode: 0x030000 + uint32(i),
			VirtioDeviceID: 0x10, VirtioDriver: []string{"virtio_gpu", "", "virtio_misc"}[i], ClassName: cls,
			NodeName: fmt.Sprintf("renderD%d", 128+i), DevType: []string{"drm_minor", "", ""}[i], Major: 226, Minor: uint32(128 + i),
			ExtraFiles: []sys.NodeSpec{{Name: "mode", Kind: sys.NodeFile, Mode: 0o600, Content: "secret\n"}},
		})
		if err != nil {
			errs = append(errs, err.Error())
			continue
		}
		adds = append(adds, add)
	}
	adds = append(adds, sys.TopologyAddition{BusPCIDrivers: []sys.NodeSpec{dir("virtio-pci", file("bind", ""))}})
	for _, bad := range []sys.VirtioPCIDeviceSpec{{PCISlot: "", VirtioName: "v"}, {PCISlot: "s", VirtioName: ".."}, {PCISlot: "s", VirtioName: "v", ClassName: "c"}} {
		if _, err := sys.VirtioPCIDeviceTopology(bad); err != nil {
			errs = append(errs, fmt.Sprintf("%v conflict=%t", err, errors.Is(err, sys.ErrTopologyConflict)))
		}
	}
	for i := 0; i < 32; i++ {
		if _, err := alloc.AllocatePCISlot(); err != nil {
			errs = append(errs, fmt.Sprintf("slot %d: %v", i, err))
			break
		}
	}
	cases = append(cases, adds)
	return cases, errs
}

// procfsTopologies mounts sysfs with extension topologies over /sys and
// walks the added subtrees. Appended after the original scenario.
func procfsTopologies(f *kernelFixture, d *procfsDumper) {
	d.step("sysfs topologies")
	cases, errs := procfsTopologyCases()
	for _, e := range errs {
		fmt.Fprintf(d.w, "spec err %s\n", e)
	}
	f.run(1, func(t *kernel.Task) {
		vfsObj := t.Kernel().VFS()
		root := t.FSContext().RootDirectory()
		defer root.DecRef(t)
		for i, c := range cases {
			if err := sys.ValidateTopologyAdditions(c); err != nil {
				fmt.Fprintf(d.w, "validate %d err %v conflict=%t\n", i, err, errors.Is(err, sys.ErrTopologyConflict))
			} else {
				fmt.Fprintf(d.w, "validate %d ok\n", i)
			}
			pop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("/sys")}
			opts := &vfs.MountOptions{GetFilesystemOptions: vfs.GetFilesystemOptions{InternalData: &sys.InternalData{Topologies: c}}}
			if _, err := vfsObj.MountAt(t, t.Credentials(), "none", pop, sys.Name, opts); err != nil {
				fmt.Fprintf(d.w, "mount %d err %v\n", i, err)
				continue
			}
			fmt.Fprintf(d.w, "mount %d ok\n", i)
		}
		for _, p := range []string{"/sys/devices/pci0000:00", "/sys/class/drm", "/sys/class/misc", "/sys/bus", "/sys/dev/char"} {
			d.walk(t, p, nil)
		}
	})
}

// procfsRDMASnapshot is the RDMA snapshot that procfsRDMA mounts: a root
// complex, a bridge on host NUMA node 1 of nodes 0 and 1, and a ConnectX
// function bound to mlx5_core with one port and one netdev. Live port files
// read host sysfs paths of a device name no host has.
var procfsRDMASnapshot = &rdma.Snapshot{
	VerbsABIVersion: "6\n",
	PCINodes: []rdma.PCINode{
		{Path: "devices/pci0000:0c", Attrs: map[string]string{"power": "on\n", "bad name": "x"}},
		{Path: "devices/pci0000:0c/0000:0c:01.0", Attrs: map[string]string{
			"vendor": "0x8086\n", "class": "0x060400\n", "numa_node": "1\n",
			"local_cpus": "ff\n", "local_cpulist": "0-7\n",
		}},
		{Path: "devices/pci0000:0c/0000:0c:01.0/0000:0d:00.0", Attrs: map[string]string{
			"uevent": "DRIVER=mlx5_core\nPCI_CLASS=20000\n", "vendor": "0x15b3\n", "device": "0x1021\n",
			"numa_node": "-1\n", "local_cpus": "1\n", "local_cpulist": "0\n",
		}, Config: []byte{0xb3, 0x15, 0x21, 0x10, 0x00, 0x7f}},
	},
	Devices: []rdma.Device{{
		Uverbs:     "uverbs0",
		IBDev:      "gvxtest_ib0",
		LeafPCI:    "devices/pci0000:0c/0000:0c:01.0/0000:0d:00.0",
		Dev:        "231:192\n",
		ABIVersion: "1\n",
		IBAttrs:    map[string]string{"node_type": "1: CA\n", "fw_ver": "28.39.1002\n"},
		Ports: map[string]rdma.Port{"1": {
			StaticAttrs:    map[string]string{"link_layer": "Ethernet\n", "cap_mask": "0x00010000\n"},
			LiveAttrs:      []string{"state", "rate"},
			GIDNames:       []string{"0", "1"},
			PKeyNames:      []string{"0"},
			CounterNames:   []string{"port_rcv_data"},
			HWCounterNames: []string{"out_of_buffer"},
		}},
		NetDevs: []rdma.NetDev{
			{Name: "gvxeth9", Attrs: map[string]string{"address": "02:00:00:00:00:09\n", "mtu": "9000\n"}, ErrAttrs: map[string]int32{"speed": 22, "duplex": 0}},
			{Name: "bad/name"},
		},
	}},
	NUMA: &rdma.NUMA{Aggregate: map[string]string{"has_cpu": "0-1\n"}},
}

// procfsRDMA mounts sysfs with the RDMA tree of procfsRDMASnapshot over
// /sys and walks it, then mounts snapshots that fail. Go builds the tree
// in map order, so the walk leaves inode numbers out. Appended after
// procfsTopologies.
func procfsRDMA(f *kernelFixture, d *procfsDumper) {
	d.step("sysfs rdma")
	bad := []*rdma.Snapshot{
		{PCINodes: []rdma.PCINode{{Path: "sys/x"}}},
		{PCINodes: []rdma.PCINode{{Path: "devices/a b"}}},
		{Devices: []rdma.Device{{LeafPCI: "devices/pci0000:00", IBDev: "ib/0", Uverbs: "uverbs0"}}},
		{Devices: []rdma.Device{{LeafPCI: "class/x"}}},
		{},
	}
	f.run(1, func(t *kernel.Task) {
		vfsObj := t.Kernel().VFS()
		root := t.FSContext().RootDirectory()
		defer root.DecRef(t)
		for i, snap := range append([]*rdma.Snapshot{procfsRDMASnapshot}, bad...) {
			pop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse("/sys")}
			opts := &vfs.MountOptions{GetFilesystemOptions: vfs.GetFilesystemOptions{InternalData: &sys.InternalData{RDMASysfs: snap}}}
			if _, err := vfsObj.MountAt(t, t.Credentials(), "none", pop, sys.Name, opts); err != nil {
				fmt.Fprintf(d.w, "mount %d err %v\n", i, err)
				continue
			}
			fmt.Fprintf(d.w, "mount %d ok\n", i)
			if i != 0 {
				continue
			}
			d.noIno = true
			for _, p := range []string{"/sys/devices/pci0000:0c", "/sys/class/infiniband", "/sys/class/infiniband_verbs", "/sys/class/net", "/sys/class/pci_bus", "/sys/bus"} {
				d.walk(t, p, nil)
			}
			d.noIno = false
		}
	})
}
