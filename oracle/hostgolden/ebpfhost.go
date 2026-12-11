//go:build linux

package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"syscall"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

func init() { register("ebpf", ebpfStep) }

// ebpfObjects are the eBPF objects that runsc/sandbox/xdp.go and
// tools/xdp/cmd embed, in the order the step loads them.
var ebpfObjects = []string{
	"runsc/sandbox/bpf/af_xdp_ebpf.o",
	"runsc/sandbox/bpf/tunnel_veth_ebpf.o",
	"tools/xdp/cmd/bpf/drop_ebpf.o",
	"tools/xdp/cmd/bpf/pass_ebpf.o",
	"tools/xdp/cmd/bpf/redirect_host_ebpf.o",
	"tools/xdp/cmd/bpf/tcpdump_ebpf.o",
	"tools/xdp/cmd/bpf/tunnel_host_ebpf.o",
}

// ebpfErrno is the errno of err, 0 for nil, or -1 for an error without one.
func ebpfErrno(err error) int {
	if err == nil {
		return 0
	}
	var e syscall.Errno
	if errors.As(err, &e) {
		return int(e)
	}
	return -1
}

// ebpfStep records what the kernel reports for the objects that
// github.com/cilium/ebpf loads (src/Gvx.Host/Xdp/Ebpf is the port's loader
// subset): map and program information, including the program tag, which
// the kernel computes from the instructions with map fds zeroed; map
// updates; and XDP links on the loopback device of a fresh network
// namespace, in each attach mode. "skip <reason>" means this host does not
// allow eBPF.
func ebpfStep(w *bufio.Writer) error {
	refs, err := filepath.Abs(filepath.Join("..", ".references"))
	if err != nil {
		return err
	}
	probe, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.Array, KeySize: 4, ValueSize: 4, MaxEntries: 1})
	if err != nil {
		fmt.Fprintf(w, "skip cannot create eBPF maps: errno %d\n", ebpfErrno(err))
		return nil
	}
	probe.Close()
	for _, obj := range ebpfObjects {
		b, err := os.ReadFile(filepath.Join(refs, obj))
		if err != nil {
			return err
		}
		spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(b))
		if err != nil {
			return err
		}
		coll, err := ebpf.NewCollection(spec)
		fmt.Fprintf(w, "object %s load %d\n", obj, ebpfErrno(err))
		if err != nil {
			continue
		}
		var names []string
		for n := range coll.Maps {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			info, err := coll.Maps[n].Info()
			if err != nil {
				return err
			}
			fmt.Fprintf(w, "map %s type=%d key=%d value=%d max=%d flags=%d name=%s\n", n, info.Type, info.KeySize, info.ValueSize, info.MaxEntries, info.Flags, info.Name)
		}
		names = names[:0]
		for n := range coll.Programs {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			info, err := coll.Programs[n].Info()
			if err != nil {
				return err
			}
			fmt.Fprintf(w, "prog %s type=%d tag=%s name=%s\n", n, info.Type, info.Tag, info.Name)
		}
		// Map updates: a device map takes an interface index (loopback is
		// 1 in every namespace); a socket map takes only a bound AF_XDP
		// socket, which neither a pipe nor a fresh socket is.
		for _, n := range []string{"dev_map", "sock_map"} {
			m := coll.Maps[n]
			if m == nil {
				continue
			}
			for _, v := range ebpfUpdateValues(n) {
				err := m.Update(uint32(0), v.val, ebpf.UpdateAny)
				fmt.Fprintf(w, "update %s %s %d\n", n, v.name, ebpfErrno(err))
				v.close()
			}
			err := m.Update(uint32(1), uint32(1), ebpf.UpdateAny)
			fmt.Fprintf(w, "update %s key1 %d\n", n, ebpfErrno(err))
		}
		coll.Close()
	}
	return ebpfAttachStep(w, refs)
}

type ebpfValue struct {
	name  string
	val   uint32
	close func()
}

func ebpfUpdateValues(m string) []ebpfValue {
	if m == "dev_map" {
		return []ebpfValue{{"lo", 1, func() {}}, {"noif", 1 << 30, func() {}}}
	}
	var p [2]int
	vals := []ebpfValue{}
	if err := unix.Pipe2(p[:], unix.O_CLOEXEC); err == nil {
		vals = append(vals, ebpfValue{"pipe", uint32(p[0]), func() { unix.Close(p[0]); unix.Close(p[1]) }})
	}
	if fd, err := unix.Socket(unix.AF_XDP, unix.SOCK_RAW|unix.SOCK_CLOEXEC, 0); err == nil {
		vals = append(vals, ebpfValue{"xsk", uint32(fd), func() { unix.Close(fd) }})
	} else {
		vals = append(vals, ebpfValue{"xsk", ^uint32(0), func() {}})
	}
	return vals
}

// ebpfAttachStep attaches drop_ebpf.o to loopback in a fresh network
// namespace, which only this thread enters, in each mode of tools/xdp/cmd's
// attach, and with link.AttachRawLink as runsc's createSocketXDP does.
func ebpfAttachStep(w *bufio.Writer, refs string) error {
	b, err := os.ReadFile(filepath.Join(refs, "tools/xdp/cmd/bpf/drop_ebpf.o"))
	if err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() {
		// The thread returns to its namespace before it unlocks: it may be
		// the main thread, whose namespace /proc/self/net shows.
		runtime.LockOSThread()
		orig, err := unix.Open("/proc/thread-self/ns/net", unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			done <- err
			return
		}
		defer func() {
			if err := unix.Setns(orig, unix.CLONE_NEWNET); err != nil {
				panic(fmt.Sprintf("returning to the network namespace: %v", err))
			}
			unix.Close(orig)
			runtime.UnlockOSThread()
		}()
		if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
			fmt.Fprintf(w, "attach skip unshare errno %d\n", ebpfErrno(err))
			done <- nil
			return
		}
		spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(b))
		if err != nil {
			done <- err
			return
		}
		coll, err := ebpf.NewCollection(spec)
		if err != nil {
			done <- err
			return
		}
		defer coll.Close()
		prog := coll.Programs["xdp_prog"]
		for _, mode := range []struct {
			name string
			flag link.XDPAttachFlags
		}{{"offload", link.XDPOffloadMode}, {"driver", link.XDPDriverMode}, {"generic", link.XDPGenericMode}, {"default", 0}} {
			l, err := link.AttachXDP(link.XDPOptions{Program: prog, Interface: 1, Flags: mode.flag})
			fmt.Fprintf(w, "attach %s %d\n", mode.name, ebpfErrno(err))
			if err == nil {
				l.Close()
			}
		}
		l, err := link.AttachRawLink(link.RawLinkOptions{Program: prog, Attach: ebpf.AttachXDP, Target: 1})
		fmt.Fprintf(w, "attach raw %d\n", ebpfErrno(err))
		if err == nil {
			// A second link on the same device fails while the first holds it.
			l2, err := link.AttachRawLink(link.RawLinkOptions{Program: prog, Attach: ebpf.AttachXDP, Target: 1})
			fmt.Fprintf(w, "attach second %d\n", ebpfErrno(err))
			if err == nil {
				l2.Close()
			}
			l.Close()
		}
		_, err = link.AttachXDP(link.XDPOptions{Program: prog, Interface: 1 << 20})
		fmt.Fprintf(w, "attach noif %d\n", ebpfErrno(err))
		done <- nil
	}()
	return <-done
}
