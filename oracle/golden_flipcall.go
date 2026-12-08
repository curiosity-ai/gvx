package main

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"path/filepath"

	"golang.org/x/sys/unix"
	"z.gfire.dev/gvx/pkg/flipcall"
)

func init() { registerGolden("flipcall", goldenFlipcall) }

// goldenFlipcall writes exchange.txt: a scripted conversation between a real
// client and server Endpoint sharing one packet window, with the window bytes
// (header plus datagram) captured by the active side after every step.
//
//	alloc <size> <offset> <length> <file size>|err <msg>
//	len <dataCap> <PacketWindowLengthForDataCap>
//	init <length> <err>
//	snap <step> <hex of window[0:16+dataLen]>
func goldenFlipcall(dir string) error {
	var lines []string
	out := func(format string, a ...any) { lines = append(lines, fmt.Sprintf(format, a...)) }

	pwa, err := flipcall.NewPacketWindowAllocator()
	if err != nil {
		return err
	}
	defer pwa.Destroy()
	for _, size := range []int{1, 4096, 4097, 100, 3 * 4096, -1, 0, 70000} {
		d, err := pwa.Allocate(size)
		if err != nil {
			out("alloc %d err %v", size, err)
			continue
		}
		var st unix.Stat_t
		if err := unix.Fstat(pwa.FD(), &st); err != nil {
			return err
		}
		out("alloc %d %d %d %d", size, d.Offset, d.Length, st.Size)
	}
	for _, c := range []uint32{0, 1, 4080, 4081, 1 << 20} {
		out("len %d %d", c, flipcall.PacketWindowLengthForDataCap(c))
	}
	for _, l := range []int{100, 4095} {
		_, err := flipcall.NewEndpoint(flipcall.ClientSide, flipcall.PacketWindowDescriptor{FD: pwa.FD(), Offset: 0, Length: l})
		out("init %d %v", l, err)
	}
	_, err = flipcall.NewEndpoint(flipcall.EndpointSide(7), flipcall.PacketWindowDescriptor{FD: pwa.FD(), Length: 4096})
	out("init side %v", err)

	desc, err := pwa.Allocate(flipcall.PacketWindowLengthForDataCap(512))
	if err != nil {
		return err
	}
	snap := func(step string, dataLen uint32) {
		b := make([]byte, flipcall.PacketHeaderBytes+int(dataLen))
		if _, err := unix.Pread(pwa.FD(), b, desc.Offset); err != nil {
			panic(err)
		}
		out("snap %s %s", step, hex.EncodeToString(b))
	}
	client, err := flipcall.NewEndpoint(flipcall.ClientSide, desc)
	if err != nil {
		return err
	}
	defer client.Destroy()
	server, err := flipcall.NewEndpoint(flipcall.ServerSide, desc)
	if err != nil {
		return err
	}
	defer server.Destroy()

	r := rand.New(rand.NewPCG(41, 42))
	payload := func(ep *flipcall.Endpoint, n int) uint32 {
		d := ep.Data()
		for i := 0; i < n; i++ {
			d[i] = byte(r.Uint32())
		}
		return uint32(n)
	}
	sizes := []int{0, 1, 17, 512, 300}
	done := make(chan error, 1)
	toServer := make(chan uint32)
	go func() {
		n, err := server.RecvFirst()
		if err != nil {
			done <- err
			return
		}
		snap("server-recv-0", n)
		for i := 1; i < len(sizes); i++ {
			n, err = server.SendRecv(payload(server, sizes[i]))
			if err != nil {
				done <- err
				return
			}
			snap(fmt.Sprintf("server-recv-%d", i), n)
		}
		n, err = server.SendRecv(payload(server, 9))
		toServer <- n
		done <- err
	}()
	if err := client.Connect(); err != nil {
		return err
	}
	snap("client-connected", 3)
	n := payload(client, sizes[0])
	for i := 1; i <= len(sizes); i++ {
		got, err := client.SendRecv(n)
		if err != nil {
			return err
		}
		snap(fmt.Sprintf("client-recv-%d", i), got)
		if i < len(sizes) {
			n = payload(client, sizes[i])
		}
	}
	if err := client.SendLast(payload(client, 33)); err != nil {
		return err
	}
	last := <-toServer
	if err := <-done; err != nil {
		return err
	}
	snap("server-last", last)
	server.Shutdown()
	snap("shutdown", 0)
	_, err = server.SendRecv(0)
	out("after-shutdown %v", err)
	return createText(filepath.Join(dir, "exchange.txt"), func(w *bufio.Writer) {
		for _, l := range lines {
			fmt.Fprintln(w, l)
		}
	})
}
