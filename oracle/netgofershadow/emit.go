//go:build ignore

// This file is not part of the oracle build. oracle/golden_netgofer.go
// copies it next to the sources of .references/runsc/gofer/net into a
// temporary main package, so it reaches the unexported passt helpers.
//
// Every line prints its inputs in hex, so the C# replay reads them from the
// golden data:
//
//	encode <name> <pktLen> <bufLen> <pkt> <ok> <frame>
//	payload <frame> <ok> <payload>
//	read <bufLen> <stream> <frame|err:...>...
//	allowed <filter> <pkt> <allowed> <destination>
//	exited <fromSentry> <err> <sandboxExited>
//	s2p <filter> <pkts,...> <passt bytes> <err>
//	p2s <stream> <write errnos,...> <writes,...> <err>

package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"syscall"

	"z.gfire.dev/gvx/pkg/log"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	egressfilter "z.gfire.dev/gvx/runsc/gofer/net/egressfilter"
)

func hx(b []byte) string {
	if len(b) == 0 {
		return "-"
	}
	return hex.EncodeToString(b)
}

func errText(err error) string {
	if err == nil {
		return "nil"
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return fmt.Sprintf("errno:%d", int(errno))
	}
	return strings.ReplaceAll(err.Error(), " ", "_")
}

// ip4 builds an IPv4 packet with a valid header checksum.
func ip4(proto uint8, dst string, payload []byte, fragOff uint16) []byte {
	b := make([]byte, header.IPv4MinimumSize+len(payload))
	h := header.IPv4(b)
	h.Encode(&header.IPv4Fields{
		TotalLength:    uint16(len(b)),
		TTL:            64,
		Protocol:       proto,
		SrcAddr:        tcpip.AddrFrom4Slice(net.ParseIP("10.0.0.2").To4()),
		DstAddr:        tcpip.AddrFrom4Slice(net.ParseIP(dst).To4()),
		FragmentOffset: fragOff,
	})
	h.SetChecksum(^h.CalculateChecksum())
	copy(b[header.IPv4MinimumSize:], payload)
	return b
}

func ip6(next uint8, dst string, payload []byte) []byte {
	b := make([]byte, header.IPv6MinimumSize+len(payload))
	header.IPv6(b).Encode(&header.IPv6Fields{
		PayloadLength:     uint16(len(payload)),
		TransportProtocol: tcpip.TransportProtocolNumber(next),
		HopLimit:          64,
		SrcAddr:           tcpip.AddrFrom16Slice(net.ParseIP("fd00::2").To16()),
		DstAddr:           tcpip.AddrFrom16Slice(net.ParseIP(dst).To16()),
	})
	copy(b[header.IPv6MinimumSize:], payload)
	return b
}

func ports(dst uint16, n int) []byte {
	b := make([]byte, n)
	binary.BigEndian.PutUint16(b[0:], 40000)
	binary.BigEndian.PutUint16(b[2:], dst)
	for i := 4; i < n; i++ {
		b[i] = byte(i * 7)
	}
	return b
}

type namedPkt struct {
	name string
	pkt  []byte
}

func packets() []namedPkt {
	tcp := uint8(header.TCPProtocolNumber)
	udp := uint8(header.UDPProtocolNumber)
	icmp := uint8(header.ICMPv4ProtocolNumber)
	bad := ip4(tcp, "8.8.8.8", ports(443, 20), 0)
	binary.BigEndian.PutUint16(bad[2:], 9) // total length below the header
	return []namedPkt{
		{"v4-tcp", ip4(tcp, "8.8.8.8", ports(443, 24), 0)},
		{"v4-udp", ip4(udp, "1.2.3.4", ports(53, 12), 0)},
		{"v4-udp-local", ip4(udp, "10.0.0.5", ports(53, 12), 0)},
		{"v4-tcp-loopback", ip4(tcp, "127.0.0.1", ports(80, 20), 0)},
		{"v4-tcp-port0", ip4(tcp, "8.8.8.8", ports(0, 20), 0)},
		{"v4-tcp-short", ip4(tcp, "8.8.8.8", ports(443, 19), 0)},
		{"v4-udp-short", ip4(udp, "8.8.8.8", ports(53, 7), 0)},
		{"v4-icmp", ip4(icmp, "1.1.1.1", []byte{8, 0, 0, 0, 0, 1, 0, 1}, 0)},
		{"v4-icmp-linklocal", ip4(icmp, "169.254.169.254", []byte{8, 0, 0, 0}, 0)},
		{"v4-frag", ip4(udp, "8.8.4.4", []byte{1, 2, 3, 4, 5, 6, 7, 8}, 8)},
		{"v4-broadcast", ip4(udp, "255.255.255.255", ports(67, 8), 0)},
		{"v4-multicast", ip4(udp, "224.0.0.251", ports(5353, 8), 0)},
		{"v4-bad-length", bad},
		{"v6-tcp", ip6(tcp, "2001:db8::1", ports(80, 20))},
		{"v6-udp-linklocal", ip6(udp, "fe80::1", ports(53, 8))},
		{"v6-udp-local", ip6(udp, "fd00::5", ports(53, 8))},
		{"v6-hopbyhop", ip6(0, "2001:db8::2", []byte{17, 0, 0, 0, 0, 0, 0, 0})},
		{"v6-tcp-short", ip6(tcp, "2001:db8::1", ports(80, 10))},
		{"v6-loopback", ip6(udp, "::1", ports(53, 8))},
		{"v6-truncated", ip6(udp, "2001:db8::1", ports(53, 8))[:30]},
		{"not-ip", []byte{0x50, 1, 2, 3, 4, 5, 6, 7}},
		{"one-byte", []byte{0x45}},
	}
}

// pktReader returns one packet per Read, then io.EOF.
type pktReader struct{ pkts [][]byte }

func (r *pktReader) Read(b []byte) (int, error) {
	if len(r.pkts) == 0 {
		return 0, io.EOF
	}
	n := copy(b, r.pkts[0])
	r.pkts = r.pkts[1:]
	return n, nil
}

// scriptWriter records writes and fails the ones the script names.
type scriptWriter struct {
	errs   []syscall.Errno
	writes [][]byte
}

func (w *scriptWriter) Write(b []byte) (int, error) {
	i := len(w.writes)
	w.writes = append(w.writes, append([]byte(nil), b...))
	if i < len(w.errs) && w.errs[i] != 0 {
		return 0, &os.PathError{Op: "write", Path: "uds", Err: w.errs[i]}
	}
	return len(b), nil
}

func frameOf(payload []byte, typ uint16) []byte {
	b := make([]byte, 4+header.EthernetMinimumSize+len(payload))
	binary.BigEndian.PutUint32(b, uint32(header.EthernetMinimumSize+len(payload)))
	copy(b[4:], "\x02\x02\x02\x02\x02\x03\x02\x02\x02\x02\x02\x02")
	binary.BigEndian.PutUint16(b[4+12:], typ)
	copy(b[4+header.EthernetMinimumSize:], payload)
	return b
}

func main() {
	log.SetTarget(log.GoogleEmitter{Writer: &log.Writer{Next: io.Discard}})
	f, err := os.Create(os.Args[1])
	if err != nil {
		panic(err)
	}
	w := bufio.NewWriter(f)
	defer func() {
		w.Flush()
		f.Close()
	}()
	pkts := packets()

	// encodePasstFrame.
	for _, p := range pkts {
		buf := make([]byte, passtHeaderSize+len(p.pkt))
		copy(buf[passtHeaderSize:], p.pkt)
		frame, ok := encodePasstFrame(buf, len(p.pkt))
		fmt.Fprintf(w, "encode %s %d %d %s %t %s\n", p.name, len(p.pkt), len(buf), hx(p.pkt), ok, hx(frame))
	}
	v4 := pkts[0].pkt
	for _, c := range []struct {
		name          string
		pktLen, extra int
	}{
		{"zero", 0, 0},
		{"negative", -1, 0},
		{"short-buffer", len(v4) + 1, 0},
		{"max", passtMaxPacketSize, passtMaxPacketSize - len(v4)},
		{"over-max", passtMaxPacketSize + 1, passtMaxPacketSize + 1 - len(v4)},
	} {
		buf := make([]byte, passtHeaderSize+len(v4)+c.extra)
		copy(buf[passtHeaderSize:], v4)
		frame, ok := encodePasstFrame(buf, c.pktLen)
		fmt.Fprintf(w, "encode %s %d %d %s %t %d\n", c.name, c.pktLen, len(buf), hx(v4), ok, len(frame))
	}

	// passtFramePayload.
	for _, fr := range [][]byte{
		frameOf(v4, 0x0800)[4:],
		frameOf(pkts[13].pkt, 0x86dd)[4:],
		frameOf([]byte{1, 2, 3}, 0x0806)[4:],
		frameOf(nil, 0x0800)[4:],
		frameOf([]byte{9}, 0x0800)[4:],
		{1, 2, 3},
	} {
		payload, ok := passtFramePayload(fr)
		fmt.Fprintf(w, "payload %s %t %s\n", hx(fr), ok, hx(payload))
	}

	// readPasstFrame.
	twoFrames := append(frameOf(v4, 0x0800), frameOf([]byte{7, 7}, 0x0806)...)
	long := frameOf(make([]byte, 100), 0x0800)
	for _, c := range []struct {
		bufLen int
		stream []byte
	}{
		{passtMaxFrameSize, twoFrames},
		{64, long},
		{passtMaxFrameSize, long[:50]},
		{passtMaxFrameSize, long[:3]},
		{passtMaxFrameSize, long[:4]},
		{passtMaxFrameSize, nil},
		{passtMaxFrameSize, []byte{0, 0, 0, 0, 0, 0, 0, 1, 0xaa}},
	} {
		r := bytes.NewReader(c.stream)
		buf := make([]byte, c.bufLen)
		var parts []string
		for {
			frame, err := readPasstFrame(r, buf)
			if err != nil {
				parts = append(parts, "err:"+errText(err))
				break
			}
			parts = append(parts, hx(frame))
		}
		fmt.Fprintf(w, "read %d %s %s\n", c.bufLen, hx(c.stream), strings.Join(parts, " "))
	}

	// passtPacketAllowed and packetDestination.
	filters := map[string]*egressfilter.Filter{}
	for _, name := range []string{"default", "loopback"} {
		fl, err := egressfilter.New(egressfilter.Options{
			AllowLoopback: name == "loopback",
			LocalAddrs:    []net.IP{net.ParseIP("10.0.0.5"), net.ParseIP("fd00::5")},
		})
		if err != nil {
			panic(err)
		}
		filters[name] = fl
	}
	filters["nil"] = nil
	for _, name := range []string{"default", "loopback", "nil"} {
		for _, p := range pkts {
			fmt.Fprintf(w, "allowed %s %s %t %s\n", name, hx(p.pkt), passtPacketAllowed(filters[name], p.pkt), packetDestination(p.pkt))
		}
	}

	// passtCopyResult.sandboxExited.
	for _, from := range []bool{true, false} {
		for _, e := range []error{nil, io.EOF, errSentryClosed, syscall.ECONNRESET, &os.PathError{Op: "read", Path: "uds", Err: syscall.ECONNRESET}, syscall.EPIPE, io.ErrUnexpectedEOF} {
			r := passtCopyResult{fromSentry: from, err: e}
			fmt.Fprintf(w, "exited %t %s %t\n", from, errText(e), r.sandboxExited())
		}
	}

	// copySentryToPasst: every packet through the default filter.
	{
		var in [][]byte
		var names []string
		for _, p := range pkts {
			in = append(in, p.pkt)
			names = append(names, hx(p.pkt))
		}
		var out bytes.Buffer
		err := copySentryToPasst(&out, &pktReader{pkts: in}, filters["default"])
		fmt.Fprintf(w, "s2p default %s %s %s\n", strings.Join(names, ","), hx(out.Bytes()), errText(err))
	}

	// copyPasstToSentry with scripted write errors.
	stream := append(append(append(frameOf(v4, 0x0800), frameOf([]byte{1, 2}, 0x0806)...), frameOf(pkts[13].pkt, 0x86dd)...), frameOf(pkts[1].pkt, 0x0800)...)
	for _, script := range [][]syscall.Errno{
		nil,
		{syscall.EMSGSIZE, syscall.ENOBUFS},
		{0, syscall.EPIPE},
		{syscall.ECONNRESET},
		{0, syscall.EINVAL},
	} {
		sw := &scriptWriter{errs: script}
		err := copyPasstToSentry(sw, bytes.NewReader(stream))
		var es, ws []string
		for _, e := range script {
			es = append(es, fmt.Sprint(int(e)))
		}
		for _, b := range sw.writes {
			ws = append(ws, hx(b))
		}
		if len(es) == 0 {
			es = []string{"-"}
		}
		if len(ws) == 0 {
			ws = []string{"-"}
		}
		closed := errors.Is(err, errSentryClosed)
		fmt.Fprintf(w, "p2s %s %s %s %s %t\n", hx(stream), strings.Join(es, ","), strings.Join(ws, ","), errText(err), closed)
	}
}
