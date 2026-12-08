package main

// Golden data for pkg/netbackend/packet_link.go. Each scenario builds a real
// PacketLink over net.Pipe and drives it from the peer end: inbound frames
// (valid UDP datagrams, packets with bad checksums, garbage), guest UDP
// sends (fragmented above the MTU), QuiesceForSave and ResumeAfterSave, and
// a framing error that closes the transport. Sentinel datagrams in each
// direction mark where the effects of an operation end, so the output does
// not depend on goroutine timing. Outbound frames print every field but the
// random IPv4 identification. Config validation cases come first.
// tests/Gvx.Tests/NetbackendLinkGoldenTests.cs replays the lines.

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"time"

	"z.gfire.dev/gvx/pkg/gvx/tuning"
	"z.gfire.dev/gvx/pkg/netbackend"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/adapters/gonet"
	"z.gfire.dev/gvx/pkg/tcpip/checksum"
	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/network/ipv4"
)

func init() { registerGolden("netbe_link", goldenNetbeLink) }

// netbeLinkFrameText prints an outbound frame without the IPv4 identification.
func netbeLinkFrameText(p []byte) string {
	if len(p) == 0 {
		return "empty"
	}
	switch p[0] >> 4 {
	case 4:
		h := header.IPv4(p)
		if !h.IsValid(len(p)) {
			return "v4-invalid " + hex.EncodeToString(p)
		}
		tos, _ := h.TOS()
		return fmt.Sprintf("v4 tos=%d len=%d flags=%d off=%d ttl=%d proto=%d src=%s dst=%s csum=%t payload=%s",
			tos, h.TotalLength(), h.Flags(), h.FragmentOffset(), h.TTL(), h.Protocol(), h.SourceAddress(), h.DestinationAddress(),
			h.IsChecksumValid(), hex.EncodeToString(h.Payload()))
	case 6:
		return "v6 " + hex.EncodeToString(p)
	}
	return "other " + hex.EncodeToString(p)
}

func netbeLinkUDPFrame(src, dst netip.AddrPort, payload []byte, badCsum bool) []byte {
	total := header.IPv4MinimumSize + header.UDPMinimumSize + len(payload)
	b := make([]byte, total)
	ip := header.IPv4(b)
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(total),
		TTL:         64,
		Protocol:    uint8(header.UDPProtocolNumber),
		SrcAddr:     tcpip.AddrFrom4(src.Addr().As4()),
		DstAddr:     tcpip.AddrFrom4(dst.Addr().As4()),
	})
	ip.SetChecksum(^ip.CalculateChecksum())
	u := header.UDP(b[header.IPv4MinimumSize:])
	u.Encode(&header.UDPFields{SrcPort: src.Port(), DstPort: dst.Port(), Length: uint16(header.UDPMinimumSize + len(payload))})
	copy(u.Payload(), payload)
	xsum := header.PseudoHeaderChecksum(header.UDPProtocolNumber, ip.SourceAddress(), ip.DestinationAddress(), uint16(len(u)))
	xsum = checksum.Checksum(payload, xsum)
	u.SetChecksum(^u.CalculateChecksum(xsum))
	if badCsum {
		u.SetChecksum(u.Checksum() ^ 0x5555)
	}
	return b
}

func netbeLinkPattern(n int, seed byte) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*7) + seed
	}
	return b
}

func goldenNetbeLink(dir string) error {
	return createText(filepath.Join(dir, "link.txt"), func(w *bufio.Writer) {
		// Config validation.
		for _, c := range []struct {
			name string
			cfg  func(conn net.Conn) netbackend.PacketLinkConfig
		}{
			{"default", func(c net.Conn) netbackend.PacketLinkConfig { return netbackend.PacketLinkConfig{Conn: c} }},
			{"mtu67", func(c net.Conn) netbackend.PacketLinkConfig { return netbackend.PacketLinkConfig{Conn: c, MTU: 67} }},
			{"mtu65536", func(c net.Conn) netbackend.PacketLinkConfig { return netbackend.PacketLinkConfig{Conn: c, MTU: 65536} }},
			{"mtu68", func(c net.Conn) netbackend.PacketLinkConfig { return netbackend.PacketLinkConfig{Conn: c, MTU: 68} }},
			{"guest6", func(c net.Conn) netbackend.PacketLinkConfig {
				return netbackend.PacketLinkConfig{Conn: c, GuestIPv4: netip.MustParsePrefix("fd00::1/64")}
			}},
			{"guest0", func(c net.Conn) netbackend.PacketLinkConfig {
				return netbackend.PacketLinkConfig{Conn: c, GuestIPv4: netip.MustParsePrefix("0.0.0.0/24")}
			}},
			{"guestbits0", func(c net.Conn) netbackend.PacketLinkConfig {
				return netbackend.PacketLinkConfig{Conn: c, GuestIPv4: netip.MustParsePrefix("10.1.2.3/0")}
			}},
			{"guestmapped", func(c net.Conn) netbackend.PacketLinkConfig {
				return netbackend.PacketLinkConfig{Conn: c, GuestIPv4: netip.MustParsePrefix("::ffff:10.1.2.3/120")}
			}},
			{"gwsame", func(c net.Conn) netbackend.PacketLinkConfig {
				return netbackend.PacketLinkConfig{Conn: c, GatewayIPv4: netip.MustParseAddr("10.0.2.15")}
			}},
			{"gw6", func(c net.Conn) netbackend.PacketLinkConfig {
				return netbackend.PacketLinkConfig{Conn: c, GatewayIPv4: netip.MustParseAddr("fd00::1")}
			}},
			{"gw0", func(c net.Conn) netbackend.PacketLinkConfig {
				return netbackend.PacketLinkConfig{Conn: c, GatewayIPv4: netip.MustParseAddr("0.0.0.0")}
			}},
			{"dnszone", func(c net.Conn) netbackend.PacketLinkConfig {
				return netbackend.PacketLinkConfig{Conn: c, DNSServers: []netip.Addr{netip.MustParseAddr("fe80::1%eth0")}}
			}},
			{"dnsinvalid", func(c net.Conn) netbackend.PacketLinkConfig {
				return netbackend.PacketLinkConfig{Conn: c, DNSServers: []netip.Addr{{}}}
			}},
			{"dns", func(c net.Conn) netbackend.PacketLinkConfig {
				return netbackend.PacketLinkConfig{Conn: c, DNSServers: []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("::ffff:8.8.8.8"), netip.MustParseAddr("2001:db8::53")}}
			}},
			{"nil", func(net.Conn) netbackend.PacketLinkConfig { return netbackend.PacketLinkConfig{} }},
		} {
			a, b := net.Pipe()
			_, pl, err := netbackend.NewPacketLinkStack(c.cfg(a))
			res := netbeErr(err)
			if err == nil {
				res = "ok " + fmt.Sprintf("%q", pl.GuestResolvConf())
				_ = pl.Close()
			}
			_ = b.Close()
			fmt.Fprintf(w, "config %s -> %s\n", c.name, res)
		}

		r := rand.New(rand.NewPCG(13, 17))
		sentinelSrc := netip.MustParseAddrPort("10.9.9.9:9")
		for scenario := range 12 {
			mtu := netbePick(r, []uint32{0, 1280, 576, 9000})
			gw := netbePick(r, []string{"", "10.0.2.2"})
			cfg := netbackend.PacketLinkConfig{MTU: mtu}
			if gw != "" {
				cfg.GatewayIPv4 = netip.MustParseAddr(gw)
			}
			queue := netbePick(r, []string{"", "16"})
			if queue != "" {
				cfg.Tuning, _ = tuning.Values{}.Set("net.link.queue_length", queue)
			}
			peer, conn := net.Pipe()
			cfg.Conn = conn
			s, pl, err := netbackend.NewPacketLinkStack(cfg)
			if err != nil {
				panic(err)
			}
			effMTU := mtu
			if effMTU == 0 {
				effMTU = 1500
			}
			fmt.Fprintf(w, "scenario %d mtu=%d gw=%q queue=%q\n", scenario, mtu, gw, queue)
			guest := netip.MustParseAddrPort("10.0.2.15:7000")
			uc, err := gonet.DialUDP(s, &tcpip.FullAddress{NIC: netbackend.Eth0NICID, Addr: tcpip.AddrFrom4(guest.Addr().As4()), Port: guest.Port()}, nil, ipv4.ProtocolNumber)
			if err != nil {
				panic(err)
			}
			writeFrame := func(p []byte) {
				var hdr [4]byte
				binary.BigEndian.PutUint32(hdr[:], uint32(len(p)))
				if _, err := peer.Write(append(hdr[:], p...)); err != nil {
					panic(err)
				}
			}
			readFrame := func() []byte {
				var hdr [4]byte
				if _, err := io.ReadFull(peer, hdr[:]); err != nil {
					panic(err)
				}
				p := make([]byte, binary.BigEndian.Uint32(hdr[:]))
				if _, err := io.ReadFull(peer, p); err != nil {
					panic(err)
				}
				return p
			}
			// syncIn sends the inbound sentinel and prints what the guest got before it.
			syncIn := func() {
				writeFrame(netbeLinkUDPFrame(sentinelSrc, guest, []byte("S"), false))
				buf := make([]byte, 70000)
				var got []string
				for {
					n, from, err := uc.ReadFrom(buf)
					if err != nil {
						panic(err)
					}
					fa := from.(*net.UDPAddr)
					if fa.String() == sentinelSrc.String() {
						break
					}
					got = append(got, fmt.Sprintf("%s:%s", fa, hex.EncodeToString(buf[:n])))
				}
				fmt.Fprintf(w, "syncin [%s]\n", strings.Join(got, " "))
			}
			// syncOut sends the outbound sentinel and prints the frames before it.
			syncOut := func() {
				if _, err := uc.WriteTo([]byte("S"), &net.UDPAddr{IP: net.IPv4(10, 9, 9, 9), Port: 9}); err != nil {
					panic(err)
				}
				for {
					p := readFrame()
					if len(p) >= header.IPv4MinimumSize+header.UDPMinimumSize+1 && header.IPv4(p).DestinationAddress() == tcpip.AddrFrom4([4]byte{10, 9, 9, 9}) {
						break
					}
					fmt.Fprintf(w, "frame %s\n", netbeLinkFrameText(p))
				}
				fmt.Fprintf(w, "syncout\n")
			}
			quiesced := false
			closed := false
			for op := 0; op < 25 && !closed; op++ {
				switch c := r.IntN(20); {
				case c < 7:
					src := netbePick(r, []string{"10.0.2.2:53", "8.8.8.8:4000", "10.0.2.99:1", "192.168.1.5:65535"})
					n := netbePick(r, []int{0, 1, 33, 200, int(effMTU) - 28, 1400})
					if n > int(effMTU)-28 {
						n = int(effMTU) - 28
					}
					bad := r.IntN(6) == 0
					dst := guest
					// A frame to an unbound port makes the stack answer with an
					// ICMP error. While quiesced, whether that answer is drained
					// or sent after resume depends on timing, so quiesced frames
					// always go to the bound port. The draw stays, so later
					// inputs do not shift.
					if r.IntN(8) == 0 && !quiesced {
						dst = netip.MustParseAddrPort("10.0.2.15:7001")
					}
					p := netbeLinkUDPFrame(netip.MustParseAddrPort(src), dst, netbeLinkPattern(n, byte(op)), bad)
					// While quiesced, the link may read a written frame just
					// before the pause or only after resume, so whether it is
					// delivered depends on timing. Draw the inputs but do not
					// send the frame.
					if !quiesced {
						writeFrame(p)
						fmt.Fprintf(w, "in %s\n", hex.EncodeToString(p))
						syncIn()
					}
				case c < 9:
					p := netbeLinkPattern(1+r.IntN(40), byte(r.IntN(256)))
					if r.IntN(2) == 0 {
						p[0] = 0x45
					} else if r.IntN(2) == 0 {
						p[0] = 0x60
					}
					if !quiesced {
						writeFrame(p)
						fmt.Fprintf(w, "in %s\n", hex.EncodeToString(p))
						syncIn()
					}
				case c < 16:
					dst := netbePick(r, []string{"10.0.2.2:53", "8.8.8.8:80", "127.0.0.1:9", "10.0.2.15:7000", "192.168.9.9:1234"})
					n := netbePick(r, []int{1, 10, 100, int(effMTU) - 28, int(effMTU) + 100, 3000})
					seed := byte(r.IntN(256))
					ap := netip.MustParseAddrPort(dst)
					_, err := uc.WriteTo(netbeLinkPattern(n, seed), net.UDPAddrFromAddrPort(ap))
					fmt.Fprintf(w, "out %s %d %d -> %s\n", dst, n, seed, netbeErr(err))
					if ap.Addr() == guest.Addr() {
						// A datagram to the guest itself arrives on uc.
						buf := make([]byte, 70000)
						m, from, err := uc.ReadFrom(buf)
						if err != nil {
							panic(err)
						}
						fmt.Fprintf(w, "self %s %s\n", from, hex.EncodeToString(buf[:m]))
					}
					if !quiesced {
						syncOut()
					}
				case c < 18:
					if quiesced {
						if err := pl.ResumeAfterSave(); err != nil {
							panic(err)
						}
						quiesced = false
						fmt.Fprintf(w, "resume\n")
						syncIn()
						syncOut()
					} else {
						pl.QuiesceForSave()
						quiesced = true
						fmt.Fprintf(w, "quiesce\n")
					}
				default:
					if quiesced {
						continue
					}
					bad := netbePick(r, []uint32{0, 65536})
					var hdr [4]byte
					binary.BigEndian.PutUint32(hdr[:], bad)
					_, werr := peer.Write(hdr[:])
					_ = peer.SetReadDeadline(time.Now().Add(10 * time.Second))
					var one [1]byte
					_, rerr := peer.Read(one[:])
					fmt.Fprintf(w, "badframe %d -> write=%t eof=%t\n", bad, werr == nil, rerr == io.EOF)
					closed = true
				}
			}
			if quiesced && !closed {
				_ = pl.ResumeAfterSave()
				fmt.Fprintf(w, "resume\n")
				syncIn()
				syncOut()
			}
			_ = uc.Close()
			if err := pl.Close(); err != nil {
				fmt.Fprintf(w, "close %s\n", netbeErr(err))
			}
			_ = peer.Close()
			fmt.Fprintf(w, "end %d stack=%t\n", scenario, pl.Stack() == nil)
		}
	})
}
