package main

// Golden data for pkg/tcpip (root package) and pkg/tcpip/header.
//
// Every line has the form "<op> <inputs...> => <outputs>". Inputs are hex
// strings ("-" for empty) and decimal integers. The C# tests parse the inputs,
// rebuild the output text with the port, and compare whole strings, so the
// output format only has to be deterministic. The header part lives in
// golden_tcpip_header.go.

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"math"
	"math/rand/v2"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"golang.org/x/sys/unix"
	"z.gfire.dev/gvx/pkg/tcpip"
	"z.gfire.dev/gvx/pkg/tcpip/seqnum"
)

func init() { registerGolden("tcpip", goldenTcpip) }

func goldenTcpip(dir string) error {
	steps := []struct {
		file string
		fn   func(w *bufio.Writer, r *rand.Rand)
	}{
		{"address.txt", goldenTcpipAddress},
		{"misc.txt", goldenTcpipMisc},
		{"stats.txt", goldenTcpipStats},
		{"ipv4.txt", goldenHeaderIPv4},
		{"ipv6.txt", goldenHeaderIPv6},
		{"tcp.txt", goldenHeaderTCP},
		{"udp_icmp.txt", goldenHeaderUDPICMP},
		{"ndp.txt", goldenHeaderNDP},
		{"mcast.txt", goldenHeaderMulticast},
		{"link.txt", goldenHeaderLink},
	}
	for i, s := range steps {
		r := rand.New(rand.NewPCG(uint64(100+i), 7))
		if err := createText(filepath.Join(dir, s.file), func(w *bufio.Writer) { s.fn(w, r) }); err != nil {
			return err
		}
	}
	return nil
}

// hx formats bytes as lowercase hex, or "-" when empty.
func tcpHex(b []byte) string {
	if len(b) == 0 {
		return "-"
	}
	return hex.EncodeToString(b)
}

func rbytes(r *rand.Rand, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(r.Uint32())
	}
	return b
}

// q quotes a string that may be empty or contain spaces.
func q(s string) string { return "\"" + s + "\"" }

// raddr returns a random IPv4 or IPv6 address with zero runs and special
// prefixes mixed in.
func raddr(r *rand.Rand, v6 bool) tcpip.Address {
	if !v6 {
		b := rbytes(r, 4)
		switch r.IntN(8) {
		case 0:
			b = []byte{0, 0, 0, 0}
		case 1:
			b[0] = 127
		case 2:
			b[0], b[1] = 169, 254
		case 3:
			b[0] = 224
		case 4:
			b[0], b[1], b[2] = 224, 0, 0
		case 5:
			b[0] = 0xe0 | b[0]&0x1f
		}
		return tcpip.AddrFrom4Slice(b)
	}
	b := rbytes(r, 16)
	for g := 0; g < 8; g++ {
		switch r.IntN(4) {
		case 0, 1:
			b[2*g], b[2*g+1] = 0, 0
		case 2:
			b[2*g] = 0
		}
	}
	switch r.IntN(10) {
	case 0:
		copy(b, []byte{0xfe, 0x80})
	case 1:
		b[0] = 0xff
	case 2:
		copy(b, []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff})
	case 3:
		copy(b, []byte{0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0xff})
	case 4:
		b = make([]byte, 16)
		b[15] = byte(r.IntN(3))
	case 5:
		b[0], b[1] = 0xfe, 0xc0|b[1]
	}
	return tcpip.AddrFrom16Slice(b)
}

func goldenTcpipAddress(w *bufio.Writer, r *rand.Rand) {
	var addrs []tcpip.Address
	for i := 0; i < 400; i++ {
		addrs = append(addrs, raddr(r, i%3 != 0))
	}
	addrs = append(addrs, tcpip.Address{})
	for _, a := range addrs {
		fmt.Fprintf(w, "addr %s => %s %d %t %s %s\n", tcpHex(a.AsSlice()), q(a.String()), a.BitLen(), a.Unspecified(), tcpHex(ab(a.To4())), q(a.WithPrefix().String()))
	}
	for i := 0; i < 300; i++ {
		a := raddr(r, i%2 == 0)
		bb := a.AsSlice()
		b2 := append([]byte(nil), bb...)
		// Flip one bit so the common prefix length varies.
		if bit := r.IntN(len(b2)*8 + 8); bit < len(b2)*8 {
			b2[bit/8] ^= 0x80 >> (bit % 8)
		}
		b := tcpip.AddrFromSlice(b2)
		fmt.Fprintf(w, "match %s %s => %d %t\n", tcpHex(bb), tcpHex(b2), a.MatchingPrefix(b), a.Equal(b))
	}
	for i := 0; i < 200; i++ {
		n := []int{4, 16, 4, 16, 0, 1, 7}[r.IntN(7)]
		m := make([]byte, n)
		ones := r.IntN(n*8 + 1)
		for j := 0; j < ones; j++ {
			m[j/8] |= 0x80 >> (j % 8)
		}
		if r.IntN(5) == 0 && n > 0 {
			m[r.IntN(n)] ^= byte(r.Uint32())
		}
		mask := tcpip.MaskFromBytes(m)
		fmt.Fprintf(w, "mask %s => %s %d %d %d\n", tcpHex(m), q(mask.String()), mask.Prefix(), mask.BitLen(), mask.Len())
	}
	for i := 0; i < 300; i++ {
		v6 := i%2 == 0
		a := raddr(r, v6)
		plen := r.IntN(a.BitLen() + 1)
		ab := append([]byte(nil), a.AsSlice()...)
		mb := make([]byte, len(ab))
		for j := 0; j < plen; j++ {
			mb[j/8] |= 0x80 >> (j % 8)
		}
		if r.IntN(3) != 0 {
			for j := range ab {
				ab[j] &= mb[j]
			}
		}
		if r.IntN(10) == 0 {
			mb = mb[:len(mb)/2]
		}
		a = tcpip.AddrFromSlice(ab)
		m := tcpip.MaskFromBytes(mb)
		s, err := tcpip.NewSubnet(a, m)
		if err != nil {
			fmt.Fprintf(w, "subnet %s %s => err %s\n", tcpHex(ab), tcpHex(mb), q(err.Error()))
			continue
		}
		ones, zeros := s.Bits()
		id, bc := s.ID(), s.Broadcast()
		fmt.Fprintf(w, "subnet %s %s => ok %s %s %d %d %d %s %s\n", tcpHex(ab), tcpHex(mb), q(s.String()), q(id.String()), ones, zeros, s.Prefix(), q(s.Mask().String()), q(bc.String()))
		for k := 0; k < 4; k++ {
			x := raddr(r, v6)
			switch k {
			case 0:
				x = bc
			case 1:
				x = id
			case 2:
				xb := append([]byte(nil), ab...)
				xb[len(xb)-1] ^= byte(r.Uint32())
				x = tcpip.AddrFromSlice(xb)
			}
			fmt.Fprintf(w, "contains %s %s %s => %t %t\n", tcpHex(ab), tcpHex(mb), tcpHex(x.AsSlice()), s.Contains(x), s.IsBroadcast(x))
		}
		other := raddr(r, !v6)
		fmt.Fprintf(w, "contains %s %s %s => %t %t\n", tcpHex(ab), tcpHex(mb), tcpHex(other.AsSlice()), s.Contains(other), s.IsBroadcast(other))
	}
	for i := 0; i < 200; i++ {
		a := raddr(r, i%2 == 0)
		plen := r.IntN(a.BitLen()+20) - 10
		awp := tcpip.AddressWithPrefix{Address: a, PrefixLen: plen}
		fmt.Fprintf(w, "awp %s %d => %s %s\n", tcpHex(a.AsSlice()), plen, q(awp.String()), q(awp.Subnet().String()))
	}
	macs := []string{"aa:bb:cc:dd:ee:ff", "AA-BB-CC-DD-EE-FF", "01:02:03:04:05:06", "1:2:3:4:5:6", "aa:bb:cc:dd:ee", "aa:bb:cc:dd:ee:ff:00", "zz:bb:cc:dd:ee:ff", "aa::bb:cc:dd:ee:ff", "aaa:bb:cc:dd:ee:ff", ":aa:bb:cc:dd:ee:ff:", "aa:bb-cc:dd-ee:ff", "", "-", "0x1:2:3:4:5:6", "+1:2:3:4:5:6"}
	for _, s := range macs {
		a, err := tcpip.ParseMACAddress(s)
		if err != nil {
			fmt.Fprintf(w, "mac %s => err %s\n", tcpHex([]byte(s)), q(err.Error()))
			continue
		}
		fmt.Fprintf(w, "mac %s => ok %s\n", tcpHex([]byte(s)), q(a.String()))
	}
	for i := 0; i < 40; i++ {
		b := rbytes(r, []int{0, 1, 5, 6, 6, 6, 7, 8, 16}[r.IntN(9)])
		fmt.Fprintf(w, "link %s => %s\n", tcpHex(b), q(tcpip.LinkAddress(b).String()))
	}
	for i := 0; i < 60; i++ {
		v6 := i%2 == 0
		d := raddr(r, v6)
		s := tcpip.AddressWithPrefix{Address: d, PrefixLen: r.IntN(d.BitLen() + 1)}.Subnet()
		var gw tcpip.Address
		if r.IntN(2) == 0 {
			gw = raddr(r, v6)
		}
		nic := tcpip.NICID(r.IntN(1000) - 10)
		route := tcpip.Route{Destination: s, Gateway: gw, NIC: nic}
		id, m := s.ID(), s.Mask()
		fmt.Fprintf(w, "route %s %s %s %d => %s\n", tcpHex(id.AsSlice()), tcpHex(m.AsSlice()), tcpHex(gw.AsSlice()), nic, q(route.String()))
	}
	for i := 0; i < 40; i++ {
		a := tcpip.RouteAttrs{
			Table:    []uint32{0, 254, 255, 1000}[r.IntN(4)],
			Scope:    uint8(r.IntN(256)),
			ScopeSet: r.IntN(2) == 0,
			Type:     tcpip.RouteType(r.IntN(10)),
		}
		gw := r.IntN(2) == 0
		fmt.Fprintf(w, "rattr %d %d %t %d %t => %d %d %d %t\n", a.Table, a.Scope, a.ScopeSet, a.Type, gw, a.TableID(), a.EffectiveScope(gw), a.RouteType(), a.RouteType().IsReject())
	}
}

func goldenTcpipMisc(w *bufio.Writer, r *rand.Rand) {
	durs := []int64{0, 1, -1, 999, 1000, 1500, 999999, 1000000, 1500000, 59999999999, 60000000000, 3600000000000, 5400000000000, math.MaxInt64, math.MinInt64, math.MinInt64 + 1, -1500000}
	for i := 0; i < 80; i++ {
		durs = append(durs, r.Int64N(1<<uint(r.IntN(63)))-int64(r.IntN(2))*(1<<40))
	}
	for _, d := range durs {
		fmt.Fprintf(w, "dur %d => %s\n", d, time.Duration(d).String())
	}
	monos := []int64{0, 1, -1, math.MaxInt64, math.MinInt64, 1 << 62, -(1 << 62)}
	for i := 0; i < 100; i++ {
		a := monos[r.IntN(len(monos))]
		if r.IntN(2) == 0 {
			a = r.Int64() - r.Int64()
		}
		b := monos[r.IntN(len(monos))]
		if r.IntN(2) == 0 {
			b = r.Int64() - r.Int64()
		}
		d := monos[r.IntN(len(monos))]
		if r.IntN(2) == 0 {
			d = r.Int64N(1<<40) - (1 << 39)
		}
		// Build the readings through Add from zero; Add from zero is exact.
		ma := tcpip.MonotonicTime{}.Add(time.Duration(a))
		mb := tcpip.MonotonicTime{}.Add(time.Duration(b))
		fmt.Fprintf(w, "mono %d %d %d => %t %t %s %d %d %s\n", a, b, d, ma.Before(mb), ma.After(mb), ma.Add(time.Duration(d)), int64(ma.Sub(mb)), ma.Milliseconds(), tcpip.MonotonicTimeInfinite())
	}
	for i := 0; i < 200; i++ {
		a := seqnum.Value(r.Uint32())
		b := seqnum.Value(r.Uint32())
		c := seqnum.Value(r.Uint32())
		if r.IntN(2) == 0 {
			b = a - seqnum.Value(r.IntN(100))
			c = a + seqnum.Value(r.IntN(100))
		}
		s := seqnum.Size(r.Uint32())
		if r.IntN(2) == 0 {
			s = seqnum.Size(r.IntN(200))
		}
		u := a
		u.UpdateForward(s)
		fmt.Fprintf(w, "seq %d %d %d %d => %t %t %t %t %d %d %d\n", a, b, c, s, a.LessThan(b), a.LessThanEq(b), a.InRange(b, c), a.InWindow(b, s), a.Add(s), a.Size(b), u)
	}
	errs := []tcpip.Error{
		&tcpip.ErrAborted{}, &tcpip.ErrAddressFamilyNotSupported{}, &tcpip.ErrAlreadyBound{}, &tcpip.ErrAlreadyConnected{},
		&tcpip.ErrAlreadyConnecting{}, &tcpip.ErrBadAddress{}, &tcpip.ErrBadBuffer{}, &tcpip.ErrBadLocalAddress{},
		&tcpip.ErrBroadcastDisabled{}, &tcpip.ErrClosedForReceive{}, &tcpip.ErrClosedForSend{}, &tcpip.ErrConnectStarted{},
		&tcpip.ErrConnectionAborted{}, &tcpip.ErrConnectionRefused{}, &tcpip.ErrConnectionReset{}, &tcpip.ErrDestinationRequired{},
		&tcpip.ErrDuplicateAddress{}, &tcpip.ErrDuplicateNICID{}, &tcpip.ErrInvalidNICID{}, &tcpip.ErrInvalidEndpointState{},
		&tcpip.ErrInvalidOptionValue{}, &tcpip.ErrInvalidPortRange{}, &tcpip.ErrMalformedHeader{}, &tcpip.ErrMessageTooLong{},
		&tcpip.ErrNetworkUnreachable{}, &tcpip.ErrNoBufferSpace{}, &tcpip.ErrNoPortAvailable{}, &tcpip.ErrHostUnreachable{},
		&tcpip.ErrHostDown{}, &tcpip.ErrNoNet{}, &tcpip.ErrNoSuchFile{}, &tcpip.ErrNotConnected{},
		&tcpip.ErrNotPermitted{}, &tcpip.ErrNotSupported{}, &tcpip.ErrPortInUse{}, &tcpip.ErrQueueSizeNotSupported{},
		&tcpip.ErrTimeout{}, &tcpip.ErrUnknownDevice{}, &tcpip.ErrUnknownNICID{}, &tcpip.ErrUnknownProtocol{},
		&tcpip.ErrUnknownProtocolOption{}, &tcpip.ErrWouldBlock{}, &tcpip.ErrMissingRequiredFields{}, &tcpip.ErrMulticastInputCannotBeOutput{},
		&tcpip.ErrEndpointBusy{}, &tcpip.ErrRouteBlackhole{}, &tcpip.ErrRouteProhibited{},
	}
	for _, e := range errs {
		fmt.Fprintf(w, "err %s => %s %t\n", errTypeName(e), q(e.String()), e.IgnoreStats())
	}
	for n := 0; n < 134; n++ {
		fmt.Fprintf(w, "errno %d => %s\n", n, errTypeName(tcpip.TranslateErrno(unix.Errno(n))))
	}
	var f tcpip.ICMPv6Filter
	for i := range f.DenyType {
		f.DenyType[i] = r.Uint32()
	}
	for t := 0; t < 256; t++ {
		fmt.Fprintf(w, "icmp6filter %08x %d => %t\n", f.DenyType[t/32], t, f.ShouldDeny(uint8(t)))
	}
}

func errTypeName(e tcpip.Error) string {
	return strings.TrimPrefix(fmt.Sprintf("%T", e), "*tcpip.")
}

// goldenTcpipStats writes the field tree of tcpip.Stats and
// tcpip.TransportEndpointStats: one "<path> <kind>" line per field.
func goldenTcpipStats(w *bufio.Writer, _ *rand.Rand) {
	var walk func(prefix string, t reflect.Type)
	walk = func(prefix string, t reflect.Type) {
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			p := prefix + "." + f.Name
			switch {
			case f.Type == reflect.TypeOf((*tcpip.StatCounter)(nil)) || f.Type == reflect.TypeOf(tcpip.StatCounter{}):
				fmt.Fprintf(w, "%s counter\n", p)
			case f.Type == reflect.TypeOf((*tcpip.IntegralStatCounterMap)(nil)):
				fmt.Fprintf(w, "%s map\n", p)
			case f.Type.Kind() == reflect.Struct:
				fmt.Fprintf(w, "%s struct\n", p)
				walk(p, f.Type)
			default:
				fmt.Fprintf(w, "%s other %s\n", p, f.Type)
			}
		}
	}
	walk("Stats", reflect.TypeOf(tcpip.Stats{}))
	walk("TransportEndpointStats", reflect.TypeOf(tcpip.TransportEndpointStats{}))
}

// ab returns the bytes of an address value.
func ab(a tcpip.Address) []byte { return a.AsSlice() }

// mb returns the bytes of a mask value.
func mbytes(m tcpip.AddressMask) []byte { return m.AsSlice() }
