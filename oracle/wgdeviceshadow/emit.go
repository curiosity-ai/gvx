//go:build ignore

package main

// The scenarios of the wgdevice golden step. Each line prints what it did,
// so the C# replay in tests/Gvx.Tests/WireguardDeviceGoldenTests.cs runs the
// same calls and compares the text.

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

func main() {
	dir := os.Args[1]
	for _, s := range []struct {
		name string
		fn   func(w *bufio.Writer)
	}{
		{"handshake.txt", emitHandshake},
		{"uapi.txt", emitUapi},
		{"timers.txt", emitTimers},
	} {
		f, err := os.Create(filepath.Join(dir, s.name))
		if err != nil {
			panic(err)
		}
		w := bufio.NewWriter(f)
		s.fn(w)
		if err := w.Flush(); err != nil {
			panic(err)
		}
		f.Close()
	}
}

func keyHex(seed byte) string {
	var k [32]byte
	for i := range k {
		k[i] = seed + byte(i)*7
	}
	return hex.EncodeToString(k[:])
}

func newDev(privSeed byte) (*Device, *fakeBind) {
	b := &fakeBind{}
	d := NewDevice(newFakeTUN(), b, &Logger{DiscardLogf, DiscardLogf})
	if err := d.IpcSet("private_key=" + keyHex(privSeed) + "\n"); err != nil {
		panic(err)
	}
	return d, b
}

func pubHex(d *Device) string {
	d.staticIdentity.RLock()
	defer d.staticIdentity.RUnlock()
	return hex.EncodeToString(d.staticIdentity.publicKey[:])
}

func hsState(w *bufio.Writer, who string, p *Peer) {
	h := &p.handshake
	h.mutex.RLock()
	defer h.mutex.RUnlock()
	fmt.Fprintf(w, "state %s %s hash=%x chain=%x remote_index=%d\n", who, h.state, h.hash, h.chainKey, h.remoteIndex)
}

func emitHandshake(w *bufio.Writer) {
	for _, psk := range []bool{false, true} {
		wgSeamReset(0x5eed0001)
		fmt.Fprintf(w, "scenario psk=%v\n", psk)
		a, _ := newDev(1)
		b, _ := newDev(100)
		pskLine := ""
		if psk {
			pskLine = "preshared_key=" + keyHex(200) + "\n"
		}
		if err := a.IpcSet("public_key=" + pubHex(b) + "\n" + pskLine + "endpoint=127.0.0.1:2\nallowed_ip=10.0.0.2/32\n"); err != nil {
			panic(err)
		}
		if err := b.IpcSet("public_key=" + pubHex(a) + "\n" + pskLine + "endpoint=127.0.0.1:1\nallowed_ip=10.0.0.1/32\n"); err != nil {
			panic(err)
		}
		fmt.Fprintf(w, "pub a=%s b=%s\n", pubHex(a), pubHex(b))
		pa := a.LookupPeer(b.staticIdentity.publicKey)
		pb := b.LookupPeer(a.staticIdentity.publicKey)
		pa.Start()
		pb.Start()

		msg, err := a.CreateMessageInitiation(pa)
		if err != nil {
			panic(err)
		}
		init := make([]byte, MessageInitiationSize)
		msg.marshal(init)
		pa.cookieGenerator.AddMacs(init)
		fmt.Fprintf(w, "init %x\n", init)
		hsState(w, "a", pa)
		fmt.Fprintf(w, "mac1 b=%v a=%v\n", b.cookieChecker.CheckMAC1(init), a.cookieChecker.CheckMAC1(init))

		var m MessageInitiation
		m.unmarshal(init)
		got := b.ConsumeMessageInitiation(&m)
		fmt.Fprintf(w, "consume_init %v\n", got == pb)
		hsState(w, "b", pb)
		fmt.Fprintf(w, "consume_init_replay %v\n", b.ConsumeMessageInitiation(&m) != nil)
		bad := append([]byte(nil), init...)
		bad[50] ^= 1
		var mb MessageInitiation
		mb.unmarshal(bad)
		fmt.Fprintf(w, "consume_init_tampered %v\n", b.ConsumeMessageInitiation(&mb) != nil)

		resp, err := b.CreateMessageResponse(pb)
		if err != nil {
			panic(err)
		}
		rb := make([]byte, MessageResponseSize)
		resp.marshal(rb)
		pb.cookieGenerator.AddMacs(rb)
		fmt.Fprintf(w, "resp %x\n", rb)
		hsState(w, "b", pb)
		fmt.Fprintf(w, "begin b %v\n", pb.BeginSymmetricSession())

		var mr MessageResponse
		mr.unmarshal(rb)
		fmt.Fprintf(w, "consume_resp %v\n", a.ConsumeMessageResponse(&mr) == pa)
		hsState(w, "a", pa)
		fmt.Fprintf(w, "consume_resp_again %v\n", a.ConsumeMessageResponse(&mr) != nil)
		fmt.Fprintf(w, "begin a %v\n", pa.BeginSymmetricSession())
		fmt.Fprintf(w, "begin a again %v\n", pa.BeginSymmetricSession())

		ka := pa.keypairs.current
		kb := pb.keypairs.next.Load()
		fmt.Fprintf(w, "keypairs a.current=%v a.next=%v b.current=%v b.next=%v init=%v/%v idx=%d,%d/%d,%d\n",
			ka != nil, pa.keypairs.next.Load() != nil, pb.keypairs.current != nil, kb != nil,
			ka.isInitiator, kb.isInitiator, ka.localIndex, ka.remoteIndex, kb.localIndex, kb.remoteIndex)

		// Transport messages as the encryption worker builds them.
		for i, n := range []int{0, 1, 20, 100, 1400} {
			pt := make([]byte, n)
			for j := range pt {
				pt[j] = byte(j*13 + i)
			}
			pad := calculatePaddingSize(n, 1420)
			pt = append(pt, make([]byte, pad)...)
			var nonce [chacha20poly1305.NonceSize]byte
			ctr := uint64(i * 3)
			binary.LittleEndian.PutUint64(nonce[4:], ctr)
			hdr := make([]byte, MessageTransportHeaderSize, MessageTransportHeaderSize+len(pt)+16)
			binary.LittleEndian.PutUint32(hdr[0:4], MessageTransportType)
			binary.LittleEndian.PutUint32(hdr[4:8], ka.remoteIndex)
			binary.LittleEndian.PutUint64(hdr[8:16], ctr)
			out := ka.send.Seal(hdr, nonce[:], pt, nil)
			fmt.Fprintf(w, "transport a %d %d %x\n", n, ctr, out)
			back, err := kb.receive.Open(nil, nonce[:], out[16:], nil)
			fmt.Fprintf(w, "open b %v %d\n", err == nil, len(back))
			out2 := kb.send.Seal(hdr[:0:0], nonce[:], pt, nil)
			fmt.Fprintf(w, "transport b %d %x\n", n, out2)
		}

		// A cookie reply for the initiation, then MAC2 on the next one.
		src := (&fakeBind{}).mustEndpoint("192.0.2.7:51820").DstToBytes()
		fmt.Fprintf(w, "mac2 before %v\n", b.cookieChecker.CheckMAC2(init, src))
		reply, err := b.cookieChecker.CreateReply(init, binary.LittleEndian.Uint32(init[4:8]), src)
		if err != nil {
			panic(err)
		}
		cr := make([]byte, MessageCookieReplySize)
		reply.marshal(cr)
		fmt.Fprintf(w, "cookie %x\n", cr)
		fmt.Fprintf(w, "consume_cookie %v\n", pa.cookieGenerator.ConsumeReply(reply))
		wgSeamAdvance(time.Second)
		msg2, err := a.CreateMessageInitiation(pa)
		if err != nil {
			panic(err)
		}
		init2 := make([]byte, MessageInitiationSize)
		msg2.marshal(init2)
		pa.cookieGenerator.AddMacs(init2)
		fmt.Fprintf(w, "init2 %x\n", init2)
		fmt.Fprintf(w, "mac2 after %v %v\n", b.cookieChecker.CheckMAC2(init2, src), b.cookieChecker.CheckMAC2(init2, src[:5]))
		wgSeamAdvance(CookieRefreshTime + time.Second)
		fmt.Fprintf(w, "mac2 expired %v\n", b.cookieChecker.CheckMAC2(init2, src))
		var m2 MessageInitiation
		m2.unmarshal(init2)
		fmt.Fprintf(w, "consume_init2 %v\n", b.ConsumeMessageInitiation(&m2) == pb)
		hsState(w, "b", pb)

		a.Close()
		b.Close()
	}
}

func (b *fakeBind) mustEndpoint(s string) interface{ DstToBytes() []byte } {
	ep, err := b.ParseEndpoint(s)
	if err != nil {
		panic(err)
	}
	return ep
}

// canonGet sorts the peer sections of IpcGet text; Go walks peers in map order.
func canonGet(s string) string {
	lines := strings.Split(strings.TrimSuffix(s, "\n"), "\n")
	var head []string
	var peers []string
	cur := -1
	for _, l := range lines {
		if strings.HasPrefix(l, "public_key=") {
			peers = append(peers, l)
			cur = len(peers) - 1
			continue
		}
		if cur < 0 {
			head = append(head, l)
		} else {
			peers[cur] += "|" + l
		}
	}
	sort.Strings(peers)
	return strings.Join(append(head, peers...), "|")
}

func emitUapi(w *bufio.Writer) {
	wgSeamReset(0x5eed0002)
	d, _ := newDev(1)
	p1 := keyHex(50)
	p2 := keyHex(60)
	inputs := []string{
		"listen_port=51820\nfwmark=7\n",
		"public_key=" + p1 + "\nendpoint=192.0.2.1:51820\nallowed_ip=10.0.0.0/24\nallowed_ip=10.0.1.5/32\nallowed_ip=fd00::/64\npersistent_keepalive_interval=25\n",
		"public_key=" + p2 + "\npreshared_key=" + keyHex(9) + "\nendpoint=[2001:db8::1]:443\nallowed_ip=10.0.0.128/25\nallowed_ip=0.0.0.0/0\n",
		"public_key=" + p1 + "\nallowed_ip=-10.0.1.5/32\nallowed_ip=10.9.9.9/31\n",
		"public_key=" + p1 + "\nreplace_allowed_ips=true\nallowed_ip=10.0.0.0/8\n",
		"public_key=" + p2 + "\nupdate_only=true\nallowed_ip=172.16.0.0/12\n",
		"public_key=" + keyHex(70) + "\nupdate_only=true\nallowed_ip=172.16.0.0/12\n",
		"public_key=" + p2 + "\nremove=true\n",
		"public_key=" + pubHexOf(1) + "\nallowed_ip=1.2.3.4/32\n",
		"bogus\n",
		"listen_port=70000\n",
		"listen_port=x\n",
		"fwmark=-1\n",
		"private_key=zz\n",
		"private_key=" + strings.Repeat("0", 64) + "\n",
		"private_key=" + keyHex(1) + "\n",
		"replace_peers=yes\n",
		"nonsense=1\n",
		"public_key=abc\n",
		"public_key=" + p1 + "\nendpoint=nope\n",
		"public_key=" + p1 + "\nallowed_ip=10.0.0.300/8\n",
		"public_key=" + p1 + "\npersistent_keepalive_interval=65536\n",
		"public_key=" + p1 + "\nprotocol_version=2\n",
		"public_key=" + p1 + "\nprotocol_version=1\nunknown=1\n",
		"public_key=" + p1 + "\npreshared_key=" + keyHex(3) + "x\n",
		"public_key=" + p1 + "\nremove=false\n",
		"public_key=" + p1 + "\nreplace_allowed_ips=1\n",
		"public_key=" + p1 + "\nupdate_only=yes\n",
		"public_key=" + p1 + "\nendpoint=1.2.3.4:5\n\npublic_key=" + p2 + "\n",
		"public_key=" + p1 + "\r\nallowed_ip=10.1.0.0/16\r\n",
		"replace_peers=true\n",
		"public_key=" + p2 + "\nallowed_ip=192.168.0.0/16\nallowed_ip=192.168.1.0/24\nallowed_ip=192.168.1.128/25\nallowed_ip=-192.168.0.0/16\nallowed_ip=::/0\nallowed_ip=::1/128\n",
	}
	for _, in := range inputs {
		err := d.IpcSet(in)
		res := "ok"
		if err != nil {
			res = "err " + err.Error()
			if ie, ok := err.(*IPCError); ok {
				res += fmt.Sprintf(" code=%d", ie.ErrorCode())
			}
		}
		fmt.Fprintf(w, "set %q => %s\n", in, res)
		text, err := d.IpcGet()
		if err != nil {
			panic(err)
		}
		fmt.Fprintf(w, "get %s\n", canonGet(text))
	}
	// Lookups through the allowed-IPs trie.
	for _, ip := range []string{"192.168.1.200", "192.168.1.1", "192.168.2.1", "10.0.0.1", "::1", "::2", "fd00::1"} {
		a := netipMust(ip)
		var who string
		var p *Peer
		if a.Is4() {
			b := a.As4()
			p = d.allowedips.Lookup(b[:])
		} else {
			b := a.As16()
			p = d.allowedips.Lookup(b[:])
		}
		if p == nil {
			who = "nil"
		} else {
			who = hex.EncodeToString(p.handshake.remoteStatic[:4])
		}
		fmt.Fprintf(w, "lookup %s => %s\n", ip, who)
	}
	d.Close()
}

func pubHexOf(seed byte) string {
	var sk NoisePrivateKey
	if err := sk.FromHex(keyHex(seed)); err != nil {
		panic(err)
	}
	pk := sk.publicKey()
	return hex.EncodeToString(pk[:])
}

func emitTimers(w *bufio.Writer) {
	for _, pka := range []int{0, 25} {
		wgSeamReset(0x5eed0003 + uint64(pka))
		fmt.Fprintf(w, "scenario pka=%d\n", pka)
		d, bind := newDev(1)
		if err := d.IpcSet(fmt.Sprintf("public_key=%s\nendpoint=192.0.2.9:51820\nallowed_ip=10.0.0.0/8\npersistent_keepalive_interval=%d\n", keyHex(30), pka)); err != nil {
			panic(err)
		}
		if err := d.Up(); err != nil {
			panic(err)
		}
		p := d.LookupPeer(mustPub(keyHex(30)))
		if pka == 0 {
			p.SendKeepalive()
		}
		dump := func() {
			for _, s := range bind.take() {
				fmt.Fprintf(w, "t=%d send type=%d len=%d sender=%d\n", seamNowNs/int64(time.Millisecond), binary.LittleEndian.Uint32(s), len(s), binary.LittleEndian.Uint32(s[4:8]))
			}
		}
		dump()
		for i := 0; i < 700; i++ {
			wgSeamAdvance(time.Second)
			dump()
			if i == 120 {
				fmt.Fprintf(w, "t=%d staged=%d attempts=%d zero_pending=%v\n", seamNowNs/int64(time.Millisecond), len(p.queue.staged), p.timers.handshakeAttempts.Load(), p.timers.zeroKeyMaterial.IsPending())
			}
		}
		fmt.Fprintf(w, "t=%d end attempts=%d\n", seamNowNs/int64(time.Millisecond), p.timers.handshakeAttempts.Load())
		d.Close()
	}
}

func mustPub(h string) NoisePublicKey {
	var pk NoisePublicKey
	if err := pk.FromHex(h); err != nil {
		panic(err)
	}
	return pk
}

func netipMust(s string) netip.Addr { return netip.MustParseAddr(s) }
