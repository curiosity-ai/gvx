package main

// Go side of the WireGuard comparison. The C# twins live in
// bench/Gvx.Benchmarks/WireguardBenchmarks.cs under the same names.
//
//	Seal/<n>    one transport message as the encryption worker builds it:
//	            header, padding to 16 bytes, ChaCha20-Poly1305 in place
//	Open/<n>    authenticating and decrypting that message
//	Initiation  a handshake initiation with MAC1 (two X25519 operations)
//	X25519      one scalar multiplication
//	KDF3        the three-output HKDF over HMAC-BLAKE2s

import (
	"encoding/binary"
	"os"
	"testing"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

type wgBenchTUN struct{ closed chan struct{} }

func (t *wgBenchTUN) File() *os.File { return nil }
func (t *wgBenchTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	<-t.closed
	return 0, os.ErrClosed
}
func (t *wgBenchTUN) Write(bufs [][]byte, offset int) (int, error) { return len(bufs), nil }
func (t *wgBenchTUN) MTU() (int, error)                              { return 1420, nil }
func (t *wgBenchTUN) Name() (string, error)                          { return "bench0", nil }
func (t *wgBenchTUN) Events() <-chan tun.Event                       { return nil }
func (t *wgBenchTUN) Close() error                                   { close(t.closed); return nil }
func (t *wgBenchTUN) BatchSize() int                                 { return 1 }

type wgBenchBind struct{}

func (wgBenchBind) Open(uint16) ([]conn.ReceiveFunc, uint16, error) { return nil, 1, nil }
func (wgBenchBind) Close() error                                     { return nil }
func (wgBenchBind) SetMark(uint32) error                             { return nil }
func (wgBenchBind) Send([][]byte, conn.Endpoint) error               { return nil }
func (wgBenchBind) ParseEndpoint(string) (conn.Endpoint, error)      { return &conn.StdNetEndpoint{}, nil }
func (wgBenchBind) BatchSize() int                                   { return 1 }

func wgBenchKey(seed byte) []byte {
	k := make([]byte, 32)
	for i := range k {
		k[i] = seed + byte(i)*7
	}
	return k
}

func BenchmarkWireguard(b *testing.B) {
	key := wgBenchKey(3)
	aead, _ := chacha20poly1305.New(key)
	for _, n := range []int{64, 1420} {
		b.Run("Seal/"+wgBenchItoa(n), func(b *testing.B) {
			buf := make([]byte, device.MaxMessageSize)
			var nonce [chacha20poly1305.NonceSize]byte
			var pad [16]byte
			ctr := uint64(0)
			for b.Loop() {
				hdr := buf[:device.MessageTransportHeaderSize]
				binary.LittleEndian.PutUint32(hdr[0:4], device.MessageTransportType)
				binary.LittleEndian.PutUint32(hdr[4:8], 0x01020304)
				binary.LittleEndian.PutUint64(hdr[8:16], ctr)
				packet := buf[device.MessageTransportHeaderSize : device.MessageTransportHeaderSize+n]
				p := (16 - n%16) % 16
				packet = append(packet, pad[:p]...)
				binary.LittleEndian.PutUint64(nonce[4:], ctr)
				out := aead.Seal(hdr, nonce[:], packet, nil)
				sink += uint64(len(out))
				ctr++
			}
		})
		b.Run("Open/"+wgBenchItoa(n), func(b *testing.B) {
			var nonce [chacha20poly1305.NonceSize]byte
			pt := make([]byte, (n+15)&^15)
			ct := aead.Seal(nil, nonce[:], pt, nil)
			dst := make([]byte, len(pt))
			for b.Loop() {
				out, err := aead.Open(dst[:0], nonce[:], ct, nil)
				if err != nil {
					b.Fatal(err)
				}
				sink += uint64(len(out))
			}
		})
	}
	b.Run("Initiation", func(b *testing.B) {
		a := device.NewDevice(&wgBenchTUN{closed: make(chan struct{})}, wgBenchBind{}, &device.Logger{Verbosef: device.DiscardLogf, Errorf: device.DiscardLogf})
		defer a.Close()
		if err := a.IpcSet("private_key=" + wgBenchHex(wgBenchKey(1)) + "\npublic_key=" + wgBenchHex(wgBenchPub(wgBenchKey(100))) + "\n"); err != nil {
			b.Fatal(err)
		}
		var pk device.NoisePublicKey
		copy(pk[:], wgBenchPub(wgBenchKey(100)))
		peer := a.LookupPeer(pk)
		packet := make([]byte, device.MessageInitiationSize)
		for b.Loop() {
			msg, err := a.CreateMessageInitiation(peer)
			if err != nil {
				b.Fatal(err)
			}
			writeInitiation(packet, msg)
			sink += uint64(packet[0])
		}
	})
	b.Run("X25519", func(b *testing.B) {
		scalar := wgBenchKey(9)
		point := wgBenchPub(wgBenchKey(10))
		for b.Loop() {
			out, err := curve25519.X25519(scalar, point)
			if err != nil {
				b.Fatal(err)
			}
			sink += uint64(out[0])
		}
	})
	b.Run("KDF3", func(b *testing.B) {
		var t0, t1, t2 [32]byte
		ck := wgBenchKey(4)
		in := wgBenchKey(5)
		for b.Loop() {
			device.KDF3(&t0, &t1, &t2, ck, in)
			sink += uint64(t2[0])
		}
	})
}

// writeInitiation is MessageInitiation.marshal, which is unexported.
func writeInitiation(b []byte, m *device.MessageInitiation) {
	binary.LittleEndian.PutUint32(b, m.Type)
	binary.LittleEndian.PutUint32(b[4:], m.Sender)
	copy(b[8:], m.Ephemeral[:])
	copy(b[40:], m.Static[:])
	copy(b[88:], m.Timestamp[:])
	copy(b[116:], m.MAC1[:])
	copy(b[132:], m.MAC2[:])
}

func wgBenchPub(priv []byte) []byte {
	pub, err := curve25519.X25519(priv, curve25519.Basepoint)
	if err != nil {
		panic(err)
	}
	return pub
}

func wgBenchHex(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 2*len(b))
	for i, c := range b {
		out[2*i] = digits[c>>4]
		out[2*i+1] = digits[c&15]
	}
	return string(out)
}

func wgBenchItoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for ; n > 0; n /= 10 {
		b = append([]byte{byte('0' + n%10)}, b...)
	}
	return string(b)
}
