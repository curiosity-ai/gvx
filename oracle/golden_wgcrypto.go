package main

// Golden data for the cryptography and small packages of
// golang.zx2c4.com/wireguard that tests/Gvx.Tests/WireguardCryptoGoldenTests.cs
// replays. Every line prints its inputs, so the C# side needs no random source.
//
// crypto.txt:
//
//	blake2s <outlen> <key|-> <msg> => <digest>
//	hmac2 <key> <in0> <in1> => <sum>                 device.HMAC2
//	kdf1|kdf2|kdf3 <key> <input> => <t0> [<t1> [<t2>]]  device.KDF*
//	x25519 <scalar> <point> => <out>|zero             curve25519.ScalarMult (zero for a low-order result)
//	x25519base <scalar> => <pub>                      curve25519.ScalarBaseMult
//	seal <key> <nonce> <ad> <pt> => <ct>              chacha20poly1305.New
//	open <key> <nonce> <ad> <ct> => <pt>|fail
//	xseal <key> <nonce> <ad> <pt> => <ct>             chacha20poly1305.NewX
//	xopen <key> <nonce> <ad> <ct> => <pt>|fail
//	hchacha <key> <nonce16> => <out>                  chacha20.HChaCha20
//
// Empty byte strings print as "-".
//
// replay.txt: "reset" or "<counter> <limit> => <ok>" for replay.Filter.

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"path/filepath"

	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/replay"
)

func init() { registerGolden("wgcrypto", goldenWgcrypto) }

func goldenWgcrypto(dir string) error {
	if err := createText(filepath.Join(dir, "crypto.txt"), func(w *bufio.Writer) {
		wgCryptoVectors(w, rand.New(rand.NewPCG(0x7767637279, 1)))
	}); err != nil {
		return err
	}
	return createText(filepath.Join(dir, "replay.txt"), func(w *bufio.Writer) {
		wgReplayVectors(w, rand.New(rand.NewPCG(0x77677265706c, 2)))
	})
}

func wgHex(b []byte) string {
	if len(b) == 0 {
		return "-"
	}
	return hex.EncodeToString(b)
}

func wgRandBytes(r *rand.Rand, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(r.Uint32())
	}
	return b
}

// wgLengths covers block and padding edges of BLAKE2s, ChaCha20, and Poly1305.
var wgLengths = []int{0, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 200, 1420, 1500}

func wgCryptoVectors(w *bufio.Writer, r *rand.Rand) {
	for _, n := range wgLengths {
		msg := wgRandBytes(r, n)
		sum := blake2s.Sum256(msg)
		fmt.Fprintf(w, "blake2s 32 - %s => %s\n", wgHex(msg), wgHex(sum[:]))
		for _, klen := range []int{16, 32} {
			key := wgRandBytes(r, klen)
			h, err := blake2s.New128(key)
			if err != nil {
				panic(err)
			}
			h.Write(msg)
			fmt.Fprintf(w, "blake2s 16 %s %s => %s\n", wgHex(key), wgHex(msg), wgHex(h.Sum(nil)))
			h2, err := blake2s.New256(key)
			if err != nil {
				panic(err)
			}
			h2.Write(msg)
			fmt.Fprintf(w, "blake2s 32 %s %s => %s\n", wgHex(key), wgHex(msg), wgHex(h2.Sum(nil)))
		}
	}
	for _, klen := range []int{0, 1, 32, 64, 65, 100} {
		key := wgRandBytes(r, klen)
		in0 := wgRandBytes(r, r.IntN(80))
		in1 := wgRandBytes(r, r.IntN(3))
		var sum [blake2s.Size]byte
		device.HMAC2(&sum, key, in0, in1)
		fmt.Fprintf(w, "hmac2 %s %s %s => %s\n", wgHex(key), wgHex(in0), wgHex(in1), wgHex(sum[:]))
	}
	for i := 0; i < 6; i++ {
		key := wgRandBytes(r, 32)
		input := wgRandBytes(r, []int{0, 32, 77}[i%3])
		var t0, t1, t2 [blake2s.Size]byte
		device.KDF1(&t0, key, input)
		fmt.Fprintf(w, "kdf1 %s %s => %s\n", wgHex(key), wgHex(input), wgHex(t0[:]))
		device.KDF2(&t0, &t1, key, input)
		fmt.Fprintf(w, "kdf2 %s %s => %s %s\n", wgHex(key), wgHex(input), wgHex(t0[:]), wgHex(t1[:]))
		device.KDF3(&t0, &t1, &t2, key, input)
		fmt.Fprintf(w, "kdf3 %s %s => %s %s %s\n", wgHex(key), wgHex(input), wgHex(t0[:]), wgHex(t1[:]), wgHex(t2[:]))
	}
	// Low-order and non-canonical points, then random ones.
	lowOrder := []string{
		"0000000000000000000000000000000000000000000000000000000000000000",
		"0100000000000000000000000000000000000000000000000000000000000000",
		"e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
		"5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
		"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
	}
	for _, p := range lowOrder {
		point, _ := hex.DecodeString(p)
		scalar := wgRandBytes(r, 32)
		wgX25519Line(w, scalar, point)
	}
	for i := 0; i < 24; i++ {
		scalar := wgRandBytes(r, 32)
		point := wgRandBytes(r, 32)
		wgX25519Line(w, scalar, point)
		var pub, s [32]byte
		copy(s[:], scalar)
		curve25519.ScalarBaseMult(&pub, &s)
		fmt.Fprintf(w, "x25519base %s => %s\n", wgHex(scalar), wgHex(pub[:]))
	}
	for _, n := range wgLengths {
		key := wgRandBytes(r, 32)
		nonce := wgRandBytes(r, 12)
		ad := wgRandBytes(r, []int{0, 1, 16, 32, 33}[n%5])
		pt := wgRandBytes(r, n)
		aead, _ := chacha20poly1305.New(key)
		ct := aead.Seal(nil, nonce, pt, ad)
		fmt.Fprintf(w, "seal %s %s %s %s => %s\n", wgHex(key), wgHex(nonce), wgHex(ad), wgHex(pt), wgHex(ct))
		wgOpenLine(w, "open", aead, key, nonce, ad, ct)
		bad := append([]byte(nil), ct...)
		bad[r.IntN(len(bad))] ^= 1 << r.IntN(8)
		wgOpenLine(w, "open", aead, key, nonce, ad, bad)

		xnonce := wgRandBytes(r, 24)
		xaead, _ := chacha20poly1305.NewX(key)
		xct := xaead.Seal(nil, xnonce, pt, ad)
		fmt.Fprintf(w, "xseal %s %s %s %s => %s\n", wgHex(key), wgHex(xnonce), wgHex(ad), wgHex(pt), wgHex(xct))
		wgOpenLine(w, "xopen", xaead, key, xnonce, ad, xct)
		bad = append([]byte(nil), xct...)
		bad[r.IntN(len(bad))] ^= 1 << r.IntN(8)
		wgOpenLine(w, "xopen", xaead, key, xnonce, ad, bad)
	}
	for i := 0; i < 4; i++ {
		key := wgRandBytes(r, 32)
		nonce := wgRandBytes(r, 16)
		out, err := chacha20.HChaCha20(key, nonce)
		if err != nil {
			panic(err)
		}
		fmt.Fprintf(w, "hchacha %s %s => %s\n", wgHex(key), wgHex(nonce), wgHex(out))
	}
}

func wgX25519Line(w *bufio.Writer, scalar, point []byte) {
	var out, s, p [32]byte
	copy(s[:], scalar)
	copy(p[:], point)
	curve25519.ScalarMult(&out, &s, &p)
	res := wgHex(out[:])
	if out == [32]byte{} {
		res = "zero"
	}
	fmt.Fprintf(w, "x25519 %s %s => %s\n", wgHex(scalar), wgHex(point), res)
}

type wgAEAD interface {
	Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error)
}

func wgOpenLine(w *bufio.Writer, verb string, aead wgAEAD, key, nonce, ad, ct []byte) {
	pt, err := aead.Open(nil, nonce, ct, ad)
	res := "fail"
	if err == nil {
		res = "ok " + wgHex(pt)
	}
	fmt.Fprintf(w, "%s %s %s %s %s => %s\n", verb, wgHex(key), wgHex(nonce), wgHex(ad), wgHex(ct), res)
}

func wgReplayVectors(w *bufio.Writer, r *rand.Rand) {
	var f replay.Filter
	const limit = uint64(1<<64 - 1<<13 - 1)
	for round := 0; round < 6; round++ {
		f.Reset()
		fmt.Fprintln(w, "reset")
		var c uint64
		for i := 0; i < 400; i++ {
			var counter uint64
			switch r.IntN(8) {
			case 0:
				counter = c + uint64(r.IntN(10000))
			case 1:
				counter = c - uint64(r.IntN(8200))
				if counter > c {
					counter = 0
				}
			case 2:
				counter = c
			case 3:
				counter = limit - uint64(r.IntN(3))
			case 4:
				counter = c + 8000 + uint64(r.IntN(200))
			default:
				counter = c + uint64(r.IntN(70))
			}
			ok := f.ValidateCounter(counter, limit)
			fmt.Fprintf(w, "%d %d => %v\n", counter, limit, ok)
			if ok && counter > c && counter < limit-100 {
				c = counter
			}
		}
	}
}
