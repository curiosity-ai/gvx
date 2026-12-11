package main

import (
	"bufio"
	"bytes"
	encbinary "encoding/binary"
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"path/filepath"

	"z.gfire.dev/gvx/pkg/binary"
)

func init() { registerGolden("binary", goldenBinary) }

// binInner and binSample mirror Gvx.Tests.BinaryGoldenTests. Lowercase fields
// are unexported: Marshal writes them and Unmarshal skips them.
type binInner struct {
	A uint16
	b int8
	C [3]int32
}

type binSample struct {
	I8  int8
	U16 uint16
	I32 int32
	U64 uint64
	In  binInner
	Arr [2]binInner
	u32 uint32
	I64 int64
	U8  uint8
	in  binInner
}

func fillBinSample(r *rand.Rand) binSample {
	inner := func() binInner {
		return binInner{A: uint16(r.Uint32()), b: int8(r.Uint32()), C: [3]int32{int32(r.Uint32()), int32(r.Uint32()), int32(r.Uint32())}}
	}
	return binSample{
		I8: int8(r.Uint32()), U16: uint16(r.Uint32()), I32: int32(r.Uint32()), U64: r.Uint64(),
		In: inner(), Arr: [2]binInner{inner(), inner()}, u32: r.Uint32(), I64: int64(r.Uint64()), U8: uint8(r.Uint32()), in: inner(),
	}
}

// goldenBinary writes vectors.txt:
//
//	size <Size(binSample)> <Size(binInner)>
//	m <seed> <hex LE> <hex BE>          Marshal of fillBinSample(seed)
//	u <order> <hex in> <hex out>         Unmarshal(in) into fillBinSample(7), then Marshal LE
//	s <hex LE>                           Marshal of a []binInner slice
//	a <length> <align> <AlignUp> <AlignDown>
//	p <bits> <value> <hex LE> <hex BE>   AppendUint16/32/64 onto "x"
//	w <bits> <value> <hex LE> <hex BE>   WriteUint16/32/64, read back with ReadUintN
func goldenBinary(dir string) error {
	r := rand.New(rand.NewPCG(101, 102))
	orders := []encbinary.ByteOrder{binary.LittleEndian, binary.BigEndian}
	return createText(filepath.Join(dir, "vectors.txt"), func(w *bufio.Writer) {
		fmt.Fprintf(w, "size %d %d\n", binary.Size(binSample{}), binary.Size(&binInner{}))
		for seed := uint64(0); seed < 40; seed++ {
			s := fillBinSample(rand.New(rand.NewPCG(seed, 0)))
			fmt.Fprintf(w, "m %d %x %x\n", seed, binary.Marshal(nil, binary.LittleEndian, &s), binary.Marshal(nil, binary.BigEndian, s))
		}
		n := int(binary.Size(binSample{}))
		for i := 0; i < 40; i++ {
			in := patternBytes(n, uint64(200+i))
			o := i % 2
			dst := fillBinSample(rand.New(rand.NewPCG(7, 0)))
			binary.Unmarshal(in, orders[o], &dst)
			fmt.Fprintf(w, "u %d %x %x\n", o, in, binary.Marshal(nil, binary.LittleEndian, dst))
		}
		sl := []binInner{fillBinSample(r).In, fillBinSample(r).In, fillBinSample(r).In}
		fmt.Fprintf(w, "s %x\n", binary.Marshal([]byte("pre"), binary.LittleEndian, sl))
		for _, a := range []uint{1, 2, 4, 8, 16, 4096} {
			for i := 0; i < 20; i++ {
				l := r.IntN(10000) - 100
				fmt.Fprintf(w, "a %d %d %d %d\n", l, a, binary.AlignUp(l, a), binary.AlignDown(l, a))
			}
		}
		for i := 0; i < 30; i++ {
			v := r.Uint64() >> uint(r.IntN(64))
			for _, bits := range []int{16, 32, 64} {
				var le, be []byte
				var wle, wbe bytes.Buffer
				switch bits {
				case 16:
					le = binary.AppendUint16([]byte("x"), binary.LittleEndian, uint16(v))
					be = binary.AppendUint16([]byte("x"), binary.BigEndian, uint16(v))
					_ = binary.WriteUint16(&wle, binary.LittleEndian, uint16(v))
					_ = binary.WriteUint16(&wbe, binary.BigEndian, uint16(v))
					if x, _ := binary.ReadUint16(bytes.NewReader(wbe.Bytes()), binary.BigEndian); x != uint16(v) {
						panic("ReadUint16")
					}
				case 32:
					le = binary.AppendUint32([]byte("x"), binary.LittleEndian, uint32(v))
					be = binary.AppendUint32([]byte("x"), binary.BigEndian, uint32(v))
					_ = binary.WriteUint32(&wle, binary.LittleEndian, uint32(v))
					_ = binary.WriteUint32(&wbe, binary.BigEndian, uint32(v))
					if x, _ := binary.ReadUint32(bytes.NewReader(wbe.Bytes()), binary.BigEndian); x != uint32(v) {
						panic("ReadUint32")
					}
				default:
					le = binary.AppendUint64([]byte("x"), binary.LittleEndian, v)
					be = binary.AppendUint64([]byte("x"), binary.BigEndian, v)
					_ = binary.WriteUint64(&wle, binary.LittleEndian, v)
					_ = binary.WriteUint64(&wbe, binary.BigEndian, v)
					if x, _ := binary.ReadUint64(bytes.NewReader(wbe.Bytes()), binary.BigEndian); x != v {
						panic("ReadUint64")
					}
				}
				fmt.Fprintf(w, "p %d %d %s %s\n", bits, v, hex.EncodeToString(le), hex.EncodeToString(be))
				fmt.Fprintf(w, "w %d %d %x %x\n", bits, v, wle.Bytes(), wbe.Bytes())
			}
		}
	})
}
