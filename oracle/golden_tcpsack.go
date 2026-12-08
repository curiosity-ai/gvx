package main

// Golden data for the SACK logic of pkg/tcpip/transport/tcp: the receiver's
// SACK block list (UpdateSACKBlocks, TrimSACKBlockList) and the sender's
// SACKScoreboard. Random operations run near a random base sequence number,
// some of them across the 2^32 wrap. tests/Gvx.Tests/TcpSackTests.cs
// replays it.

import (
	"bufio"
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"strings"

	"z.gfire.dev/gvx/pkg/tcpip/header"
	"z.gfire.dev/gvx/pkg/tcpip/seqnum"
	"z.gfire.dev/gvx/pkg/tcpip/transport/tcp"
)

func init() { registerGolden("tcpsack", goldenTcpSack) }

func goldenTcpSack(dir string) error {
	r := rand.New(rand.NewPCG(2018, 6675))
	return createText(filepath.Join(dir, "sack.txt"), func(w *bufio.Writer) {
		tcpSackInfo(w, r)
		tcpSackScoreboard(w, r)
	})
}

func tcpSackBlocks(s *tcp.SACKInfo) string {
	var b []string
	for i := 0; i < s.NumBlocks; i++ {
		b = append(b, fmt.Sprintf("%d-%d", s.Blocks[i].Start, s.Blocks[i].End))
	}
	if len(b) == 0 {
		return "-"
	}
	return strings.Join(b, ",")
}

func tcpSackBase(r *rand.Rand) uint32 {
	return []uint32{1000, 0xffffff00, 0x7fffff00, r.Uint32()}[r.IntN(4)]
}

// tcpSackInfo writes "sinfo <base>" then
// "supd <start> <end> <rcvnxt> => blocks" and "strim <rcvnxt> => blocks".
func tcpSackInfo(w *bufio.Writer, r *rand.Rand) {
	for sc := 0; sc < 200; sc++ {
		base := tcpSackBase(r)
		var s tcp.SACKInfo
		rcvNxt := seqnum.Value(base)
		fmt.Fprintf(w, "sinfo %d => ok\n", base)
		for k := 0; k < 30; k++ {
			if r.IntN(6) == 0 {
				rcvNxt = rcvNxt.Add(seqnum.Size(r.IntN(300)))
				tcp.TrimSACKBlockList(&s, rcvNxt)
				fmt.Fprintf(w, "strim %d => %s\n", rcvNxt, tcpSackBlocks(&s))
				continue
			}
			start := rcvNxt.Add(seqnum.Size(r.IntN(1500))) - seqnum.Value(r.IntN(3)*100)
			end := start.Add(seqnum.Size(r.IntN(400))) - seqnum.Value(r.IntN(8)/7*500)
			tcp.UpdateSACKBlocks(&s, start, end, rcvNxt)
			fmt.Fprintf(w, "supd %d %d %d => %s\n", start, end, rcvNxt, tcpSackBlocks(&s))
		}
	}
}

func tcpScoreboardState(s *tcp.SACKScoreboard) string {
	blocks, max := s.Copy()
	var b []string
	for _, sb := range blocks {
		b = append(b, fmt.Sprintf("%d-%d", sb.Start, sb.End))
	}
	if len(b) == 0 {
		b = []string{"-"}
	}
	return fmt.Sprintf("%s %d %d %t %q", strings.Join(b, ","), max, s.Sacked(), s.Empty(), s.String())
}

// tcpSackScoreboard writes "sbnew <smss> <iss>" and then operations on it.
func tcpSackScoreboard(w *bufio.Writer, r *rand.Rand) {
	for sc := 0; sc < 200; sc++ {
		base := tcpSackBase(r)
		smss := uint16([]int{536, 1460, 100}[r.IntN(3)])
		s := tcp.NewSACKScoreboard(smss, seqnum.Value(base))
		fmt.Fprintf(w, "sbnew %d %d => %s\n", smss, base, tcpScoreboardState(s))
		n := 10 + r.IntN(110)
		if r.IntN(4) == 0 {
			n = 140
		}
		for k := 0; k < n; k++ {
			start := seqnum.Value(base).Add(seqnum.Size(r.IntN(20000)))
			end := start.Add(seqnum.Size(1 + r.IntN(1500)))
			if r.IntN(15) == 0 {
				end = start
			}
			switch op := r.IntN(10); {
			case op < 5:
				s.Insert(header.SACKBlock{Start: start, End: end})
				fmt.Fprintf(w, "sbins %d %d => %s\n", start, end, tcpScoreboardState(s))
			case op < 6:
				s.Delete(start)
				fmt.Fprintf(w, "sbdel %d => %s\n", start, tcpScoreboardState(s))
			case op < 8:
				fmt.Fprintf(w, "sbq %d %d => %t %t %t\n", start, end, s.IsSACKED(header.SACKBlock{Start: start, End: end}),
					s.IsRangeLost(header.SACKBlock{Start: start, End: end}), s.IsLost(start))
			case op < 9:
				if r.IntN(10) == 0 {
					s.Reset()
					fmt.Fprintf(w, "sbreset => %s\n", tcpScoreboardState(s))
				} else {
					fmt.Fprintf(w, "sbstate => %s %d\n", tcpScoreboardState(s), s.SMSS())
				}
			default:
				// Insert a range adjacent to or overlapping an existing one.
				blocks, _ := s.Copy()
				if len(blocks) > 0 {
					b := blocks[r.IntN(len(blocks))]
					start = b.End - seqnum.Value(r.IntN(3)*50)
					if r.IntN(2) == 0 {
						start = b.Start - seqnum.Value(r.IntN(200))
					}
					end = start.Add(seqnum.Size(1 + r.IntN(300)))
				}
				s.Insert(header.SACKBlock{Start: start, End: end})
				fmt.Fprintf(w, "sbins %d %d => %s\n", start, end, tcpScoreboardState(s))
			}
		}
	}
}
