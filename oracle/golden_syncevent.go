package main

// Golden data for pkg/syncevent. All operations run on one goroutine, so
// they never block; the C# tests cover blocking waits with threads.

import (
	"bufio"
	"fmt"
	"math/rand/v2"
	"path/filepath"

	"z.gfire.dev/gvx/pkg/syncevent"
)

func init() { registerGolden("syncevent", goldenSyncevent) }

// synceventCallback logs "cb <i> <pending>" when its Receiver gets new events.
type synceventCallback struct {
	i   int
	r   *syncevent.Receiver
	log *[]string
}

func (c *synceventCallback) NotifyPending() {
	*c.log = append(*c.log, fmt.Sprintf("cb %d %#x", c.i, uint64(c.r.Pending())))
}

// synceventSet returns an event set with a few bits, biased to overlap.
func synceventSet(r *rand.Rand) syncevent.Set {
	switch r.IntN(6) {
	case 0:
		return syncevent.AllEvents
	case 1:
		return syncevent.Set(r.Uint64())
	default:
		var s syncevent.Set
		for n := 1 + r.IntN(3); n > 0; n-- {
			s |= 1 << r.IntN(8)
		}
		return s
	}
}

// goldenSyncevent writes broadcaster.txt: random operations on one
// Broadcaster and 12 Receivers. Each operation line is followed by the
// callbacks it caused, in order.
//
//	reset
//	sub <r> <filter> = <id>
//	unsub <id>
//	ackall = <pending of each receiver, comma separated>
//	bcast <events>
//	filtered = <set>
//	notify <r> <es> | ack <r> <es>
//	pend <r> = <set>
//	wnotify <es> | wack <es>        on a Waiter
//	wwait <es> = <set>              WaitFor, only when it would not block
//	wwaitack = <set>                WaitAndAckAll, only when it would not block
//
// Sets are printed as %#x.
func goldenSyncevent(dir string) error {
	return createText(filepath.Join(dir, "broadcaster.txt"), func(w *bufio.Writer) {
		r := rand.New(rand.NewPCG(51, 52))
		for seq := 0; seq < 40; seq++ {
			fmt.Fprintln(w, "reset")
			var log []string
			var b syncevent.Broadcaster
			var rs []*syncevent.Receiver
			for i := 0; i < 12; i++ {
				rv := &syncevent.Receiver{}
				rv.Init(&synceventCallback{i, rv, &log})
				rs = append(rs, rv)
			}
			wt := syncevent.GetWaiter()
			wt.Ack(syncevent.AllEvents)
			var ids []syncevent.SubscriptionID
			// Grow and shrink phases exercise table resizing.
			target := 2 + r.IntN(40)
			for op := 0; op < 400; op++ {
				if op%100 == 50 {
					target = r.IntN(60)
				}
				k := r.IntN(20)
				switch {
				case k < 6 && len(ids) < target || len(ids) == 0 && k < 10:
					i := r.IntN(len(rs))
					f := synceventSet(r)
					id := b.SubscribeEvents(rs[i], f)
					ids = append(ids, id)
					fmt.Fprintf(w, "sub %d %#x = %d\n", i, uint64(f), id)
				case k < 10 && len(ids) > 0:
					j := r.IntN(len(ids))
					id := ids[j]
					ids = append(ids[:j], ids[j+1:]...)
					b.UnsubscribeEvents(id)
					fmt.Fprintf(w, "unsub %d\n", id)
				case k < 13:
					var ps []string
					for _, rv := range rs {
						ps = append(ps, fmt.Sprintf("%#x", uint64(rv.PendingAndAckAll())))
					}
					fmt.Fprintf(w, "ackall = %s\n", synceventJoin(ps))
					es := synceventSet(r)
					fmt.Fprintf(w, "bcast %#x\n", uint64(es))
					b.Broadcast(es)
				case k < 14:
					fmt.Fprintf(w, "filtered = %#x\n", uint64(b.FilteredEvents()))
				case k < 15:
					i, es := r.IntN(len(rs)), synceventSet(r)
					fmt.Fprintf(w, "notify %d %#x\n", i, uint64(es))
					rs[i].Notify(es)
				case k < 16:
					i, es := r.IntN(len(rs)), synceventSet(r)
					fmt.Fprintf(w, "ack %d %#x\n", i, uint64(es))
					rs[i].Ack(es)
				case k < 17:
					i := r.IntN(len(rs))
					fmt.Fprintf(w, "pend %d = %#x\n", i, uint64(rs[i].Pending()))
				case k < 18:
					es := synceventSet(r)
					fmt.Fprintf(w, "wnotify %#x\n", uint64(es))
					wt.Notify(es)
				case k < 19:
					es := synceventSet(r)
					if wt.Receiver().Pending()&es != 0 {
						fmt.Fprintf(w, "wwait %#x = %#x\n", uint64(es), uint64(wt.WaitFor(es)))
					} else {
						fmt.Fprintf(w, "wack %#x\n", uint64(es))
						wt.Ack(es)
					}
				default:
					if wt.Receiver().Pending() != 0 {
						fmt.Fprintf(w, "wwaitack = %#x\n", uint64(wt.WaitAndAckAll()))
					} else {
						fmt.Fprintf(w, "filtered = %#x\n", uint64(b.FilteredEvents()))
					}
				}
				for _, l := range log {
					fmt.Fprintln(w, l)
				}
				log = log[:0]
			}
			syncevent.PutWaiter(wt)
		}
	})
}

func synceventJoin(s []string) string {
	out := ""
	for i, x := range s {
		if i > 0 {
			out += ","
		}
		out += x
	}
	return out
}
