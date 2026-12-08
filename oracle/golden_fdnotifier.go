package main

// Golden data for pkg/fdnotifier: scripts that register pipes and sockets
// with the shared epoll notifier and record the events that reach waiter
// queues (see golden_hostscript.go).

import (
	"fmt"
	"path/filepath"
	"sync"
	"time"

	"z.gfire.dev/gvx/pkg/fdnotifier"
	"z.gfire.dev/gvx/pkg/waiter"
)

const hostFdnotifierScript = `
# A pipe read end: events reach the queue when data arrives.
pipe r w nb
nqueue q 0x1
addfd r q
hasfd r
waitev q 100
write w 1 4
waitev q 2000
waitev q 100
write w 2 4
waitev q 2000
read r 100
close w
waitev q 2000
removefd r
hasfd r

reset
# A pipe write end is writable at once; an empty mask unregisters.
pipe r w nb
nqueue q 0x4
addfd w q
waitev q 2000
setmask q 0
updatefd w
setmask q 0x4
updatefd w
waitev q 2000
nbpoll w 0x5
nbpoll r 0x5
addfd w q
removefd w

reset
# A queue with no waiters registers later, through UpdateFD.
spair a b stream nb
nqueue q 0
addfd b q
write a 3 10
waitev q 100
setmask q 0x2001
updatefd b
waitev q 2000
shutdown a wr
waitev q 2000
read b 100
removefd b

reset
# Pause holds notifications until Resume.
pipe r w nb
nqueue q 0x1
addfd r q
pause
write w 4 1
waitev q 100
resume
waitev q 2000
removefd r

reset
# Regular files cannot join epoll; NonBlockingPoll on several states.
tmp f
nqueue q 0x1
addfd f q
hasfd f
nbpoll f 0x5
pipe r w nb
close w
nbpoll r 0x2001
nbpoll w 0x4
updatefd r
removefd r
`

// hostQueue is a waiter queue whose single entry records the events it gets.
type hostQueue struct {
	q    waiter.Queue
	e    waiter.Entry
	mu   sync.Mutex
	got  waiter.EventMask
	wake chan struct{}
}

type hostQueueListener struct{ h *hostQueue }

func (l hostQueueListener) NotifyEvent(m waiter.EventMask) {
	l.h.mu.Lock()
	l.h.got |= m
	l.h.mu.Unlock()
	select {
	case l.h.wake <- struct{}{}:
	default:
	}
}

func init() {
	registerGolden("fdnotifier", func(dir string) error {
		return runHostScript(filepath.Join(dir, "script.txt"), hostFdnotifierScript)
	})

	hostOps["nqueue"] = func(s *hostState, a []string) string {
		h := &hostQueue{wake: make(chan struct{}, 1)}
		h.e.Init(hostQueueListener{h}, waiter.EventMask(hostAtoi(a[1])))
		h.q.EventRegister(&h.e)
		s.extra[a[0]] = h
		return "0"
	}
	hostOps["setmask"] = func(s *hostState, a []string) string {
		h := s.extra[a[0]].(*hostQueue)
		h.e.SetQueuedMask(&h.q, waiter.EventMask(hostAtoi(a[1])))
		return "0"
	}
	// waitev <queue> <ms> waits up to ms for an event, then 20 ms more for
	// stragglers, and prints the union of the events received.
	hostOps["waitev"] = func(s *hostState, a []string) string {
		h := s.extra[a[0]].(*hostQueue)
		select {
		case <-h.wake:
			time.Sleep(20 * time.Millisecond)
		case <-time.After(time.Duration(hostAtoi(a[1])) * time.Millisecond):
		}
		select {
		case <-h.wake:
		default:
		}
		h.mu.Lock()
		got := h.got
		h.got = 0
		h.mu.Unlock()
		if got == 0 {
			return "none"
		}
		return fmt.Sprintf("%#x", uint64(got))
	}
	hostOps["addfd"] = func(s *hostState, a []string) (out string) {
		defer func() {
			if recover() != nil {
				out = "panic"
			}
		}()
		return hostErr(fdnotifier.AddFD(int32(s.raw(a[0])), &s.extra[a[1]].(*hostQueue).q))
	}
	hostOps["updatefd"] = func(s *hostState, a []string) string {
		return hostErr(fdnotifier.UpdateFD(int32(s.raw(a[0]))))
	}
	hostOps["removefd"] = func(s *hostState, a []string) (out string) {
		defer func() {
			if recover() != nil {
				out = "panic"
			}
		}()
		fdnotifier.RemoveFD(int32(s.raw(a[0])))
		return "0"
	}
	hostOps["hasfd"] = func(s *hostState, a []string) string {
		return fmt.Sprint(fdnotifier.HasFD(int32(s.raw(a[0]))))
	}
	hostOps["nbpoll"] = func(s *hostState, a []string) string {
		return fmt.Sprintf("%#x", uint64(fdnotifier.NonBlockingPoll(int32(s.raw(a[0])), waiter.EventMask(hostAtoi(a[1])))))
	}
	hostOps["pause"] = func(s *hostState, a []string) string {
		fdnotifier.Pause()
		return "0"
	}
	hostOps["resume"] = func(s *hostState, a []string) string {
		fdnotifier.Resume()
		return "0"
	}
}
