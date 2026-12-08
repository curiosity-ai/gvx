package main

// Golden data for pkg/fdchannel: descriptor passing over SOCK_SEQPACKET
// socketpairs (see golden_hostscript.go).

import (
	"path/filepath"

	"z.gfire.dev/gvx/pkg/fdchannel"
)

const hostFdchannelScript = `
fdpair x y
ep a x
ep b y
pipe r w
sendfd a w
recvfd b w2
write w2 1 5
read r 10
recvfdnb b z
sendfd a r
sendfd a r
recvfdnb b r2
recvfd b r3
write w 2 3
read r2 2
read r3 2
sendfd a gone
spair p q seqpacket
write p 3 4
ep c q
recvfdnb c z
write p 4 0
epshutdown a
recvfd b z
sendfd a w
epdestroy b
`

type hostEndpoint struct{ *fdchannel.Endpoint }

func (e hostEndpoint) hostCleanup() { e.Destroy() }

func init() {
	registerGolden("fdchannel", func(dir string) error {
		return runHostScript(filepath.Join(dir, "script.txt"), hostFdchannelScript)
	})

	hostOps["fdpair"] = func(s *hostState, a []string) string {
		p, err := fdchannel.NewConnectedSockets()
		if err != nil {
			return hostErr(err)
		}
		s.put(a[0], p[0])
		s.put(a[1], p[1])
		return "0"
	}
	// ep <endpoint> <slot> moves the slot's descriptor into a new Endpoint.
	hostOps["ep"] = func(s *hostState, a []string) string {
		s.extra[a[0]] = hostEndpoint{fdchannel.NewEndpoint(s.fd(a[1]).Release())}
		return "0"
	}
	hostOps["sendfd"] = func(s *hostState, a []string) string {
		return hostErr(s.extra[a[0]].(hostEndpoint).SendFD(s.raw(a[1])))
	}
	hostOps["recvfd"] = func(s *hostState, a []string) string {
		fdv, err := s.extra[a[0]].(hostEndpoint).RecvFD()
		if err != nil {
			return hostErr(err)
		}
		s.put(a[1], fdv)
		return "0"
	}
	hostOps["recvfdnb"] = func(s *hostState, a []string) string {
		fdv, err := s.extra[a[0]].(hostEndpoint).RecvFDNonblock()
		if err != nil {
			return hostErr(err)
		}
		s.put(a[1], fdv)
		return "0"
	}
	hostOps["epshutdown"] = func(s *hostState, a []string) string {
		s.extra[a[0]].(hostEndpoint).Shutdown()
		return "0"
	}
	hostOps["epdestroy"] = func(s *hostState, a []string) string {
		s.extra[a[0]].(hostEndpoint).Destroy()
		delete(s.extra, a[0])
		return "0"
	}
}
