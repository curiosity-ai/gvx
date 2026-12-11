package main

// -wg-peer PATH: the network mode "wg" against a host-side wireguard-go peer
// (oracle/wgpeer at PATH). The driver starts the peer with fixed keys,
// writes the sandbox's WireGuard INI file, and stops the peer at exit. The
// C# twin is in tools/Gvx.SdkBoot.Cli/Wg.cs.

import (
	"bufio"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/curve25519"
)

// wgKey returns the fixed key with the given seed: byte i is seed+7i, clamped.
func wgKey(seed byte) []byte {
	k := make([]byte, 32)
	for i := range k {
		k[i] = seed + byte(i)*7
	}
	k[0] &= 248
	k[31] = (k[31] & 127) | 64
	return k
}

// startWGProc starts the peer with the tunnel address and allowed prefixes
// and returns its port, its hex public key, and a stop function.
func startWGProc(peerBin, address, allowed string) (string, string, func(), error) {
	sandboxPriv := wgKey(0x21)
	sandboxPub, err := curve25519.X25519(sandboxPriv, curve25519.Basepoint)
	if err != nil {
		return "", "", nil, err
	}
	cmd := exec.Command(peerBin, "-private", hex.EncodeToString(wgKey(0x42)), "-peer-public", hex.EncodeToString(sandboxPub),
		"-address", address, "-allowed", allowed)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return "", "", nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return "", "", nil, err
	}
	cmd.Stderr = io.Discard
	if err := cmd.Start(); err != nil {
		return "", "", nil, err
	}
	stop := func() {
		_ = stdin.Close()
		_ = cmd.Wait()
	}
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil {
		stop()
		return "", "", nil, fmt.Errorf("wgpeer: %w", err)
	}
	var port, pub string
	for _, f := range strings.Fields(line) {
		if v, ok := strings.CutPrefix(f, "port="); ok {
			port = v
		} else if v, ok := strings.CutPrefix(f, "pub="); ok {
			pub = v
		}
	}
	if b, err := hex.DecodeString(pub); err != nil || len(b) != 32 || port == "" {
		stop()
		return "", "", nil, fmt.Errorf("wgpeer: bad ready line %q", line)
	}
	return port, pub, stop, nil
}

// startWGPeer starts the peer and returns the INI path and a stop function.
func startWGPeer(peerBin string) (string, func(), error) {
	port, pub, stop, err := startWGProc(peerBin, "10.0.2.2/24", "10.0.2.15/32")
	if err != nil {
		return "", nil, err
	}
	pubBytes, _ := hex.DecodeString(pub)
	dir, err := os.MkdirTemp("", "gvxboot-wg-")
	if err != nil {
		stop()
		return "", nil, err
	}
	sandboxPriv := wgKey(0x21)
	ini := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.0.2.15/24\n\n[Peer]\nPublicKey = %s\nEndpoint = 127.0.0.1:%s\nAllowedIPs = 10.0.2.0/24\n",
		base64.StdEncoding.EncodeToString(sandboxPriv), base64.StdEncoding.EncodeToString(pubBytes), port)
	path := filepath.Join(dir, "wg0.conf")
	if err := os.WriteFile(path, []byte(ini), 0o600); err != nil {
		stop()
		return "", nil, err
	}
	return path, func() {
		stop()
		_ = os.RemoveAll(dir)
	}, nil
}

// startWGHostPeer starts the peer of -wg-host-peer: the tunnel address
// 10.0.3.2, which serves the guest's own wireguard link (10.0.3.1, created
// by "sandboxprobe wglink"). The guest reaches the peer's UDP port on host
// 127.0.0.1 through the NAT gateway 10.0.2.2. It replaces $WGPORT and
// $WGPUB in argv with the port and the hex public key of the peer.
func startWGHostPeer(peerBin string, argv []string) (func(), error) {
	port, pub, stop, err := startWGProc(peerBin, "10.0.3.2/24", "10.0.3.1/32")
	if err != nil {
		return nil, err
	}
	for i, a := range argv {
		argv[i] = strings.NewReplacer("$WGPORT", port, "$WGPUB", pub).Replace(a)
	}
	return stop, nil
}

// wgStop stops the -wg-peer process; a no-op without one.
var wgStop = func() {}
