package main

// Golden data for golang.zx2c4.com/wireguard/device that
// tests/Gvx.Tests/WireguardDeviceGoldenTests.cs replays. A shadow copy of the
// device package (from the module cache) routes crypto/rand, time.Now,
// time.Since, time.AfterFunc, tai64n.Now, and the timer jitter through seams
// in oracle/wgdeviceshadow, so handshake bytes and timer transitions are
// deterministic:
//
//	handshake.txt  Noise IK messages, MACs, cookies, and transport messages
//	               between two devices with fixed keys
//	uapi.txt       IpcSet inputs with their results and the IpcGet text
//	timers.txt     the messages a peer sends as a fake clock advances

import (
	"os/exec"
	"strings"
)

func init() { registerGolden("wgdevice", goldenWgdevice) }

func goldenWgdevice(dir string) error {
	out, err := exec.Command("go", "list", "-m", "-f", "{{.Dir}}", "golang.zx2c4.com/wireguard").Output()
	if err != nil {
		return err
	}
	root := strings.TrimSpace(string(out))
	return runOSShadow(osShadow{
		srcRoot: root,
		src:     "device",
		pkg:     "device",
		files: []string{
			"allowedips.go", "channels.go", "constants.go", "cookie.go", "device.go", "devicestate_string.go",
			"indextable.go", "ip.go", "keypair.go", "logger.go", "mobilequirks.go", "noise-helpers.go",
			"noise-protocol.go", "noise-types.go", "peer.go", "pools.go", "queueconstants_default.go",
			"receive.go", "send.go", "sticky_default.go", "timers.go", "tun.go", "uapi.go",
		},
		replaceAll: [][2]string{
			{"rand.Read(", "wgSeamRandRead("},
			{"time.Now()", "wgSeamNow()"},
			{"time.Since(", "wgSeamSince("},
			{"tai64n.Now()", "wgSeamTai64n()"},
			{"time.AfterFunc(", "wgSeamAfterFunc("},
			{"*time.Timer", "*wgFakeTimer"},
			{"timer.Timer = ", "timer.wgFakeTimer = "},
			{"fastrandn(RekeyTimeoutJitterMaxMs)", "wgSeamFastrandn(RekeyTimeoutJitterMaxMs)"},
		},
		rewrite: map[string][][2]string{
			"timers.go": {
				{"//go:linkname fastrandn runtime.fastrandn\nfunc fastrandn(n uint32) uint32\n", ""},
			},
		},
		emitDir: "wgdeviceshadow",
	}, dir)
}
