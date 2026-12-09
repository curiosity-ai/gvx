package main

import "path/filepath"

func init() { registerGolden("wgconfig", goldenWgconfig) }

// goldenWgconfig runs the device-independent parts of the WireGuard netlink
// family (pkg/sentry/socket/netlink/genetlink/wireguard: policy.go and
// config.go) in a shadow copy. The rest of the package needs a wireguard-go
// device, which the port does not have.
func goldenWgconfig(dir string) error {
	return runOSShadow(osShadow{
		src:   "pkg/sentry/socket/netlink/genetlink/wireguard",
		pkg:   "wireguard",
		files: []string{"wireguard.go", "config.go", "policy.go"},
		keep: []string{
			"familyName", "familyVersion", "defaultMTU", "minMTU", "maxMTU", "kind",
			"cmdGetDevice", "cmdSetDevice",
			"deviceFlagReplacePeers", "deviceAttrIfindex", "deviceAttrIfname", "deviceAttrPrivateKey",
			"deviceAttrPublicKey", "deviceAttrFlags", "deviceAttrListenPort", "deviceAttrFwmark", "deviceAttrPeers",
			"peerFlagRemoveMe", "peerFlagReplaceAllowedIP", "peerFlagUpdateOnly",
			"peerAttrPublicKey", "peerAttrPresharedKey", "peerAttrFlags", "peerAttrEndpoint", "peerAttrKeepalive",
			"peerAttrLastHshake", "peerAttrRxBytes", "peerAttrTxBytes", "peerAttrAllowedIPs", "peerAttrProtoVersion",
			"allowedIPFlagRemoveMe", "allowedIPAttrFamily", "allowedIPAttrIPAddr", "allowedIPAttrCIDR", "allowedIPAttrFlags",
			"keyLen",
			"sockaddrInSize", "sockaddrIn6Size", "peerInfo", "peerInfo.saveEndpoint", "peerInfo.loadEndpoint",
			"peerInfo.saveAllowedIPs", "peerInfo.loadAllowedIPs", "deviceInfo", "formatIpcSet", "parseIpcGet",
			"peerInfo.set", "decodeKey", "errProtocolVersion", "endpointText", "decodeAllowedIP", "encodeEndpoint",
			"encodeAllowedIP", "encodePeer", "encodeKeyOnlyPeer",
			"errRange", "attrKind", "kindUnspec", "kindU8", "kindU16", "kindU32", "kindU64", "kindExact", "kindMin",
			"kindString", "kindArray", "attrPolicy", "policy", "allowedIPPolicy", "peerPolicy", "getDevicePolicy",
			"setDevicePolicy", "ifnameMax", "parseWithPolicy", "validateAttr", "intSize", "validateString", "validateArray",
		},
		emitDir: "wgconfigshadow",
	}, filepath.Join(dir, "vectors.txt"))
}
