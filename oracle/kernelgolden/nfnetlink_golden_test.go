package kernelgolden

// nfnetlink_golden_test.go writes the golden data of
// pkg/sentry/socket/netlink/netfilter: request and reply bytes of a
// NETLINK_NETFILTER socket in a kernel whose stack has nftables on. The
// requests are nftables batches and queries, and ctnetlink queries.
// tests/Gvx.Tests/NetfilterGoldenTests.cs replays the script lines.

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	gvxrand "z.gfire.dev/gvx/pkg/rand"
	"z.gfire.dev/gvx/pkg/sentry/inet"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
	"z.gfire.dev/gvx/pkg/tcpip/nftables"
	"z.gfire.dev/gvx/pkg/tcpip/stack"

	_ "z.gfire.dev/gvx/pkg/sentry/socket/netlink/netfilter"
)

// nfnlRandReader is the deterministic byte stream of the nftables RNG
// (nftRandReader of oracle/golden_nftables.go).
type nfnlRandReader struct{ n uint32 }

func (r *nfnlRandReader) Read(p []byte) (int, error) {
	for i := range p {
		r.n = r.n*1103515245 + 12345
		p[i] = byte(r.n >> 16)
	}
	return len(p), nil
}

func TestGoldenNfnetlink(t *testing.T) {
	dir := os.Getenv("GVX_GOLDEN_NETFILTER")
	if dir == "" {
		t.Skip("GVX_GOLDEN_NETFILTER is not set")
	}
	file, err := os.Create(filepath.Join(dir, "nfnetlink.txt"))
	if err != nil {
		t.Fatal(err)
	}
	w := bufio.NewWriter(file)
	nftables.EnableNFTables()
	kf := newKernelFixtureOpts(t, w, kernelFixtureOpts{netns: func(userNS *auth.UserNamespace) *inet.Namespace {
		ns, s, _ := nfNetNS(t, userNS)
		s.SetNFTables(nftables.NewNFTables(s, s.Clock(), gvxrand.RNG{Reader: &nfnlRandReader{n: 1}}))
		// Start the connection table, which ctnetlink lookups need.
		it := s.IPTables()
		it.ForceReplaceTable(stack.FilterID, it.GetTable(stack.FilterID, false), false)
		return ns
	}})
	f := &sockFixture{kernelFixture: kf, ports: make(map[uint16]int)}
	f.scratch = f.mmap(1)
	for _, line := range nfnlScript() {
		f.sockOp(line)
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
}

// ---- netlink message builders ----

func nlAlign(n int) int { return (n + 3) &^ 3 }

// nla builds one netlink attribute with its padding.
func nla(typ uint16, data []byte) []byte {
	b := make([]byte, nlAlign(4+len(data)))
	binary.LittleEndian.PutUint16(b, uint16(4+len(data)))
	binary.LittleEndian.PutUint16(b[2:], typ)
	copy(b[4:], data)
	return b
}

func nlaNested(typ uint16, attrs ...[]byte) []byte {
	return nla(typ|linux.NLA_F_NESTED, cat(attrs...))
}

func nlaStr(typ uint16, s string) []byte { return nla(typ, append([]byte(s), 0)) }
func nlaBE32(typ uint16, v uint32) []byte {
	return nla(typ, binary.BigEndian.AppendUint32(nil, v))
}
func nlaBE64(typ uint16, v uint64) []byte {
	return nla(typ, binary.BigEndian.AppendUint64(nil, v))
}

// nlMsg builds a netlink message with a netfilter genmsg and attributes.
func nlMsg(typ, flags uint16, seq uint32, family uint8, resID uint16, attrs ...[]byte) []byte {
	body := cat([]byte{family, 0}, binary.BigEndian.AppendUint16(nil, resID), cat(attrs...))
	b := make([]byte, 16, 16+len(body))
	binary.LittleEndian.PutUint32(b, uint32(16+len(body)))
	binary.LittleEndian.PutUint16(b[4:], typ)
	binary.LittleEndian.PutUint16(b[6:], flags)
	binary.LittleEndian.PutUint32(b[8:], seq)
	return append(b, body...)
}

func nftMsg(msgType linux.NfTableMsgType) uint16 {
	return uint16(linux.NFNL_SUBSYS_NFTABLES)<<8 | uint16(msgType)
}

const (
	nlReq     = linux.NLM_F_REQUEST
	nlAck     = linux.NLM_F_ACK
	nlCreate  = linux.NLM_F_CREATE
	nlExcl    = linux.NLM_F_EXCL
	nlAppend  = linux.NLM_F_APPEND
	nlDump    = linux.NLM_F_DUMP
	nfInetFam = linux.NFPROTO_INET
	nfIPv4Fam = linux.NFPROTO_IPV4
)

// nfBatch wraps messages in batch begin and end messages.
func nfBatch(seq uint32, subsys uint16, msgs ...[]byte) []byte {
	begin := nlMsg(linux.NFNL_MSG_BATCH_BEGIN, nlReq, seq, 0, subsys)
	end := nlMsg(linux.NFNL_MSG_BATCH_END, nlReq, seq+uint32(len(msgs))+1, 0, subsys)
	return cat(begin, cat(msgs...), end)
}

func nfnlSend(b []byte) string { return "send 0 0 " + hex.EncodeToString(b) }

// nfImmediate is an immediate verdict expression.
func nfImmediate(code uint32) []byte {
	return nlaNested(linux.NFTA_LIST_ELEM,
		nlaStr(linux.NFTA_EXPR_NAME, "immediate"),
		nlaNested(linux.NFTA_EXPR_DATA,
			nlaBE32(linux.NFTA_IMMEDIATE_DREG, 0),
			nlaNested(linux.NFTA_IMMEDIATE_DATA, nlaNested(linux.NFTA_DATA_VERDICT, nlaBE32(linux.NFTA_VERDICT_CODE, code)))))
}

func nfCounter() []byte {
	return nlaNested(linux.NFTA_LIST_ELEM,
		nlaStr(linux.NFTA_EXPR_NAME, "counter"),
		nlaNested(linux.NFTA_EXPR_DATA, nlaBE64(linux.NFTA_COUNTER_BYTES, 0), nlaBE64(linux.NFTA_COUNTER_PACKETS, 0)))
}

// nfnlScript returns the operations on fd 0, a NETLINK_NETFILTER socket.
func nfnlScript() []string {
	recv := []string{"recvx 0 0 8192", "recvx 0 0 8192", "recvx 0 0 8192"}
	var lines []string
	add := func(l ...string) { lines = append(lines, l...) }
	addRecv := func(l string) { add(l); add(recv...) }

	add("socket 16 3 12", "type 0", "bind 0 nl:0:0")
	addRecv(nfnlSend(nlMsg(nftMsg(linux.NFT_MSG_GETGEN), nlReq|nlAck, 1, 0, 0)))

	// A batch that builds a table, a base chain, a regular chain, and rules.
	addRecv(nfnlSend(nfBatch(10, linux.NFNL_SUBSYS_NFTABLES,
		nlMsg(nftMsg(linux.NFT_MSG_NEWTABLE), nlReq|nlAck|nlCreate, 11, nfInetFam, 0,
			nlaStr(linux.NFTA_TABLE_NAME, "filter"), nla(linux.NFTA_TABLE_USERDATA, []byte("ud"))),
		nlMsg(nftMsg(linux.NFT_MSG_NEWCHAIN), nlReq|nlAck|nlCreate, 12, nfInetFam, 0,
			nlaStr(linux.NFTA_CHAIN_TABLE, "filter"), nlaStr(linux.NFTA_CHAIN_NAME, "input"),
			nlaNested(linux.NFTA_CHAIN_HOOK, nlaBE32(linux.NFTA_HOOK_HOOKNUM, linux.NF_INET_LOCAL_IN), nlaBE32(linux.NFTA_HOOK_PRIORITY, 0)),
			nlaBE32(linux.NFTA_CHAIN_POLICY, linux.NF_ACCEPT), nlaStr(linux.NFTA_CHAIN_TYPE, "filter")),
		nlMsg(nftMsg(linux.NFT_MSG_NEWCHAIN), nlReq|nlAck|nlCreate, 13, nfInetFam, 0,
			nlaStr(linux.NFTA_CHAIN_TABLE, "filter"), nlaStr(linux.NFTA_CHAIN_NAME, "aux")),
		nlMsg(nftMsg(linux.NFT_MSG_NEWRULE), nlReq|nlAck|nlCreate|nlAppend, 14, nfInetFam, 0,
			nlaStr(linux.NFTA_RULE_TABLE, "filter"), nlaStr(linux.NFTA_RULE_CHAIN, "input"),
			nlaNested(linux.NFTA_RULE_EXPRESSIONS, nfCounter(), nfImmediate(linux.NF_ACCEPT))),
		nlMsg(nftMsg(linux.NFT_MSG_NEWRULE), nlReq|nlAck|nlCreate|nlAppend, 15, nfInetFam, 0,
			nlaStr(linux.NFTA_RULE_TABLE, "filter"), nlaStr(linux.NFTA_RULE_CHAIN, "aux"),
			nlaNested(linux.NFTA_RULE_EXPRESSIONS, nfImmediate(linux.NF_DROP)), nla(linux.NFTA_RULE_USERDATA, []byte("rule"))),
	)))
	addRecv(nfnlSend(nlMsg(nftMsg(linux.NFT_MSG_GETGEN), nlReq, 20, 0, 0)))
	addRecv(nfnlSend(nlMsg(nftMsg(linux.NFT_MSG_GETTABLE), nlReq|nlDump, 21, 0, 0)))
	addRecv(nfnlSend(nlMsg(nftMsg(linux.NFT_MSG_GETTABLE), nlReq|nlAck, 22, nfInetFam, 0, nlaStr(linux.NFTA_TABLE_NAME, "filter"))))
	addRecv(nfnlSend(nlMsg(nftMsg(linux.NFT_MSG_GETTABLE), nlReq|nlAck, 23, nfInetFam, 0, nlaStr(linux.NFTA_TABLE_NAME, "nosuch"))))
	addRecv(nfnlSend(nlMsg(nftMsg(linux.NFT_MSG_GETCHAIN), nlReq|nlDump, 24, nfInetFam, 0)))
	addRecv(nfnlSend(nlMsg(nftMsg(linux.NFT_MSG_GETCHAIN), nlReq, 25, nfInetFam, 0,
		nlaStr(linux.NFTA_CHAIN_TABLE, "filter"), nlaStr(linux.NFTA_CHAIN_NAME, "aux"))))
	addRecv(nfnlSend(nlMsg(nftMsg(linux.NFT_MSG_GETRULE), nlReq|nlDump, 26, 0, 0)))
	addRecv(nfnlSend(nlMsg(nftMsg(linux.NFT_MSG_GETRULE), nlReq|nlDump, 27, nfInetFam, 0, nlaStr(linux.NFTA_RULE_CHAIN, "aux"))))
	addRecv(nfnlSend(nlMsg(nftMsg(linux.NFT_MSG_GETOBJ), nlReq|nlAck, 28, nfInetFam, 0)))
	addRecv(nfnlSend(nlMsg(nftMsg(99), nlReq|nlAck, 29, nfInetFam, 0)))
	// A message without a genmsg is dropped.
	add(nfnlSend(nlMsg(nftMsg(linux.NFT_MSG_GETTABLE), nlReq|nlAck, 30, 0, 0)[:16]), "recvx 0 0 8192")

	// Batches with errors: a duplicate table with NLM_F_EXCL, an unknown
	// family, a missing chain, a bad policy, and an unknown subsystem.
	addRecv(nfnlSend(nfBatch(40, linux.NFNL_SUBSYS_NFTABLES,
		nlMsg(nftMsg(linux.NFT_MSG_NEWTABLE), nlReq|nlAck|nlCreate|nlExcl, 41, nfInetFam, 0, nlaStr(linux.NFTA_TABLE_NAME, "filter")),
		nlMsg(nftMsg(linux.NFT_MSG_NEWTABLE), nlReq|nlAck|nlCreate, 42, 99, 0, nlaStr(linux.NFTA_TABLE_NAME, "x")),
		nlMsg(nftMsg(linux.NFT_MSG_DELCHAIN), nlReq|nlAck, 43, nfInetFam, 0, nlaStr(linux.NFTA_TABLE_NAME, "filter"), nlaStr(linux.NFTA_CHAIN_NAME, "nosuch")),
		nlMsg(nftMsg(linux.NFT_MSG_NEWCHAIN), nlReq|nlAck|nlCreate, 44, nfInetFam, 0,
			nlaStr(linux.NFTA_CHAIN_TABLE, "filter"), nlaStr(linux.NFTA_CHAIN_NAME, "out"),
			nlaNested(linux.NFTA_CHAIN_HOOK, nlaBE32(linux.NFTA_HOOK_HOOKNUM, linux.NF_INET_LOCAL_OUT), nlaBE32(linux.NFTA_HOOK_PRIORITY, 0)),
			nlaBE32(linux.NFTA_CHAIN_POLICY, 7)),
	)))
	addRecv(nfnlSend(nfBatch(50, 99, nlMsg(nftMsg(linux.NFT_MSG_NEWTABLE), nlReq|nlAck|nlCreate, 51, nfInetFam, 0, nlaStr(linux.NFTA_TABLE_NAME, "t")))))
	addRecv(nfnlSend(nfBatch(60, 1, nlMsg(nftMsg(linux.NFT_MSG_NEWTABLE), nlReq|nlAck|nlCreate, 61, nfInetFam, 0, nlaStr(linux.NFTA_TABLE_NAME, "t")))))
	// An IPv4 table and its deletion, then the deletion of the inet table.
	addRecv(nfnlSend(nfBatch(70, linux.NFNL_SUBSYS_NFTABLES,
		nlMsg(nftMsg(linux.NFT_MSG_NEWTABLE), nlReq|nlAck|nlCreate, 71, nfIPv4Fam, 0, nlaStr(linux.NFTA_TABLE_NAME, "v4"), nlaBE32(linux.NFTA_TABLE_FLAGS, linux.NFT_TABLE_F_DORMANT)),
	)))
	addRecv(nfnlSend(nlMsg(nftMsg(linux.NFT_MSG_GETTABLE), nlReq|nlDump, 72, 0, 0)))
	addRecv(nfnlSend(nfBatch(80, linux.NFNL_SUBSYS_NFTABLES,
		nlMsg(nftMsg(linux.NFT_MSG_DELTABLE), nlReq|nlAck, 81, nfIPv4Fam, 0, nlaStr(linux.NFTA_TABLE_NAME, "v4")),
		nlMsg(nftMsg(linux.NFT_MSG_DELTABLE), nlReq|nlAck, 82, nfIPv4Fam, 0, nlaStr(linux.NFTA_TABLE_NAME, "v4")),
		nlMsg(nftMsg(linux.NFT_MSG_DESTROYTABLE), nlReq|nlAck, 83, nfIPv4Fam, 0, nlaStr(linux.NFTA_TABLE_NAME, "v4")),
		nlMsg(nftMsg(linux.NFT_MSG_DELTABLE), nlReq|nlAck, 84, nfInetFam, 0, nlaStr(linux.NFTA_TABLE_NAME, "filter")),
	)))
	addRecv(nfnlSend(nfBatch(90, linux.NFNL_SUBSYS_NFTABLES,
		nlMsg(nftMsg(linux.NFT_MSG_DELTABLE), nlReq|nlAck, 91, nfInetFam, 0, nlaStr(linux.NFTA_TABLE_NAME, "filter")),
	)))
	addRecv(nfnlSend(nlMsg(nftMsg(linux.NFT_MSG_GETTABLE), nlReq|nlDump, 92, 0, 0)))
	addRecv(nfnlSend(nlMsg(nftMsg(linux.NFT_MSG_GETGEN), nlReq, 93, 0, 0)))

	// ctnetlink: the connection table is empty.
	ct := func(msgType uint16) uint16 { return uint16(linux.NFNL_SUBSYS_CTNETLINK)<<8 | msgType }
	tuple := nlaNested(1,
		nlaNested(1, nla(1, []byte{10, 0, 0, 1}), nla(2, []byte{10, 0, 0, 2})),
		nlaNested(2, nla(1, []byte{17}), nla(2, []byte{0x04, 0xd2}), nla(3, []byte{0x13, 0x88})))
	addRecv(nfnlSend(nlMsg(ct(1), nlReq|nlDump, 100, 2, 0)))
	addRecv(nfnlSend(nlMsg(ct(1), nlReq|nlAck, 101, 2, 0)))
	addRecv(nfnlSend(nlMsg(ct(1), nlReq|nlAck, 102, 2, 0, tuple)))
	addRecv(nfnlSend(nlMsg(ct(2), nlReq|nlAck, 103, 2, 0, tuple)))
	addRecv(nfnlSend(nlMsg(ct(2), nlReq|nlAck, 104, 2, 0, nlaBE32(8, 5))))
	addRecv(nfnlSend(nlMsg(ct(0), nlReq|nlAck, 105, 2, 0)))
	addRecv(nfnlSend(nlMsg(uint16(linux.NFNL_SUBSYS_CTNETLINK_EXP)<<8|1, nlReq|nlDump, 106, 2, 0)))
	addRecv(nfnlSend(nlMsg(uint16(linux.NFNL_SUBSYS_CTNETLINK_EXP)<<8|1, nlReq|nlAck, 107, 2, 0)))
	addRecv(nfnlSend(nlMsg(uint16(linux.NFNL_SUBSYS_QUEUE)<<8|1, nlReq|nlAck, 108, 2, 0)))
	return lines
}
