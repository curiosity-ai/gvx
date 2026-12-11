package main

// Golden data for pkg/ipset. The generator writes "op args => result" lines
// and runs each op on the real package; tests/Gvx.Tests/IpsetGoldenTests.cs
// replays them on the port. Hash sets always get an initval, because Go
// draws a random one otherwise.

import (
	"bufio"
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"z.gfire.dev/gvx/pkg/ipset"
)

func init() { registerGolden("ipset", goldenIpset) }

type ipsetEnv struct {
	w    *bufio.Writer
	r    *ipset.Registry
	now  time.Duration
	dump *ipset.Dump
}

func ipsetErr(err error) string {
	if err == nil {
		return "ok"
	}
	return err.Error()
}

func ipsetAddr(s string) ipset.Addr {
	var a ipset.Addr
	copy(a[:], nftUnhex(s))
	return a
}

func ipsetKV(f []string) map[string]string {
	m := map[string]string{}
	for _, kv := range f {
		k, v, _ := strings.Cut(kv, "=")
		m[k] = v
	}
	return m
}

func ipsetElem(f []string) ipset.Element {
	var e ipset.Element
	for k, v := range ipsetKV(f) {
		switch k {
		case "ip":
			e.Has |= ipset.HasIP
			e.IP = ipsetAddr(v)
		case "ipto":
			e.Has |= ipset.HasIPTo
			e.IPTo = ipsetAddr(v)
		case "ip2":
			e.Has |= ipset.HasIP2
			e.IP2 = ipsetAddr(v)
		case "ip2to":
			e.Has |= ipset.HasIP2To
			e.IP2To = ipsetAddr(v)
		case "cidr":
			e.Has |= ipset.HasCIDR
			e.CIDR = uint8(nftU(v))
		case "cidr2":
			e.Has |= ipset.HasCIDR2
			e.CIDR2 = uint8(nftU(v))
		case "port":
			e.Has |= ipset.HasPort
			e.Port = uint16(nftU(v))
		case "portto":
			e.Has |= ipset.HasPortTo
			e.PortTo = uint16(nftU(v))
		case "proto":
			e.Has |= ipset.HasProto
			e.Proto = uint8(nftU(v))
		case "name":
			e.Has |= ipset.HasName
			e.Name = v
		case "nameref":
			e.Has |= ipset.HasNameRef
			e.NameRef = v
		case "cadt":
			e.Has |= ipset.HasCadtFlags
			e.CadtFlags = uint32(nftU(v))
		case "timeout":
			e.Has |= ipset.HasTimeout
			e.Timeout = uint32(nftU(v))
		case "pkts":
			e.Has |= ipset.HasPackets
			e.Packets = nftU(v)
		case "bytes":
			e.Has |= ipset.HasBytes
			e.Bytes = nftU(v)
		case "comment":
			e.Has |= ipset.HasComment
			e.Comment = v
		case "mark":
			e.Has |= ipset.HasSkbMark
			e.SkbMark = nftU(v)
		case "prio":
			e.Has |= ipset.HasSkbPrio
			e.SkbPrio = uint32(nftU(v))
		case "queue":
			e.Has |= ipset.HasSkbQueue
			e.SkbQueue = uint16(nftU(v))
		}
	}
	return e
}

func ipsetFmtElem(e ipset.Element) string {
	return fmt.Sprintf("{h=%x ip=%s ipto=%s ip2=%s ip2to=%s c=%d c2=%d p=%d pt=%d pr=%d n=[%s] nr=[%s] cf=%d t=%d pk=%d b=%d cm=[%s] m=%d pri=%d q=%d}",
		uint32(e.Has), tcpHex(e.IP[:]), tcpHex(e.IPTo[:]), tcpHex(e.IP2[:]), tcpHex(e.IP2To[:]), e.CIDR, e.CIDR2, e.Port, e.PortTo, e.Proto,
		e.Name, e.NameRef, e.CadtFlags, e.Timeout, e.Packets, e.Bytes, e.Comment, e.SkbMark, e.SkbPrio, e.SkbQueue)
}

func ipsetFmtHead(h ipset.Head) string {
	return fmt.Sprintf("hash=%t/%d/%d/%s/%t nm=%d bucket=%t/%d/%d port=%t/%d/%d size=%t/%d refs=%d mem=%d elems=%d timeout=%t/%d cadt=%d",
		h.HasHash, h.HashSize, h.MaxElem, tcpHex(h.Bitmask[:]), h.HasBitmask, h.Netmask, h.HasBucket, h.BucketSize, h.InitVal,
		h.HasPort, h.PortFrom, h.PortTo, h.HasSize, h.Size, h.References, h.MemSize, h.Elements, h.HasTimeout, h.Timeout, h.CadtFlags)
}

func ipsetFmtInfo(i ipset.SetInfo) string {
	return fmt.Sprintf("%s/%s/%d/%d/%d", i.Name, i.TypeName, i.Family, i.Revision, i.Index)
}

func ipsetPkt(m map[string]string) ipset.Packet {
	p := ipset.Packet{Family: uint8(nftU(m["fam"])), Src: ipsetAddr(m["src"]), Dst: ipsetAddr(m["dst"]),
		SrcPort: uint16(nftU(m["sp"])), DstPort: uint16(nftU(m["dp"])), Proto: uint8(nftU(m["proto"])), PortsOK: m["ok"] == "1",
		Len: uint32(nftU(m["len"]))}
	return p
}

func ipsetOpt(m map[string]string) ipset.KOpt {
	n := func(k string) uint64 {
		if v, ok := m[k]; ok {
			return nftU(v)
		}
		return 0
	}
	o := ipset.KOpt{Dim: uint8(n("dim")), Flags: uint32(n("flags")), CmdFlags: uint32(n("cmd")), Timeout: ipset.NoTimeout}
	if _, ok := m["timeout"]; ok {
		o.Timeout = uint32(n("timeout"))
	}
	o.PacketsOp, o.PacketsValue = uint8(n("pop")), n("pval")
	o.BytesOp, o.BytesValue = uint8(n("bop")), n("bval")
	return o
}

func (e *ipsetEnv) run(line string) {
	fmt.Fprintf(e.w, "%s => %s\n", line, e.exec(strings.Fields(line)))
}

func (e *ipsetEnv) exec(f []string) string {
	switch f[0] {
	case "reg":
		e.now = time.Second
		e.r = ipset.NewRegistry(int(nftI(f[1])), func() time.Duration { return e.now })
		return fmt.Sprintf("%d", e.r.Len())
	case "adv":
		e.now += time.Duration(nftI(f[1]))
		return "ok"
	case "create":
		p := &ipset.CreateParams{Name: f[1], TypeName: f[2], Family: uint8(nftU(f[3])), Revision: uint8(nftU(f[4])), Exist: f[5] == "1"}
		for k, v := range ipsetKV(f[6:]) {
			switch k {
			case "hashsize":
				p.Given |= ipset.GivenHashSize
				p.HashSize = uint32(nftU(v))
			case "maxelem":
				p.Given |= ipset.GivenMaxElem
				p.MaxElem = uint32(nftU(v))
			case "initval":
				p.Given |= ipset.GivenInitVal
				p.InitVal = uint32(nftU(v))
			case "bucket":
				p.Given |= ipset.GivenBucketSize
				p.BucketSize = uint8(nftU(v))
			case "netmask":
				p.Given |= ipset.GivenNetmask
				p.Netmask = uint8(nftU(v))
			case "bitmask":
				p.Given |= ipset.GivenBitmask
				p.Bitmask = ipsetAddr(v)
			case "timeout":
				p.Given |= ipset.GivenTimeout
				p.Timeout = uint32(nftU(v))
			case "cadt":
				p.Given |= ipset.GivenCadtFlags
				p.CadtFlags = uint32(nftU(v))
			case "pfrom":
				p.Given |= ipset.GivenPortFrom
				p.PortFrom = uint16(nftU(v))
			case "pto":
				p.Given |= ipset.GivenPortTo
				p.PortTo = uint16(nftU(v))
			case "size":
				p.Given |= ipset.GivenSize
				p.Size = uint32(nftU(v))
			}
		}
		return ipsetErr(e.r.Create(p))
	case "destroy":
		return ipsetErr(e.r.Destroy(f[1], f[2] == "1", f[3] == "1"))
	case "flush":
		return ipsetErr(e.r.Flush(f[1], f[2] == "1"))
	case "rename":
		return ipsetErr(e.r.Rename(f[1], f[2]))
	case "swap":
		return ipsetErr(e.r.Swap(f[1], f[2]))
	case "lookup":
		id, fam, ok := e.r.Lookup(f[1])
		return fmt.Sprintf("%d %d %t", id, fam, ok)
	case "family":
		fam, ok := e.r.Family(f[1])
		return fmt.Sprintf("%d %t", fam, ok)
	case "info":
		i, err := e.r.Info(f[1])
		return ipsetFmtInfo(i) + " " + ipsetErr(err)
	case "nameof":
		n, ok := e.r.NameByIndex(ipset.ID(nftU(f[1])))
		return fmt.Sprintf("[%s] %t", n, ok)
	case "len":
		return strconv.Itoa(e.r.Len())
	case "getref":
		return strconv.FormatBool(e.r.GetRef(ipset.ID(nftU(f[1]))))
	case "putref":
		e.r.PutRef(ipset.ID(nftU(f[1])))
		return "ok"
	case "uadt":
		el := ipsetElem(f[4:])
		return strconv.Itoa(e.r.Uadt(f[1], ipset.Adt(nftU(f[2])), &el, uint32(nftU(f[3]))))
	case "kt", "ka", "kd":
		// kt id pkt... | opt...
		i := 2
		for i < len(f) && f[i] != "|" {
			i++
		}
		pkt := ipsetPkt(ipsetKV(f[2:i]))
		o := ipsetOpt(ipsetKV(f[i+1:]))
		id := ipset.ID(nftU(f[1]))
		var ret int
		switch f[0] {
		case "kt":
			ret = e.r.Test(id, &pkt, &o)
		case "ka":
			ret = e.r.Add(id, &pkt, &o)
		default:
			ret = e.r.Del(id, &pkt, &o)
		}
		return fmt.Sprintf("%d %d/%d/%d/%d", ret, o.SkbInfo.Mark, o.SkbInfo.MarkMask, o.SkbInfo.Prio, o.SkbInfo.Queue)
	case "dump", "head":
		d, err := e.r.NewDump(f[1], f[2] == "1")
		if err != nil {
			return ipsetErr(err)
		}
		defer d.Close()
		var out []string
		for {
			info, head, ok, err := d.Next()
			if err != nil {
				out = append(out, ipsetErr(err))
				break
			}
			if !ok {
				break
			}
			line := ipsetFmtInfo(info) + " " + ipsetFmtHead(head)
			if f[0] == "dump" {
				c := d.Cursor()
				for {
					el, ok := c.Peek()
					if !ok {
						break
					}
					line += " " + ipsetFmtElem(el)
					c.Advance()
				}
			}
			out = append(out, line)
		}
		return orDash(strings.Join(out, " | "))
	case "dopen":
		d, err := e.r.NewDump(f[1], f[2] == "1")
		e.dump = d
		return ipsetErr(err)
	case "dnext":
		info, head, ok, err := e.dump.Next()
		return fmt.Sprintf("%s %s %t %s", ipsetFmtInfo(info), ipsetFmtHead(head), ok, ipsetErr(err))
	case "dpeek":
		el, ok := e.dump.Cursor().Peek()
		return fmt.Sprintf("%t %s", ok, ipsetFmtElem(el))
	case "dadv":
		e.dump.Cursor().Advance()
		return "ok"
	case "drel":
		e.dump.Release()
		return "ok"
	case "dclose":
		e.dump.Close()
		return "ok"
	case "findtype":
		lo, hi, err := ipset.FindType(f[1], uint8(nftU(f[2])))
		return fmt.Sprintf("%d %d %s", lo, hi, ipsetErr(err))
	case "module":
		m := ipset.NewModule()
		m.SetMaxSets(int32(nftI(f[1])))
		r := ipset.ForStack(nil, m)
		return fmt.Sprintf("%d %d", m.MaxSets(), r.Len())
	}
	panic("unknown ipset op " + f[0])
}

func ipsetA4(a, b, c, d byte) string { return tcpHex([]byte{a, b, c, d}) }

func (e *ipsetEnv) scenarios() {
	for _, t := range []string{"hash:ip", "hash:net", "hash:ip,port", "hash:net,port", "hash:ip,port,ip", "hash:ip,port,net", "hash:net,net", "bitmap:port", "list:set", "hash:mac"} {
		for _, fam := range []string{"0", "2", "10", "7"} {
			e.run(fmt.Sprintf("findtype %s %s", t, fam))
		}
	}
	for _, n := range []string{"0", "-5", "10", "70000"} {
		e.run("module " + n)
	}
	// Registry management.
	e.run("reg 2")
	e.run("create a hash:ip 2 6 0 initval=1")
	e.run("create a hash:ip 2 6 0 initval=1")
	e.run("create a hash:ip 2 6 1 initval=1")
	e.run("create a hash:ip 2 6 1 initval=1 timeout=5")
	e.run("create b hash:ip 2 7 0 initval=1")
	e.run("create b hash:ip 7 6 0 initval=1")
	e.run("create b hash:net 2 2 0 initval=1")
	e.run("create c bitmap:port 2 3 0 pfrom=100 pto=10")
	e.run("create d bitmap:port 2 3 0 pfrom=100")
	e.run("create d list:set 0 3 0 size=2")
	e.run("len")
	for _, n := range []string{"a", "b", "c", "d", "x"} {
		e.run("lookup " + n)
		e.run("info " + n)
		e.run("family " + n)
	}
	for _, id := range []string{"0", "1", "2", "3", "4", "65535"} {
		e.run("nameof " + id)
	}
	e.run("rename a b")
	e.run("rename x y")
	e.run("rename a a2")
	e.run("swap a2 b")
	e.run("swap a2 x")
	e.run("swap x a2")
	e.run("swap a2 c")
	e.run("getref 0")
	e.run("getref 9")
	e.run("rename a2 a3")
	e.run("destroy a2 0 0")
	e.run("putref 0")
	e.run("destroy a2 0 0")
	e.run("destroy a2 0 0")
	e.run("destroy a2 0 1")
	e.run("getref 1")
	e.run("destroy - 1 0")
	e.run("putref 1")
	e.run("flush - 1")
	e.run("flush zz 0")
	e.run("dump - 0")
	e.run("destroy - 1 0")
	e.run("dump - 0")
	e.run("dump zz 1")

	// Every hash type with options, adds, tests, deletes, and listings.
	e.run("reg 0")
	e.run("create ip hash:ip 2 6 0 initval=7 hashsize=100 maxelem=20 cadt=120 timeout=10")
	e.run("create ip6 hash:ip 10 6 0 initval=7 netmask=64")
	e.run("create ipnm hash:ip 2 5 0 initval=7 netmask=24")
	e.run("create ipbm hash:ip 2 6 0 initval=7 bitmask=ffff00ff")
	e.run("create ipbad hash:ip 2 6 0 initval=7 bitmask=ffff00ff netmask=8")
	e.run("create ipbad hash:ip 2 6 0 initval=7 netmask=33")
	e.run("create ipbad hash:ip 2 6 0 initval=7 bitmask=00000000")
	e.run("create net hash:net 2 7 0 initval=9 bucket=5")
	e.run("create net6 hash:net 10 7 0 initval=9 bucket=1 cadt=8")
	e.run("create ipport hash:ip,port 2 7 0 initval=3 cadt=8")
	e.run("create netport hash:net,port 2 8 0 initval=3 cadt=16")
	e.run("create ipportip hash:ip,port,ip 2 6 0 initval=3")
	e.run("create ipportnet hash:ip,port,net 2 8 0 initval=3")
	e.run("create netnet hash:net,net 2 4 0 initval=3 bitmask=ffffff00")
	e.run("create bm bitmap:port 2 3 0 pfrom=1000 pto=1010 cadt=88 timeout=3")
	e.run("create ls list:set 0 3 0 size=5 cadt=8")
	e.run("create ls2 list:set 0 3 0 size=0 cadt=32 timeout=4")
	adds := []string{
		"uadt ip 0 0 ip=" + ipsetA4(10, 0, 0, 1),
		"uadt ip 0 0 ip=" + ipsetA4(10, 0, 0, 1),
		"uadt ip 0 1 ip=" + ipsetA4(10, 0, 0, 1) + " timeout=3 pkts=5 bytes=50 comment=hello mark=4294967298 prio=7 queue=3",
		"uadt ip 0 0 ip=" + ipsetA4(10, 0, 1, 0) + " cidr=30",
		"uadt ip 0 0 ip=" + ipsetA4(10, 0, 2, 0) + " ipto=" + ipsetA4(10, 0, 1, 250),
		"uadt ip 0 0 ip=" + ipsetA4(10, 0, 3, 0) + " ipto=" + ipsetA4(10, 0, 3, 40),
		"uadt ip 0 0 ip=00000000",
		"uadt ip 0 0 ip=" + ipsetA4(10, 0, 0, 9) + " cidr=33",
		"uadt ip 2 0 ip=" + ipsetA4(10, 0, 0, 1),
		"uadt ip 2 0 ip=" + ipsetA4(10, 0, 0, 2),
		"uadt ip 1 0 ip=" + ipsetA4(10, 0, 1, 1),
		"uadt ip 1 0 ip=" + ipsetA4(10, 0, 1, 1),
		"uadt ip 0 0 port=5",
		"uadt ip6 0 0 ip=20010db8000000000000000000000001",
		"uadt ip6 0 0 ip=20010db8000000010000000000000001 cidr=64",
		"uadt ip6 0 0 ip=20010db8000000010000000000000001 cidr=60",
		"uadt ip6 0 0 ip=20010db8000000020000000000000001 ipto=20010db8000000020000000000000005",
		"uadt ip6 2 0 ip=20010db800000000ffffffffffffffff",
		"uadt ipnm 0 0 ip=" + ipsetA4(192, 168, 1, 77),
		"uadt ipnm 0 0 ip=" + ipsetA4(192, 168, 1, 0) + " ipto=" + ipsetA4(192, 168, 4, 9),
		"uadt ipnm 2 0 ip=" + ipsetA4(192, 168, 3, 200),
		"uadt ipnm 0 0 ip=" + ipsetA4(0, 0, 0, 255),
		"uadt ipbm 0 0 ip=" + ipsetA4(1, 2, 3, 4),
		"uadt ipbm 2 0 ip=" + ipsetA4(1, 2, 99, 4),
		"uadt net 0 0 ip=" + ipsetA4(10, 1, 0, 0) + " cidr=16",
		"uadt net 0 0 ip=" + ipsetA4(10, 1, 2, 0) + " cidr=24 cadt=4",
		"uadt net 0 0 ip=" + ipsetA4(10, 2, 0, 1) + " ipto=" + ipsetA4(10, 2, 0, 20),
		"uadt net 0 0 ip=" + ipsetA4(0, 0, 0, 0) + " ipto=" + ipsetA4(255, 255, 255, 255),
		"uadt net 0 0 ip=" + ipsetA4(10, 9, 9, 9),
		"uadt net 2 0 ip=" + ipsetA4(10, 1, 5, 5),
		"uadt net 2 0 ip=" + ipsetA4(10, 1, 2, 5),
		"uadt net 2 0 ip=" + ipsetA4(10, 1, 2, 5) + " cadt=4",
		"uadt net 2 0 ip=" + ipsetA4(10, 1, 0, 0) + " cidr=16",
		"uadt net 2 0 ip=" + ipsetA4(10, 2, 0, 9),
		"uadt net 1 0 ip=" + ipsetA4(10, 1, 2, 0) + " cidr=24",
		"uadt net 2 0 ip=" + ipsetA4(10, 1, 2, 5),
		"uadt net6 0 0 ip=20010db8000000000000000000000000 cidr=32 pkts=9",
		"uadt net6 0 0 ip=20010db8000000000000000000000000 cidr=32 ipto=20010db8000000000000000000000009",
		"uadt net6 2 0 ip=20010db8000000000000000000000077",
		"uadt ipport 0 0 ip=" + ipsetA4(10, 0, 0, 1) + " port=80 proto=6",
		"uadt ipport 0 0 ip=" + ipsetA4(10, 0, 0, 1) + " port=90 portto=85 proto=17 bytes=1000",
		"uadt ipport 0 0 ip=" + ipsetA4(10, 0, 0, 1) + " port=3 proto=1",
		"uadt ipport 0 0 ip=" + ipsetA4(10, 0, 0, 1) + " port=3 proto=47",
		"uadt ipport 0 0 ip=" + ipsetA4(10, 0, 0, 1) + " port=3",
		"uadt ipport 0 0 ip=" + ipsetA4(10, 0, 0, 1) + " port=3 proto=0",
		"uadt ipport 0 0 ip=" + ipsetA4(10, 0, 0, 1) + " proto=6",
		"uadt ipport 0 0 ip=00000000 port=3 proto=6",
		"uadt ipport 2 0 ip=" + ipsetA4(10, 0, 0, 1) + " port=87 proto=17",
		"uadt ipport 2 0 ip=" + ipsetA4(10, 0, 0, 1) + " port=87 proto=6",
		"uadt ipport 0 0 ip=" + ipsetA4(10, 0, 0, 1) + " ipto=" + ipsetA4(10, 0, 0, 3) + " port=22 portto=23 proto=6",
		"uadt netport 0 0 ip=" + ipsetA4(172, 16, 0, 0) + " cidr=12 port=443 proto=6 comment=web",
		"uadt netport 0 0 ip=" + ipsetA4(172, 16, 0, 0) + " cidr=12 port=443 proto=6 comment=again",
		"uadt netport 0 1 ip=" + ipsetA4(172, 16, 0, 0) + " cidr=12 port=443 proto=6 comment=again",
		"uadt netport 2 0 ip=" + ipsetA4(172, 20, 1, 1) + " port=443 proto=6",
		"uadt netport 2 0 ip=" + ipsetA4(172, 20, 1, 1) + " port=444 proto=6",
		"uadt ipportip 0 0 ip=" + ipsetA4(1, 1, 1, 1) + " port=53 proto=17 ip2=" + ipsetA4(2, 2, 2, 2),
		"uadt ipportip 0 0 ip=" + ipsetA4(1, 1, 1, 1) + " port=53 proto=17",
		"uadt ipportip 2 0 ip=" + ipsetA4(1, 1, 1, 1) + " port=53 proto=17 ip2=" + ipsetA4(2, 2, 2, 2),
		"uadt ipportnet 0 0 ip=" + ipsetA4(1, 1, 1, 1) + " port=53 proto=17 ip2=" + ipsetA4(3, 3, 0, 0) + " cidr2=16",
		"uadt ipportnet 0 0 ip=" + ipsetA4(1, 1, 1, 1) + " port=53 proto=17 ip2=" + ipsetA4(3, 4, 0, 0) + " ip2to=" + ipsetA4(3, 4, 1, 3),
		"uadt ipportnet 2 0 ip=" + ipsetA4(1, 1, 1, 1) + " port=53 proto=17 ip2=" + ipsetA4(3, 3, 9, 9),
		"uadt ipportnet 2 0 ip=" + ipsetA4(1, 1, 1, 1) + " port=53 proto=17 ip2=" + ipsetA4(3, 4, 1, 2),
		"uadt netnet 0 0 ip=" + ipsetA4(10, 0, 0, 0) + " cidr=8 ip2=" + ipsetA4(192, 168, 0, 0) + " cidr2=16",
		"uadt netnet 0 0 ip=" + ipsetA4(10, 0, 0, 0) + " cidr=8 ip2=" + ipsetA4(192, 168, 0, 0) + " cidr2=16",
		"uadt netnet 2 0 ip=" + ipsetA4(10, 3, 3, 3) + " ip2=" + ipsetA4(192, 168, 7, 7),
		"uadt netnet 2 0 ip=" + ipsetA4(11, 3, 3, 3) + " ip2=" + ipsetA4(192, 168, 7, 7),
		"uadt bm 0 0 port=1000",
		"uadt bm 0 0 port=1005 portto=1002 pkts=2 bytes=3 mark=99",
		"uadt bm 0 0 port=1011",
		"uadt bm 0 0 port=1005 portto=999",
		"uadt bm 0 0 port=1009 portto=1012",
		"uadt bm 0 0 ip=" + ipsetA4(1, 1, 1, 1),
		"uadt bm 2 0 port=1003",
		"uadt bm 2 0 port=1009",
		"uadt bm 1 0 port=1003",
		"uadt ls 0 0 name=ip",
		"uadt ls 0 0 name=net",
		"uadt ls 0 0 name=ipport cadt=1 nameref=net",
		"uadt ls 0 0 name=bm nameref=ip",
		"uadt ls 0 0 name=ls2",
		"uadt ls 0 0 name=nope",
		"uadt ls 0 0 name=ip",
		"uadt ls 0 1 name=ip",
		"uadt ls 0 0 name=netnet nameref=nope",
		"uadt ls 0 0 name=netnet cadt=1",
		"uadt ls 0 0 name=netnet nameref=ip6",
		"uadt ls 0 0 name=ip6",
		"uadt ls 0 0 name=netport",
		"uadt ls 2 0 name=ipport cadt=1 nameref=net",
		"uadt ls 2 0 name=bm nameref=ip",
		"uadt ls 2 0 name=bm nameref=net",
		"uadt ls 2 0 name=ip",
		"uadt ls 2 0 name=netnet",
		"uadt ls 0 0",
		"uadt ls 0 0 name=ip pkts=1",
		"uadt ls2 0 0 name=ip timeout=2",
		"uadt ls2 0 0 name=net",
		"uadt ls2 0 0 name=ipport",
		"uadt ls2 0 0 name=netport",
		"uadt ls2 0 0 name=ipportip",
		"uadt ls2 0 0 name=netnet cadt=1 nameref=ipport",
		"uadt ls2 0 0 name=bm cadt=1 nameref=ipport",
		"uadt ls2 0 0 name=ip6",
		"uadt nope 0 0 ip=00",
	}
	for _, a := range adds {
		e.run(a)
	}
	e.run("dump - 0")
	e.run("rename ip ip9")
	e.run("destroy ip 0 0")
	e.run("swap ls ls2")
	e.run("adv 2500000000")
	e.run("dump - 0")
	e.run("uadt ls2 1 0 name=net cadt=1 nameref=ipport")
	e.run("uadt ls2 1 0 name=net nameref=ip")
	e.run("uadt ls2 1 0 name=bm nameref=ip")
	e.run("uadt ls2 1 0 name=nope")
	e.run("uadt ls2 1 0 name=ip6")
	e.run("uadt ls2 1 0 name=net")
	e.run("adv 2000000000")
	e.run("uadt ip 0 0 ip=" + ipsetA4(10, 0, 0, 7))
	e.run("dump - 0")
	// Packets.
	pk := func(fam string, src, dst string, sp, dp int, proto int, ok bool, l int) string {
		o := "0"
		if ok {
			o = "1"
		}
		return fmt.Sprintf("fam=%s src=%s dst=%s sp=%d dp=%d proto=%d ok=%s len=%d", fam, src, dst, sp, dp, proto, o, l)
	}
	for id := 0; id < 18; id++ {
		for _, p := range []string{
			pk("2", ipsetA4(10, 0, 0, 1), ipsetA4(10, 0, 0, 2), 80, 87, 17, true, 100),
			pk("2", ipsetA4(10, 1, 2, 3), ipsetA4(10, 0, 0, 1), 1000, 1003, 6, true, 60),
			pk("2", ipsetA4(1, 1, 1, 1), ipsetA4(3, 3, 1, 1), 53, 53, 17, false, 70),
			pk("10", "20010db8000000000000000000000001", "20010db8000000010000000000000009", 5, 6, 6, true, 80),
			pk("2", ipsetA4(0, 0, 0, 0), ipsetA4(0, 0, 0, 0), 1, 2, 6, true, 40),
		} {
			for _, o := range []string{"dim=3 flags=2 cmd=0", "dim=3 flags=14 cmd=0", "dim=1 flags=0 cmd=128", "dim=6 flags=6 cmd=40 pop=1 pval=1 bop=4 bval=10",
				"dim=6 flags=2 cmd=8 timeout=1", "dim=6 flags=0 cmd=16", "dim=0 flags=2 cmd=0", "dim=6 flags=2 cmd=32 pop=3 pval=3"} {
				for _, op := range []string{"kt", "ka", "kt", "kd", "kt"} {
					e.run(fmt.Sprintf("%s %d %s | %s", op, id, p, o))
				}
			}
		}
	}
	e.run("dump - 0")
	// A listing in progress keeps its slots while elements change.
	e.run("reg 0")
	e.run("create h hash:ip 2 6 0 initval=1 cadt=8")
	for i := 0; i < 100; i++ {
		e.run(fmt.Sprintf("uadt h 0 0 ip=%s pkts=%d", ipsetA4(10, 0, byte(i/256), byte(i)), i))
	}
	e.run("dopen h 1")
	e.run("dnext")
	for i := 0; i < 5; i++ {
		e.run("dpeek")
		e.run("dadv")
	}
	for i := 0; i < 80; i++ {
		e.run(fmt.Sprintf("uadt h 1 0 ip=%s", ipsetA4(10, 0, 0, byte(i))))
	}
	e.run(fmt.Sprintf("uadt h 0 0 ip=%s", ipsetA4(10, 9, 9, 9)))
	e.run("destroy h 0 0")
	e.run("swap h h")
	for i := 0; i < 5; i++ {
		e.run("dpeek")
		e.run("dadv")
	}
	e.run("flush h 0")
	e.run("dpeek")
	e.run("dnext")
	e.run("dclose")
	e.run("head h 1")
	e.run("dump h 1")
	// A big range crosses the chunk size, and a full set with forceadd.
	e.run("create big hash:ip 2 6 0 initval=1 maxelem=40000")
	e.run("uadt big 0 0 ip=" + ipsetA4(10, 0, 0, 0) + " cidr=17")
	e.run("head big 1")
	e.run("uadt big 1 0 ip=" + ipsetA4(10, 0, 0, 0) + " ipto=" + ipsetA4(10, 0, 127, 255))
	e.run("head big 1")
	e.run("create full hash:ip 2 6 0 initval=1 maxelem=3 cadt=32")
	e.run("create full2 hash:ip 2 6 0 initval=1 maxelem=3 timeout=1")
	for i := 0; i < 6; i++ {
		e.run(fmt.Sprintf("uadt full 0 0 ip=%s", ipsetA4(10, 0, 0, byte(i+1))))
		e.run(fmt.Sprintf("uadt full2 0 0 ip=%s", ipsetA4(10, 0, 0, byte(i+1))))
		e.run("adv 400000000")
	}
	e.run("dump full 1")
	e.run("dump full2 1")
	e.run("create lf list:set 0 3 0 size=4 cadt=32")
	for _, n := range []string{"full", "full2", "big"} {
		e.run("uadt lf 0 0 name=" + n)
	}
	e.run("create e1 hash:net 2 7 0 initval=1")
	e.run("create e2 hash:net 2 7 0 initval=1")
	e.run("uadt lf 0 0 name=e1")
	e.run("uadt lf 0 0 name=e2")
	e.run("uadt lf 0 0 name=e2 nameref=big cadt=1")
	e.run("dump lf 1")
	e.run("destroy e2 0 0")
	e.run("flush lf 0")
	e.run("destroy e2 0 0")

	// Random operations on many sets.
	r := rand.New(rand.NewPCG(77, 99))
	types := []struct {
		name string
		rev  int
	}{{"hash:ip", 6}, {"hash:net", 7}, {"hash:ip,port", 7}, {"hash:net,port", 8}, {"hash:ip,port,ip", 6}, {"hash:ip,port,net", 8}, {"hash:net,net", 4}, {"bitmap:port", 3}, {"list:set", 3}}
	randAddr := func() string { return ipsetA4(10, byte(r.IntN(2)), byte(r.IntN(3)), byte(r.IntN(8))) }
	for sc := 0; sc < 40; sc++ {
		e.run("reg 4")
		var names []string
		for i := 0; i < 6; i++ {
			t := types[r.IntN(len(types))]
			name := fmt.Sprintf("s%d", i)
			names = append(names, name)
			opts := fmt.Sprintf("initval=%d", r.IntN(100))
			if r.IntN(3) == 0 {
				opts += fmt.Sprintf(" timeout=%d", r.IntN(4))
			}
			opts += fmt.Sprintf(" cadt=%d", []int{0, 8, 16, 64, 32, 88}[r.IntN(6)])
			// A small maxelem keeps ranges from filling the listing.
			opts += fmt.Sprintf(" maxelem=%d", 1+r.IntN(40))
			if t.name == "bitmap:port" {
				opts += " pfrom=10 pto=40"
			}
			if t.name == "list:set" {
				opts += fmt.Sprintf(" size=%d", r.IntN(8))
			}
			if r.IntN(4) == 0 && (t.name == "hash:ip" || t.name == "hash:ip,port") {
				opts += fmt.Sprintf(" netmask=%d", 24+r.IntN(9))
			}
			fam := "2"
			if t.name == "list:set" {
				fam = "0"
			}
			e.run(fmt.Sprintf("create %s %s %s %d %d %s", name, t.name, fam, t.rev-r.IntN(2), r.IntN(2), opts))
		}
		for op := 0; op < 60; op++ {
			name := names[r.IntN(len(names))]
			var parts []string
			if r.IntN(5) != 0 {
				parts = append(parts, "ip="+randAddr())
			}
			if r.IntN(4) == 0 {
				parts = append(parts, "ipto="+randAddr())
			}
			if r.IntN(3) == 0 {
				parts = append(parts, fmt.Sprintf("cidr=%d", 24+r.IntN(9)))
			}
			if r.IntN(2) == 0 {
				parts = append(parts, "ip2="+randAddr())
			}
			if r.IntN(4) == 0 {
				parts = append(parts, fmt.Sprintf("cidr2=%d", 28+r.IntN(5)))
			}
			if r.IntN(3) != 0 {
				parts = append(parts, fmt.Sprintf("port=%d proto=%d", 10+r.IntN(35), []int{6, 17, 1, 47}[r.IntN(4)]))
			}
			if r.IntN(5) == 0 {
				parts = append(parts, fmt.Sprintf("portto=%d", 10+r.IntN(35)))
			}
			if r.IntN(4) == 0 {
				parts = append(parts, "name="+names[r.IntN(len(names))])
			}
			if r.IntN(6) == 0 {
				parts = append(parts, fmt.Sprintf("cadt=%d nameref=%s", r.IntN(2)*5, names[r.IntN(len(names))]))
			}
			if r.IntN(5) == 0 {
				parts = append(parts, fmt.Sprintf("timeout=%d", r.IntN(5)))
			}
			if r.IntN(6) == 0 {
				parts = append(parts, fmt.Sprintf("pkts=%d bytes=%d", r.IntN(9), r.IntN(999)))
			}
			if r.IntN(6) == 0 {
				parts = append(parts, fmt.Sprintf("comment=c%d", r.IntN(9)))
			}
			if r.IntN(8) == 0 {
				parts = append(parts, fmt.Sprintf("mark=%d", r.Uint64()))
			}
			e.run(fmt.Sprintf("uadt %s %d %d %s", name, r.IntN(3), r.IntN(2), strings.Join(parts, " ")))
			if r.IntN(10) == 0 {
				e.run(fmt.Sprintf("adv %d", r.IntN(3_000_000_000)))
			}
			if r.IntN(8) == 0 {
				p := pk("2", randAddr(), randAddr(), 10+r.IntN(35), 10+r.IntN(35), []int{6, 17, 1}[r.IntN(3)], r.IntN(5) != 0, r.IntN(1500))
				o := fmt.Sprintf("dim=%d flags=%d cmd=%d", r.IntN(4), r.IntN(16), []int{0, 8, 16, 32, 128}[r.IntN(5)])
				if r.IntN(3) == 0 {
					o += fmt.Sprintf(" timeout=%d", r.IntN(5))
				}
				e.run(fmt.Sprintf("%s %d %s | %s", []string{"kt", "ka", "kd"}[r.IntN(3)], r.IntN(7), p, o))
			}
			if r.IntN(15) == 0 {
				a, b := names[r.IntN(len(names))], names[r.IntN(len(names))]
				e.run(fmt.Sprintf("%s %s %s", []string{"swap", "rename"}[r.IntN(2)], a, b))
			}
		}
		e.run("dump - 0")
		e.run("flush - 1")
		e.run("dump - 0")
	}
}

func goldenIpset(dir string) error {
	return createText(filepath.Join(dir, "script.txt"), func(w *bufio.Writer) {
		e := &ipsetEnv{w: w}
		e.scenarios()
	})
}
