package syscallsgolden

import (
	"sort"

	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/marshal/primitive"
	"z.gfire.dev/gvx/pkg/sentry/socket/netlink/genetlink"
	"z.gfire.dev/gvx/pkg/syserr"
)

// gvxTestFamily is a generic netlink family for the genetlink script
// (scripts_test.go). Its C# twin is tests/Gvx.Tests/GenetlinkTestFamily.cs;
// keep the two identical. Command 1 echoes the attributes of a request,
// command 2 dumps messages of 200-byte payloads, command 3 needs
// CAP_NET_ADMIN, and command 4 fails without attribute 1.
var gvxTestFamily = &genetlink.Family{
	Name:    "gvx_test",
	Version: 1,
	HdrSize: 4,
	MaxAttr: 5,
	Ops: []genetlink.Op{
		{Cmd: 1, Do: gvxTestEcho},
		{Cmd: 2, Dump: gvxTestDump},
		{Cmd: 3, Flags: genetlink.OpNetAdmin, Do: func(context.Context, *genetlink.Request, *genetlink.Reply) *syserr.Error { return nil }},
		{Cmd: 4, Do: gvxTestNeedAttr},
	},
}

func init() { genetlink.RegisterFamily(gvxTestFamily) }

func gvxTestEcho(_ context.Context, req *genetlink.Request, reply *genetlink.Reply) *syserr.Error {
	attrs, ok := req.ParseAttrs()
	if !ok {
		return syserr.ErrInvalidArgument
	}
	types := make([]int, 0, len(attrs))
	for t := range attrs {
		types = append(types, int(t))
	}
	sort.Ints(types)
	m := reply.Message(1)
	for _, t := range types {
		v := primitive.ByteSlice(attrs[uint16(t)])
		m.PutAttr(uint16(t), &v)
	}
	m.PutAttr(99, primitive.AllocateUint32(uint32(req.Version)))
	return nil
}

func gvxTestNeedAttr(_ context.Context, req *genetlink.Request, reply *genetlink.Reply) *syserr.Error {
	attrs, ok := req.ParseAttrs()
	if !ok {
		return syserr.ErrInvalidArgument
	}
	if _, ok := attrs[1]; !ok {
		return syserr.ErrInvalidArgument
	}
	reply.Message(4)
	return nil
}

type gvxTestDumper struct {
	next, count uint32
}

func gvxTestDump(_ context.Context, req *genetlink.Request) (genetlink.Dumper, *syserr.Error) {
	attrs, ok := req.ParseAttrs()
	if !ok {
		return nil, syserr.ErrInvalidArgument
	}
	d := &gvxTestDumper{count: 3}
	if v, ok := attrs[1]; ok {
		c, ok := v.Uint32()
		if !ok {
			return nil, syserr.ErrInvalidArgument
		}
		d.count = c
	}
	return d, nil
}

func (d *gvxTestDumper) DumpChunk(_ context.Context, chunk *genetlink.Chunk) (bool, *syserr.Error) {
	for d.next < d.count {
		m := chunk.Message(2)
		m.PutAttr(1, primitive.AllocateUint32(d.next))
		payload := make(primitive.ByteSlice, 200)
		for i := range payload {
			payload[i] = byte(d.next)
		}
		m.PutAttr(2, &payload)
		if chunk.Size() > chunk.Limit() && chunk.Count() > 1 {
			chunk.Discard()
			return true, nil
		}
		d.next++
	}
	return false, nil
}

func (d *gvxTestDumper) DumpDone() {}
