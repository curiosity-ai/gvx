package main

// Go side of the urpc comparison. The C# twins live in
// bench/Gvx.Benchmarks/UrpcBench.cs under the same names.

import (
	"bytes"
	"encoding/json"
	"testing"

	"z.gfire.dev/gvx/pkg/unet"
	"z.gfire.dev/gvx/pkg/urpc"
)

// urpcBenchArg is a typical control-server argument.
func urpcBenchArg() *UrpcArg {
	return &UrpcArg{
		Name: "container-1234", Count: 42, Tags: []string{"a", "b", "c"}, Ratio: 0.5,
		Inner: &UrpcInner{A: 7, B: "inner"}, Big: 1 << 40, Flag: true, Tagged: "tag",
	}
}

// urpcBenchCall has the shape of urpc's unexported clientCall.
type urpcBenchCall struct {
	Method string `json:"method"`
	Arg    any    `json:"arg"`
}

// urpcBenchServerCall has the shape of urpc's unexported serverCall.
type urpcBenchServerCall struct {
	Method string          `json:"method"`
	Arg    json.RawMessage `json:"arg"`
}

// BenchmarkUrpcEncode encodes a call message as urpc.marshal does.
func BenchmarkUrpcEncode(b *testing.B) {
	arg := urpcBenchArg()
	for b.Loop() {
		data, err := json.Marshal(&urpcBenchCall{Method: "UrpcSvc.Echo", Arg: arg})
		if err != nil {
			b.Fatal(err)
		}
		sink += uint64(len(data))
	}
}

// BenchmarkUrpcDecode decodes a call message and its argument as the server does.
func BenchmarkUrpcDecode(b *testing.B) {
	req, err := json.Marshal(&urpcBenchCall{Method: "UrpcSvc.Echo", Arg: urpcBenchArg()})
	if err != nil {
		b.Fatal(err)
	}
	for b.Loop() {
		var c urpcBenchServerCall
		d := json.NewDecoder(bytes.NewReader(req))
		d.UseNumber()
		if err := d.Decode(&c); err != nil {
			b.Fatal(err)
		}
		var a UrpcArg
		if err := json.Unmarshal(c.Arg, &a); err != nil {
			b.Fatal(err)
		}
		sink += uint64(a.Count)
	}
}

// BenchmarkUrpcCall makes a full Echo round trip over a socket pair.
func BenchmarkUrpcCall(b *testing.B) {
	srv := urpc.NewServer()
	srv.Register(UrpcSvc{})
	cs, ss, err := unet.SocketPair(false)
	if err != nil {
		b.Fatal(err)
	}
	srv.StartHandling(ss)
	c := urpc.NewClient(cs)
	arg := urpcBenchArg()
	for b.Loop() {
		var res UrpcArg
		if err := c.Call("UrpcSvc.Echo", arg, &res); err != nil {
			b.Fatal(err)
		}
		sink += uint64(res.Count)
	}
	c.Close()
	srv.Stop(0)
}
