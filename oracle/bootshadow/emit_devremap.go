//go:build ignore

// Copied with emit.go into the runsc/boot shadow package (see emit.go).

package main

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"z.gfire.dev/gvx/pkg/devutil"
	"z.gfire.dev/gvx/pkg/sentry/devices/nvproxy"
	"z.gfire.dev/gvx/pkg/sentry/devices/tpuproxy/vfio"
)

// Device remap cases: the pure parts of nvproxy.go and tpuproxy.go (the
// metadata JSON, its decoding, makeTPUDeviceRemapping, and
// collectContainerNvidiaRegularDevices without a hook or dev gofer).
func emitDeviceRemapCases() {
	for _, s := range []string{
		`null`,
		`[]`,
		`[{"minor":0,"pci_vendor_id":4318,"pci_device_id":8737,"gpu_id":256,"device_instance":0,"subdevice_instance":0,"uuid":"GPU-1"},{"minor":3,"pci_vendor_id":65535,"pci_device_id":1,"gpu_id":4294967295,"device_instance":7,"subdevice_instance":2,"uuid":"GPU-<a&b>é "}]`,
		`[{"MINOR":5,"Uuid":"x","extra":[1,{"a":2}],"gpu_id":null},null]`,
		`{"minor":1}`,
		`[1]`,
		`["s"]`,
		`[{"minor":-1}]`,
		`[{"minor":4294967296}]`,
		`[{"pci_vendor_id":65536}]`,
		`[{"pci_device_id":1.5}]`,
		`[{"uuid":7}]`,
		`[{"minor":"1"}]`,
		`[{"device_instance":true}]`,
		`[{"subdevice_instance":[]}]`,
		`[{"gpu_id":{}}]`,
		`[{"minor":1},{"MINOR":"x"}]`,
		`[{},{},"s"]`,
		`[{"Minor":1e2}]`,
	} {
		var ids []nvproxy.DeviceRemapID
		err := json.Unmarshal([]byte(s), &ids)
		p("case ckp nvjson %s", s)
		if err != nil {
			p("nvjson err=%q", errStr(err))
			continue
		}
		var parts []string
		for _, id := range ids {
			parts = append(parts, fmt.Sprintf("%d/%d/%d/%d/%d/%d/%q", id.Minor, id.PCIVendorID, id.PCIDeviceID, id.GPUID, id.DeviceInstance, id.SubDeviceInstance, id.UUID))
		}
		p("nvjson n=%d [%s] %s", len(ids), strings.Join(parts, " "), mustJSON(ids))
	}
	for _, s := range []string{
		`null`,
		`[]`,
		`[{"bdf":"0000:00:04.0","group_num":4},{"BDF":"<0000:00:05.0>","GROUP_NUM":5}]`,
		`[null,{"bdf":"x"}]`,
		`[{"group_num":-3}]`,
		`[{"bdf":1}]`,
		`[{"group_num":"2"}]`,
		`"x"`,
	} {
		var ids []vfio.TPUDeviceRemapID
		err := json.Unmarshal([]byte(s), &ids)
		p("case ckp tpujson %s", s)
		if err != nil {
			p("tpujson err=%q", errStr(err))
			continue
		}
		var parts []string
		for _, id := range ids {
			parts = append(parts, fmt.Sprintf("%q/%d", id.BDF, id.GroupNum))
		}
		p("tpujson n=%d [%s] %s", len(ids), strings.Join(parts, " "), mustJSON(ids))
	}
	for _, c := range [][2]string{
		{`[]`, `[]`},
		{`[{"bdf":"a","group_num":1}]`, `[]`},
		{`[{"bdf":"a","group_num":1},{"bdf":"b","group_num":1}]`, `[{"bdf":"x","group_num":7},{"bdf":"y","group_num":7},{"bdf":"z","group_num":8}]`},
		{`[{"bdf":"a","group_num":1},{"bdf":"b","group_num":1}]`, `[{"bdf":"x","group_num":7},{"bdf":"y","group_num":8}]`},
		{`[{"bdf":"a","group_num":1},{"bdf":"b","group_num":2}]`, `[{"bdf":"x","group_num":7},{"bdf":"y","group_num":7}]`},
		{`[{"bdf":"a","group_num":1},{"bdf":"b","group_num":2}]`, `[{"bdf":"b","group_num":2},{"bdf":"a","group_num":1}]`},
	} {
		var oldIDs, newIDs []vfio.TPUDeviceRemapID
		if err := json.Unmarshal([]byte(c[0]), &oldIDs); err != nil {
			panic(err)
		}
		if err := json.Unmarshal([]byte(c[1]), &newIDs); err != nil {
			panic(err)
		}
		dr, err := makeTPUDeviceRemapping(oldIDs, newIDs)
		p("case ckp tpuremap %s | %s", c[0], c[1])
		if err != nil {
			p("tpuremap err=%q", errStr(err))
			continue
		}
		p("tpuremap bdf=%v group=%v groupbybdf=%v", dr.NewBDFByOldBDF, dr.NewGroupByOldGroup, dr.NewGroupByNewBDF)
	}
	conf := newConf(nil)
	for _, s := range []string{
		`{}`,
		`{"linux":{}}`,
		`{"linux":{"devices":[{"path":"/dev/nvidia0","type":"c","major":195,"minor":0},{"path":"/dev/nvidia3","type":"c","major":195,"minor":3},{"path":"/dev/nvidiactl","type":"c","major":195,"minor":255},{"path":"/dev/nvidia9","type":"b","major":195,"minor":9},{"path":"/dev/x","type":"c","major":10,"minor":1},{"path":"/dev/nvidia247","type":"c","major":195,"minor":247},{"path":"/dev/nvidia248","type":"c","major":195,"minor":248}]}}`,
	} {
		minors := make(map[uint32]*devutil.GoferClient)
		got, err := collectContainerNvidiaRegularDevices(nil, parseSpec(s), conf, nil, minors)
		var ms []int
		for m := range minors {
			ms = append(ms, int(m))
		}
		sort.Ints(ms)
		p("case ckp nvcollect %s", s)
		p("nvcollect got=%t minors=%v err=%q", got, ms, errStr(err))
	}
}
