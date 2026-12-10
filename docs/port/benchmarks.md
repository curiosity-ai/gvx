# Benchmark Comparison: Go Reference and C# Port

`scripts/bench-compare.sh` generates this file. Do not edit it by hand.

Host: Intel(R) Xeon(R) Processor @ 2.10GHz (x86_64); go version go1.27.4 linux/amd64; .NET SDK 11.0.100.

Times are medians in ns/op. Speedup is Go time divided by C# time. Allocation is bytes per operation (Go / C#). A ratio above 1.05 fails the gate.

| Benchmark | Go ns/op | C# ns/op | Speedup | Alloc B/op | Verdict |
| :--- | ---: | ---: | ---: | :--- | :--- |
| `Bitmap/AddRemoveFirstZero` | 550.3 | 527.2 | 1.04x | 0 / 0 | parity |
| `Bitmap/FlipRange` | 1336.0 | 855.8 | 1.56x | 0 / 0 | faster |
| `Bitmap/ForEach` | 30227.0 | 8268.3 | 3.66x | 0 / 0 | faster |
| `Checksum/1500/off0` | 60.5 | 28.6 | 2.12x | 0 / 0 | faster |
| `Checksum/1500/off1` | 62.3 | 27.4 | 2.27x | 0 / 0 | faster |
| `Checksum/64/off0` | 6.9 | 6.4 | 1.07x | 0 / 0 | faster |
| `Checksum/64/off1` | 8.1 | 6.0 | 1.34x | 0 / 0 | faster |
| `Checksum/65536/off0` | 2794.0 | 1258.6 | 2.22x | 0 / 0 | faster |
| `Checksum/65536/off1` | 2984.0 | 1220.6 | 2.44x | 0 / 0 | faster |
| `Checksum/9000/off0` | 385.0 | 141.0 | 2.73x | 0 / 0 | faster |
| `Checksum/9000/off1` | 407.6 | 136.8 | 2.98x | 0 / 0 | faster |
| `Erofs/Inode` | 20.9 | 10.0 | 2.09x | 0 / 0 | faster |
| `Erofs/IterDirents` | 37569.0 | 6336.6 | 5.93x | 24000 / 0 | faster |
| `Erofs/Lookup/hit` | 111.1 | 108.5 | 1.02x | 0 / 0 | parity |
| `Erofs/Lookup/miss` | 130.3 | 127.5 | 1.02x | 0 / 0 | parity |
| `Erofs/MapBlocks/chunked` | 963.7 | 574.9 | 1.68x | 0 / 0 | faster |
| `PgallocLoad/AsyncAll` | 20359752.0 | 14384871.0 | 1.42x | 3709 / 8296 | faster |
| `PgallocLoad/AsyncStart` | 888683.0 | 45050.5 | 19.73x | 3551 / 3848 | faster |
| `PgallocLoad/Stream` | 21648709.0 | 23581388.0 | 0.92x | 3279 / 2256 | SLOWER |
| `Runsccmd/Dispatch` | 6874.0 | 1027.1 | 6.69x | 1945 / 2832 | faster |
| `Runsccmd/Explain` | 3719.0 | 601.8 | 6.18x | 808 / 1632 | faster |
