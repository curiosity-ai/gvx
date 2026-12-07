# Intentional Divergences from the Go Reference

Each entry names the Go behavior, the C# behavior, and the test that pins it. Add an entry before merging any behavioral difference.

| Area | Go behavior | C# behavior | Reason | Test |
| :--- | :--- | :--- | :--- | :--- |
| `erofs.Image.BytesAt` | Returns slices of any length. | Returns `EFAULT` for ranges longer than `int.MaxValue`. | A span cannot exceed 2 GiB. Callers read large extents in pieces. | None yet (needs a > 2 GiB image). |
| `erofs.Inode` dirent walk | Reads the following dirent through an unchecked pointer. | Range-checks it and returns `EFAULT` on a corrupt image. | Hardening; identical on valid images. | `ErofsGoldenTests` (valid images). |
| `erofs.Inode.IterDirents` | Passes each name as a new `string`. | Passes a borrowed `ReadOnlySpan<byte>`. | Zero allocation; names stay valid while the image is open. | `ErofsGoldenTests.HotPathsDoNotAllocate` |
| `erofs.Inode.GetXattr` | Returns a copy. | Returns a borrowed span. | Zero copy; callers copy when they keep it. | `ErofsGoldenTests` |
| `bitmap.Bitmap.Grow` | Returns an `error`. | `TryGrow` returns `false`. | Single failure meaning. | `BitmapGoldenTests` |
| `bitmap.Bitmap.FirstZero/FirstOne` | Return `(MaxBitEntryLimit, error)`. | `TryFirstZero/TryFirstOne` return `false` and `MaxBitEntryLimit`. | Single failure meaning. | `BitmapGoldenTests` |
| `tcpip.LinkAddress` | A Go `string` of any length. | Holds at most 16 bytes inline; longer input throws. | No allocation; link addresses are 6 (MAC) or at most 16 bytes. | `TcpipHeaderGoldenTests.Link` |
| `tcpip.Clock.Now` | Returns `time.Time`. | Returns `DateTime` (UTC); monotonic time stays `MonotonicTime` in nanoseconds. | .NET has no wall-clock type with Go's monotonic reading. | `TcpipGoldenTests.Misc` |
| `tcpip` socket option types | Small structs passed through `SettableSocketOption` interfaces. | Sealed classes implementing the option interfaces. | Avoids boxing at the interface boundary. | `TcpipGoldenTests` |
| `tcpip.SockError` | Carries the offending packet in `Payload`. | No `Payload` member. | Pending `pkg/buffer`. | None (pending). |
| `header.IPv4Option*` | Each option kind is its own Go type behind an interface. | One `IPv4Option` ref struct with a `Kind` discriminator and `As*` views; serializable options are classes. | Ref structs cannot implement interfaces used as values. | `TcpipHeaderGoldenTests.IPv4` |
| `header.IPv6PayloadIterator` | Works over `buffer.Buffer` and copies extension header views. | Works over `ReadOnlyMemory<byte>`; returned views borrow the input. | Zero copy; `buffer.Buffer` overloads are pending. | `TcpipHeaderGoldenTests.IPv6` |
| `header.NDPOption*` | One interface type for parsed and serializable options. | Parsed options are `NDPOption` ref struct views; serializable options are `NDPSerializableOption` objects. | Ref structs cannot be stored in serializer arrays. | `TcpipHeaderGoldenTests.NDP` |
| `header.TCPValid`, `header.UDPValid` | Take a `func() uint16` payload checksum and return several values. | Take `Func<ushort>` and return a tuple. | Same laziness; tuples replace multiple results. | `TcpipHeaderGoldenTests.TCP`, `.UDPAndICMP` |
| `header.SACKBlock` slices | `[]SACKBlock`, nil or empty. | `SACKBlockList` keeps 4 blocks inline and spills to the heap; `IsNil` keeps the nil versus empty distinction. | No allocation for the usual 4 or fewer blocks. | `TcpipHeaderGoldenTests.TCP` |
| `header.AppendOpaqueInterfaceIdentifier` | Appends to the caller's slice. | Returns a new array holding the input plus the identifier. | Span inputs cannot grow; the bytes match Go. | `TcpipHeaderGoldenTests.IPv6` |
| `header.IPv4.Encode` | Writes field by field, so a short buffer panics after partial writes. | Slices the 20-byte header first, so a short buffer throws before any write. | One bounds check and word stores; valid input is identical. | `TcpipHeaderGoldenTests.IPv4` |

## Upstream Defects Reproduced on Purpose

| Area | Defect | Port behavior |
| :--- | :--- | :--- |
| `bitmap.FlipRange`, `bitmap.ClearRange` | Panic when `end == Size()`, because `countOnesForBlocks` reads block `end/64`. | Throws `IndexOutOfRangeException` (`BitmapGoldenTests.FlipRangeEndingAtSizeThrowsLikeGoPanics`). |
| `checksum.calculateChecksum` | Panics when `odd` is set and the buffer is empty. `Checksumer.Add` never does this. | Throws `IndexOutOfRangeException`. |
| `header.IPv6.TryParseTransportProtocol`, IPv6 payload iterator | Compute extension header lengths in `uint8`, so `(len+1)*8` wraps. | Same wrap (`TcpipHeaderGoldenTests.IPv6`). |
| `header.IPv6PayloadIterator` | Some malformed inputs make `TryParseTransportProtocol` loop forever. | Same; the oracle skips those inputs. |
| `header.UDPValid` | Computes `payloadSize + 8` in `uint16`, so it wraps. | Same wrap (`TcpipHeaderGoldenTests.UDPAndICMP`). |
| `header.VirtioNetHeader` | Encodes fields in host byte order rather than little endian. | Same (little endian on all supported hosts). |
| `header.IPv6SerializableFragmentExtHdr` | Serialize leaves byte 1 (reserved) untouched. | Same (`TcpipHeaderGoldenTests.IPv6`). |
