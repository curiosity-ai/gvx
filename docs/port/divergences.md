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
| `abi.ValueSet.ParseName` | Iterates a map, so a duplicated name returns a random value. | Returns the first value added with that name. | Deterministic. Identical when names are unique. | `AbiFuncsGoldenTests` |
| `abi/linux` durations | `time.Duration`. | `long` nanoseconds. | Same arithmetic; `TimeSpan` cannot hold nanoseconds. | `AbiFuncsGoldenTests` |
| `safecopy` on Linux hosts | Recovers from SIGSEGV and SIGBUS and returns EFAULT. | Copies directly, like Go's non-Linux build; a fault crashes the process. | .NET cannot resume after a fault in managed code. | `SafememGoldenTests` |
| `safemem.Block` | Always a raw pointer; `Addr` works for slices. | Holds an array and offset for managed memory; `Addr` throws for array blocks. | Managed arrays can move. | `SafememGoldenTests` |
| `safemem.FromIOReader` | Uses `io.Reader`, which may return data and `io.EOF` together. | Uses `Stream`; a zero-byte read means EOF. | .NET stream contract. | None yet. |
| `abi/linux` FUSE request headers | `MarshalBytes` of `FUSECreateMeta` and similar skips padding, so `dst` keeps its old bytes there. | Writes the struct's padding field, which is zero unless set. | One generic marshaller for all structs. Identical on zeroed buffers, which every caller uses. | `AbiDynamicGoldenTests` (zeroed buffers) |
| `abi/linux` fixed headers in dynamic types | A short buffer makes `MarshalUnsafe` and `UnmarshalUnsafe` copy past the slice end, then panic; `MarshalBytes` writes some fields, then panics. | Throws `ArgumentOutOfRangeException` before writing. | Memory safety. CString, ByteSlice, and xattr value copies keep Go's partial-copy behavior. | `AbiDynamicGoldenTests` (`cs`, `fx`, `fw`, `k4m`) |
| `abi/linux` FUSE and netfilter names | `CString`, `FUSEDirent.Name`, and `ExtensionName.String` are Go strings. | `ByteString`; the `String` methods are `Linux.ExtensionNameString`, `TableNameString`, and `ErrorNameString`. | Guest bytes need not be UTF-8. The name arrays are generated inline arrays. | `AbiDynamicGoldenTests` |
| `abi/linux` unimplemented FUSE directions | `panic` with a string. | Throws `NotSupportedException` with the same text, including Go's copy-pasted type names. | No exceptions are caught on these paths. | `AbiDynamicGoldenTests` (`up`) |
| `abi/linux.FUSEWritePayloadIn.SizeBytes` | Accepts a nil receiver and returns the header size. | A struct; `default` returns the header size. | Value type. | `AbiDynamicGoldenTests` (`fn`) |
| `buffer` chunk and view pools | `sync.Pool` per size class; unbounded, emptied across GC cycles. | `TieredPool`: bounded per-thread stacks over a bounded shared stack; overflow goes to the GC. | Zero allocation in steady state without `sync.Pool`. Reuse order is not observable. | `BufferTests.ReleasedViewAndChunkAreReusedAndCleared` |
| `buffer` chunk references | `refs.Register` leak checking and reference logging. | Not ported; counts use `Interlocked`. `DecRef` below zero still throws. | `pkg/refs` is not ported yet. | `BufferTests.RefCountErrorsThrowLikeGoPanics` |
| `buffer.Buffer.WriteFromReader` | Loops forever when the reader ends before `count` bytes (`View.ReadFrom` swallows `io.EOF`). | Stops at end of stream and returns the bytes appended. | A hang is never useful. | `BufferTests.WriteFromReaderStopsAtEndOfStream` |
| `buffer` I/O methods | Take `io.Reader` and `io.Writer`; return `io.EOF`, `io.ErrShortWrite`, or reader errors. | Take `Stream`. End of data returns 0 (`ReadByte` returns -1); `WriteAt` returns a short count; stream errors propagate as exceptions. `WriteFromReaderAndLimitedReader` is not ported. | .NET I/O conventions; no allocation per call. | `BufferGoldenTests` |
| `buffer.View.ReadFrom` | Probes `r.Read(nil)` for `io.EOF` before growing a full view. | Reads one byte before growing; grows only when the byte arrives. | A `Stream` cannot report end of stream without reading. Capacities match. | `BufferTests.ViewReadFromDoesNotGrowAtEndOfStream` |
| `buffer.Buffer.PullUp` | Returns `(View, bool)`; the `View` value borrows the chunk. | `TryPullUp` returns `bool` and an `ArraySegment<byte>` borrowing the chunk. | Single failure meaning; the class `View` is pooled and owned. | `BufferGoldenTests` |
| `buffer.Buffer.Append`, `Prepend` | Return an `error` that is always nil. | Return `void`. | No failure path exists. | `BufferGoldenTests` |
| `buffer.Buffer.ReadAt` | Returns `(int, error)` with `io.EOF`. | Returns the count; an overload reports `eof` through an `out` parameter. | No exceptions on hot paths. | `BufferGoldenTests` |
| `buffer.View` nil receivers | `Size`, `Capacity`, `Full`, and `AvailableSize` accept a nil `*View`. | Instance members; callers test for null. `Buffer` does so internally. | C# instance calls on null throw. | `BufferGoldenTests` |
| `buffer.BufferReader` | A struct holding `*Buffer`. | A `ref struct` holding `ref Buffer`, from `Buffer.AsBufferReader`. | Same in-place consumption without boxing. | `BufferGoldenTests` |

## Upstream Defects Reproduced on Purpose

| Area | Defect | Port behavior |
| :--- | :--- | :--- |
| `bitmap.FlipRange`, `bitmap.ClearRange` | Panic when `end == Size()`, because `countOnesForBlocks` reads block `end/64`. | Throws `IndexOutOfRangeException` (`BitmapGoldenTests.FlipRangeEndingAtSizeThrowsLikeGoPanics`). |
| `checksum.calculateChecksum` | Panics when `odd` is set and the buffer is empty. `Checksumer.Add` never does this. | Throws `IndexOutOfRangeException`. |
