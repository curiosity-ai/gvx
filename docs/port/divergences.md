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
| `jenkins.Sum32` | `Sum32()` returns the hash; `Sum` appends to a slice; `New32` returns a `hash.Hash32`. | `Hash()` returns the hash; `Sum` writes into a span; no `New32`. | C# forbids a member named like its type; no allocation. | `JenkinsGoldenTests` |
| `seqnum.Value.UpdateForward` | Pointer method. | `ref this` extension method. | `Value` is a readonly struct. | `SeqnumGoldenTests` |
| `rand.Reader` | `io.Reader` over buffered `getrandom(2)`; reads up to 4096 bytes always complete. | `Stream` over `RandomNumberGenerator`; every read fills the buffer. | Host CSPRNG on every OS; stronger guarantee than Go's. | `RandGoldenTests.HostReaderProducesVersion4Uuids` |
| `rand.Read`, `rand.RNG` | `Read` returns an error; `RNG` panics with `Read() failed: <err>`. | `Read` throws `EndOfStreamException`; `RNG` treats a zero-byte read as `io.EOF` and throws `IOException("Read() failed: EOF")`. | A `Stream` reports end of stream by returning 0. | `RandGoldenTests` |
| `binary.Marshal`, `Unmarshal`, `Size` | Reflect over any value on every call; unexported fields are skipped by `Unmarshal`. | Generic over unmanaged structs with a cached field plan; non-public fields are skipped by `Unmarshal`; arrays are `[InlineArray]` structs. | No per-call reflection or allocation; AOT-safe. | `BinaryGoldenTests` |
| `binary.Unmarshal` short buffer | Writes the leading fields, then panics with an index error. | Throws `IndexOutOfRangeException` before writing any field. | Length is checked up front. | `BinaryGoldenTests.UnmarshalRejectsWrongLengths` |
| `binary.Marshal` invalid type | Panics `invalid type: <Go type>`. | Throws `TypeInitializationException` wrapping `ArgumentException("invalid type: <C# type>")` on first use of the type. | Plans are built once per type. | `BinaryGoldenTests.UnsupportedTypesThrow` |
| `binary.ReadUint16/32/64` | Return `io.EOF` or `io.ErrUnexpectedEOF`. | Throw `EndOfStreamException`. | Boundary error as exception. | `BinaryGoldenTests.UnmarshalRejectsWrongLengths` |
| `cleanup.Cleanup` | Value type; zero value usable. | Sealed class with `IDisposable` (`Dispose` calls `Clean`). | A mutable struct in a `using` variable would be copied. | `SmallUtilGoldenTests` |
| `fspath.Path`, `fspath.Iterator` | Hold substrings; storable anywhere. | `ref struct`s over borrowed spans; `Iterator.String` is `Component`; `Path.String` is `ToByteString`. | Zero allocation; guest names are bytes. | `FspathGoldenTests` |
| `fspath.Builder.String` | Returns a string sharing the buffer. | `Bytes()` returns a borrowed span; `ToByteString()` copies. Overflow throws past `Array.MaxLength` instead of at `int` wrap. | No `string` for guest bytes; arrays cap at 2 GiB. | `FspathGoldenTests` |
| `linewriter.Writer` | `io.Writer`; emitter takes `[]byte`; `Write` returns `(int, error)`. | Emitter takes `ReadOnlySpan<byte>`; `Write` returns the count. | The buffer write cannot fail. | `SmallUtilGoldenTests` |
| `pool.Pool.Get` | Returns `(uint64, bool)`. | `TryGet(out ulong)`. | Single failure meaning. | `SmallUtilGoldenTests` |
| `ilist.List` | Template instantiated per element type; elements implement `Linker`. | `List<T, TLinker>` with a struct linker that returns `ref Entry<T>`; `Push*List` take `ref`. | JIT specialization replaces go_generics. | `IlistGoldenTests` |
| `ringdeque.Deque` peeks | Panic `peek of empty Deque`; `Peek*Ptr` return pointers. | Throw `InvalidOperationException` with the same text; `Peek*Ref` return refs. | C# has no panics or interior pointers. | `RingdequeGoldenTests` |
| `syserr.Error.ToError`, `FromError` | Return and accept Go `error` values (`unix.Errno`, linuxerr errors). | Return and accept `Errno`; `NOERRNO` stands for nil. | linuxerr errors are `Errno` values in the port; every Go result carries the same errno. | `SyserrGoldenTests` |
| `syserr.FromHost`, `IsValid` | Use the host OS errno table (Linux, macOS, or Windows numbering). | Use Linux numbering only. `FromError` cases for `safecopy` errors and `netstack.go` (pkg/tcpip errors) are not ported yet. | Host errno types and pkg/tcpip are not ported. | `SyserrGoldenTests.FromHostMatchesGo` |

## Upstream Defects Reproduced on Purpose

| Area | Defect | Port behavior |
| :--- | :--- | :--- |
| `bitmap.FlipRange`, `bitmap.ClearRange` | Panic when `end == Size()`, because `countOnesForBlocks` reads block `end/64`. | Throws `IndexOutOfRangeException` (`BitmapGoldenTests.FlipRangeEndingAtSizeThrowsLikeGoPanics`). |
| `checksum.calculateChecksum` | Panics when `odd` is set and the buffer is empty. `Checksumer.Add` never does this. | Throws `IndexOutOfRangeException`. |
