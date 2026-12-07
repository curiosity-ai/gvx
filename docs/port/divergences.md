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
| go_marshal blank fields | `UnmarshalBytes` skips `_` fields and `MarshalBytes` leaves their bytes unwritten, so they read back as zero. | `Marshaller` copies the whole struct, so `_` fields (`_padN`) round-trip. | One blittable copy replaces generated code. Identical when blank fields are zero, as the ABI requires. | `AbiExtGoldenTests.BlankFieldsRoundTrip` |
| `nvgpu.NVOS21_PARAMETERS.GetPointer`, `NVOS64_PARAMETERS.GetPointer` | Return the struct's address. | Not ported; `IRmAllocParamType` also omits `marshal.Marshallable`. | A C# struct has no stable address. Callers marshal through spans. | `AbiExtGoldenTests` (`mt` vectors) |
| `nvgpu.GetRmAllocParamObj` | Returns a pointer to a new struct. | Returns the struct boxed as `IRmAllocParamType`. | Interface calls mutate the box, as Go's pointer methods do. | `AbiExtGoldenTests.RmAllocParamObjIsMutableThroughInterface` |
| `nvgpu.NVOS21_PARAMETERS.SetPRightsRequested` | Panics with "impossible". | Throws `InvalidOperationException("impossible")`. | Panic mapping. | `AbiExtGoldenTests` (`ra` vectors) |
| `tpu.TPUV4InterruptsMap`, `TPUV4liteInterruptsMap` | Mutable `map[uint64]map[uint64]struct{}`. | `FrozenDictionary<ulong, FrozenSet<ulong>>`. | Read-only tables; Go never writes them. | `AbiExtGoldenTests` (`tm`, `tl` vectors) |

## Upstream Defects Reproduced on Purpose

| Area | Defect | Port behavior |
| :--- | :--- | :--- |
| `bitmap.FlipRange`, `bitmap.ClearRange` | Panic when `end == Size()`, because `countOnesForBlocks` reads block `end/64`. | Throws `IndexOutOfRangeException` (`BitmapGoldenTests.FlipRangeEndingAtSizeThrowsLikeGoPanics`). |
| `checksum.calculateChecksum` | Panics when `odd` is set and the buffer is empty. `Checksumer.Add` never does this. | Throws `IndexOutOfRangeException`. |
