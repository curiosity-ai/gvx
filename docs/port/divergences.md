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

## Upstream Defects Reproduced on Purpose

| Area | Defect | Port behavior |
| :--- | :--- | :--- |
| `bitmap.FlipRange`, `bitmap.ClearRange` | Panic when `end == Size()`, because `countOnesForBlocks` reads block `end/64`. | Throws `IndexOutOfRangeException` (`BitmapGoldenTests.FlipRangeEndingAtSizeThrowsLikeGoPanics`). |
| `checksum.calculateChecksum` | Panics when `odd` is set and the buffer is empty. `Checksumer.Add` never does this. | Throws `IndexOutOfRangeException`. |
