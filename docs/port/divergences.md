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
| `oci` zstd decoding | klauspost/compress decodes; corrupt blocks give specific messages such as `zstd: invalid ...`. | libzstd (`System.IO.Compression.ZstandardDecoder`) decodes; corrupt blocks give `zstd: corrupt input`. Frame header, magic, window, single-segment size, truncation, skippable, and multi-frame behavior match Go. | No managed port of klauspost; the inbox decoder is faster. | `OciGoldenTests` (zstd cases), `OciGoldenTests.CorruptZstdBlockReportsGenericMessage` |
| `oci.Limits.validate` | Iterates a map, so the reported field is random when several are invalid. | Reports the first invalid field in declaration order. | Deterministic. | `OciGoldenTests.ValidateReportsFirstInvalidFieldInDeclarationOrder` |
| `oci` I/O errors | Wraps `*os.PathError` and other Go I/O error text. | Wraps the .NET `IOException` message under the same `oci:` prefix. | Host error text differs by runtime. | None (needs a failing file). |
| `oci.CompileTarToEROFS*` | Returns `(CompileStats, error)`; `ImageFile.WriteAt` returns an error. | Returns `CompileStats` and throws `OciException` (`LimitException`, `DigestMismatchException`) with the Go message; `IImageFile.WriteAt` throws. `CompileStats.OpaqueDirs` and `Whiteouts` hold `ByteString` paths. | API boundary; tar paths are bytes. | `OciGoldenTests` |

## Upstream Defects Reproduced on Purpose

| Area | Defect | Port behavior |
| :--- | :--- | :--- |
| `bitmap.FlipRange`, `bitmap.ClearRange` | Panic when `end == Size()`, because `countOnesForBlocks` reads block `end/64`. | Throws `IndexOutOfRangeException` (`BitmapGoldenTests.FlipRangeEndingAtSizeThrowsLikeGoPanics`). |
| `checksum.calculateChecksum` | Panics when `odd` is set and the buffer is empty. `Checksumer.Add` never does this. | Throws `IndexOutOfRangeException`. |
