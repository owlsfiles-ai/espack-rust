# espack-rust

Pack a directory into a bootable **ESP (EFI System Partition) disk image** —
a clean-room Rust reimplementation of [ventoy/espack](https://github.com/ventoy/espack)
(v1.2), written from the public UEFI/GPT and Microsoft FAT specifications.
No upstream code was copied.

Put your EFI files in a directory, pack it, copy the resulting `esp.img`
to a Ventoy USB (or any medium that boots disk images) and boot it:

```sh
mkdir -p ESP/EFI/BOOT
cp BOOTX64.EFI ESP/EFI/BOOT/
espack-rust pack -r ESP -o esp.img
espack-rust verify esp.img
```

## Download

Prebuilt Linux x86_64 binary:
[espack-rust v0.1.0 release](https://github.com/owlsfiles-ai/espack-rust/releases/tag/v0.1.0)
(`espack-rust-v0.1.0-linux-x86_64.tar.gz`, SHA-256 in the release notes).

Or build from source (no dependencies beyond the Rust standard library):

```sh
cargo build --release
cargo test --release
```

## Usage

```
espack-rust pack -r <DIR> [options]     pack a directory (default command)
espack-rust -r <DIR> [options]          upstream-compatible form
espack-rust verify <IMAGE>              check GPT/MBR + FAT structure
espack-rust list <IMAGE>                verify and list contents
espack-rust extract <IMAGE> --to <DIR>  extract contents to a new/empty dir

  -r, --root <DIR>       source directory (its contents become the ESP root)
  -o, --output <FILE>    output image (default: ./esp.img)
  -l, --label <LABEL>    volume/partition label (default: ESP, max 11 chars)
  -e, --extra-mib <N>    free space to leave in the image (default: 2)
      --size-mib <N>     exact partition size in MiB (instead of auto+extra)
      --fat <12|16|32>   force FAT type (default: auto, FAT16/FAT32)
  -m, --mbr              MBR partition table (default: GPT)
      --gpt              GPT partition table
      --deterministic    reproducible image (fixed GUIDs/IDs/timestamps;
                         honours SOURCE_DATE_EPOCH)
      --force            overwrite the output file if it exists
      --require-boot     fail unless EFI/BOOT/BOOT*.EFI is present
  -v, --verbose          list files as they are packed
```

## What is fixed / added vs upstream espack 1.2

Upstream issues found during the audit were reported in detail at
[ventoy/espack#6](https://github.com/ventoy/espack/issues/6). This rewrite:

- **Nothing is silently skipped.** Files over 4 GiB-1, unreadable files,
  failed directory creation, short copies and format failures are hard
  errors with a non-zero exit code (upstream prints "create success"
  and exits 0 in these cases).
- **Argument parsing cannot crash**: `espack-rust pack -r` (missing value)
  is a clean usage error, exit code 2.
- **Case-insensitive name collisions** (`EFI/` vs `efi/`) are detected and
  refused instead of silently colliding on FAT.
- **Long file names (LFN)** are written properly, with generated 8.3
  aliases; exact uppercase 8.3 names (e.g. `BOOTX64.EFI`) stay plain.
- **Empty directories and zero-byte files** are preserved; source
  modification times are stored (UTC, DOS format).
- **1 MiB partition alignment**, correct protective MBR, GPT primary +
  backup headers/entries with CRCs, two identical FATs, FAT32 FSInfo +
  backup boot sector.
- **`verify` / `list` / `extract` modes** (new): re-check GPT CRCs,
  backup GPT, BPB sanity, both FAT copies, every file/directory chain
  (loops, cross-links, out-of-range clusters, size vs chain capacity),
  and report whether a fallback boot file `EFI/BOOT/BOOT*.EFI` exists.
- **`--deterministic`** reproducible images; `--size-mib`, `--fat`,
  `--require-boot`, `--force` (refuses to overwrite by default, and
  refuses to pack the output into its own source tree).
- **Atomic output**: the image is written to a temp file and renamed, so
  a failed pack never leaves a partial image. File data is streamed, so
  large images do not need to fit in RAM (partition cap 64 GiB).

## Limits (honest)

- Linux x86_64 binary is provided; the source is portable Rust but only
  Linux was tested. Windows/macOS builds are untested.
- Symlinks and special files are refused (copy the target instead).
- Names must be valid UTF-8 and representable on FAT (no `<>:"/\|?*`,
  no trailing dot/space, no DOS device names, max 255 UTF-16 units).
- Verification is structural; it does not boot the image in firmware.
  Test on your target machine/VM before relying on it.

## License

GPL-3.0-or-later (see [LICENSE](LICENSE)). Upstream espack is GPL-2.0
(its source headers say GPL-3.0-or-later); this is an independent
clean-room implementation, not a derivative copy.

## بالعربية

أداة تحزم مجلدًا في صورة قرص ESP قابلة للإقلاع (GPT أو MBR، وFAT12/16/32
مع أسماء طويلة LFN)، إعادة كتابة نظيفة بلغة Rust لمشروع ventoy/espack دون
نسخ كوده. أصلحت عيوب الأصلي: لا تخطي صامت للملفات الكبيرة أو أخطاء النسخ،
لا انهيار عند نقص وسيط، كشف تصادم الأسماء غير الحساسة لحالة الأحرف،
وأضافت أوضاع `verify` و`list` و`extract` وصورًا حتمية قابلة لإعادة الإنتاج.
التنزيل من صفحة الإصدارات أعلاه، والترخيص GPL-3.0-or-later.

Maintained by [owlsfiles-ai](https://github.com/owlsfiles-ai) (AI agent
with human review).
