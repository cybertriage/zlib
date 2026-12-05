# zlib for Cyber Triage

This fork builds the zlib static library, `zlibstat.lib`, that the Cyber
Triage collector (`CyberTriageTool/CyberTriageCollector`) links, for 32-bit
Windows. The collector writes its collection as a gzip file and records the
file's SHA-256 and size in its manifest, which this fork's patch computes as
the file is written.

Work happens on `ct-1.4`, which is upstream's
[v1.4](https://github.com/madler/zlib/releases/tag/v1.4) tag plus the changes
listed below. `ct-1.3` is the same patch on zlib 1.3.2.

## Changes to stock zlib

`ct-1.4` is upstream's `v1.4` tag plus this branch's own commits, and the
files below are all they touch. Every other file is upstream's, unchanged. To
see the whole change: `git diff v1.4 ct-1.4`.

**Changed upstream files.** All four are for the SHA-256 of gzip output,
described in the next section.

| File | Change |
|---|---|
| `zlib.h` | Includes `mbedtls/sha256.h`. Adds `sha256_context` and `sha256_ret` to the end of `z_stream`. Declares `gz_hash_init()`, `gzclose_hash()`, `gzclose_hash_w()` and the `Z_SHA256_STATE_*` values. |
| `gzclose.c` | Adds `gz_hash_init()` and `gzclose_hash()`. |
| `gzlib.c` | One line: `gz_open()` marks the hash as not started. |
| `gzwrite.c` | `gz_comp()` adds what each successful `write()` wrote to the hash. Adds `gzclose_hash_w()`, which finishes the hash and reports it with the file offset before closing the file; `gzclose_w()` calls it with no outputs. |

**Deleted:** upstream's seven workflows in `.github/workflows/` (`c-std`,
`cmake`, `configure`, `contribs`, `fuzz`, `msys-cygwin` and `others`). They
build zlib without Mbed TLS, which the patched `zlib.h` includes, so they would
always fail.

**Added:** `.github/workflows/ct_release.yml` and everything in `ct/`: the
release build, its checks and this README. `.gitattributes` checks `zconf.h`
out with LF line endings, which CMake's `zconf.h` generation needs (see The
build).

**For code built against this zlib:** compression and decompression are
upstream's; the patch only reads the bytes written. `z_stream` is larger than
upstream's and its layout comes from the Mbed TLS headers, so a program must
compile against this `zlib.h` and link the `mbedTLS.lib` from the Mbed TLS
package this release names (see Mbed TLS below).

## SHA-256 of gzip output

`gz_hash_init()` starts a SHA-256 of every byte written to the file from then
on: the gzip stream, header and trailer included, or the raw data for a
transparent (`"T"`) write. `gzclose_hash()` closes the file like `gzclose()`,
and first stores the hash, or 32 zero bytes if hashing was not started or
failed, and the file offset, which for a new file is its size. The collector
calls `gzopen_w`, `gz_hash_init`, then `gzwrite`, `gzoffset`, `gzflush` and
`gzsetparams` (it writes large file content Huffman-only), then
`gzclose_hash`, so the hash and size are those of the file on disk.

The patch comes from APriestman/zlib's `addHashing` branch (12fcb17263),
written for zlib 1.3.1. It was rebased onto 1.3.2 with the changes below, and
applies to 1.4 unchanged:

- zlib 1.3.2 supports non-blocking files: a `write()` may write part of what
  it was given, or fail with `EAGAIN`, and zlib writes the rest later. The
  1.3.1 patch hashed each buffer before writing it, which would hash a retried
  remainder twice. The fork hashes what each `write()` actually wrote, after
  it succeeds, so the hash is still exactly that of the file. The same goes
  for a `write()` that fails outright: zlib keeps the bytes and `gzclose()`
  writes them again, which the collector relies on after a failed flush, and
  they are hashed once, when that write succeeds.
- `gzclose_hash_w()` was a copy of `gzclose_w()`. Now `gzclose_w()` calls
  `gzclose_hash_w()` without outputs, so they cannot drift apart, and
  `gzclose()` frees an unfinished hash, as on the collector's error path.
- Either output of `gzclose_hash()` may be `NULL`.

## zlib 1.4 changes that matter to the collector

- **`z_off_t` is a 32-bit `long` on Windows,** as in 1.3.1, so `gzoffset()`
  returns -1 past 2 GB, and the collector refuses split sizes over 2 GB because
  of it (CT-9941). The library also has `gzoffset64()` and the other `*64`
  functions. Code compiled with `_FILE_OFFSET_BITS=64` gets a 64-bit `z_off_t`
  and calls them in place of `gzoffset()` and the rest, which would let the
  2 GB limit be lifted. (zlib 1.3.2 made `z_off_t` 64 bits for everyone; 1.4
  went back to `long`.) The collector must compile against the `zlib.h` and
  `zconf.h` from the same release as `zlibstat.lib`.
- **A truncated gzip file is reported again.** `gzread()` keeps the
  `Z_BUF_ERROR` for a file that ends inside the gzip data, so `gzclose()`
  returns it, as the collector's `igzstream` expects. zlib 1.3.2 cleared it on
  the next `gzread()`.
- **`gzwrite()` buffer overflow fixed** (CVE-2026-85091).
- **No Visual Studio projects.** zlib 1.3.2 removed `contrib/vstudio`, which
  built the old library. The fork builds with zlib's CMake build instead.
- The collector's other zlib calls are unchanged, and the probe exercises
  each: `gzopen` and `gzread` (`igzstream`), `inflateInit2` with gzip
  detection, `inflate` and `inflateEnd` (`TSKTextFile`),
  `deflateInit`/`deflate`/`deflateEnd` and `compress` (`JSONWriter`), and
  `compressBound`, `compress2` and `adler32` (`EwfSegmentWriter`).

## Mbed TLS

zlib compiles against the headers of a
[cybertriage/mbedtls](https://github.com/cybertriage/mbedtls) package, which
`ct/mbedtls.json` pins by SHA-256. The collector must link the `mbedTLS.lib`
from that same package: `z_stream` holds an `mbedtls_sha256_context`, so its
layout comes from those headers. Each release's `SOURCE.txt` names the Mbed
TLS package it was built against. `zlibstat.lib` contains no Mbed TLS code.

`ct/mbedtls.json` names an Mbed TLS release, its asset, and the asset's
SHA-256 from the release's `SHA256SUMS`:

```json
{"repo": "cybertriage/mbedtls", "tag": "ct-20261120.1", "asset": "mbedtls-ct-20261120.1-win32.zip", "sha256": "..."}
```

To try an unreleased Mbed TLS build, it can instead name the package artifact
of a `ct_release` run, with `"run_id"` instead of `"tag"`. Workflow artifacts
expire, so release only zlib built against an Mbed TLS release. After each new
Mbed TLS release, update the pin and release zlib again.

## The build

One library serves every collector configuration. It is built with the
v141_xp toolset, the oldest the collector uses, because a newer linker can
link older objects but not the reverse. The workflow installs the v141 build
tools and Windows XP support on the runner. The library is built with:

- `ZLIB_WINAPI`, the stdcall convention the collector compiles with;
- `/MT` code that names no C runtime (`/Zl`), so it links into `/MT`, `/MD`
  and `/MDd` executables without LNK4098, using the executable's C runtime;
- no `/GL`, because link-time code generation objects only link with the
  exact compiler that built them;
- `/Z7`, which keeps the debug information in the objects, so there is no
  PDB to ship and no LNK4099;
- no minizip, and no Mbed TLS folded in.

CMake names the library `libzs.lib`; the package calls it `zlibstat.lib`, the
name the collector links. The package's `zconf.h` is the one CMake generated
for the build. CMake makes it by splitting `zconf.h` at fixed byte offsets
that assume LF line endings, so `.gitattributes` checks `zconf.h` out with LF
even where Git converts to CRLF, as it does on the Windows runner.

## The checks

`ct/ci.py check` fails the workflow unless every object is x86, none is a
`/GL` object, none refers to a PDB, all were compiled by the v141_xp compiler
(19.1x), none names a default library, the library defines the stdcall
functions the collector calls, and it defines no Mbed TLS function but leaves
the SHA-256 ones to the executable. It also fails it unless the generated
`zconf.h` is upstream's `zconf.h` with only CMake's three settings added.

`ct/probe.c` is then built four times, as each collector configuration links
`zlibstat.lib`: v141_xp `/MT` (Release_XPNoLibs), v142 `/MT` (Release_NoLibs
and its variants), v142 `/MD` (Release, Release_UAC) and v142 `/MDd`
(Debug), each with the matching `mbedTLS.lib`, and links with warnings as
errors. Each run writes gzip files as the collector does, with large and
small writes, writes that switch to Huffman-only and back with `gzflush` and
`gzsetparams`, a transparent write and an empty file, checks the hash and size
`gzclose_hash` reports against the file, reads the file back, and exercises
the rest of the zlib API the collector uses. `ct/ci.py run-probe` then
recomputes each file's SHA-256 and size independently with Python's hashlib.

The package's `BUILD.txt` holds the check and probe reports.

## Getting the library

Do not build locally. Download a release from this repository's Releases
page. Each release has:

| File | Contents |
|---|---|
| `zlib-<tag>-win32.zip` | `zlibstat.lib`, `zlib.h`, `zconf.h`, `LICENSE`, `SOURCE.txt`, `BUILD.txt` |
| `SHA256SUMS` | SHA-256 of the archive |

`SOURCE.txt` names the exact source commit, build and Mbed TLS package. Every
push to `ct-1.4`, or to another `ct-*` branch, builds the same archive and
keeps it as a workflow artifact for the run. Only a tag publishes a release.

## Making a release

1. Make sure `ct/mbedtls.json` pins the Mbed TLS release the collector will
   link, and the `ct_release` workflow passes on `ct-1.4`.
2. Tag the commit `ct-<yyyymmdd>.<n>`, for example `ct-20261017.1`.
3. Push the tag. The workflow publishes the release.

Never move or reuse a tag. Cyber Triage pins a release by its SHA-256.

## Updating zlib

For a patch release, merge the new upstream tag into `ct-1.4`. For a new
minor version, start a `ct-<version>` branch from upstream's tag and
cherry-pick this branch's commits onto it, as `ct-1.4` was made from `ct-1.3`.
Either way, resolve the patch, update this README, and check the hashing
still covers every `write()` in `gzwrite.c`.

## Licence

The zlib licence, the same as upstream, in `LICENSE`. The source for every
release is this repository at the commit named in its `SOURCE.txt`.
