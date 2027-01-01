# KDFT-DFIR

KDFT-DFIR is a cross-platform digital-forensics workbench written in Rust. It provides a
local browser interface and a command-line interface for attaching evidence, examining disk
images, indexing file systems, searching content, reviewing parsed artifacts, bookmarking
findings, and producing reports.

KDFT binds its workbench to `127.0.0.1` by default. Evidence sources are opened read-only;
case databases, recovered files, exports, and reports are written only to examiner-selected
output locations.

> KDFT-DFIR is an examination aid. Validate important findings with independent tools and
> preserve the original evidence and acquisition hashes.

## Highlights

- Local-only browser workbench and scriptable CLI
- E01/EWF, raw and split-raw, VHD/VHDX, VMDK, and VDI image readers
- NTFS, FAT12/16/32, and ext2/3/4 browsing and indexing
- NTFS active files, alternate data streams, deleted MFT records, and unallocated space
- File hashing, signature verification, signature carving, and deep text/hex search
- Browser, email, archive, OOXML, identity/network, and Windows artifact processors
- Bookmarks, examiner notes, audit history, and integrity-stamped HTML reports
- Bounded parsing and explicit partial/truncated/error status for damaged evidence

## Download

Release packages are published at
[GitHub Releases](https://github.com/biancanik-art/KDFT-DFIR/releases):

- Windows x64: `kdft-vX.Y.Z-windows-x64.zip`
- Linux x64: `kdft-vX.Y.Z-linux-x64.tar.gz`
- macOS Apple Silicon: `kdft-vX.Y.Z-macos-arm64.tar.gz`
- macOS Intel: `kdft-vX.Y.Z-macos-x64.tar.gz`

Verify downloaded files against `SHA256SUMS.txt` from the same release.

## Run the workbench

Windows:

~~~powershell
.\kdft-ui.exe --port 8780 --open
~~~

Linux or macOS:

~~~bash
chmod +x kdft-ui kdft
./kdft-ui --port 8780 --open
~~~

The macOS release binaries are ad-hoc signed but not notarized. If Gatekeeper preserves the
download quarantine, remove it before first launch:

~~~bash
xattr -d com.apple.quarantine kdft-ui kdft
~~~

## Examiner workflow

1. Create or open a `.kdft.sqlite` case database.
2. Attach a disk image, directory, individual file, or browser-history source.
3. Use **Live browse** for immediate read-only file-system navigation, or select processors
   and run analysis to populate the searchable case index.
4. Review entries and artifact categories, search, and bookmark relevant material.
5. Export selected files or create an HTML report in a new output location.

Reprocessing is transactional: previously committed results are preserved if a later run is
cancelled or fails. Diagnostic messages are written to the case log directory for review.

### Native EVTX from the CLI

Query an already processed case without migrations, evidence parsing, or case writes:

~~~powershell
kdft evtx list --case case.kdft.sqlite --evidence-id 1 --limit 100 --json
kdft evtx export --case case.kdft.sqlite --evidence-id 1 --output native-events.csv
~~~

`list` returns one bounded page (1–1,000 rows, default 100). Pass its JSON `next_cursor`
back through `--cursor` with the same case, evidence scope, and filters to continue.
Restart from the first page if processing changes the case generation. Both commands
accept `--name` (contains over display name/logical path; ASCII case-insensitive,
non-ASCII case-sensitive), `--from-utc`, and `--to-utc`
(inclusive RFC3339 timestamps with `Z` or a timezone offset). Omit `--evidence-id` to
include all evidence in the case. `--format jsonl` emits one compact page/report object.

Only canonical native events are included—not unmatched adapter observations. Listing
shows System fields, record IDs, and verified original-logical-file record offsets;
unproven coordinates remain null, never fabricated as zero. Persisted results do not
prove source-log or processing completeness.

CSV uses the unchanged 34-column `kdft.evtx.normalized.v1` schema and a
`<filename>.manifest.json` provenance sidecar; neither existing file is overwritten.
Use a new filename for each export. `--include-raw-rendered-json` explicitly includes
complete native JSON (potentially large/sensitive). Verified coordinates are shown by
`list`, not added silently to the v1 CSV. The processing command's existing
`--export-csv-dir` remains the collected-triage bundle route; use `evtx export` for an
explicit normalized EVTX dataset. See `kdft evtx list --help` and `kdft evtx export --help`.

### Inspect a disk without a case database

Run `kdft evidence partitions --path disk.E01 --json` on the first segment
or a supported disk image. This uses the workbench's live volume reader.
Offsets and sizes are in bytes. Partition numbers follow KDFT's displayed
ordering. A null partition number denotes a whole-image filesystem, which
does not establish the presence of a partition table. An empty result fails
with a diagnostic. Volume discovery does not verify acquisition integrity.

Run `kdft evidence inspect --path disk.E01 --json` for a geometry-focused
report: partition table scheme, hidden/recovery partitions, LVM2 physical
volumes and logical volumes, APFS/Btrfs containers, BitLocker/LUKS
encryption headers, and unallocated gaps. Both commands are strictly
read-only: no case is created, nothing is written to the source, and JSON
goes to stdout while diagnostics go to stderr. Plain ZIP archives (such as
Binalyze `.ppc` triage containers) are reported as archives rather than
disk images; collect the triage folder itself with
`kdft evidence add --kind collected-triage` to index its contents.

### Time-bounded Deep Search

`kdft search deep` accepts `--from-utc <RFC3339>` and `--to-utc <RFC3339>`
(inclusive; either may be omitted for an open-ended window, and timezone
offsets are converted to UTC). A hit matches when any of its recorded evidence
timestamps—the same fields the Timeline view uses—falls inside the window:

~~~powershell
kdft search deep --case case.kdft.sqlite --query invoice --from-utc 2026-03-01T00:00:00Z --to-utc 2026-03-31T23:59:59Z --json
~~~

Hits that carry no evidence timestamp are never dropped silently: they are
returned by default and counted in the JSON summary's `timeframe` block
(`undated_results_returned`). Pass `--exclude-undated` to leave them out;
it requires at least one bound. Malformed or inverted bounds are rejected
before any output is written.

## Build from source

Install the current stable Rust toolchain from [rustup.rs](https://rustup.rs/), then:

~~~bash
git clone https://github.com/biancanik-art/KDFT-DFIR.git
cd KDFT-DFIR
cargo build --release --locked -p kdft-ui -p kdft-cli
~~~

The resulting programs are:

- `target/release/kdft-ui` — local browser workbench
- `target/release/kdft` — command-line interface

Use `kdft-ui --help` or `kdft --help` for the current options and commands.

## Development checks

CLI, local web workbench, and their shared engine (Windows, Linux, and macOS):

~~~bash
cargo fmt --all -- --check
cargo clippy -p kdft-case -p kdft-desktop-core -p kdft-cli -p kdft-ui --all-targets --locked -- -D warnings
cargo test -p kdft-case -p kdft-desktop-core -p kdft-cli -p kdft-ui --all-targets --locked
node --test crates/kdft-ui/tests/*.test.cjs
~~~

The native Desktop package is Windows-only. On Windows, also run the complete workspace
checks with `cargo clippy --workspace --all-targets --locked -- -D warnings` and
`cargo test --workspace --all-targets --locked`. Client validation runs native tests on
Windows x64, Linux x64, macOS Apple Silicon, and macOS Intel.

Production crates forbid unsafe Rust. The release workflow repeats formatting, linting,
tests, and dependency auditing before it builds platform packages and publishes checksums.

### Windows release builds and code signing

Every Windows executable embeds `VERSIONINFO` (product name, description, publisher,
version), and `scripts/build-windows-release.ps1` produces a clean
`x86_64-pc-windows-msvc` release build with SHA-256 checksums and optional Authenticode
signing through `signtool` or Azure Trusted Signing. Signing settings are read only from
environment variables. See [docs/WINDOWS_RELEASE_SIGNING.md](docs/WINDOWS_RELEASE_SIGNING.md),
which also covers submitting a wrongly detected build to Microsoft.

## Repository layout

- `crates/kdft-case` — case database, evidence readers, indexing, processors, and reports
- `crates/kdft-ui` — local HTTP workbench
- `crates/kdft-cli` — command-line interface
- `crates/kdft-version-info` — build-time Windows `VERSIONINFO` metadata
- `crates/*-vendored` — bounded, documented patches to upstream parsers
- `schemas` — case-database schema
- `scripts` — non-destructive build and demonstration utilities
- `testdata` — small synthetic fixtures used by automated tests

## Security and privacy

KDFT is designed for trusted, offline examination workstations. Keep the workbench bound to
localhost, do not expose its port to another network, and treat all evidence content as
untrusted input. The repository intentionally excludes forensic images, cases, reports, logs,
recovered files, local notes, and build output.

## License

KDFT-DFIR is licensed under the [Apache License 2.0](LICENSE). Vendored components retain
their original licenses and notices; see [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES).

