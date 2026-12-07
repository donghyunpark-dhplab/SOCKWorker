# third-party/

Inputs for `scripts/gen-third-party-notices.mjs` that cannot be taken from the dependency packages
themselves. The notice file it writes is a legal notice shipped with the app: **everything here is
copied verbatim from the source recorded in the manifest. Never write, paraphrase or "fix up" a licence
text or a copyright line.** The policy (allow-list, what goes where) is [docs/ARCHITECTURE.md §17.2](../docs/ARCHITECTURE.md#172-third-party-notices).

## Output

`node scripts/gen-third-party-notices.mjs` audits the dependency graph of the app (`crates/app`, package
and executable `sockworker`: Rust crates with the release features, normal + build dependencies, union of
Windows x86_64 and Linux x86_64, platform-only crates marked) and writes `THIRD-PARTY-NOTICES.txt` in the
repository root; `--check` audits without writing and fails on findings or a stale output.

It needs only Node built-ins, cargo and rustc. The graph is resolved from `cargo metadata` and
`rustc --print cfg --target <t>` as a native build on each platform would resolve it (see the script
header), so the output does not depend on the machine that generates it. Every run also compares that
graph with `cargo tree` for the machine's own platform (exact there) and fails if they differ; on a
machine that is neither target the comparison is skipped.

Entries in this folder that the graph no longer uses are reported as stale (`WARNING`); remove them.
The generated file and the sha256 checks ignore CR, so a Windows checkout with CRLF line endings (git
`autocrlf`) verifies the same as an LF one.

No dependency of the app carries a prebuilt vendor binary. If one ever does, its licence needs its own
verified entry, pinned to the carrying crate's version and the binary's sha256.

## license-texts/ — supplementary licence texts

For a component whose published crate contains no text for the licence SockWorker uses. One file per
component: `<name>-<version>.<SPDX>.txt`, plus an entry in `manifest.json` with `kind`, `component`,
`version`, `spdx`, `file`, `sha256` (of the file with LF line endings), `source` (`url`, and for an
upstream repository also `repository`, `commit`, `path`), `retrieved` and a `note`.

Where to get the text, in this order (ARCHITECTURE §17.2):

1. The crate's registry source (`~/.cargo/registry/src/…`), when it holds the text.
2. The component's own upstream repository at the commit or tag of the published version (for crates,
   `.cargo_vcs_info.json` in the registry source gives the commit). Use a raw URL pinned to that commit
   and record URL and commit in the manifest. If that commit is not in the public repository, use the
   commit of the release tag of that version and say so in the `note` (the egui 0.37.0 crates are
   recorded this way).
3. If none of these gives the text with certainty: leave the component flagged and ask; do not use a
   generic text.

Rules the script enforces:

- Files are copied byte for byte from their source (no edits). The manifest `sha256` is over the content
  with line endings normalised to LF.
- An override is used only when the package itself ships no text for the chosen licence, and only when
  kind, name **and** version match exactly. After a version bump the component is flagged again
  (`TEXT MISSING`) until someone re-verifies the text for the new version and adds a new entry.
- The file's sha256 must match the manifest, the file must be recognised as the declared licence, the
  licence must be on the allow-list of the licence policy (ARCHITECTURE §17.2), and every file in the folder
  must be in the manifest.
- Entries that are no longer needed (package now ships the text, version gone from the graph, other
  licence chosen) are reported as `WARNING`; remove them.

## additional-notices/ — licences covering part of a component beyond its declared licence

For a component whose upstream states that part of the shipped code is covered by a further licence file
that the declared licence does not include (e.g. accesskit: `src/lib.rs` says the code is "Derived from
Chromium's accessibility abstraction … governed by a BSD-style license … in the LICENSE.chromium file").
Add an entry only when the upstream itself says so explicitly; a vague "inspired by" or an inline
copyright line in a source file is not enough on its own (report it instead).

Same file and manifest rules as `license-texts/` (the source must be the upstream repository at the
published commit, raw URL pinned to it; byte-exact copy; `sha256` over LF; the licence must be on the
allow-list and the file must be recognised as it), plus `covers`: which part of the code the text applies
to (printed in the component list as "Also under"). The text is shipped with that component in addition
to its own licence texts, whether or not the package ships those. When the component's version in the
graph has no entry (version bump, or a second version), the run fails (`ADDITIONAL NOTICE not verified`)
until someone re-checks that version and updates the entry.

## embedded-assets/ — third-party files embedded in an executable

For files that come from a third-party package outside the dependency graph and are embedded in the
SockWorker executable. Currently these are the two lucide icon font subsets, both made from the npm
package `lucide-static`: SockWorker's own (`assets/lucide-subset.ttf` of the `sockworker` package, the
icons only SockWorker draws) and the one of the `worker-ui` crate (`assets/lucide-subset.ttf` of the
`worker-ui` package, the icons its parts draw).

One entry is one third-party package: its licence text is printed once, however many files are made from
it. The manifest records the upstream package and exact version, the declared licence (`declared`, the
package's own licence field) and the licences its licence file contains (`licenseTextIds`), the licence
file (`licenseFile`, `licenseSha256`, copied verbatim from the package), and where the package was
fetched from. `embeddedIn` lists each Cargo package that embeds files made from it, by its name
(`package`), and for each of its files (`files`) the path, the sha256 of the source file it was made from
and its `provenance` file. The paths are relative to that package's folder, which the script takes from
`cargo metadata`: a workspace member's folder in this repository, or a dependency's source (for
`worker-ui`, its git checkout in the cargo home). The provenance file is written by the generator that
made the file (for the icon fonts, `tools/gen-icon-font.mjs` of the WorkerUI repository writes
`src/infra/lucide.gen.rs` of `sockworker` from `icon-font.json`, and `src/lucide.gen.rs` of
`worker-ui`) and carries `// source-package:`, `// source-sha256:`, `// output:` and `// output-sha256:`
lines. These texts are printed in their own part (Part 3) of the notices file.

The run fails (`EMBEDDED ASSET not verified`) when a provenance names another package version or source
file than the manifest, or when an embedded file's sha256 differs from its provenance (regenerate it). A
package of `embeddedIn` that `cargo metadata` does not list fails it too (`INVALID supplementary file /
manifest entry`). Regenerating with a different icon list
from the same source needs no manifest change; a new upstream version does: fetch its licence file again
and update the entry. Raising the pinned `worker-ui` commit needs no change either, as long as the crate's
subset comes from the same upstream version.

The app icon (`crates/app/assets/app-icon/`) was made for SockWorker by DHPLab and is not a third-party
file; it is not listed here (ARCHITECTURE §17.2).
