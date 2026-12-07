#!/usr/bin/env node
/**
 * Dependency licence audit + THIRD-PARTY-NOTICES generator (ARCHITECTURE §17.2).
 *
 *   node scripts/gen-third-party-notices.mjs [--check]
 *
 *   (no option)    audit and write THIRD-PARTY-NOTICES.txt (repository root)
 *   --check        audit only (CI): no files written, fails when the audit has findings or the generated
 *                  file is stale. It is compared with CR removed, so a Windows checkout with CRLF line
 *                  endings (git autocrlf) still passes.
 *
 * Needs nothing but Node built-ins, cargo and rustc.
 *
 * Graph: the `sockworker` package (crates/app, binary sockworker) with the features of the release build
 *   (default features; the package defines none), normal + build dependencies (no dev-dependencies, no
 *   workspace members), for x86_64-pc-windows-msvc and x86_64-unknown-linux-gnu; the notice lists the union
 *   and marks components that are in one platform's build only. The graph is resolved here
 *   (resolveFeatureGraph) from `cargo metadata` (unfiltered) and `rustc --print cfg --target <t>`: features
 *   are activated from sockworker alone, as `cargo build -p sockworker` does, so features that only another
 *   workspace member enables in the workspace-wide `cargo metadata` resolve do not inflate it, and every
 *   `cfg(...)` (also on build-dependencies) is evaluated for the target, as in a native build on that
 *   platform. (`cargo tree --target` would evaluate build-dependency cfgs for the machine running it, so a
 *   Windows graph made on Linux would lack e.g. winresource and the output would depend on the machine.)
 * Self-check on every run: when the machine running this is one of the targets, the resolver's graph for
 *   that target must equal `cargo tree -p sockworker -e normal,build --target <host>` (exact there: native
 *   build) by name + version; otherwise the run fails and writes nothing. On any other machine the check is
 *   skipped with a note. It never changes output.
 *
 * Supplementary inputs (see third-party/README.md)
 *   third-party/license-texts/     licence texts for components whose published package ships none for the
 *                                  licence used. Used only when the package lacks that text and only for the
 *                                  exact name + version in the manifest; a version bump flags the component again.
 *   third-party/embedded-assets/   licences of third-party files that are not package dependencies but are
 *                                  embedded in the executable (the lucide icon font subsets), pinned to the
 *                                  upstream package version, the source file's sha256 and, through the
 *                                  generator's provenance header, the embedded file's sha256. The files are
 *                                  listed per Cargo package (`embeddedIn[].package`) with paths relative to
 *                                  that package's folder (from `cargo metadata`), so a file inside a
 *                                  dependency (e.g. a git checkout of the worker-ui crate) is found as well.
 *   third-party/additional-notices/ licence texts that cover part of a component's shipped code beyond its
 *                                  declared licence, where the upstream says so (e.g. accesskit's code derived
 *                                  from Chromium, LICENSE.chromium). Pinned to name + version; shipped with the
 *                                  component in addition to its own texts; another version is flagged.
 *   Every file there is copied verbatim from the source recorded in its manifest; its sha256 is verified here
 *   (over the content with CR removed, so CRLF checkouts verify too). Entries the graph no longer uses are
 *   reported as stale (warning).
 *
 * Policy (ARCHITECTURE §2.2, §17.2): MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause, 0BSD, ISC, Zlib, Unicode-3.0 /
 * Unicode-DFS-2016, BlueOak-1.0.0, BSL-1.0, MPL-2.0 (unmodified linking only). Everything else, including a
 * missing licence, is forbidden. SPDX OR: pick an allowed alternative; AND: every part must be allowed.
 * The allow-list is part of the project's licence policy: do not extend it from this script's call sites.
 *
 * Output is deterministic (sorted, no timestamps) so re-running without dependency changes gives no diff.
 */
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const OVERRIDE_DIR = path.join(ROOT, "third-party", "license-texts");
const EMBEDDED_DIR = path.join(ROOT, "third-party", "embedded-assets");
const ADDITIONAL_DIR = path.join(ROOT, "third-party", "additional-notices");

const TARGET_WINDOWS = "x86_64-pc-windows-msvc";
const TARGET_LINUX = "x86_64-unknown-linux-gnu";
const PLATFORM_NAME = { [TARGET_WINDOWS]: "Windows", [TARGET_LINUX]: "Linux" };

/** The shipped application (crates/app, binary sockworker). Release build: `cargo build -p sockworker
 *  --release` with default features (the package defines no features). */
const APP = {
  root: "sockworker",
  features: [],
  defaultFeatures: true,
  targets: [TARGET_WINDOWS, TARGET_LINUX],
  notices: path.join(ROOT, "THIRD-PARTY-NOTICES.txt"),
  regenerate: "node scripts/gen-third-party-notices.mjs",
};

function parseArgs(argv) {
  const out = { check: false };
  for (const a of argv) {
    if (a === "--check") out.check = true;
    else throw new Error(`unknown argument ${JSON.stringify(a)} (usage: [--check])`);
  }
  return out;
}
let ARGS;
try {
  ARGS = parseArgs(process.argv.slice(2));
} catch (err) {
  console.error(`error: ${err.message}`);
  process.exit(2);
}
const CHECK = ARGS.check;

// ───────────────────────────── policy ─────────────────────────────

/** Allowed SPDX identifiers (ARCHITECTURE §17.2). Keys are lower-case for case-insensitive lookup. */
const ALLOWED_LIST = [
  "MIT",
  "Apache-2.0",
  "BSD-2-Clause",
  "BSD-3-Clause",
  "0BSD",
  "ISC",
  "Zlib",
  "Unicode-3.0",
  "Unicode-DFS-2016",
  "BlueOak-1.0.0",
  "BSL-1.0",
  "MPL-2.0",
];
const ALLOWED = new Map(ALLOWED_LIST.map((id) => [id.toLowerCase(), id]));
/** Allowed ids that need an extra manual look (conditions beyond "keep the notice"). */
const REVIEW_IDS = new Set(["MPL-2.0", "Unicode-3.0", "Unicode-DFS-2016", "BlueOak-1.0.0"]);

// ───────────────────────────── SPDX ─────────────────────────────

function tokenize(expr) {
  const tokens = [];
  const re = /\s*(\(|\)|[A-Za-z0-9.+:_-]+|\/)/gy;
  let pos = 0;
  while (pos < expr.length) {
    re.lastIndex = pos;
    const m = re.exec(expr);
    if (!m) {
      if (/^\s*$/.test(expr.slice(pos))) break;
      throw new Error(`unexpected character at ${pos}: ${JSON.stringify(expr.slice(pos, pos + 10))}`);
    }
    tokens.push(m[1]);
    pos = re.lastIndex;
  }
  return tokens;
}

/** Parse an SPDX expression into {op:'or'|'and', items} | {id, exception?}. `/` (legacy Cargo) means OR. */
function parseSpdx(expr) {
  const tokens = tokenize(expr);
  let i = 0;
  const kw = (tok, word) => tok !== undefined && tok.toUpperCase() === word;
  const parseOr = () => {
    const items = [parseAnd()];
    while (kw(tokens[i], "OR") || tokens[i] === "/") {
      i++;
      items.push(parseAnd());
    }
    return items.length === 1 ? items[0] : { op: "or", items };
  };
  const parseAnd = () => {
    const items = [parseAtom()];
    while (kw(tokens[i], "AND")) {
      i++;
      items.push(parseAtom());
    }
    return items.length === 1 ? items[0] : { op: "and", items };
  };
  const parseAtom = () => {
    const tok = tokens[i];
    if (tok === undefined) throw new Error("unexpected end of expression");
    if (tok === "(") {
      i++;
      const node = parseOr();
      if (tokens[i] !== ")") throw new Error("missing closing parenthesis");
      i++;
      return node;
    }
    if (tok === ")" || tok === "/" || kw(tok, "AND") || kw(tok, "OR") || kw(tok, "WITH")) throw new Error(`unexpected token ${JSON.stringify(tok)}`);
    i++;
    const node = { id: tok };
    if (kw(tokens[i], "WITH")) {
      i++;
      const ex = tokens[i];
      if (ex === undefined || ex === "(" || ex === ")") throw new Error("WITH without an exception id");
      node.exception = ex;
      i++;
    }
    return node;
  };
  if (tokens.length === 0) throw new Error("empty expression");
  const node = parseOr();
  if (i !== tokens.length) throw new Error(`unexpected token ${JSON.stringify(tokens[i])}`);
  return node;
}

/** Canonical id for an allowed licence (strips a trailing `+`), or null when not allowed. */
function allowedId(id) {
  const base = id.endsWith("+") ? id.slice(0, -1) : id;
  return ALLOWED.get(base.toLowerCase()) ?? null;
}

/**
 * Evaluate against the policy. Returns {ok, ids, text, notes, bad}:
 *  ids   = chosen allowed licence ids (flattened), text = chosen sub-expression,
 *  bad   = disallowed ids that blocked it, notes = review remarks (WITH exceptions, `+`).
 * For OR the alternative needing the fewest texts that are missing (per `hasText`) wins, then expression order.
 */
function evaluate(node, hasText) {
  if (node.id !== undefined) {
    const id = allowedId(node.id);
    if (!id) return { ok: false, ids: [], text: node.id, notes: [], bad: [node.id] };
    const notes = [];
    if (node.id.endsWith("+")) notes.push(`"${node.id}" (or-later) read as ${id}`);
    let text = id;
    if (node.exception) {
      text = `${id} WITH ${node.exception}`;
      notes.push(`exception ${node.exception} on ${id}`);
    }
    return { ok: true, ids: [id], text, notes, bad: [] };
  }
  const results = node.items.map((n) => evaluate(n, hasText));
  if (node.op === "and") {
    const bad = results.flatMap((r) => r.bad);
    const ids = [...new Set(results.flatMap((r) => r.ids))];
    return {
      ok: results.every((r) => r.ok),
      ids,
      text: results.map((r) => r.text).join(" AND "),
      notes: results.flatMap((r) => r.notes),
      bad,
    };
  }
  const okResults = results.filter((r) => r.ok);
  if (okResults.length === 0) return { ok: false, ids: [], text: "", notes: [], bad: results.flatMap((r) => r.bad) };
  let best = okResults[0];
  let bestMissing = best.ids.filter((id) => !hasText(id)).length;
  for (const r of okResults.slice(1)) {
    const missing = r.ids.filter((id) => !hasText(id)).length;
    if (missing < bestMissing) {
      best = r;
      bestMissing = missing;
    }
  }
  const rejected = results.length - okResults.length;
  const notes = [...best.notes];
  if (okResults.length > 1 || rejected > 0) notes.push(`chose ${best.text} from OR alternatives`);
  return { ok: true, ids: best.ids, text: best.text, notes, bad: [] };
}

// ───────────────────────────── licence text discovery ─────────────────────────────

/** GPL-family ids as classifyText reports them; SPDX ids are reduced to these by gplFamily(). */
const GPL_FAMILY = new Set(["GPL-2.0", "GPL-3.0", "LGPL-2.1", "LGPL-3.0", "AGPL-3.0"]);
/** "GPL-2.0-only" / "GPL-2.0-or-later" / "GPL-2.0+" / "GPL-2.0" -> "GPL-2.0" (null for other ids). */
function gplFamily(id) {
  const base = id.replace(/\+$/, "").replace(/-(only|or-later)$/i, "");
  return [...GPL_FAMILY].find((g) => g.toLowerCase() === base.toLowerCase()) ?? null;
}
/** Every licence id named anywhere in an SPDX expression. */
function spdxLeaves(node) {
  return node.id !== undefined ? [node.id] : node.items.flatMap(spdxLeaves);
}

const CODE_EXT = new Set([".rs", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".json", ".toml", ".py", ".c", ".h", ".cpp", ".hpp", ".lock", ".map", ".yml", ".yaml", ".html", ".css"]);
const LICENSE_NAME = /^(licen[cs]e|licen[cs]es|copying|unlicense|notices?|copyright|patents?)([-_. ]|$)/i;

/** Normalise a licence file's content: BOM, CRLF, trailing blanks. */
function normaliseText(s) {
  return s
    .replace(/^﻿/, "")
    .replace(/\r\n?/g, "\n")
    .replace(/[ \t]+$/gm, "")
    .replace(/^\n+/, "")
    .replace(/\n+$/, "");
}

function listLicenseFiles(dir, extraRel = []) {
  const found = new Map();
  const add = (abs, rel) => {
    if (!found.has(rel) && existsSync(abs) && statSync(abs).isFile()) found.set(rel, abs);
  };
  let entries = [];
  try {
    entries = readdirSync(dir, { withFileTypes: true });
  } catch {
    return [];
  }
  for (const e of entries) {
    if (!LICENSE_NAME.test(e.name)) continue;
    if (e.isFile()) {
      if (CODE_EXT.has(path.extname(e.name).toLowerCase())) continue;
      add(path.join(dir, e.name), e.name);
    } else if (e.isDirectory() && /^licen[cs]es?$/i.test(e.name)) {
      for (const f of readdirSync(path.join(dir, e.name), { withFileTypes: true })) {
        if (f.isFile() && !CODE_EXT.has(path.extname(f.name).toLowerCase())) add(path.join(dir, e.name, f.name), `${e.name}/${f.name}`);
      }
    }
  }
  for (const rel of extraRel) add(path.join(dir, rel), rel.replace(/\\/g, "/"));
  return [...found.entries()]
    .sort((a, b) => cmp(a[0], b[0]))
    .map(([rel, abs]) => ({ file: rel, text: normaliseText(readFileSync(abs, "utf8")) }))
    .filter((f) => f.text.length > 0);
}

/** Which standard licences does a text contain? (heuristic signatures; used to pick matching files and detect gaps) */
function classifyText(text) {
  // Line-comment markers are ignored, so a licence kept as a source comment (`// ...`, e.g. Chromium's
  // LICENSE file) is recognised too.
  const t = text.replace(/^[ \t]*\/\/+[ \t]?/gm, "").replace(/\s+/g, " ");
  const ids = new Set();
  if (/Apache License,? Version 2\.0/i.test(t) && /TERMS AND CONDITIONS FOR USE, REPRODUCTION/i.test(t)) ids.add("Apache-2.0");
  if (/Permission is hereby granted, free of charge, to any person obtaining a copy/i.test(t) && /THE SOFTWARE IS PROVIDED "AS IS"/i.test(t)) ids.add("MIT");
  if (/Redistribution and use in source and binary forms, with or without modification, are permitted/i.test(t)) {
    ids.add(/Neither the name of/i.test(t) ? "BSD-3-Clause" : "BSD-2-Clause");
  }
  if (/Permission to use, copy, modify, and\/or distribute this software for any purpose with or without fee is hereby granted/i.test(t)) {
    ids.add(/provided that the above copyright notice and this permission notice appear in all copies/i.test(t) ? "ISC" : "0BSD");
  }
  if (/This software is provided 'as-is', without any express or implied warranty/i.test(t) && /Altered source versions must be plainly marked/i.test(t)) ids.add("Zlib");
  if (/Mozilla Public License,? (Version|v\.?) ?2\.0/i.test(t) && /Definitions/.test(t)) ids.add("MPL-2.0");
  if (/UNICODE LICENSE V3/i.test(t)) ids.add("Unicode-3.0");
  if (/Unicode, Inc\. License Agreement/i.test(t) || /UNICODE, INC\. LICENSE AGREEMENT/i.test(t)) ids.add("Unicode-DFS-2016");
  if (/Blue Oak Model License/i.test(t)) ids.add("BlueOak-1.0.0");
  if (/Boost Software License - Version 1\.0/i.test(t) && /Permission is hereby granted, free of charge, to any person or organization obtaining a copy of the software/i.test(t)) ids.add("BSL-1.0");
  // Not allowed by policy; recognised only so that an unchosen OR alternative's file can be left out.
  if (/This is free and unencumbered software released into the public domain/i.test(t)) ids.add("Unlicense");
  if (/Creative Commons Legal Code\s+CC0 1\.0 Universal/i.test(t)) ids.add("CC0-1.0");
  // GPL family (forbidden): the licence titles, case-sensitive (the LGPL texts mention "GNU General Public
  // License" in running text). A file is left out when its licence is an unchosen OR alternative of the
  // component; otherwise audit() reports it as forbidden.
  if (/GNU GENERAL PUBLIC LICENSE Version 2, June 1991/.test(t)) ids.add("GPL-2.0");
  if (/GNU GENERAL PUBLIC LICENSE Version 3, 29 June 2007/.test(t)) ids.add("GPL-3.0");
  if (/GNU LESSER GENERAL PUBLIC LICENSE Version 2\.1, February 1999/.test(t)) ids.add("LGPL-2.1");
  if (/GNU LESSER GENERAL PUBLIC LICENSE Version 3, 29 June 2007/.test(t)) ids.add("LGPL-3.0");
  if (/GNU AFFERO GENERAL PUBLIC LICENSE Version 3, 19 November 2007/.test(t)) ids.add("AGPL-3.0");
  if (ids.has("MIT") && !/The above copyright notice and this permission notice shall be included/i.test(t)) {
    ids.delete("MIT"); // MIT grant without the attribution condition = MIT-0, not MIT
    ids.add("MIT-0");
  }
  return ids;
}

/**
 * Pick the licence files to ship for a component and report coverage.
 * Files that are positively identified as a *different, non-chosen* licence are dropped (the OR alternative
 * we did not take); NOTICE-like and unidentified files are always kept.
 */
function selectTexts(files, chosenIds) {
  const chosen = new Set(chosenIds);
  const classified = files.map((f) => ({ ...f, ids: classifyText(f.text) }));
  const kept = classified.filter((f) => f.ids.size === 0 || [...f.ids].some((id) => chosen.has(id)));
  const covered = new Set(kept.flatMap((f) => [...f.ids]));
  const missingIds = chosenIds.filter((id) => !covered.has(id));
  const hasUnidentified = kept.some((f) => f.ids.size === 0);
  return { kept, missingIds, hasUnidentified };
}

// ───────────────────────────── helpers ─────────────────────────────

/** Locale-independent comparison (stable across machines). */
function cmp(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

function normaliseUrl(u) {
  if (!u) return "";
  let s = String(u).trim();
  s = s.replace(/^git\+/, "").replace(/^git:\/\//, "https://").replace(/^ssh:\/\/git@/, "https://").replace(/^git@github\.com:/, "https://github.com/");
  s = s.replace(/\.git(#.*)?$/, "");
  if (/^github:/.test(s)) s = `https://github.com/${s.slice(7)}`;
  else if (/^[\w.-]+\/[\w.-]+$/.test(s)) s = `https://github.com/${s}`;
  return s;
}

function toLf(s) {
  return s.replace(/\r\n?/g, "\n");
}

// ───────────────────────────── Rust ─────────────────────────────

function cargoMetadata(extraArgs) {
  const out = execFileSync("cargo", ["metadata", "--format-version", "1", "--locked", ...extraArgs], {
    cwd: ROOT,
    encoding: "utf8",
    maxBuffer: 512 * 1024 * 1024,
    stdio: ["ignore", "pipe", "pipe"],
  });
  return JSON.parse(out);
}

const isProcMacro = (p) => p.targets.some((t) => t.kind.includes("proc-macro"));

/** Component record of one crate (licence fields, files found in its registry source). */
function rustComp(p, buildOnly) {
  const dir = path.dirname(p.manifest_path);
  const extra = p.license_file ? [path.relative(dir, path.resolve(dir, p.license_file))] : [];
  return {
    kind: "rust",
    name: p.name,
    version: p.version,
    licenseExpr: (p.license ?? "").trim() || null,
    licenseFileDeclared: p.license_file ?? null,
    source: normaliseUrl(p.repository) || normaliseUrl(p.homepage) || `https://crates.io/crates/${p.name}/${p.version}`,
    files: listLicenseFiles(dir, extra),
    buildOnly,
    dir,
  };
}

/** `rustc --print cfg --target <t>`: [name, value|null] pairs (what Cargo evaluates `cfg(...)` against). */
function rustcCfg(target) {
  const out = execFileSync(process.env.RUSTC || "rustc", ["--print", "cfg", "--target", target], {
    cwd: ROOT,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
  });
  return toLf(out)
    .split("\n")
    .filter(Boolean)
    .map((l) => {
      const m = l.match(/^([A-Za-z0-9_]+)(?:="(.*)")?$/);
      if (!m) throw new Error(`rustc --print cfg: unexpected line ${JSON.stringify(l)}`);
      return [m[1], m[2] ?? null];
    });
}

/** Does a Cargo platform spec (`cfg(...)` or a target triple) match? */
function platformMatches(spec, target, cfg) {
  if (!spec.startsWith("cfg(")) return spec === target;
  const s = spec.slice(4, -1);
  let i = 0;
  const ws = () => {
    while (/\s/.test(s[i] ?? "")) i++;
  };
  const ident = () => {
    ws();
    const m = /^[A-Za-z_][A-Za-z0-9_]*/.exec(s.slice(i));
    if (!m) throw new Error(`cannot parse platform ${JSON.stringify(spec)} at ${i}`);
    i += m[0].length;
    return m[0];
  };
  const expr = () => {
    const name = ident();
    ws();
    if (s[i] === "(" && (name === "all" || name === "any" || name === "not")) {
      i++;
      const items = [];
      ws();
      while (s[i] !== ")") {
        items.push(expr());
        ws();
        if (s[i] === ",") i++;
        ws();
        if (i >= s.length) throw new Error(`cannot parse platform ${JSON.stringify(spec)}: missing )`);
      }
      i++;
      if (name === "all") return items.every(Boolean);
      if (name === "any") return items.some(Boolean);
      if (items.length !== 1) throw new Error(`cannot parse platform ${JSON.stringify(spec)}: not() takes one item`);
      return !items[0];
    }
    if (s[i] === "=") {
      i++;
      ws();
      const m = /^"([^"]*)"/.exec(s.slice(i));
      if (!m) throw new Error(`cannot parse platform ${JSON.stringify(spec)} at ${i}`);
      i += m[0].length;
      return cfg.some(([k, v]) => k === name && v === m[1]);
    }
    return cfg.some(([k, v]) => k === name && v === null);
  };
  const r = expr();
  ws();
  if (i !== s.length) throw new Error(`cannot parse platform ${JSON.stringify(spec)}: trailing input`);
  return r;
}

/**
 * Feature-aware dependency graph of one package for one target, as `cargo build -p <root>` on that
 * platform resolves it: features are activated starting from the root alone (not from every workspace
 * member), optional dependencies are followed only when a feature enables them, dev-dependencies are
 * skipped, and every platform spec (normal and build dependencies alike) is evaluated for `target`
 * (native build: host = target). Versions come from the lockfile resolve in `meta`.
 * Features are tracked per package without Cargo's host/target split, which can only add packages, never
 * drop one. Returns {ids: Set of package ids, edges: [{from, to, kind}]}.
 */
function resolveFeatureGraph(meta, rootId, { features, defaultFeatures }, target, cfg) {
  const pkgs = new Map(meta.packages.map((p) => [p.id, p]));
  const nodes = new Map(meta.resolve.nodes.map((n) => [n.id, n]));
  const libName = (p) => (p.targets.find((t) => t.kind.some((k) => ["lib", "rlib", "dylib", "proc-macro", "cdylib", "staticlib"].includes(k)))?.name ?? p.name).replace(/-/g, "_");

  /** The resolved package id for a dependency declaration of `fromId`. */
  const resolveDecl = (fromId, decl) => {
    const cands = (nodes.get(fromId)?.deps ?? []).filter((d) => {
      const p = pkgs.get(d.pkg);
      if (!p || p.name !== decl.name) return false;
      if (!d.dep_kinds.some((k) => k.kind === decl.kind && k.target === decl.target)) return false;
      return decl.rename ? d.name === decl.rename.replace(/-/g, "_") : d.name === libName(p);
    });
    const ids = [...new Set(cands.map((d) => d.pkg))];
    if (ids.length !== 1) {
      throw new Error(`cannot resolve dependency "${decl.rename ?? decl.name}" (${decl.kind ?? "normal"}${decl.target ? `, ${decl.target}` : ""}) of ${fromId}: ${ids.length} candidates in cargo metadata`);
    }
    return ids[0];
  };

  /** Expand a package's enabled feature set: optional deps enabled, features requested on deps. */
  const expand = (p, enabled) => {
    const feats = new Set();
    const deps = new Set();
    const depFeats = [];
    const queue = [...enabled];
    while (queue.length) {
      const f = queue.pop();
      if (feats.has(f)) continue;
      feats.add(f);
      const items = p.features[f];
      if (items === undefined) {
        if (f !== "default") deps.add(f); // implicit feature of an optional dependency
        continue;
      }
      for (const item of items) {
        if (item.startsWith("dep:")) deps.add(item.slice(4));
        else if (item.includes("/")) {
          const at = item.indexOf("/");
          let dep = item.slice(0, at);
          const weak = dep.endsWith("?");
          if (weak) dep = dep.slice(0, -1);
          depFeats.push({ dep, feat: item.slice(at + 1) });
          if (!weak) {
            deps.add(dep);
            if (p.features[dep] !== undefined) queue.push(dep);
          }
        } else queue.push(item);
      }
    }
    return { deps, depFeats };
  };

  const enabled = new Map([[rootId, new Set([...features, ...(defaultFeatures ? ["default"] : [])])]]);
  const edges = new Map();
  let changed = true;
  while (changed) {
    changed = false;
    for (const id of [...enabled.keys()]) {
      const p = pkgs.get(id);
      const ex = expand(p, enabled.get(id));
      for (const decl of p.dependencies) {
        if (decl.kind === "dev") continue;
        if (decl.target && !platformMatches(decl.target, target, cfg)) continue;
        const key = decl.rename ?? decl.name;
        if (decl.optional && !ex.deps.has(key)) continue;
        const to = resolveDecl(id, decl);
        const want = [...decl.features, ...(decl.uses_default_features ? ["default"] : []), ...ex.depFeats.filter((d) => d.dep === key).map((d) => d.feat)];
        let set = enabled.get(to);
        if (!set) enabled.set(to, (set = new Set()));
        for (const f of want) {
          if (!set.has(f)) {
            set.add(f);
            changed = true;
          }
        }
        if (!edges.has(`${id} ${to} ${decl.kind}`)) {
          edges.set(`${id} ${to} ${decl.kind}`, { from: id, to, kind: decl.kind });
          changed = true;
        }
      }
    }
  }
  return { ids: new Set(enabled.keys()), edges: [...edges.values()] };
}

/** Target triple of the machine running this script (`rustc -vV`). */
function hostTriple() {
  const out = execFileSync(process.env.RUSTC || "rustc", ["-vV"], { cwd: ROOT, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
  const m = toLf(out).match(/^host: (\S+)$/m);
  if (!m) throw new Error("rustc -vV: no host line");
  return m[1];
}

/**
 * Self-check of resolveFeatureGraph: on a host that is one of the targets, `cargo tree` for the host's own
 * target is a native build's exact graph (build-dependency cfgs are evaluated for the host = the target),
 * so its name + version set must equal the resolver's. Returns the differences (empty = equal).
 */
function cargoTreeDiff(opts, target, meta, ids) {
  const args = ["tree", "--locked", "-p", opts.root, "-e", "normal,build", "--target", target, "--prefix", "none", "--format", "{p}"];
  if (!opts.defaultFeatures) args.push("--no-default-features");
  if (opts.features.length) args.push("--features", opts.features.join(","));
  const out = execFileSync("cargo", args, { cwd: ROOT, encoding: "utf8", maxBuffer: 64 * 1024 * 1024, stdio: ["ignore", "pipe", "pipe"] });
  const members = new Set(meta.packages.filter((p) => meta.workspace_members.includes(p.id)).map((p) => `${p.name} ${p.version}`));
  const fromCargo = new Set();
  for (const line of toLf(out).split("\n")) {
    const m = line.match(/^(\S+) v(\S+)/);
    if (m && !members.has(`${m[1]} ${m[2]}`)) fromCargo.add(`${m[1]} ${m[2]}`);
  }
  const pkgs = new Map(meta.packages.map((p) => [p.id, p]));
  const fromResolver = new Set([...ids].map((id) => pkgs.get(id)).filter((p) => !members.has(`${p.name} ${p.version}`)).map((p) => `${p.name} ${p.version}`));
  return {
    onlyCargo: [...fromCargo].filter((x) => !fromResolver.has(x)).sort(cmp),
    onlyResolver: [...fromResolver].filter((x) => !fromCargo.has(x)).sort(cmp),
    count: fromResolver.size,
  };
}

/** Rust components: resolveFeatureGraph per target; union of the targets, with the platforms of each crate.
 *  `selfCheck` collects {notes, failures} of the resolver self-check. `meta`: `cargo metadata` (unfiltered). */
function collectRust(opts, selfCheck, meta) {
  const pkgs = new Map(meta.packages.map((p) => [p.id, p]));
  const members = new Set(meta.workspace_members);
  const root = meta.packages.find((p) => p.name === opts.root && members.has(p.id));
  if (!root) throw new Error(`Rust root package "${opts.root}" not found in cargo metadata`);
  const platforms = new Map(); // id -> [target]
  const shipped = new Set(); // shipped on at least one target
  const host = hostTriple();
  if (!opts.targets.includes(host)) selfCheck.notes.push(`resolver self-check skipped: host ${host} is not one of ${opts.targets.join(", ")}`);
  for (const target of opts.targets) {
    const g = resolveFeatureGraph(meta, root.id, opts, target, rustcCfg(target));
    if (target === host) {
      const d = cargoTreeDiff(opts, target, meta, g.ids);
      if (d.onlyCargo.length || d.onlyResolver.length) {
        selfCheck.failures.push({
          c: { kind: "rust", name: opts.root, version: "" },
          detail: `${target}: resolver graph differs from \`cargo tree\` on this host; only in cargo tree: ${d.onlyCargo.join(", ") || "-"}; only in resolver: ${d.onlyResolver.join(", ") || "-"}`,
        });
      } else selfCheck.notes.push(`resolver self-check passed: ${target} (host) graph equals \`cargo tree -p ${opts.root} -e normal,build\` (${d.count} crates)`);
    }
    for (const id of g.ids) platforms.set(id, [...(platforms.get(id) ?? []), target]);
    // "Ships" = reachable through normal edges only, not through proc-macro crates (those run at compile time).
    const out = new Map();
    for (const e of g.edges) if (e.kind === null) out.set(e.from, [...(out.get(e.from) ?? []), e.to]);
    const stack = [root.id];
    const seen = new Set(stack);
    while (stack.length) {
      for (const to of out.get(stack.pop()) ?? []) {
        if (seen.has(to) || isProcMacro(pkgs.get(to))) continue;
        seen.add(to);
        stack.push(to);
      }
    }
    for (const id of seen) shipped.add(id);
  }
  const comps = [];
  for (const [id, targets] of platforms) {
    if (id === root.id || members.has(id)) continue;
    const c = rustComp(pkgs.get(id), !shipped.has(id));
    c.platforms = targets.length === opts.targets.length ? null : targets.map((t) => PLATFORM_NAME[t] ?? t);
    comps.push(c);
  }
  return comps;
}

// ───────────────────────────── supplementary inputs ─────────────────────────────

const sha256 = (buf) => createHash("sha256").update(buf).digest("hex");
/** sha256 of a text file with line endings normalised to LF (so a CRLF checkout still verifies). */
const textSha256 = (abs) => sha256(Buffer.from(toLf(readFileSync(abs, "utf8")), "utf8"));
const rel = (abs) => path.relative(ROOT, abs).replace(/\\/g, "/");

function readManifest(dir, listKey, invalid) {
  const mf = path.join(dir, "manifest.json");
  if (!existsSync(mf)) return [];
  let m;
  try {
    m = JSON.parse(readFileSync(mf, "utf8"));
  } catch (err) {
    invalid.push({ c: { kind: "file", name: rel(mf), version: "" }, detail: `cannot parse: ${err.message}` });
    return [];
  }
  const list = Array.isArray(m[listKey]) ? m[listKey] : [];
  // every file in the folder must be described by the manifest (no unrecorded texts)
  const known = new Set(list.flatMap((e) => [e.file, e.licenseFile]).filter(Boolean));
  for (const f of readdirSync(dir)) {
    if (f !== "manifest.json" && !known.has(f)) invalid.push({ c: { kind: "file", name: rel(path.join(dir, f)), version: "" }, detail: "file is not listed in manifest.json" });
  }
  return list;
}

/** Supplementary licence texts (third-party/license-texts). Invalid entries are reported and not used. */
function loadOverrides(invalid) {
  const out = [];
  for (const o of readManifest(OVERRIDE_DIR, "texts", invalid)) {
    const c = { kind: o.kind ?? "?", name: o.component ?? "?", version: o.version ?? "?" };
    const errs = [];
    for (const k of ["kind", "component", "version", "spdx", "file", "sha256", "retrieved"]) if (!o[k]) errs.push(`manifest field "${k}" missing`);
    if (!o.source?.url) errs.push("manifest field source.url missing");
    if (o.source?.type === "upstream-repository" && !o.source.commit) errs.push("upstream-repository source without commit");
    if (o.spdx && allowedId(o.spdx) !== o.spdx) errs.push(`spdx "${o.spdx}" is not an allowed licence id (ARCHITECTURE §17.2)`);
    if (o.file && o.file !== `${o.component}-${o.version}.${o.spdx}.txt`) errs.push(`file name must be ${o.component}-${o.version}.${o.spdx}.txt`);
    const abs = o.file ? path.join(OVERRIDE_DIR, o.file) : null;
    let text = null;
    if (errs.length === 0) {
      if (!existsSync(abs)) errs.push(`${rel(abs)} does not exist`);
      else if (textSha256(abs) !== o.sha256) errs.push(`${rel(abs)}: sha256 differs from the manifest (file changed after verification?)`);
      else {
        text = normaliseText(readFileSync(abs, "utf8"));
        if (!classifyText(text).has(o.spdx)) errs.push(`${rel(abs)} is not recognised as ${o.spdx}`);
      }
    }
    if (errs.length) invalid.push({ c, detail: errs.join("; ") });
    else out.push({ ...o, text, relFile: rel(abs), used: false });
  }
  return out;
}

/**
 * Embedded third-party assets (third-party/embedded-assets): files that the SockWorker executable embeds
 * and that come from a third-party package outside the dependency graph. They are listed per Cargo
 * package that holds them (`embeddedIn: [{package, files}]`, e.g. sockworker for the product's icon font
 * and worker-ui for the crate's): file paths are relative to that package's folder, taken from
 * `cargo metadata` (`manifest_path`), so a file in a dependency's source (a git checkout in the cargo
 * home) is found as well as one in this repository. An entry is shipped only when everything verifies:
 * the licence file (sha256, recognised as every id in `licenseTextIds`, all of them and the `declared`
 * expression allowed) and every embedded file, whose `provenance` file (written by the generator that
 * made it) must name the pinned upstream package and version, the pinned source sha256, the file itself
 * as its output and the embedded file's actual sha256. Otherwise it is reported as unverified (fails the
 * run). One entry is one third-party package (one licence text in the notices), however many packages
 * embed files made from it.
 * Returns {assets, unverified}.
 */
function loadEmbedded(invalid, meta) {
  const unverified = [];
  const out = [];
  const members = new Set(meta.workspace_members);
  for (const a of readManifest(EMBEDDED_DIR, "assets", invalid)) {
    const c = { kind: "asset", name: a.name ?? "?", version: a.upstreamVersion ?? "?" };
    const errs = [];
    for (const k of ["name", "upstream", "upstreamPackage", "upstreamVersion", "howItShips", "declared", "licenseFile", "licenseSha256", "retrieved"]) if (!a[k]) errs.push(`manifest field "${k}" missing`);
    if (!Array.isArray(a.licenseTextIds) || a.licenseTextIds.length === 0) errs.push("licenseTextIds[] missing");
    if (!a.source?.url) errs.push("manifest field source.url missing");
    // Paths are relative to the package folder and stay inside it.
    const inside = (p) => typeof p === "string" && p !== "" && !path.isAbsolute(p) && !p.split(/[\\/]/).includes("..");
    if (
      !Array.isArray(a.embeddedIn) ||
      a.embeddedIn.length === 0 ||
      a.embeddedIn.some((e) => !e.package || !Array.isArray(e.files) || e.files.length === 0 || e.files.some((f) => !inside(f.path) || !f.sourceSha256 || !inside(f.provenance)))
    ) {
      errs.push("embeddedIn[] must list {package, files} for every Cargo package that embeds files, and files[] {path, sourceSha256, provenance} (relative to the package folder) for every embedded file");
    } else if (new Set(a.embeddedIn.map((e) => e.package)).size !== a.embeddedIn.length) {
      errs.push("embeddedIn[] names a package more than once");
    }
    // The package of each embeddedIn item, from cargo metadata.
    const holders = [];
    if (errs.length === 0) {
      for (const e of a.embeddedIn) {
        const found = meta.packages.filter((p) => p.name === e.package);
        if (found.length !== 1) {
          errs.push(found.length === 0 ? `package "${e.package}" is not in \`cargo metadata\` (not a dependency?)` : `package "${e.package}" is in \`cargo metadata\` ${found.length} times (${found.map((p) => p.version).join(", ")})`);
          continue;
        }
        const p = found[0];
        const member = members.has(p.id);
        const dir = path.dirname(p.manifest_path);
        // workspace member: its folder in this repository; dependency: its name and version
        holders.push({ e, p, dir, member, label: member ? `${p.name} (${rel(dir)})` : `${p.name} ${p.version}` });
      }
    }
    let text = null;
    if (errs.length === 0) {
      try {
        const r = evaluate(parseSpdx(a.declared), () => true);
        if (!r.ok) errs.push(`declared licence ${a.declared} is not allowed (ARCHITECTURE §17.2)`);
      } catch (err) {
        errs.push(`declared licence ${JSON.stringify(a.declared)}: ${err.message}`);
      }
      for (const id of a.licenseTextIds) if (allowedId(id) !== id) errs.push(`licence id "${id}" is not an allowed licence id (ARCHITECTURE §17.2)`);
      const abs = path.join(EMBEDDED_DIR, a.licenseFile);
      if (!existsSync(abs)) errs.push(`${rel(abs)} does not exist`);
      else if (textSha256(abs) !== a.licenseSha256) errs.push(`${rel(abs)}: sha256 differs from the manifest (file changed after verification?)`);
      else {
        text = normaliseText(readFileSync(abs, "utf8"));
        const ids = classifyText(text);
        for (const id of a.licenseTextIds) if (!ids.has(id)) errs.push(`${rel(abs)} is not recognised as ${id}`);
      }
    }
    if (errs.length) {
      invalid.push({ c, detail: errs.join("; ") });
      continue;
    }
    // The embedded files, found in their package's folder: provenance header of the generated table.
    const bad = [];
    for (const h of holders) {
      const dirPosix = h.dir.replace(/\\/g, "/");
      for (const f of h.e.files) {
        const file = path.join(h.dir, f.path);
        const prov = path.join(h.dir, f.provenance);
        // In messages: the path in this repository for a workspace member, else "<package> <version>: <path>".
        const show = (abs, p) => (h.member ? rel(abs) : `${h.p.name} ${h.p.version}: ${p}`);
        if (!existsSync(file)) {
          bad.push(`${show(file, f.path)} not found`);
          continue;
        }
        if (!existsSync(prov)) {
          bad.push(`${show(prov, f.provenance)} not found`);
          continue;
        }
        const header = toLf(readFileSync(prov, "utf8"));
        const field = (k) => header.match(new RegExp(`^// ${k}: (.*)$`, "m"))?.[1]?.trim();
        const pkg = field("source-package") ?? "";
        if (!pkg.startsWith(`${a.upstreamPackage} ${a.upstreamVersion} `)) bad.push(`${show(prov, f.provenance)}: source-package is "${pkg}", manifest pins ${a.upstreamPackage} ${a.upstreamVersion}`);
        if (field("source-sha256") !== f.sourceSha256) bad.push(`${show(prov, f.provenance)}: source-sha256 differs from the manifest`);
        // `output` is relative to the root of the repository the generator ran in (e.g.
        // crates/app/assets/x.ttf); it must be this file: f.path, under folders that end the package's path.
        const output = field("output") ?? "";
        const filePosix = f.path.replace(/\\/g, "/");
        const outDir = output === filePosix ? "" : output.endsWith(`/${filePosix}`) ? output.slice(0, -filePosix.length - 1) : null;
        if (outDir === null || (outDir !== "" && !dirPosix.endsWith(`/${outDir}`))) bad.push(`${show(prov, f.provenance)}: output "${output}" is not ${show(file, f.path)}`);
        if (field("output-sha256") !== sha256(readFileSync(file))) bad.push(`${show(file, f.path)}: sha256 differs from ${show(prov, f.provenance)} (regenerate it)`);
      }
    }
    if (bad.length) {
      unverified.push({ c, detail: `${bad.join("; ")}. Re-verify the asset's source and licence, then update third-party/embedded-assets/manifest.json` });
      continue;
    }
    out.push({ ...a, text, relFile: rel(path.join(EMBEDDED_DIR, a.licenseFile)), embeddedInLabel: holders.map((h) => h.label).join(", ") });
  }
  return { assets: out, unverified };
}

/**
 * Additional notices (third-party/additional-notices): licence texts that cover part of a component's
 * shipped code beyond its declared licence, where the upstream itself says so (e.g. a source header
 * "derived from X ... governed by the licence in LICENSE.x"). Pinned to kind + name + version like the
 * supplementary texts; always shipped with that component (in addition to its own texts).
 */
function loadAdditional(invalid) {
  const out = [];
  for (const o of readManifest(ADDITIONAL_DIR, "notices", invalid)) {
    const c = { kind: o.kind ?? "?", name: o.component ?? "?", version: o.version ?? "?" };
    const errs = [];
    for (const k of ["kind", "component", "version", "spdx", "covers", "file", "sha256", "retrieved", "note"]) if (!o[k]) errs.push(`manifest field "${k}" missing`);
    if (!o.source?.url) errs.push("manifest field source.url missing");
    if (o.source?.type !== "upstream-repository" || !o.source.commit) errs.push("source must be an upstream-repository with a commit");
    if (o.spdx && allowedId(o.spdx) !== o.spdx) errs.push(`spdx "${o.spdx}" is not an allowed licence id (ARCHITECTURE §17.2)`);
    if (o.file && o.file !== `${o.component}-${o.version}.${o.spdx}.txt`) errs.push(`file name must be ${o.component}-${o.version}.${o.spdx}.txt`);
    const abs = o.file ? path.join(ADDITIONAL_DIR, o.file) : null;
    let text = null;
    if (errs.length === 0) {
      if (!existsSync(abs)) errs.push(`${rel(abs)} does not exist`);
      else if (textSha256(abs) !== o.sha256) errs.push(`${rel(abs)}: sha256 differs from the manifest (file changed after verification?)`);
      else {
        text = normaliseText(readFileSync(abs, "utf8"));
        if (!classifyText(text).has(o.spdx)) errs.push(`${rel(abs)} is not recognised as ${o.spdx}`);
      }
    }
    if (errs.length) invalid.push({ c, detail: errs.join("; ") });
    else out.push({ ...o, text, relFile: rel(abs), used: false });
  }
  return out;
}

/**
 * Attach additional notices to the components they are pinned to. A component that has entries for other
 * versions only (version bump, or a second version in the graph) is a finding until someone re-checks it.
 */
function applyAdditional(comps, additional, problems) {
  for (const c of comps) {
    if (!c.chosen) continue;
    const named = additional.filter((a) => a.kind === c.kind && a.component === c.name);
    if (named.length === 0) continue;
    const exact = named.filter((a) => a.version === c.version);
    if (exact.length === 0) {
      problems.noticeUnverified.push({
        c,
        detail: `additional notice entries exist for ${c.name} ${named.map((a) => a.version).join(", ")} (${named.map((a) => `${a.spdx}: ${a.covers}`).join("; ")}), not for ${c.version}. Re-check whether this version still carries that code, then update third-party/additional-notices/manifest.json`,
      });
      continue;
    }
    for (const a of exact) {
      a.used = true;
      c.additional = [...(c.additional ?? []), a];
      c.texts.push({ file: a.relFile, text: a.text });
    }
  }
}

// ───────────────────────────── audit ─────────────────────────────

function audit(comps, overrides) {
  const problems = { forbidden: [], noLicense: [], unparsable: [], textMissing: [], assetUnverified: [], noticeUnverified: [] };
  const review = [];
  for (const c of comps) {
    c.chosen = null;
    c.chosenIds = [];
    c.notes = [];
    if (!c.licenseExpr) {
      problems.noLicense.push({ c, detail: c.licenseFileDeclared ? `no SPDX expression; license-file = ${c.licenseFileDeclared}` : "no licence field" });
      continue;
    }
    let ast;
    try {
      ast = parseSpdx(c.licenseExpr);
    } catch (err) {
      problems.unparsable.push({ c, detail: `${JSON.stringify(c.licenseExpr)}: ${err.message}` });
      continue;
    }
    // A GPL-family licence file is only acceptable as the text of an OR alternative we did not choose (it is
    // then left out by selectTexts); anywhere else it is a policy failure.
    const alternatives = new Set(spdxLeaves(ast).map(gplFamily).filter(Boolean));
    const strayGpl = c.files.flatMap((f) => [...classifyText(f.text)].filter((id) => GPL_FAMILY.has(id) && !alternatives.has(id)).map((id) => `${f.file} (${id})`));
    if (strayGpl.length) {
      problems.forbidden.push({ c, detail: `${c.licenseExpr}, but the package contains ${strayGpl.join(", ")}, which is not an alternative of that expression` });
      continue;
    }
    const textIds = new Set(c.files.flatMap((f) => [...classifyText(f.text)]));
    const hasText = (id) => textIds.has(id) || c.files.some((f) => classifyText(f.text).size === 0);
    let r = evaluate(ast, hasText);
    if (!r.ok) {
      problems.forbidden.push({ c, detail: `${c.licenseExpr}  (not allowed: ${[...new Set(r.bad)].join(", ")})` });
      continue;
    }
    /** Texts kept from the package and the chosen ids it has no text for. */
    const coverage = (ids) => {
      const s = selectTexts(c.files, ids);
      return { sel: s, missing: c.files.length === 0 ? [...ids] : s.hasUnidentified ? [] : s.missingIds };
    };
    let { sel, missing } = coverage(r.ids);
    // Supplementary texts: only when the package itself lacks the text, only for this exact name + version.
    let used = [];
    const ov = overrides.filter((o) => o.kind === c.kind && o.component === c.name && o.version === c.version);
    if (missing.length > 0 && ov.length > 0) {
      r = evaluate(ast, (id) => hasText(id) || ov.some((o) => o.spdx === id));
      ({ sel, missing } = coverage(r.ids));
      used = ov.filter((o) => missing.includes(o.spdx));
      missing = missing.filter((id) => !used.some((o) => o.spdx === id));
    }
    for (const o of used) o.used = true;
    c.chosen = r.text;
    c.chosenIds = r.ids;
    c.notes = r.notes;
    c.overrides = used;
    c.texts = [...sel.kept, ...used.map((o) => ({ file: o.relFile, text: o.text }))];
    if (missing.length > 0) {
      problems.textMissing.push({
        c,
        detail:
          c.files.length === 0
            ? `no licence file found in package (expected ${missing.join(", ")})`
            : `no text recognised for ${missing.join(", ")}; files found: ${c.files.map((f) => f.file).join(", ")}`,
      });
    }
    const flags = [];
    if (r.ids.some((id) => REVIEW_IDS.has(id))) flags.push(`uses ${r.ids.filter((id) => REVIEW_IDS.has(id)).join(", ")}`);
    if (r.notes.some((n) => !n.startsWith("chose "))) flags.push(...r.notes.filter((n) => !n.startsWith("chose ")));
    if (flags.length) review.push({ c, detail: `${c.licenseExpr} -> ${c.chosen}; ${flags.join("; ")}${c.buildOnly ? " [build-time only]" : ""}` });
  }
  return { problems, review };
}

// ───────────────────────────── output ─────────────────────────────

const label = (c) => (c.version ? `${c.name} ${c.version}` : c.name);

function buildNotices(comps, assets) {
  const sorted = [...comps].sort((a, b) => cmp(a.name, b.name) || cmp(a.version, b.version));

  // group byte-identical (normalised) texts
  const groups = new Map(); // text -> {text, files:Set, comps:[]}
  for (const c of sorted) {
    for (const f of c.texts) {
      let g = groups.get(f.text);
      if (!g) groups.set(f.text, (g = { text: f.text, names: new Set(), comps: [] }));
      g.names.add(f.file);
      g.comps.push(c);
    }
  }
  const ordered = [...groups.values()].sort((a, b) => {
    const ia = [...classifyText(a.text)].sort()[0] ?? "~";
    const ib = [...classifyText(b.text)].sort()[0] ?? "~";
    return cmp(ia, ib) || cmp(label(a.comps[0]), label(b.comps[0])) || cmp(a.text, b.text);
  });
  ordered.forEach((g, i) => (g.num = i + 1));
  const refs = new Map(); // comp -> [num]
  for (const g of ordered) for (const c of g.comps) refs.set(c, [...(refs.get(c) ?? []), g.num]);

  const embedded = [...assets].sort((a, b) => cmp(a.name, b.name) || cmp(a.upstreamVersion, b.upstreamVersion));

  const L = [];
  const bar = "=".repeat(78);
  const thin = "-".repeat(78);
  L.push(bar, "THIRD-PARTY NOTICES", bar, "");
  L.push("SockWorker (sockworker) includes the open-source software listed below. Each");
  L.push("component is distributed under the licence shown next to it; the full licence");
  L.push("and copyright text follows in Part 2. Where a component offers several licences");
  L.push("(SPDX \"OR\"), the one marked \"Licence used\" applies to SockWorker's use of it.");
  L.push("");
  L.push("The list covers the Windows x86_64 and Linux x86_64 builds. A component marked");
  L.push("\"Platform: Windows only\" or \"Platform: Linux only\" is part of that build only;");
  L.push("all other components are part of both.");
  if (sorted.some((c) => c.chosenIds.includes("MPL-2.0"))) {
    L.push("");
    L.push("Components under the Mozilla Public License 2.0 are used unmodified; their source");
    L.push("code is available from the \"Source\" address given for each of them below.");
  }
  if (assets.length > 0) {
    L.push("");
    L.push("SockWorker also embeds third-party files that are not package dependencies; they");
    L.push(`are listed under \"Embedded assets\" with their licence texts in Part 3.`);
  }
  L.push("");
  const only = (pl) => sorted.filter((c) => c.platforms?.length === 1 && c.platforms[0] === pl).length;
  L.push(`Rust crates : ${sorted.length}   (Windows x86_64 and Linux x86_64 builds, including`);
  L.push(`              build-time dependencies; ${only("Windows")} Windows only, ${only("Linux")} Linux only)`);
  if (assets.length > 0) L.push(`Assets      : ${assets.length}   (third-party files embedded in an executable)`);
  L.push("");
  L.push("This file is generated by scripts/gen-third-party-notices.mjs.", "Do not edit it by hand.", "");
  L.push(bar, "PART 1 - COMPONENTS", bar, "");
  L.push(thin, "Rust crates", thin, "");
  for (const c of sorted) {
    L.push(label(c));
    L.push(`  Licence used : ${c.chosen}`);
    if (c.chosen !== c.licenseExpr) L.push(`  Declared     : ${c.licenseExpr}`);
    L.push(`  Source       : ${c.source}`);
    if (c.platforms) L.push(`  Platform     : ${c.platforms.join(", ")} only`);
    const r = refs.get(c) ?? [];
    L.push(`  Licence text : ${r.length ? r.map((n) => `[L${n}]`).join(" ") : "(not included in the package; see the Source address)"}`);
    for (const o of c.overrides ?? []) {
      L.push(`  Text from    : ${o.source.url} (${o.spdx}; the published package contains no such text)`);
    }
    for (const a of c.additional ?? []) {
      L.push(`  Also under   : ${a.spdx} for ${a.covers}`);
      L.push(`                 (text from ${a.source.url})`);
    }
    L.push("");
  }
  if (embedded.length > 0) {
    L.push(thin, "Embedded assets", thin, "");
    embedded.forEach((a, i) => {
      L.push(`${a.name} ${a.upstreamVersion}`);
      L.push(`  From         : ${a.upstream}`);
      L.push(`  Embedded in  : ${a.embeddedInLabel}`);
      L.push(`  Licence      : ${a.declared}${a.licenseNote ? ` (${a.licenseNote})` : ""}`);
      L.push(`  Source       : ${a.source.url}`);
      L.push(`  Licence text : [E${i + 1}]`);
      L.push("");
    });
  }
  L.push(bar, "PART 2 - LICENCE AND NOTICE TEXTS", bar, "");
  for (const g of ordered) {
    const std = [...classifyText(g.text)].sort().join(", ");
    L.push(thin);
    L.push(`[L${g.num}]${std ? ` ${std}` : ""}   (file name${g.names.size > 1 ? "s" : ""}: ${[...g.names].sort(cmp).join(", ")})`);
    const names = [...new Set(g.comps.map(label))].sort(cmp);
    L.push(`Applies to ${names.length} component${names.length > 1 ? "s" : ""}:`);
    // wrap component list at ~78 columns
    let line = " ";
    for (const n of names) {
      const part = ` ${n},`;
      if (line.length + part.length > 78) {
        L.push(line);
        line = " ";
      }
      line += part;
    }
    L.push(line.replace(/,$/, ""));
    L.push(thin, "", g.text, "");
  }
  if (embedded.length > 0) {
    L.push(bar, "PART 3 - EMBEDDED ASSET LICENCE TEXTS", bar, "");
    embedded.forEach((a, i) => {
      L.push(thin);
      L.push(`[E${i + 1}] ${a.licenseTextIds.join(", ")}   (file name: ${a.source.entry ?? a.licenseFile})`);
      L.push(`Applies to: ${a.name} ${a.upstreamVersion}`);
      L.push(thin, "", a.text, "");
    });
  }
  return `${L.join("\n")}\n`;
}

/** Components per licence actually used (a component under `A AND B` counts for both), most used first. */
function licenceCounts(comps) {
  const byLicense = new Map();
  for (const c of comps) for (const id of new Set(c.chosenIds)) byLicense.set(id, (byLicense.get(id) ?? 0) + 1);
  return [...byLicense.entries()].sort((a, b) => b[1] - a[1] || cmp(a[0], b[0]));
}

// ───────────────────────────── main ─────────────────────────────

function printList(title, items) {
  if (items.length === 0) return;
  console.error(`\n${title} (${items.length})`);
  for (const { c, detail } of items) console.error(`  - [${c.kind}] ${label(c)}: ${detail}`);
}

function main() {
  // Supplementary inputs (third-party/), validated first.
  const meta = cargoMetadata([]);
  const invalid = [];
  const overrides = loadOverrides(invalid);
  const { assets, unverified: assetUnverified } = loadEmbedded(invalid, meta);
  const additional = loadAdditional(invalid);

  console.log(`\n${"#".repeat(78)}\n# ${APP.root}  ->  ${rel(APP.notices)}\n${"#".repeat(78)}`);
  const selfCheck = { notes: [], failures: [] };
  const comps = collectRust(APP, selfCheck, meta);
  const { problems, review } = audit(comps, overrides);
  applyAdditional(comps, additional, problems);
  problems.assetUnverified.push(...assetUnverified);

  console.log(`Generated ${new Date().toISOString().slice(0, 10)} - ${CHECK ? "check mode" : "write mode"}`);
  const platformPart = Object.values(PLATFORM_NAME)
    .map((pl) => `${comps.filter((c) => c.platforms?.length === 1 && c.platforms[0] === pl).length} ${pl} only`)
    .join(", ");
  console.log(`Components: ${comps.length} Rust crates (${comps.filter((c) => c.buildOnly).length} build-time only; ${platformPart}), ${assets.length} embedded assets`);
  const supplied = comps.filter((c) => c.overrides?.length);
  if (supplied.length) console.log(`Supplementary licence texts used: ${supplied.map((c) => `${label(c)} (${c.overrides.map((o) => o.spdx).join(", ")})`).join(", ")}`);
  const withNotice = comps.filter((c) => c.additional?.length);
  if (withNotice.length) console.log(`Additional notices used: ${withNotice.map((c) => `${label(c)} (${c.additional.map((a) => a.spdx).join(", ")})`).join(", ")}`);
  for (const n of selfCheck.notes) console.log(n);

  // A failed resolver self-check means the graph itself is wrong: nothing is written, like a policy violation.
  const policyViolations = problems.forbidden.length + problems.noLicense.length + problems.unparsable.length + selfCheck.failures.length;
  const otherProblems = problems.textMissing.length + problems.assetUnverified.length + problems.noticeUnverified.length;

  const ok = comps.filter((c) => c.chosen);
  console.log("Licences used (components per licence):");
  for (const [id, n] of licenceCounts(ok)) console.log(`  ${String(n).padStart(4)}  ${id}`);

  printList("REVIEW (allowed, but needs a human look)", review);
  printList("FORBIDDEN licence", problems.forbidden);
  printList("NO licence declared", problems.noLicense);
  printList("UNPARSABLE licence expression", problems.unparsable);
  printList("TEXT MISSING (standard licence without a bundled text; follow up manually, do not invent a notice)", problems.textMissing);
  printList("EMBEDDED ASSET not verified (re-check the asset's source and licence, then update third-party/embedded-assets)", problems.assetUnverified);
  printList("ADDITIONAL NOTICE not verified (version changed; re-check, then update third-party/additional-notices)", problems.noticeUnverified);
  printList("RESOLVER SELF-CHECK failed (graph differs from cargo tree on this host; fix resolveFeatureGraph)", selfCheck.failures);

  let stale = false;
  if (policyViolations === 0) {
    const content = buildNotices(ok, assets);
    if (CHECK) {
      // Compared with CR removed: a Windows checkout (git autocrlf) has CRLF line endings.
      const cur = existsSync(APP.notices) ? toLf(readFileSync(APP.notices, "utf8")) : null;
      stale = cur !== content;
      if (stale) console.error(`\nSTALE: ${rel(APP.notices)} differs from the dependency state. Run \`${APP.regenerate}\`.`);
    } else {
      writeFileSync(APP.notices, content, "utf8");
      console.log(`\nWrote ${rel(APP.notices)} (${(content.length / 1024).toFixed(0)} KiB)`);
    }
  } else {
    console.error("\nNothing written: fix the licence problems above first.");
  }

  // Supplementary inputs: invalid entries fail the run; entries the graph does not use are stale (warning).
  console.log(`\n${"#".repeat(78)}\n# Supplementary inputs (third-party/)\n${"#".repeat(78)}`);
  const warnings = [];
  for (const o of overrides) {
    if (o.used) continue;
    const c = { kind: o.kind, name: o.component, version: o.version };
    const same = comps.filter((x) => x.kind === o.kind && x.name === o.component);
    const exact = same.find((x) => x.version === o.version);
    let why;
    if (same.length === 0) why = "component is no longer in the dependency graph";
    else if (!exact) why = `version not in the dependency graph (graph has ${[...new Set(same.map((x) => x.version))].join(", ")}): re-verify the text for that version and add a new entry`;
    else if (!exact.chosen) why = "component's licence is not allowed or not parsable (see above)";
    else if (!exact.chosenIds.includes(o.spdx)) why = `licence used is ${exact.chosen}, not ${o.spdx}`;
    else why = `the package now ships its own ${o.spdx} text`;
    warnings.push({ c, detail: `unused supplementary text ${o.relFile}: ${why}` });
  }
  for (const a of additional) {
    if (a.used) continue;
    if (comps.some((x) => x.kind === a.kind && x.name === a.component)) continue; // a version mismatch is reported above
    warnings.push({ c: { kind: a.kind, name: a.component, version: a.version }, detail: `unused additional notice ${a.relFile}: component is no longer in the dependency graph` });
  }
  printList("INVALID supplementary file / manifest entry (third-party/; not used)", invalid);
  printList("WARNING (stale entries in third-party/; does not fail the run)", warnings);

  const failed = policyViolations + otherProblems > 0 || stale;
  if (failed || invalid.length) {
    const parts = [];
    if (failed) {
      parts.push(
        `${policyViolations - selfCheck.failures.length} policy violation(s), ${problems.textMissing.length} missing text(s), ${problems.assetUnverified.length} unverified embedded asset(s), ${problems.noticeUnverified.length} unverified additional notice(s)${selfCheck.failures.length ? ", resolver self-check failed" : ""}${stale ? ", generated file stale" : ""}`,
      );
    }
    if (invalid.length) parts.push(`${invalid.length} invalid supplementary entr${invalid.length === 1 ? "y" : "ies"}`);
    console.error(`\nFAILED: ${parts.join("; ")}.`);
    process.exit(1);
  }
  console.log(
    CHECK
      ? `\nOK: all components allowed, texts present, ${rel(APP.notices)} up to date${warnings.length === 0 ? ", supplementary inputs clean" : ""}.`
      : `\nOK: all components allowed, texts present${warnings.length === 0 ? ", supplementary inputs clean" : ""}.`,
  );
}

main();
