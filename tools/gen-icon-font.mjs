#!/usr/bin/env node
/**
 * Lucide icon font for SockWorker's egui UI.
 *
 *   node tools/gen-icon-font.mjs --source <lucide-static package folder>
 *       subset font/lucide.ttf of that package to the icons in ICONS below and write
 *         crates/app/assets/lucide-subset.ttf   (embedded with include_bytes!)
 *         crates/app/src/infra/lucide.gen.rs    (Icon enum: icon name -> char)
 *   node tools/gen-icon-font.mjs --check [--source <folder>]
 *       verify the committed files without writing anything: the font's sha256 matches the table's
 *       header, every icon maps to the recorded codepoint and its glyph carries the lucide name, and
 *       the table is exactly what this script would write for that font. With --source the font is
 *       also rebuilt from the package and compared byte for byte.
 *
 * Getting the source, into a folder outside the repo:
 *   npm pack lucide-static@1.82.0   ->  lucide-static-1.82.0.tgz;  tar xzf it  ->  package/
 * The package's font/lucide.ttf must have SOURCE_TTF_SHA256, so every run starts from the same bytes.
 * Needs only Node (no npm packages).
 *
 * The subsetter is this file: lucide.ttf is a plain svg2ttf font (TrueType outlines, no hinting,
 * no composite glyphs), so a subset only has to keep the chosen glyphs and rebuild the
 * glyph-indexed tables. Icons are looked up by codepoint in the package's font/codepoints.json (the
 * source font's glyph names are the icons' pre-1.0 names). Kept: glyf, loca, hmtx, hhea, maxp, head,
 * cmap (format 4), post (format 2; glyphs renamed to their lucide icon names), name (verbatim), OS/2
 * (line gap set to 0, see subset()).
 * Dropped: GSUB (ligatures for typing icon names, not used) and the letter glyphs those need.
 * Output is deterministic (timestamps come from the source font).
 *
 * Licence: lucide-static is ISC, some icons MIT (Feather); the package's LICENSE is kept verbatim in
 * crates/app/assets/LICENSE-lucide.txt.
 */
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const OUT_TTF = path.join(ROOT, "crates", "app", "assets", "lucide-subset.ttf");
const OUT_RS = path.join(ROOT, "crates", "app", "src", "infra", "lucide.gen.rs");
const LICENSE_FILE = path.join(ROOT, "crates", "app", "assets", "LICENSE-lucide.txt");
const rel = (abs) => path.relative(ROOT, abs).replace(/\\/g, "/");

const SOURCE_PACKAGE = "lucide-static";
const SOURCE_VERSION = "1.82.0";
const SOURCE_FONT = "font/lucide.ttf";
const SOURCE_TTF_SHA256 = "ea5e58bc0c46660e3cb17be23634aa1289d376196d1ee20d596e070d4a435a40";

/**
 * [Rust variant (lucide component name), lucide icon name (= font glyph)]. The set is every symbol
 * the UI draws (ARCHITECTURE §13.4); the lucide names are checked against the package's font/codepoints.json.
 */
const ICONS = [
  ["Plus", "plus"],
  ["Play", "play"],
  ["Square", "square"],
  ["X", "x"],
  ["Settings", "settings"],
  ["Info", "info"],
  ["Unplug", "unplug"],
  ["Send", "send"],
  ["Repeat", "repeat"],
  ["Pause", "pause"],
  ["Trash2", "trash-2"],
  ["Save", "save"],
  ["FolderOpen", "folder-open"],
  ["Copy", "copy"],
  ["ArrowDownToLine", "arrow-down-to-line"],
  ["Funnel", "funnel"],
  ["Server", "server"],
  ["Monitor", "monitor"],
  ["Radio", "radio"],
  ["CircleCheck", "circle-check"],
  ["TriangleAlert", "triangle-alert"],
  ["CircleAlert", "circle-alert"],
];

const args = process.argv.slice(2);
const CHECK = args.includes("--check");
const srcIdx = args.indexOf("--source");
const SOURCE_DIR = srcIdx >= 0 ? args[srcIdx + 1] : null;
if (srcIdx >= 0 && !SOURCE_DIR) fail("--source needs a folder");
if (!CHECK && !SOURCE_DIR) fail("give --source <lucide-static package folder> (see the header of this script), or --check");

const sha256 = (buf) => createHash("sha256").update(buf).digest("hex");

function fail(msg) {
  console.error(`gen-icon-font: ${msg}`);
  process.exit(1);
}

// ───────────────────────────── TrueType reading ─────────────────────────────

function parseFont(buf, what) {
  if (buf.length < 12 || buf.readUInt32BE(0) !== 0x00010000) throw new Error(`${what}: not a TrueType font`);
  const tables = new Map();
  const n = buf.readUInt16BE(4);
  for (let i = 0; i < n; i++) {
    const r = 12 + 16 * i;
    const tag = buf.toString("latin1", r, r + 4);
    const off = buf.readUInt32BE(r + 8);
    const len = buf.readUInt32BE(r + 12);
    if (off + len > buf.length) throw new Error(`${what}: table ${tag} out of range`);
    tables.set(tag, buf.subarray(off, off + len));
  }
  for (const t of ["head", "hhea", "maxp", "hmtx", "loca", "glyf", "cmap", "post", "name", "OS/2"]) {
    if (!tables.has(t)) throw new Error(`${what}: no ${t} table`);
  }
  const head = tables.get("head");
  const numGlyphs = tables.get("maxp").readUInt16BE(4);
  const longLoca = head.readInt16BE(50) === 1;
  const loca = tables.get("loca");
  const glyfOffset = (g) => (longLoca ? loca.readUInt32BE(4 * g) : 2 * loca.readUInt16BE(2 * g));
  const glyf = tables.get("glyf");
  const glyph = (g) => glyf.subarray(glyfOffset(g), glyfOffset(g + 1));
  const nHMetrics = tables.get("hhea").readUInt16BE(34);
  const hmtx = tables.get("hmtx");
  const metrics = (g) => {
    const i = Math.min(g, nHMetrics - 1);
    const adv = hmtx.readUInt16BE(4 * i);
    const lsb = g < nHMetrics ? hmtx.readInt16BE(4 * g + 2) : hmtx.readInt16BE(4 * nHMetrics + 2 * (g - nHMetrics));
    return { adv, lsb };
  };
  return { buf, tables, numGlyphs, glyph, metrics, cmap: parseCmap(tables.get("cmap"), what), names: parsePostNames(tables.get("post"), numGlyphs, what) };
}

/** Unicode BMP map (format 4 subtable of platform 3/1 or 0/3) → Map(codepoint → glyph id). */
function parseCmap(t, what) {
  const n = t.readUInt16BE(2);
  let sub = -1;
  for (let i = 0; i < n; i++) {
    const p = t.readUInt16BE(4 + 8 * i);
    const e = t.readUInt16BE(6 + 8 * i);
    const off = t.readUInt32BE(8 + 8 * i);
    if (((p === 3 && e === 1) || (p === 0 && e === 3)) && t.readUInt16BE(off) === 4) sub = off;
  }
  if (sub < 0) throw new Error(`${what}: no format 4 Unicode cmap`);
  const segX2 = t.readUInt16BE(sub + 6);
  const ends = sub + 14;
  const starts = ends + segX2 + 2;
  const deltas = starts + segX2;
  const ranges = deltas + segX2;
  const map = new Map();
  for (let s = 0; s < segX2 / 2; s++) {
    const end = t.readUInt16BE(ends + 2 * s);
    const start = t.readUInt16BE(starts + 2 * s);
    const delta = t.readUInt16BE(deltas + 2 * s);
    const ro = t.readUInt16BE(ranges + 2 * s);
    for (let c = start; c <= end && c !== 0xffff; c++) {
      let g;
      if (ro === 0) g = (c + delta) & 0xffff;
      else {
        const gi = t.readUInt16BE(ranges + 2 * s + ro + 2 * (c - start));
        g = gi === 0 ? 0 : (gi + delta) & 0xffff;
      }
      if (g !== 0) map.set(c, g);
    }
  }
  return map;
}

/** post format 2 glyph names (null when the font has no names). */
function parsePostNames(t, numGlyphs, what) {
  if (t.readUInt32BE(0) !== 0x00020000) return null;
  if (t.readUInt16BE(32) !== numGlyphs) throw new Error(`${what}: post glyph count differs from maxp`);
  const idx = [];
  for (let g = 0; g < numGlyphs; g++) idx.push(t.readUInt16BE(34 + 2 * g));
  const custom = [];
  for (let p = 34 + 2 * numGlyphs; p < t.length; ) {
    const len = t[p];
    custom.push(t.toString("latin1", p + 1, p + 1 + len));
    p += 1 + len;
  }
  return idx.map((i) => (i < 258 ? (i === 0 ? ".notdef" : `#mac${i}`) : custom[i - 258]));
}

// ───────────────────────────── TrueType writing ─────────────────────────────

const be16 = (v) => {
  const b = Buffer.alloc(2);
  b.writeUInt16BE(v & 0xffff);
  return b;
};
const pad4 = (b) => (b.length % 4 ? Buffer.concat([b, Buffer.alloc(4 - (b.length % 4))]) : b);
function checksum(b) {
  const p = pad4(b);
  let s = 0;
  for (let i = 0; i < p.length; i += 4) s = (s + p.readUInt32BE(i)) >>> 0;
  return s;
}

/** Glyph ids [0, ...icons by codepoint] of `src` → subset font bytes. */
function subset(src, picks) {
  const order = [{ gid: 0, cp: null }, ...picks];
  const glyphs = order.map((p) => src.glyph(p.gid));
  let maxPoints = 0;
  let maxContours = 0;
  const box = { xMin: 0x7fff, yMin: 0x7fff, xMax: -0x8000, yMax: -0x8000 };
  const mets = order.map((p) => src.metrics(p.gid));
  let advMax = 0;
  let minLsb = 0x7fff;
  let minRsb = 0x7fff;
  let maxExtent = -0x8000;
  glyphs.forEach((g, i) => {
    advMax = Math.max(advMax, mets[i].adv);
    if (g.length === 0) return;
    const contours = g.readInt16BE(0);
    if (contours < 0) throw new Error(`glyph ${order[i].gid}: composite glyphs are not supported by this subsetter`);
    const [xMin, yMin, xMax, yMax] = [2, 4, 6, 8].map((o) => g.readInt16BE(o));
    box.xMin = Math.min(box.xMin, xMin);
    box.yMin = Math.min(box.yMin, yMin);
    box.xMax = Math.max(box.xMax, xMax);
    box.yMax = Math.max(box.yMax, yMax);
    if (contours > 0) maxPoints = Math.max(maxPoints, g.readUInt16BE(10 + 2 * (contours - 1)) + 1);
    maxContours = Math.max(maxContours, contours);
    minLsb = Math.min(minLsb, mets[i].lsb);
    minRsb = Math.min(minRsb, mets[i].adv - mets[i].lsb - (xMax - xMin));
    maxExtent = Math.max(maxExtent, mets[i].lsb + (xMax - xMin));
  });

  const glyfParts = [];
  const loca = Buffer.alloc(4 * (order.length + 1));
  let off = 0;
  glyphs.forEach((g, i) => {
    loca.writeUInt32BE(off, 4 * i);
    const p = pad4(Buffer.from(g));
    glyfParts.push(p);
    off += p.length;
  });
  loca.writeUInt32BE(off, 4 * order.length);
  const glyf = Buffer.concat(glyfParts);

  const hmtx = Buffer.concat(mets.map((m) => Buffer.concat([be16(m.adv), be16(m.lsb)])));

  const hhea = Buffer.from(src.tables.get("hhea"));
  hhea.writeUInt16BE(advMax, 10);
  hhea.writeInt16BE(minLsb, 12);
  hhea.writeInt16BE(minRsb, 14);
  hhea.writeInt16BE(maxExtent, 16);
  hhea.writeUInt16BE(order.length, 34);

  const maxp = Buffer.from(src.tables.get("maxp"));
  maxp.writeUInt16BE(order.length, 4);
  if (maxp.readUInt32BE(0) === 0x00010000) {
    maxp.writeUInt16BE(maxPoints, 6);
    maxp.writeUInt16BE(maxContours, 8);
    maxp.writeUInt16BE(0, 10); // maxCompositePoints
    maxp.writeUInt16BE(0, 12); // maxCompositeContours
  }

  const head = Buffer.from(src.tables.get("head"));
  head.writeUInt32BE(0, 8); // checkSumAdjustment, set below
  head.writeInt16BE(box.xMin, 36);
  head.writeInt16BE(box.yMin, 38);
  head.writeInt16BE(box.xMax, 40);
  head.writeInt16BE(box.yMax, 42);
  head.writeInt16BE(1, 50); // long loca

  // cmap: one format 4 subtable, shared by (0,3) and (3,1). Glyphs are in codepoint order, so a run
  // of consecutive codepoints is one segment with a constant idDelta.
  const segs = [];
  picks.forEach((p, i) => {
    const g = i + 1;
    const last = segs[segs.length - 1];
    if (last && p.cp === last.end + 1 && g - p.cp === last.delta) last.end = p.cp;
    else segs.push({ start: p.cp, end: p.cp, delta: g - p.cp });
  });
  segs.push({ start: 0xffff, end: 0xffff, delta: 1 });
  const segCount = segs.length;
  const sr = 2 * 2 ** Math.floor(Math.log2(segCount));
  const f4 = Buffer.concat([
    be16(4),
    be16(16 + 8 * segCount),
    be16(0),
    be16(2 * segCount),
    be16(sr),
    be16(Math.floor(Math.log2(segCount))),
    be16(2 * segCount - sr),
    ...segs.map((s) => be16(s.end)),
    be16(0),
    ...segs.map((s) => be16(s.start)),
    ...segs.map((s) => be16(s.delta)),
    ...segs.map(() => be16(0)),
  ]);
  const cmapHead = Buffer.alloc(4 + 8 * 2);
  cmapHead.writeUInt16BE(0, 0);
  cmapHead.writeUInt16BE(2, 2);
  for (const [i, [p, e]] of [
    [0, 3],
    [3, 1],
  ].entries()) {
    cmapHead.writeUInt16BE(p, 4 + 8 * i);
    cmapHead.writeUInt16BE(e, 6 + 8 * i);
    cmapHead.writeUInt32BE(cmapHead.length, 8 + 8 * i);
  }
  const cmap = Buffer.concat([cmapHead, f4]);

  // post format 2: same header; .notdef keeps its standard name, every icon glyph is named after
  // its lucide icon (so the subset describes itself; --check reads these names).
  const srcPost = src.tables.get("post");
  const custom = picks.map((p) => p.lucide);
  const idx = order.map((p, i) => (i === 0 ? 0 : 258 + i - 1));
  const post = Buffer.concat([
    srcPost.subarray(0, 32),
    be16(order.length),
    ...idx.map(be16),
    ...custom.map((n) => Buffer.concat([Buffer.from([n.length]), Buffer.from(n, "latin1")])),
  ]);

  const os2 = Buffer.from(src.tables.get("OS/2"));
  os2.writeUInt16BE(Math.min(...picks.map((p) => p.cp)), 64);
  os2.writeUInt16BE(Math.max(...picks.map((p) => p.cp)), 66);
  // sTypoLineGap → 0. The source sets USE_TYPO_METRICS with ascender 1000 (= em), descender 0 and
  // a 90-unit line gap; without the gap a line of icon text is exactly the em box (= lucide's
  // 24-unit grid) tall, so centring a laid-out icon centres the drawing.
  if (os2.readUInt16BE(0) >= 1) os2.writeInt16BE(0, 72);

  const tables = new Map([
    ["OS/2", os2],
    ["cmap", cmap],
    ["glyf", glyf],
    ["head", head],
    ["hhea", hhea],
    ["hmtx", hmtx],
    ["loca", loca],
    ["maxp", maxp],
    ["name", Buffer.from(src.tables.get("name"))],
    ["post", post],
  ]);
  const tags = [...tables.keys()].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const n = tags.length;
  const searchRange = 16 * 2 ** Math.floor(Math.log2(n));
  const dir = Buffer.alloc(12 + 16 * n);
  dir.writeUInt32BE(0x00010000, 0);
  dir.writeUInt16BE(n, 4);
  dir.writeUInt16BE(searchRange, 6);
  dir.writeUInt16BE(Math.floor(Math.log2(n)), 8);
  dir.writeUInt16BE(16 * n - searchRange, 10);
  let at = dir.length;
  const bodies = [];
  let headAt = 0;
  tags.forEach((tag, i) => {
    const t = tables.get(tag);
    const r = 12 + 16 * i;
    dir.write(tag, r, 4, "latin1");
    dir.writeUInt32BE(checksum(t), r + 4);
    dir.writeUInt32BE(at, r + 8);
    dir.writeUInt32BE(t.length, r + 12);
    if (tag === "head") headAt = at;
    const p = pad4(t);
    bodies.push(p);
    at += p.length;
  });
  const font = Buffer.concat([dir, ...bodies]);
  font.writeUInt32BE((0xb1b0afba - checksum(font)) >>> 0, headAt + 8);
  return font;
}

// ───────────────────────────── Rust table ─────────────────────────────

const hex4 = (cp) => cp.toString(16).toUpperCase().padStart(4, "0");

function buildRust(entries, fontSha, fontLen) {
  const L = [];
  L.push("// GENERATED FILE — do not edit by hand. Regenerate with:");
  L.push("//   node tools/gen-icon-font.mjs --source <lucide-static package folder>");
  L.push("//");
  L.push(`// source-package: ${SOURCE_PACKAGE} ${SOURCE_VERSION} (npm), ${SOURCE_FONT}`);
  L.push(`// source-sha256: ${SOURCE_TTF_SHA256}`);
  L.push(`// output: ${rel(OUT_TTF)}`);
  L.push(`// output-sha256: ${fontSha}`);
  L.push(`// output-bytes: ${fontLen}`);
  L.push("// licence: ISC, some icons MIT (Feather); crates/app/assets/LICENSE-lucide.txt");
  L.push(`// icons (${entries.length}; variant = lucide name, codepoint):`);
  for (const e of entries) L.push(`//   ${e.rust} = ${e.lucide} U+${hex4(e.cp)}`);
  L.push("");
  L.push("/// Lucide icons in the embedded subset font.");
  L.push("#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]");
  L.push("pub enum Icon {");
  for (const e of entries) L.push(`    ${e.rust},`);
  L.push("}");
  L.push("");
  L.push("impl Icon {");
  L.push(`    pub const ALL: [Icon; ${entries.length}] = [`);
  for (const e of entries) L.push(`        Icon::${e.rust},`);
  L.push("    ];");
  L.push("");
  L.push("    /// Codepoint of the glyph in the subset font (lucide's own codepoint).");
  L.push("    pub const fn char(self) -> char {");
  L.push("        match self {");
  for (const e of entries) L.push(`            Icon::${e.rust} => '\\u{${hex4(e.cp)}}',`);
  L.push("        }");
  L.push("    }");
  L.push("");
  L.push("    /// lucide icon name (glyph name in the font).");
  L.push("    pub const fn lucide_name(self) -> &'static str {");
  L.push("        match self {");
  for (const e of entries) L.push(`            Icon::${e.rust} => ${JSON.stringify(e.lucide)},`);
  L.push("        }");
  L.push("    }");
  L.push("}");
  L.push("");
  return L.join("\n");
}

// ───────────────────────────── checks on inputs ─────────────────────────────

function checkList(problems) {
  const rust = new Set();
  const lucide = new Set();
  for (const [r, l] of ICONS) {
    if (!/^[A-Z][A-Za-z0-9]*$/.test(r)) problems.push(`${r}: not a Rust variant name`);
    if (!/^[a-z0-9]+(-[a-z0-9]+)*$/.test(l)) problems.push(`${l}: not a lucide icon name`);
    if (rust.has(r)) problems.push(`${r}: listed twice`);
    if (lucide.has(l)) problems.push(`${l}: listed twice`);
    rust.add(r);
    lucide.add(l);
  }
}

/**
 * Icons → {rust, lucide, cp, gid}, sorted by codepoint. `codepoints` maps lucide name → codepoint
 * (the source package's font/codepoints.json); without it the font's own glyph names are used (the
 * subset written here names every glyph after its lucide icon). The source font's glyph names are
 * not used: they are the icons' pre-1.0 names (trash → "trash-2", funnel → "filter", ...).
 */
function resolve(font, what, problems, codepoints) {
  const cpOf = new Map();
  for (const [cp, g] of font.cmap) cpOf.set(g, cpOf.has(g) ? Math.min(cpOf.get(g), cp) : cp);
  const byName = new Map();
  if (!codepoints) {
    if (!font.names) {
      problems.push(`${what}: post table has no glyph names`);
      return [];
    }
    font.names.forEach((n, g) => byName.set(n, g));
  }
  const out = [];
  const seen = new Map();
  for (const [rust, lucide] of ICONS) {
    let cp;
    let gid;
    if (codepoints) {
      cp = codepoints[lucide];
      gid = cp === undefined ? undefined : font.cmap.get(cp);
      if (gid === undefined) {
        problems.push(`${what}: ${lucide} has no codepoint / glyph`);
        continue;
      }
    } else {
      gid = byName.get(lucide);
      cp = gid === undefined ? undefined : cpOf.get(gid);
      if (cp === undefined) {
        problems.push(`${what}: no glyph named ${lucide} with a codepoint`);
        continue;
      }
    }
    if (seen.has(gid)) problems.push(`${what}: ${lucide} and ${seen.get(gid)} are the same glyph`);
    seen.set(gid, lucide);
    out.push({ rust, lucide, cp, gid });
  }
  return out.sort((a, b) => a.cp - b.cp);
}

// ───────────────────────────── main ─────────────────────────────

const problems = [];
const notes = [];
checkList(problems);

let built = null;
if (SOURCE_DIR) {
  const pkg = JSON.parse(readFileSync(path.join(SOURCE_DIR, "package.json"), "utf8"));
  if (pkg.name !== SOURCE_PACKAGE || pkg.version !== SOURCE_VERSION) fail(`${SOURCE_DIR} is ${pkg.name} ${pkg.version}, expected ${SOURCE_PACKAGE} ${SOURCE_VERSION}`);
  const srcBuf = readFileSync(path.join(SOURCE_DIR, SOURCE_FONT));
  if (sha256(srcBuf) !== SOURCE_TTF_SHA256) fail(`${SOURCE_FONT} sha256 is ${sha256(srcBuf)}, expected ${SOURCE_TTF_SHA256}`);
  const src = parseFont(srcBuf, SOURCE_FONT);
  const cps = JSON.parse(readFileSync(path.join(SOURCE_DIR, "font", "codepoints.json"), "utf8"));
  const entries = resolve(src, SOURCE_FONT, problems, cps);
  if (problems.length === 0) {
    const ttf = subset(src, entries);
    built = { ttf, entries };
  }
}

if (problems.length) fail(`${problems.length} problem(s):\n  ${problems.join("\n  ")}`);

/** Verifies a subset font (committed or freshly built) and returns its entries. */
function verifyOutput(ttf, what) {
  const font = parseFont(ttf, what);
  const p = [];
  const entries = resolve(font, what, p);
  if (font.numGlyphs !== ICONS.length + 1) p.push(`${what}: ${font.numGlyphs} glyphs, expected ${ICONS.length + 1}`);
  for (const e of entries) if (e.gid === 0 || font.glyph(e.gid).length === 0) p.push(`${what}: ${e.lucide} has an empty glyph`);
  if (checksum(ttf) !== 0xb1b0afba) p.push(`${what}: font checksum wrong`);
  if (p.length) fail(p.join("\n  "));
  return entries;
}

if (!CHECK) {
  const entries = verifyOutput(built.ttf, "subset");
  mkdirSync(path.dirname(OUT_TTF), { recursive: true });
  writeFileSync(OUT_TTF, built.ttf);
  writeFileSync(LICENSE_FILE, readFileSync(path.join(SOURCE_DIR, "LICENSE")));
  writeFileSync(OUT_RS, buildRust(entries, sha256(built.ttf), built.ttf.length));
  console.log(`wrote ${rel(OUT_TTF)} (${built.ttf.length} bytes, ${entries.length} icons, from ${SOURCE_PACKAGE} ${SOURCE_VERSION} ${SOURCE_FONT}: ${readFileSync(path.join(SOURCE_DIR, SOURCE_FONT)).length} bytes)`);
  console.log(`wrote ${rel(OUT_RS)}`);
  console.log(`wrote ${rel(LICENSE_FILE)} (verbatim copy of the package's LICENSE)`);
} else {
  const stale = [];
  if (!existsSync(OUT_TTF)) fail(`${rel(OUT_TTF)} missing`);
  const ttf = readFileSync(OUT_TTF);
  const entries = verifyOutput(ttf, rel(OUT_TTF));
  const rs = existsSync(OUT_RS) ? readFileSync(OUT_RS, "utf8").replace(/\r\n/g, "\n") : null;
  if (rs !== buildRust(entries, sha256(ttf), ttf.length)) stale.push(`${rel(OUT_RS)} does not match ${rel(OUT_TTF)} and the icon list`);
  if (built && !built.ttf.equals(ttf)) stale.push(`${rel(OUT_TTF)} differs from a fresh subset of ${SOURCE_DIR}`);
  // The licence text is the package's LICENSE, byte for byte (line endings aside: git may convert them).
  const norm = (b) => b.toString("utf8").replace(/\r\n/g, "\n");
  if (!existsSync(LICENSE_FILE)) stale.push(`${rel(LICENSE_FILE)} missing`);
  else if (SOURCE_DIR && norm(readFileSync(LICENSE_FILE)) !== norm(readFileSync(path.join(SOURCE_DIR, "LICENSE")))) stale.push(`${rel(LICENSE_FILE)} differs from ${SOURCE_PACKAGE} ${SOURCE_VERSION} LICENSE`);
  if (stale.length) fail(`stale:\n  ${stale.join("\n  ")}\nrun: node tools/gen-icon-font.mjs --source <lucide-static ${SOURCE_VERSION} package folder>`);
  for (const n of notes) console.log(`note: ${n}`);
  console.log(`icon font up to date (${entries.length} icons, ${ttf.length} bytes${built ? ", rebuilt from source: identical" : ""})`);
}
