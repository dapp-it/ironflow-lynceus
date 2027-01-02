// node --test third-party-texts.test.mjs - no text somebody else published lies in this repository as a copy.
//
// The rule: a third party's publication is recorded (whose, title, date, source, sha256, where it lies) and never copied. What git holds
// is published with a push, and a copy of somebody's text is one nobody gave us the right to publish.
//
// Two guards, both over the tracked tree plus what is staged (git ls-files --cached), so a copy is caught before its commit; an untracked
// file is not looked at:
//  1. every text under docs/business/Inputs, the folder of what our own teams send (README aside), names our own side within its first
//     eight lines: "team input", "cross-team", "user-provided", "the founder", "the owner", "AI text", or an addendum, deltas or review
//     line with its day. A page dump ("=== PAGE 1 ===") is never our own text.
//  2. any tracked text file over 20 KB that begins as a page dump, or whose first twelve lines name an outside author (Herausgeber, Autor,
//     Author, Published by, Publisher, Copyright, ©, Impressum) without naming our own side, is refused. A content word such as "white
//     paper" is no author.
// Red: the line names the file. Record whose text it is and take the text out of git.
//
// THIRD_PARTY_TEXTS_REPO names the checkout to judge. Without it the check judges the repository this file lies in (.github/scanners/ is
// two folders below its root). Nothing is excused in either: this repository has no further names for its own side and no file from
// before the rule.
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const HERE = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const OVERRIDDEN = Boolean(process.env.THIRD_PARTY_TEXTS_REPO);
const REPO = OVERRIDDEN ? path.resolve(process.env.THIRD_PARTY_TEXTS_REPO) : HERE;
const INPUTS = "docs/business/Inputs";
const LIMIT = 20 * 1024;
const TEXT = /\.(md|txt|markdown|rst|adoc)$/i;
const HOUSE = { names: [], recorded: {} };
const OURS = new RegExp(`(${["team input", "cross-team", "user-provided", "the founder", "the owner", "AI text", ...HOUSE.names].join("|")}|(addendum|deltas|review).{0,80}\\b20\\d\\d-\\d\\d-\\d\\d)`, "i");
const PAGE_DUMP = /^\s*===\s*PAGE\s+1\s*===/m;
const OUTSIDE_AUTHOR = /(Herausgeber|Herausgegeben von|\bAutor(in|en)?\b|\bAuthors?\s*[:—-]|Published by|Publisher\s*:|Copyright|©|Impressum)/i;

// The files that were in the tree before the rule, each with whose text it is and why it is still here. A new copy is refused.
export const RECORDED_BEFORE_THE_RULE = new Map(Object.entries(HOUSE.recorded));

export function listFiles(root) {
  // -z: without it git writes a name with an umlaut, a quote or a tab in quotes and escaped, no file is found under that name, and none is judged
  const out = execFileSync("git", ["-C", root, "ls-files", "--cached", "-z"], { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
  const names = [...new Set(out.split("\0").filter(Boolean))], unread = names.filter((f) => f.includes("\uFFFD"));
  assert.deepEqual(unread, [], "a file name that is no UTF-8: its text cannot be judged, so the check is red");
  return names.filter((f) => existsSync(path.join(root, f)) && statSync(path.join(root, f)).isFile());
}

const head = (root, f, lines) => readFileSync(path.join(root, f), "utf8").split("\n").slice(0, lines).join("\n");

export function faults(root, files = listFiles(root), recorded = RECORDED_BEFORE_THE_RULE) {
  const out = [];
  for (const f of files) {
    if (!TEXT.test(f)) continue;
    const known = recorded.get(f);
    if (f.startsWith(`${INPUTS}/`) && path.basename(f) !== "README.md") {
      const h = head(root, f, 8);
      if (!OURS.test(h) || PAGE_DUMP.test(h)) {
        if (!known) out.push(`${f}: no provenance line of our own in its first eight lines (${PAGE_DUMP.test(h) ? "a page dump of somebody's document" : "names no team of ours"}): record whose text it is (whose, title, date, source, sha256, where it lies) and keep the text out of git`);
        continue;
      }
    }
    if (statSync(path.join(root, f)).size > LIMIT) {
      const h = head(root, f, 12);
      const dump = PAGE_DUMP.test(h);
      const outside = OUTSIDE_AUTHOR.test(h) && !OURS.test(h);
      if ((dump || outside) && !known) out.push(`${f}: over 20 KB and ${dump ? "a page dump of somebody's document" : "its first lines name an outside author and nobody of ours"}: a third party's publication is recorded, never copied`);
    }
  }
  return out;
}

test("the tracked tree and what is staged hold no third party's publication", () => {
  assert.deepEqual(faults(REPO, listFiles(REPO), RECORDED_BEFORE_THE_RULE), []);
});

test("every file recorded before the rule is still where the list says, so the list cannot rot", { skip: OVERRIDDEN && "another repository: the list is this one's own" }, () => {
  for (const f of RECORDED_BEFORE_THE_RULE.keys()) assert.ok(existsSync(path.join(REPO, f)), `${f} is listed as recorded before the rule but is gone: take it off the list`);
});

test("a planted copy is refused by name, in Inputs and anywhere over 20 KB; our own input passes", () => {
  const root = mkdtempSync(path.join(tmpdir(), "third-party-texts-"));
  try {
    execFileSync("git", ["-C", root, "init", "-q"]);
    mkdirSync(path.join(root, INPUTS), { recursive: true });
    mkdirSync(path.join(root, "docs/research"), { recursive: true });
    writeFileSync(path.join(root, INPUTS, "vendor-catalogue.md"), "# Some Vendor GmbH: the app catalogue\n\nHerausgeber: Some Vendor GmbH\n\n" + "x ".repeat(100));
    writeFileSync(path.join(root, INPUTS, "paper.txt"), "\n=== PAGE 1 ===\nSeite 1 von 9\n" + "y ".repeat(100));
    writeFileSync(path.join(root, INPUTS, "ours.md"), "> **Source:** team input received 2026-12-20 (cross-team). Stored verbatim.\n\n# Our plan\n" + "z ".repeat(100));
    writeFileSync(path.join(root, "docs/research/big-dump.txt"), "\n=== PAGE 1 ===\nSeite 1 von 55\n" + "w ".repeat(LIMIT));
    writeFileSync(path.join(root, "docs/research/big-paper.md"), "# A white paper\n\nPublished by Somebody Inc.\n\n" + "v ".repeat(LIMIT));
    writeFileSync(path.join(root, "docs/research/big-ours.md"), "# Our long design\n\nAI text, 2026-12-20. Herausgeber of the quoted act: the ministry.\n\n" + "u ".repeat(LIMIT));
    writeFileSync(path.join(root, "docs/research/small-paper.md"), "# A short note\n\nPublished by Somebody Inc.\n\nshort");
    writeFileSync(path.join(root, "docs/research/untracked-dump.txt"), "\n=== PAGE 1 ===\nSeite 1 von 9\n" + "t ".repeat(LIMIT));
    execFileSync("git", ["-C", root, "add", "--", INPUTS, "docs/research/big-dump.txt", "docs/research/big-paper.md", "docs/research/big-ours.md", "docs/research/small-paper.md"]);
    const got = faults(root, listFiles(root), new Map());
    const names = got.map((g) => g.split(":")[0]).sort();
    assert.deepEqual(names, [`${INPUTS}/paper.txt`, `${INPUTS}/vendor-catalogue.md`, "docs/research/big-dump.txt", "docs/research/big-paper.md"]);
    assert.match(got.find((g) => g.startsWith(`${INPUTS}/vendor-catalogue.md`)), /names no team of ours/);
    assert.match(got.find((g) => g.startsWith(`${INPUTS}/paper.txt`)), /page dump/);
    assert.match(got.find((g) => g.startsWith("docs/research/big-paper.md")), /outside author/);
    assert.ok(!got.some((g) => g.startsWith("docs/research/untracked-dump.txt")), "an untracked file is not looked at");
    const recorded = new Map([["docs/research/big-dump.txt", "recorded before the rule, for the test"]]);
    assert.ok(!faults(root, listFiles(root), recorded).some((g) => g.startsWith("docs/research/big-dump.txt")), "a file recorded before the rule is not refused");
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("a copy whose name git would write in quotes is judged like any other, and a name nobody can read is refused", () => {
  const root = mkdtempSync(path.join(tmpdir(), "third-party-texts-names-"));
  try {
    execFileSync("git", ["-C", root, "init", "-q"]);
    const dump = "\n=== PAGE 1 ===\nSeite 1 von 9\n" + "w ".repeat(LIMIT), copies = ["Prüfbericht.txt", "a \"quoted\" paper.txt", "a\ttab.txt"];
    for (const name of copies) writeFileSync(path.join(root, name), dump);
    execFileSync("git", ["-C", root, "add", "--", ...copies]);
    assert.deepEqual(faults(root, listFiles(root), new Map()).map((g) => g.split(": over 20 KB")[0]).sort(), [...copies].sort());
    const latin1 = Buffer.concat([Buffer.from(root + "/Pr"), Buffer.from([0xfc]), Buffer.from("fung.txt")]);
    writeFileSync(latin1, dump);
    execFileSync("git", ["-C", root, "add", "--", "."]);
    assert.throws(() => listFiles(root), /no UTF-8/);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// The CI step and the pre-push hook name the checkout in THIRD_PARTY_TEXTS_REPO. Nothing was recorded before the rule, so a copy in the
// folder of our own inputs is refused like any other. Run in a child, which this test skips, so the child does not start a child of its own.
test("THIRD_PARTY_TEXTS_REPO points the check at another repository, where nothing was recorded before the rule", { skip: OVERRIDDEN && "the child run" }, () => {
  const root = mkdtempSync(path.join(tmpdir(), "third-party-texts-repo-"));
  const env = { ...process.env };
  delete env.NODE_TEST_CONTEXT; // set by node --test for its own children; the run here is a run of its own, with its own exit code
  const run = (repo) => spawnSync(process.execPath, ["--test", fileURLToPath(import.meta.url)], { encoding: "utf8", env: { ...env, THIRD_PARTY_TEXTS_REPO: repo } });
  try {
    const repo = (name, files) => {
      const dir = path.join(root, name);
      mkdirSync(dir);
      execFileSync("git", ["-C", dir, "init", "-q"]);
      for (const [rel, text] of Object.entries(files)) {
        mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
        writeFileSync(path.join(dir, rel), text);
      }
      execFileSync("git", ["-C", dir, "add", "--", ...Object.keys(files)]);
      return dir;
    };
    const clean = run(repo("clean", { "README.md": "# A library\n\nOur own words.\n" }));
    assert.equal(clean.status, 0, clean.stdout + clean.stderr);
    const dump = run(repo("dump", { "docs/notes.txt": "\n=== PAGE 1 ===\nSeite 1 von 9\n" + "w ".repeat(LIMIT) }));
    assert.notEqual(dump.status, 0, dump.stdout);
    assert.match(dump.stdout, /docs\/notes\.txt: over 20 KB and a page dump/);
    const copied = run(repo("copied", { [`${INPUTS}/paper.txt`]: "\n=== PAGE 1 ===\nSeite 1 von 3\n" }));
    assert.notEqual(copied.status, 0, copied.stdout);
    assert.ok(copied.stdout.includes(`${INPUTS}/paper.txt: no provenance line of our own`), copied.stdout);
    assert.equal(RECORDED_BEFORE_THE_RULE.size + HOUSE.names.length, 0, "this repository excuses no text");
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
