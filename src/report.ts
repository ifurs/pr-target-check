// Formats results as text (terminal), Markdown (issues, job summaries) or JSON.
import { allowPolicyBody, allowPolicyCommand, type PolicyStatus } from "./policy";
import { allowable } from "./workflow";
import { clean, mdCode, mdText } from "./sanitize";
import type { FileResult, RepoResult } from "./scan";

export const GUIDE_URL = "https://github.com/ifurs/pr-target-check/blob/main/docs/migrate.md";

const SINCE = "December 2";
const runs = (n: number) => `${n} pull_request_target run${n === 1 ? "" : "s"}`;

/** What the run history proves, if anything: the newest run since the block began either started or didn't. */
export function runEvidence(f: FileResult): "blocked" | "running" | undefined {
  const latest = f.history?.latest;
  if (!latest) return undefined;
  return latest.conclusion === "startup_failure" ? "blocked" : "running";
}

/** It won't run on pull_request_target: its runs show it, or no policy allows it. */
export function stopsRunning(f: FileResult): boolean {
  const p = f.policy;
  if (p.kind === "not-affected") return false;
  const e = runEvidence(f);
  if (e) return e === "blocked";
  return p.kind === "blocked-by-default" || p.kind === "blocked-by-policy" || p.kind === "unknown";
}

const otherBlocked = (p: PolicyStatus): string[] =>
  (p.kind === "allowed" || p.kind === "blocked-by-policy") && p.otherBlocked ? p.otherBlocked : [];

export function needsAction(f: FileResult): boolean {
  return f.policy.kind !== "not-affected" && (stopsRunning(f) || f.analysis.risk === "unsafe" || otherBlocked(f.policy).length > 0);
}

function otherBlockedText(p: PolicyStatus): string {
  const ev = otherBlocked(p);
  if (ev.length === 0) return "";
  const names = ev.map((e) => `\`${e}\``).join(", ");
  return ` But its ${ev.length === 1 ? "trigger" : "triggers"} ${names} ${ev.length === 1 ? "isn't" : "aren't"} in the policy's allowed_events, so the workflow won't run on ${ev.length === 1 ? "it" : "them"}. Add ${ev.length === 1 ? "it" : "them"} to the policy.`;
}

const unchecked = (p: PolicyStatus) => (p.kind === "unknown" ? ` Policies weren't checked: ${p.reason}.` : "");

export function statusLine(f: FileResult): string {
  const p = f.policy;
  const h = f.history;
  const e = runEvidence(f);
  if (h && e === "blocked") {
    const head = `Blocked now: ${runs(h.blocked)} since ${SINCE} ended in startup_failure, the latest on ${h.latest!.date}. Blocked runs have 0 jobs and add no check to the pull request.`;
    if (p.kind === "allowed") return `${head} Yet ${list(p.policies)} allows it, so look for an error in the file, and at the policy's Insights.`;
    if (p.kind === "blocked-by-policy") return `${head} ${list(p.policies)} doesn't allow pull_request_target.${otherBlockedText(p)}`;
    if (p.kind === "blocked-by-default") return `${head} No Actions event policy allows pull_request_target for this file.`;
    return head + unchecked(p);
  }
  if (h && e === "running") {
    const after = h.blocked ? `, after ${runs(h.blocked)} ended in startup_failure` : "";
    const started = `its latest pull_request_target run (${h.latest!.date}) started${after}`;
    if (p.kind === "allowed") return `Keeps running: allowed by ${list(p.policies)}, and ${started}.${otherBlockedText(p)}`;
    if (p.kind === "blocked-by-policy") {
      return `Runs: ${started}, though ${list(p.policies)} doesn't allow pull_request_target. Check the policy's Insights.${otherBlockedText(p)}`;
    }
    return `Runs: ${started}. So an event policy allows it, or GitHub's block doesn't cover this repository.${unchecked(p)}`;
  }
  const quiet = h ? ` No pull_request_target runs since ${SINCE} to confirm it.` : f.historyError ? ` Run history couldn't be read: ${f.historyError}.` : "";
  switch (p.kind) {
    case "allowed":
      return `Keeps running: allowed by ${list(p.policies)}.${otherBlockedText(p)}`;
    case "blocked-by-policy":
      return `Blocked by a policy: ${list(p.policies)} doesn't allow pull_request_target.${otherBlockedText(p)}${quiet}`;
    case "blocked-by-default":
      return `Blocked since ${SINCE}: no Actions event policy allows pull_request_target for this file.${quiet}`;
    case "not-affected":
      return `Not affected (${p.reason}).`;
    case "unknown":
      return `Blocked since ${SINCE}${p.isPublic ? "" : " if the repository is public"}, unless an event policy allows it (couldn't check: ${p.reason}).${quiet}`;
  }
}

const RISK_TEXT = {
  unsafe: "Likely unsafe: it looks like it can run code from a pull request with this repository's token or secrets.",
  review: "Check it: it touches pull request code or calls code this tool can't see.",
  safe: "Looks safe: it doesn't check out or run pull request code.",
} as const;

export function fixLines(f: FileResult, slug: string | undefined): string[] {
  const a = f.analysis;
  const out: string[] = [];
  const hasDefaultPerms = a.findings.some((x) => x.code === "default-permissions");
  if (a.risk === "unsafe") out.push("Don't allow this file as it is.");
  if (a.fix === "switch" || a.fix === "switch-or-allow") {
    out.push(
      "Change `pull_request_target` to `pull_request`. It uses no secrets and asks for no write access, so fork PRs can run it with a read-only token. One difference: depending on your fork-PR approval setting, runs for outside contributors may wait for a maintainer to approve them.",
    );
  } else {
    out.push(
      `Split it into two workflows: \`pull_request\` does the untrusted part with no secrets, then a \`workflow_run\` workflow does the privileged part (comments, labels, secrets) without running PR code. Guide: ${GUIDE_URL}`,
    );
    if (hasDefaultPerms) {
      out.push("If it only needs read access, add `permissions: contents: read` and switch to `pull_request` instead.");
    }
  }
  const stillRuns = f.policy.kind === "allowed" || runEvidence(f) === "running";
  if (allowable(a.fix) && !stillRuns) {
    out.push("Or keep it as it is and allow only this file:");
    out.push(`  ${allowPolicyCommand(slug ?? "OWNER/REPO", a.path, a.triggers)}`);
  }
  if (a.risk === "unsafe" && f.policy.kind === "allowed") {
    out.push("A policy allows this file, so it keeps running, and it stays exploitable. Fix it or remove it from that policy.");
  } else if (a.risk === "unsafe" && stillRuns) {
    out.push("It still runs, so it stays exploitable. Fix it, or remove whatever allows it to run.");
  }
  return out;
}

const MAX_FINDINGS = 4;

const list = (xs: string[]) => xs.map((x) => `"${x}"`).join(", ");

// ---------- text ----------

export interface Style {
  bold(s: string): string;
  red(s: string): string;
  yellow(s: string): string;
  green(s: string): string;
  dim(s: string): string;
}

export const plain: Style = { bold: (s) => s, red: (s) => s, yellow: (s) => s, green: (s) => s, dim: (s) => s };
export const ansi: Style = {
  bold: (s) => `\x1b[1m${s}\x1b[22m`,
  red: (s) => `\x1b[31m${s}\x1b[39m`,
  yellow: (s) => `\x1b[33m${s}\x1b[39m`,
  green: (s) => `\x1b[32m${s}\x1b[39m`,
  dim: (s) => `\x1b[2m${s}\x1b[22m`,
};

export function renderText(results: RepoResult[], s: Style = plain, verbose = false): string {
  const out: string[] = [];
  for (const r of results) {
    if (r.error) {
      out.push(`${s.bold(clean(r.name))}  ${s.red(`error: ${clean(r.error)}`)}`, "");
      continue;
    }
    if (r.files.length === 0) {
      if (verbose || results.length === 1) out.push(`${s.bold(clean(r.name))}  ${s.green("✓")} no pull_request_target workflows (${r.scanned} scanned)`, "");
      continue;
    }
    out.push(`${s.bold(clean(r.name))}${r.visibility ? s.dim(`  (${clean(r.visibility)})`) : ""}`);
    if (r.note) out.push(s.dim(`  ${clean(r.note)}`));
    for (const f of r.files) {
      const a = f.analysis;
      const mark = needsAction(f) ? s.red("✗") : f.policy.kind === "not-affected" ? s.dim("–") : s.green("✓");
      out.push(`  ${mark} ${s.bold(clean(a.path))}`);
      const st = statusLine(f);
      out.push(`      ${stopsRunning(f) ? s.yellow(st) : st}`);
      const run = shownRun(f);
      if (run) out.push(s.dim(`      ${run.label}: ${clean(run.url)}`));
      if (a.error) out.push(`      ${s.yellow(a.error)}`);
      const riskText = RISK_TEXT[a.risk];
      out.push(`      ${a.risk === "unsafe" ? s.red(riskText) : a.risk === "review" ? s.yellow(riskText) : riskText}`);
      const shown = a.findings.filter((x) => x.severity !== "info" || verbose);
      const limit = verbose ? Infinity : MAX_FINDINGS;
      for (const fd of shown.slice(0, limit)) {
        const where = fd.line ? s.dim(`line ${fd.line}: `) : "";
        out.push(`        - ${where}${fd.message}`);
      }
      if (shown.length > limit) out.push(s.dim(`        … and ${shown.length - limit} more like these (--verbose shows all)`));
      const info = a.findings.filter((x) => x.severity === "info");
      if (info.length && !verbose) out.push(s.dim(`        ${info.map((x) => x.message).join(" ")}`));
      if (showFix(f)) {
        out.push(`      ${s.bold("Fix:")}`);
        for (const l of fixLines(f, r.slug)) out.push(`        ${l}`);
      }
    }
    out.push("");
  }
  out.push(summary(results, s));
  return out.join("\n");
}

export function summary(results: RepoResult[], s: Style = plain): string {
  const files = results.flatMap((r) => r.files);
  const stop = files.filter((f) => stopsRunning(f)).length;
  const blockedRuns = files.reduce((n, f) => n + (f.history?.blocked ?? 0), 0);
  const unsafe = files.filter((f) => f.analysis.risk === "unsafe" && f.policy.kind !== "not-affected").length;
  const errors = results.filter((r) => r.error).length;
  const repos = results.length === 1 ? "1 repository" : `${results.length} repositories`;
  if (files.length === 0 && errors === 0) return s.green(`✓ No pull_request_target workflows in ${repos}. Nothing to do.`);
  const parts = [`${files.length} pull_request_target workflow${files.length === 1 ? "" : "s"} in ${repos}`];
  parts.push(stop ? s.yellow(`${stop} blocked`) : s.green("none blocked"));
  if (blockedRuns) parts.push(s.yellow(`${blockedRuns} blocked run${blockedRuns === 1 ? "" : "s"} since ${SINCE}`));
  if (unsafe) parts.push(s.red(`${unsafe} unsafe`));
  if (errors) parts.push(s.red(`${errors} couldn't be scanned`));
  return parts.join(", ") + ".";
}

// ---------- markdown ----------

export function renderMarkdown(results: RepoResult[]): string {
  const out: string[] = ["## pull_request_target check", "", summary(results), ""];
  for (const r of results) {
    if (r.error) {
      out.push(`### ${mdText(r.name)}`, "", `Couldn't scan: ${mdText(r.error)}`, "");
      continue;
    }
    if (r.files.length === 0) continue;
    out.push(`### ${mdText(r.name)}${r.visibility ? ` (${mdText(r.visibility)})` : ""}`, "");
    for (const f of r.files) {
      const a = f.analysis;
      out.push(`#### ${needsAction(f) ? "❌" : "✅"} ${mdCode(a.path)}`, "");
      const run = shownRun(f);
      out.push(`- ${statusLine(f)}${run ? ` [${run.label}](${run.url})` : ""}`);
      out.push(`- ${RISK_TEXT[a.risk]}`);
      if (a.error) out.push(`- ${mdText(a.error)}`);
      for (const fd of a.findings) out.push(`  - ${fd.line ? `line ${fd.line}: ` : ""}${mdText(fd.message)}`);
      if (showFix(f)) {
        out.push("", "**Fix**", "");
        for (const l of fixLines(f, r.slug)) {
          // The command holds a file name from the scanned repo: pick a fence it can't close.
          const fence = "`".repeat(Math.max(3, ...[...l.matchAll(/`+/g)].map((m) => m[0].length + 1)));
          out.push(l.startsWith("  ") ? `${fence}sh\n${clean(l.trim(), 2000)}\n${fence}` : `- ${l}`);
        }
      }
      out.push("");
    }
  }
  return out.join("\n");
}

// ---------- json ----------

export function renderJson(results: RepoResult[]): string {
  return JSON.stringify(
    {
      results: results.map((r) => ({
        ...r,
        files: r.files.map((f) => ({
          ...f,
          stopsRunning: stopsRunning(f),
          needsAction: needsAction(f),
          allowPolicy: allowable(f.analysis.fix) ? allowPolicyBody(f.analysis.path, f.analysis.triggers) : undefined,
        })),
      })),
    },
    null,
    2,
  );
}

/** The run that backs the status line: the latest blocked run, or else the latest run. */
function shownRun(f: FileResult): { label: string; url: string } | undefined {
  const h = f.history;
  if (!h?.latest) return undefined;
  if (runEvidence(f) === "blocked") return { label: "Latest blocked run", url: h.latest.url };
  return { label: "Latest run", url: h.latest.url };
}

/** Fix advice is noise for files that are fine, or already allowed and safe. */
function showFix(f: FileResult): boolean {
  const a = f.analysis;
  if (f.policy.kind === "not-affected") return false;
  if (f.policy.kind === "allowed" && a.risk === "safe") return false;
  return needsAction(f) || a.risk !== "safe";
}
