// Static analysis of one workflow file. Pure: no network, no file system.
import { LineCounter, parseDocument, type Document } from "yaml";
import { clean } from "./sanitize";

export type Severity = "high" | "medium" | "info";

export type FindingCode =
  | "runs-pr-code" // PR code is checked out and then executed in a privileged job
  | "may-run-pr-code" // PR code is checked out and a third-party action runs after it
  | "pr-checkout" // PR code is checked out (or fetched) but nothing obvious runs it
  | "unknown-ref" // gets a ref or repository that we can't judge
  | "unsafe-checkout-flag" // actions/checkout allow-unsafe-pr-checkout: true
  | "script-injection" // untrusted PR text interpolated straight into a script
  | "may-inject-script" // the same in a way that may be harmless
  | "reusable-workflow" // job calls another workflow we don't follow
  | "uses-secrets" // needs secrets, so plain pull_request won't do
  | "write-permissions" // asks for write access
  | "default-permissions"; // no permissions block, token access depends on repo settings

export interface Finding {
  code: FindingCode;
  severity: Severity;
  message: string;
  job?: string;
  line?: number;
}

export type Risk = "unsafe" | "review" | "safe";

/** What we suggest doing about the workflow. */
export type Fix =
  | "switch" // change the trigger to pull_request; nothing privileged is needed
  | "switch-or-allow" // same, or keep it and allow just this file with a policy
  | "split" // pull_request + workflow_run; privileged part must not touch PR code
  | "split-or-allow"; // same, or keep it and allow just this file with a policy

/** Fixes where keeping the file and allowing it with a policy is reasonable. */
export const allowable = (fix: Fix) => fix === "switch-or-allow" || fix === "split-or-allow";

export interface WorkflowAnalysis {
  path: string;
  triggers: string[];
  usesPrTarget: boolean;
  risk: Risk;
  fix: Fix;
  findings: Finding[];
  error?: string;
}

// A piece of a word in a ref or command. An expression, ${…} or $(…) is one piece: it may contain
// spaces and slashes. The lengths are capped so that a hostile file can't make the search slow;
// what is longer can't be judged.
const PIECE = String.raw`(?:\$\{\{(?:[^}]|\}(?!\})){0,300}\}\}|\$\{(?!\{)[^}\n]{0,200}\}|\$\((?:[^()\n]|\([^()\n]{0,100}\)){0,200}\)|[^\s/$]|\$(?![{(]))`;
const WORD = `${PIECE}{1,200}`;
const PATH = String.raw`(?:${PIECE}|\/){1,300}`;

// pull/N/head and pull/N/merge, with a literal N, a variable or an expression.
const PULL_REF = new RegExp(String.raw`\bpull\/(?:${WORD}|\S{0,200})\/(?:head|merge)\b`);
// The pull request's changes as a patch.
const PR_DIFF = new RegExp(String.raw`\bgh\s+pr\s+diff\b(?![^|;&\n]{0,300}--name-only)|\bpull_request\.(?:diff|patch)_url\b|\bpull\/${WORD}\.(?:diff|patch)\b|\bvnd\.github\.(?:v3\.)?(?:diff|patch)\b`, "i");

// Expressions that point at the pull request's own code. Contexts are case-insensitive.
const PR_CODE_EXPR =
  /github\.event\.pull_request\.head\.(?:sha|ref)\b|github\.head_ref\b|github\.event\.pull_request\.merge_commit_sha\b|github\.event\.pull_request\.head\.repo\.(?:full_name|clone_url|git_url|ssh_url|html_url)\b|\bGITHUB_HEAD_REF\b|refs\/pull\//i;

// Fields a PR author controls that can carry shell metacharacters.
const UNTRUSTED_TEXT =
  /\b(github\.event\.pull_request\.(?:title|body|head\.(?:ref|label)|head\.repo\.(?:default_branch|description|homepage))|github\.head_ref|github\.event\.(?:comment|review|review_comment)\.body)\b/i;

// The same text inside a whole object turned into JSON. JSON doesn't escape anything for a shell.
const UNTRUSTED_JSON =
  /\b(toJSON\(\s*github(?:\.event(?:\.(?:pull_request(?:\.head(?:\.repo)?)?|comment|review|review_comment))?)?\s*\))/i;

// Values in a ref, repository or git command that can't lead to the pull request's code.
const TRUSTED_VALUE =
  /^(?:github\.(?:sha|ref|ref_name|base_ref|repository|repository_owner|workflow_sha|event_name|event\.action|run_id|run_number|run_attempt|server_url|token|event\.pull_request\.base\.[\w.]+|event\.repository\.[\w.]+)|(?:vars|secrets|runner)\.\w+|true|false|null)$/i;

// The same for variables that the runner sets.
const TRUSTED_VARIABLE = /^(?:GITHUB_(?:SHA|REF|REF_NAME|BASE_REF|REPOSITORY|REPOSITORY_OWNER|SERVER_URL|WORKSPACE|TOKEN|RUN_ID|RUN_NUMBER)|RUNNER_\w+|HOME|PWD)$/;

const SECRET_REF = /\bsecrets\.(?!GITHUB_TOKEN\b)[A-Za-z_][A-Za-z0-9_]*/;
const SECRETS_INHERIT = /^\s*secrets:\s*inherit\s*$/m;

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);
const str = (v: unknown): string => (typeof v === "string" ? v : v === undefined || v === null ? "" : String(v));

// A whole expression. Braces inside its strings, as in format('{0}', …), don't end it.
const WHOLE_EXPR = /\$\{\{((?:'[^']*(?:'|$)|[^'}]|\}(?!\}))*)(?:\}\})?/g;

/** The ${{ … }} expressions in a text, with a['b'] written as a.b. */
function expressions(text: string): { text: string; start: number; end: number }[] {
  return [...text.matchAll(WHOLE_EXPR)].map((m) => ({ text: dotted(m[1]!), start: m.index, end: m.index + m[0].length }));
}
const dotted = (expr: string) => expr.replace(/\[\s*'([\w-]+)'\s*\]/g, ".$1");

export function triggersOf(on: unknown): string[] {
  if (typeof on === "string") return [on];
  if (Array.isArray(on)) return on.filter((t): t is string => typeof t === "string");
  if (isObj(on)) return Object.keys(on);
  return [];
}

const isPrRef = (text: string) => [text, text.replace(WHOLE_EXPR, dotted)].some((t) => PR_CODE_EXPR.test(t) || PULL_REF.test(t));

/** True if a text uses one of these variables, as env.NAME, $NAME or ${NAME…}. */
function mentions(text: string, names: Set<string>): boolean {
  return [...text.matchAll(/\benv\.([\w-]+)|\$\{?(\w+)/g)].some((m) => names.has((m[1] ?? m[2])!));
}

/** What the workflow file says about the values that a step can use. */
interface Known {
  env: Obj;
  matrix: unknown;
}

/** All values of matrix.a.b, or undefined if they aren't all in the file. */
function matrixValues(matrix: unknown, path: string[]): unknown[] | undefined {
  if (!isObj(matrix)) return undefined;
  const { include = [], [path[0]!]: own = [] } = matrix;
  if (!Array.isArray(include) || !Array.isArray(own) || !include.every(isObj)) return undefined;
  const rows = [...own.map((v) => ({ [path[0]!]: v })), ...include.filter((row) => path[0]! in row)];
  const values = rows.map((row) => path.reduce<unknown>((v, key) => (isObj(v) ? v[key] : undefined), row));
  return values.length > 0 && values.every((v) => v !== undefined && !isObj(v)) ? values : undefined;
}

/** True if a value depends on something we can't judge, like a step's output. */
function unjudged(text: string, known: Known, seen: string[] = []): boolean {
  for (const expr of expressions(text)) {
    const names = expr.text.replace(/'[^']*'/g, "''").match(/[a-z_][\w-]*(?:\.[\w*-]+)*(?:\s*\()?/gi) ?? [];
    for (const name of names) {
      if (name.endsWith("(") || TRUSTED_VALUE.test(name)) continue;
      const [context, ...path] = name.split(".");
      const values =
        context === "env" && path.length === 1 && known.env[path[0]!] !== undefined
          ? [known.env[path[0]!]]
          : context === "matrix" && path.length > 0
            ? matrixValues(known.matrix, path)
            : undefined;
      if (!values || seen.includes(name)) return true;
      if (values.some((v) => isPrRef(str(v)) || unjudged(str(v), known, [...seen, name]))) return true;
    }
  }
  return false;
}

/** Every NAME=value in a script. A value that isn't one plain word or string becomes "$()", which can't be judged. */
function assignments(run: string): [string, string][] {
  const found = run.matchAll(new RegExp(String.raw`(?:^|[\s;&|(])([A-Za-z_]\w*)(\+?)=("[^"]*"|'[^']*'|(?:(?!["'(;&|])(?:${PIECE}|\/)){0,300})`, "g"));
  return [...found].map((m) => [m[1]!, m[2] || /[^\s;&|)]/.test(run.charAt(m.index + m[0].length)) ? "$()" : m[3]!]);
}

/** The variables of a step: which hold the pull request's code, which can't be judged, which are fine. */
interface Variables {
  pr: Set<string>;
  unknown: Set<string>;
  fine: Set<string>;
}

function follow(values: [string, unknown][], known: Known): Variables {
  const vars: Variables = { pr: new Set(), unknown: new Set(), fine: new Set() };
  for (const [name, value] of values) {
    const text = str(value);
    const kind = isPrRef(text) || mentions(text, vars.pr) ? "pr" : unjudged(text, known) || unjudgedShell(text, vars) ? "unknown" : "fine";
    vars[kind].add(name);
  }
  return vars;
}

/** True if a piece of a script uses a command's output or a variable that we can't judge. */
function unjudgedShell(text: string, { unknown, fine }: Variables): boolean {
  const rest = text.replace(WHOLE_EXPR, "").replace(/\$\{?(\w+)/g, (m, name: string) => (!unknown.has(name) && (fine.has(name) || TRUSTED_VARIABLE.test(name)) ? "" : m));
  return /\$[\w({!@*]|`/.test(rest);
}

/** The first text in a script that a PR author controls, as it's written there, and whether it's certain that it can do harm. */
function injected(script: string, isJs: boolean): { text: string; certain: boolean } | undefined {
  let maybe: string | undefined;
  // In JavaScript, JSON is a harmless value by itself, but not inside a string or comment. Quotes are only
  // counted, on the line for ' and ", so with any quote before it the best answer is "maybe".
  let [single, double, backtick, comment, last] = [0, 0, 0, false, 0];
  for (const { text, start, end } of expressions(script)) {
    if (isJs) {
      const gap = script.slice(last, start);
      const lines = gap.split(/(?<!\\)\n/);
      if (lines.length > 1) single = double = 0;
      const count = (part: string, quote: string) => part.split(quote).length - 1;
      single += count(lines.at(-1)!, "'");
      double += count(lines.at(-1)!, '"');
      backtick += count(gap, "`");
      if (/\/\*|\*\//.test(gap)) comment = gap.lastIndexOf("/*") > gap.lastIndexOf("*/");
      last = end;
    }
    const m = UNTRUSTED_TEXT.exec(text) ?? UNTRUSTED_JSON.exec(text);
    if (!m) continue;
    if (!isJs || !/^toJSON/i.test(m[1]!) || comment || [single, double, backtick].some((n) => n % 2 === 1)) return { text: m[1]!, certain: true };
    if (single + double + backtick > 0) maybe ??= m[1]!;
  }
  return maybe === undefined ? undefined : { text: maybe, certain: false };
}

/** A script with one command per line, without options that come before the subcommand. */
function flat(run: string): string {
  return run
    .replace(/\\\r?\n/g, " ")
    .replace(/\bgit(?:\s+-[Cc]\s+\S+)+/g, "git")
    .replace(new RegExp(String.raw`\bgh\s+(?:-R|--repo)[\s=]+${PATH}`, "g"), "gh");
}

/** The lines of a script that get code, or say where to get it from. */
function gettingLines(run: string): string[] {
  return run
    .split("\n")
    .filter(
      (line) =>
        /\bgit\s+(?:fetch|pull|clone|checkout|switch|worktree\s+add|remote\s+(?:add|set-url))\b|\bgh\s+repo\s+clone\b/.test(line) ||
        (/\b(?:curl|wget|gh\s+api)\b/.test(line) && /\/(?:archive|tarball|zipball)\//.test(line)),
    );
}

function fetchesPrCode(run: string, pr: Set<string>): boolean {
  if (/\bgh\s+pr\s+checkout\b/.test(run)) return true;
  return gettingLines(run).some((line) => isPrRef(line) || mentions(line, pr));
}

function fetchesUnjudged(run: string, known: Known, vars: Variables): boolean {
  return gettingLines(run).some((line) => {
    // The name of a new branch and the login in a URL don't choose the code.
    const rest = line
      .replace(new RegExp(String.raw`(\bgit\s+(?:checkout|switch)\s+(?:-\S+\s+){0,5}?)(?:-[bBcC]|--(?:force-)?create|--orphan)[\s=]+${PATH}`, "g"), "$1")
      .replace(new RegExp(String.raw`:\/\/${WORD}@`, "g"), "://");
    return unjudged(rest, known) || unjudgedShell(rest, vars);
  });
}

function getsPrDiff(run: string, env: Obj): boolean {
  return PR_DIFF.test(run) || mentions(run, new Set(Object.keys(env).filter((k) => PR_DIFF.test(str(env[k])))));
}

// Only that it gets some code: this tool doesn't read JavaScript.
const jsGetsCode = (js: string) => /\bgit\b['",\s[]{1,9}(?:fetch|pull|clone|checkout|switch|apply|am)\b|\bpr['",\s]{1,9}checkout\b/.test(js);

const appliesPatch = (run: string) => /\bgit\s+(?:apply|am)\b|(?:^|[|;&(])\s*patch\b/m.test(run);

function permissionLevel(perms: unknown): "write" | "read" | "none" {
  if (perms === undefined || perms === null) return "none";
  if (typeof perms === "string") return perms === "write-all" ? "write" : "read";
  if (isObj(perms)) return Object.values(perms).some((v) => v === "write") ? "write" : "read";
  return "read";
}

export function analyzeWorkflow(path: string, source: string): WorkflowAnalysis {
  const lineCounter = new LineCounter();
  let doc: Document;
  try {
    doc = parseDocument(source, { lineCounter, uniqueKeys: false });
  } catch (e) {
    return parseFailure(path, source, (e as Error).message);
  }
  if (doc.errors.length > 0) return parseFailure(path, source, doc.errors[0]!.message);

  const wf = doc.toJS({ maxAliasCount: 1000 }) as unknown;
  if (!isObj(wf)) return parseFailure(path, source, "not a workflow (top level is not a mapping)");

  const triggers = triggersOf(wf.on);
  const base: WorkflowAnalysis = {
    path,
    triggers,
    usesPrTarget: triggers.includes("pull_request_target"),
    risk: "safe",
    fix: "split-or-allow",
    findings: [],
  };
  if (!base.usesPrTarget) return base;

  const lineAt = (keys: (string | number)[]): number | undefined => {
    const node = doc.getIn(keys, true) as { range?: [number, number, number] } | undefined;
    return node?.range ? lineCounter.linePos(node.range[0]).line : undefined;
  };

  const findings: Finding[] = [];
  const jobs = isObj(wf.jobs) ? wf.jobs : {};
  let anyWrite = permissionLevel(wf.permissions) === "write";
  let anyDefault = false;

  for (const [jobId, jobRaw] of Object.entries(jobs)) {
    if (!isObj(jobRaw)) continue;
    const job = jobRaw;
    if (job.permissions === undefined && wf.permissions === undefined) anyDefault = true;
    if (permissionLevel(job.permissions) === "write") anyWrite = true;

    if (typeof job.uses === "string") {
      findings.push({
        code: "reusable-workflow",
        severity: "medium",
        job: jobId,
        line: lineAt(["jobs", jobId, "uses"]),
        message: `Calls ${clean(job.uses, 120)}. Its steps run with this trigger's access, but this tool doesn't check them.`,
      });
      continue;
    }

    const steps = Array.isArray(job.steps) ? job.steps : [];
    const envName = isObj(job.environment) ? str(job.environment.name) : str(job.environment);
    const envNote = envName
      ? ` The job uses the "${envName}" environment: if it requires reviewers, a maintainer approves each run, but the code can still change between approval and the run.`
      : "";
    let prCodeAt: number | undefined;
    let hasPrDiff = false;
    let reportedRun = false;
    let reportedMaybe = false;

    steps.forEach((stepRaw, i) => {
      if (!isObj(stepRaw)) return;
      const step = stepRaw;
      const uses = str(step.uses);
      const run = str(step.run);
      const w = isObj(step.with) ? step.with : {};
      const isScript = /^actions\/github-script@/i.test(uses);
      const script = flat(run);
      const envs = [wf.env, job.env, step.env].filter(isObj);
      const env = Object.assign(Object.create(null), ...envs) as Obj;
      const known: Known = { env, matrix: isObj(job.strategy) ? job.strategy.matrix : undefined };
      const vars = follow([...envs.flatMap((e) => Object.entries(e)), ...assignments(script)], known);
      let unknown = false;
      hasPrDiff ||= getsPrDiff(script, env);
      const line = lineAt(["jobs", jobId, "steps", i]);
      const label = clean(str(step.name) || uses || "run step", 80);

      if (/^actions\/checkout@/i.test(uses)) {
        const ref = str(w.ref);
        const repo = str(w.repository);
        const unsafeFlag = w["allow-unsafe-pr-checkout"] === true || str(w["allow-unsafe-pr-checkout"]) === "true";
        if (isPrRef(ref) || isPrRef(repo) || mentions(ref + "\n" + repo, vars.pr)) {
          prCodeAt ??= i;
          findings.push({
            code: "pr-checkout",
            severity: "medium",
            job: jobId,
            line,
            message: `"${label}" checks out the pull request's code (${clean(ref || repo, 120)})${unsafeFlag ? ", with allow-unsafe-pr-checkout: true" : ""}.`,
          });
        } else if (unsafeFlag) {
          findings.push({
            code: "unsafe-checkout-flag",
            severity: "medium",
            job: jobId,
            line,
            message: `"${label}" sets allow-unsafe-pr-checkout: true.`,
          });
        }
        unknown = unjudged(ref + "\n" + repo, known);
      } else if (run && (fetchesPrCode(script, vars.pr) || (hasPrDiff && appliesPatch(script)))) {
        prCodeAt ??= i;
        findings.push({
          code: "pr-checkout",
          severity: "medium",
          job: jobId,
          line,
          message: `"${label}" fetches the pull request's code with git or gh.`,
        });
      } else if (prCodeAt !== undefined && i > prCodeAt) {
        if ((run || uses.startsWith("./")) && !reportedRun) {
          reportedRun = true;
          findings.push({
            code: "runs-pr-code",
            severity: "high",
            job: jobId,
            line,
            message: `"${label}" runs commands after the pull request's code is checked out. Unless every command only reads those files as data, a fork can run code here with this repository's token${
              /secrets\./.test(JSON.stringify(job)) ? " and secrets" : ""
            }.${envNote}`,
          });
        } else if (uses && !uses.startsWith("./") && !reportedRun && !reportedMaybe) {
          reportedMaybe = true;
          findings.push({
            code: "may-run-pr-code",
            severity: "medium",
            job: jobId,
            line,
            message: `"${label}" runs after the pull request's code is checked out. Check that it doesn't build, install or execute files from it.`,
          });
        }
      } else {
        unknown = isScript ? jsGetsCode(str(w.script)) : fetchesUnjudged(script, known, vars);
      }
      if (unknown && prCodeAt === undefined) {
        findings.push({
          code: "unknown-ref",
          severity: "medium",
          job: jobId,
          line,
          message: `"${label}" gets a ref or repository that this tool can't judge. Check that it can't be the pull request's code.`,
        });
      }

      const found = injected(run || (isScript ? str(w.script) : ""), !run);
      if (found) {
        findings.push({
          code: found.certain ? "script-injection" : "may-inject-script",
          severity: found.certain ? "high" : "medium",
          job: jobId,
          line,
          message: `"${label}" puts \${{ ${clean(found.text, 120)} }} straight into a script. A PR author controls that text and ${found.certain ? "can inject commands" : "can inject commands if it's inside a string"}. Pass it through env: instead.`,
        });
      }
    });
  }

  if (expressions(source).some((e) => SECRET_REF.test(e.text)) || SECRETS_INHERIT.test(source)) {
    findings.push({ code: "uses-secrets", severity: "info", message: "Uses repository secrets." });
  }
  if (anyWrite) {
    findings.push({ code: "write-permissions", severity: "info", message: "Asks for write access with the GITHUB_TOKEN." });
  } else if (anyDefault) {
    findings.push({
      code: "default-permissions",
      severity: "info",
      message: "Has no permissions: block, so the token's access depends on the repository's default setting.",
    });
  }

  return { ...base, findings, ...verdict(findings) };
}

export function verdict(findings: Finding[]): { risk: Risk; fix: Fix } {
  const has = (c: FindingCode) => findings.some((f) => f.code === c);
  const risk: Risk =
    has("runs-pr-code") || has("script-injection")
      ? "unsafe"
      : has("pr-checkout") || has("may-run-pr-code") || has("unknown-ref") || has("may-inject-script") || has("unsafe-checkout-flag") || has("reusable-workflow")
        ? "review"
        : "safe";
  const privileged = has("uses-secrets") || has("write-permissions") || has("default-permissions");
  const fix: Fix = !privileged ? (risk === "safe" ? "switch-or-allow" : "switch") : risk === "safe" ? "split-or-allow" : "split";
  return { risk, fix };
}

function parseFailure(path: string, source: string, error: string): WorkflowAnalysis {
  // If we can't parse it but it clearly mentions the trigger, say so rather than staying silent.
  const usesPrTarget = /\bpull_request_target\b/.test(source);
  return {
    path,
    triggers: usesPrTarget ? ["pull_request_target"] : [],
    usesPrTarget,
    risk: "review",
    fix: "split",
    findings: [],
    error: `Couldn't parse this file: ${clean(error, 200)}`,
  };
}

// Exported for tests.
export const _internal = { PR_CODE_EXPR, UNTRUSTED_TEXT, fetchesPrCode };
