import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { _internal, analyzeWorkflow, triggersOf } from "../src/workflow";

const fixture = (name: string) => analyzeWorkflow(`.github/workflows/${name}`, readFileSync(join(__dirname, "fixtures", name), "utf8"));
const codes = (name: string) => fixture(name).findings.map((f) => f.code);

describe("triggersOf", () => {
  it("handles string, list and map forms", () => {
    expect(triggersOf("pull_request_target")).toEqual(["pull_request_target"]);
    expect(triggersOf(["push", "pull_request_target", 3])).toEqual(["push", "pull_request_target"]);
    expect(triggersOf({ push: null, pull_request_target: { types: ["opened"] } })).toEqual(["push", "pull_request_target"]);
    expect(triggersOf(undefined)).toEqual([]);
  });
});

describe("analyzeWorkflow", () => {
  it("ignores workflows without pull_request_target", () => {
    const a = fixture("push-only.yml");
    expect(a.usesPrTarget).toBe(false);
    expect(a.findings).toEqual([]);
  });

  it("labeler with write access: safe, can be allowed or split", () => {
    const a = fixture("labeler.yml");
    expect(a.usesPrTarget).toBe(true);
    expect(a.triggers).toEqual(["pull_request_target", "workflow_dispatch"]);
    expect(a.risk).toBe("safe");
    expect(a.fix).toBe("split-or-allow");
    expect(codes("labeler.yml")).toEqual(["write-permissions"]);
  });

  it("classic pwn request: checkout of head sha then npm ci, with secrets", () => {
    const a = fixture("pwn-request.yml");
    expect(a.risk).toBe("unsafe");
    expect(a.fix).toBe("split");
    expect(codes("pwn-request.yml")).toEqual(["pr-checkout", "runs-pr-code", "uses-secrets", "default-permissions"]);
    const run = a.findings.find((f) => f.code === "runs-pr-code")!;
    expect(run.line).toBe(10);
    expect(run.job).toBe("test");
    expect(run.message).toContain("and secrets");
  });

  it("script injection through the PR title, but not through env", () => {
    const a = fixture("injection.yml");
    expect(a.risk).toBe("unsafe");
    const inj = a.findings.filter((f) => f.code === "script-injection");
    expect(inj).toHaveLength(1);
    expect(inj[0]!.message).toContain("github.event.pull_request.title");
    expect(inj[0]!.line).toBe(8);
  });

  it("injection inside actions/github-script", () => {
    expect(codes("github-script-injection.yml")).toContain("script-injection");
  });

  it("read-only tests on the merge ref: unsafe, but switching to pull_request fixes it", () => {
    const a = fixture("readonly-tests.yml");
    expect(a.risk).toBe("unsafe");
    expect(a.fix).toBe("switch");
  });

  it("follows env indirection into git fetch, and local actions run PR code", () => {
    const a = fixture("env-fetch.yml");
    expect(codes("env-fetch.yml")).toEqual(["pr-checkout", "runs-pr-code", "write-permissions"]);
    expect(a.findings[0]!.message).toContain("fetches");
    expect(a.risk).toBe("unsafe");
  });

  it("reusable workflows need review", () => {
    const a = fixture("reusable.yml");
    expect(a.risk).toBe("review");
    expect(codes("reusable.yml")).toEqual(["reusable-workflow", "uses-secrets", "default-permissions"]);
  });

  it("third-party action after a fork checkout and the unsafe flag", () => {
    const a = fixture("third-party-after-checkout.yml");
    expect(codes("third-party-after-checkout.yml")).toEqual(["pr-checkout", "may-run-pr-code", "write-permissions"]);
    expect(a.findings[0]!.message).toContain("with allow-unsafe-pr-checkout: true");
    expect(a.risk).toBe("review");
    expect(a.fix).toBe("split");
  });

  it("flags allow-unsafe-pr-checkout on its own and notes environments", () => {
    const flag = analyzeWorkflow(
      "x.yml",
      ["on: pull_request_target", "permissions: {}", "jobs:", "  a:", "    steps:", "      - uses: actions/checkout@v7", "        with:", "          allow-unsafe-pr-checkout: 'true'"].join("\n"),
    );
    expect(flag.findings.map((f) => f.code)).toEqual(["unsafe-checkout-flag"]);
    expect(flag.risk).toBe("review");
    for (const env of ["environment: external", "environment:\n      name: external"]) {
      const a = analyzeWorkflow(
        "x.yml",
        ["on: pull_request_target", "jobs:", "  a:", `    ${env}`, "    steps:", "      - run: gh pr checkout 1", "      - run: make"].join("\n"),
      );
      expect(a.findings.find((f) => f.code === "runs-pr-code")!.message).toContain('the "external" environment');
    }
  });

  it("no permissions block and no secrets: safe, but token access is unknown", () => {
    const a = fixture("no-permissions.yml");
    expect(a.risk).toBe("safe");
    expect(codes("no-permissions.yml")).toEqual(["default-permissions"]);
    expect(a.fix).toBe("split-or-allow");
  });

  it("reports parse errors instead of skipping the file", () => {
    const a = fixture("broken.yml");
    expect(a.usesPrTarget).toBe(true);
    expect(a.error).toMatch(/Couldn't parse/);
    expect(a.risk).toBe("review");
  });

  it("handles non-mapping documents and empty jobs", () => {
    expect(analyzeWorkflow("x.yml", "- a\n- b\n").error).toMatch(/not a workflow/);
    const a = analyzeWorkflow("x.yml", "on: pull_request_target\npermissions: {}\njobs:\n  a: 1\n  b:\n    steps: [1, {run: ls}]\n");
    expect(a.risk).toBe("safe");
    expect(a.fix).toBe("switch-or-allow");
  });

  it("uses the read level of string permissions", () => {
    const a = analyzeWorkflow("x.yml", "on: pull_request_target\npermissions: read-all\njobs:\n  a:\n    steps: [{run: ls}]\n");
    expect(a.fix).toBe("switch-or-allow");
  });
});

describe("code and text from the pull request", () => {
  const wf = (steps: string, env = "") =>
    analyzeWorkflow("x.yml", `on: pull_request_target\npermissions:\n  contents: write\n${env}jobs:\n  a:\n    runs-on: x\n    steps:\n${steps}`);
  const checkout = (ref: string) => `      - uses: actions/checkout@v6\n        with:\n          ref: ${ref}\n`;
  const run = (...lines: string[]) => `      - run: |\n${lines.map((l) => `          ${l}\n`).join("")}`;
  const npm = "      - run: npm ci\n";

  it.each([
    "pull/${{ github.event.number }}/head",
    "pull/${{ github.event.number }}/merge",
    "pull/${{ github.event.pull_request.number }}/head",
    "refs/pull/${{ github.event.number }}/head",
    "refs/pull/${{ github.event.pull_request.number }}/merge",
    "${{ format('pull/{0}/head', github.event.number) }}",
    "${{ GitHub.Head_Ref }}",
    "${{ github['head_ref'] }}",
    "${{ github.event.pull_request['head']['sha'] }}",
  ])("checkout of %s, then npm ci: unsafe", (ref) => {
    const a = wf(checkout(ref) + npm);
    expect(a.risk).toBe("unsafe");
    expect(a.fix).toBe("split");
  });

  it("follows a pull/N/head ref through env", () => {
    expect(wf(checkout("${{ env.REF }}") + npm, "env:\n  REF: pull/${{ github.event.number }}/head\n").risk).toBe("unsafe");
  });

  it.each([
    "${{ steps.s.outputs.sha }}",
    "${{ needs.a.outputs.ref || github.sha }}",
    "${{ fromJSON(steps.pr.outputs.json).sha }}",
    "${{ env.FROM_GITHUB_ENV }}",
    "${{ env.SHA }}",
  ])("checkout of %s, which can't be judged: review", (ref) => {
    const a = wf(checkout(ref) + npm, "env:\n  SHA: ${{ steps.s.outputs.sha }}\n");
    expect(a.findings.map((f) => f.code)).toEqual(["unknown-ref", "write-permissions"]);
    expect(a.risk).toBe("review");
    expect(a.fix).toBe("split");
  });

  it("checkout of a repository that can't be judged: review", () => {
    const repo = "      - uses: actions/checkout@v6\n        with:\n          repository: ${{ steps.s.outputs.repo }}\n";
    expect(wf(repo + npm).risk).toBe("review");
  });

  it.each([
    "main",
    "v1.2.3",
    "refs/heads/pull/head",
    "${{ github.sha }}",
    "${{ github.base_ref }}",
    "${{ github.event.pull_request.base.sha }}",
    "refs/heads/${{ github.event.pull_request.base.ref }}",
    "${{ github.event_name == 'push' && github.ref || github.event.repository.default_branch }}",
    "${{ vars.DOCS_BRANCH }}",
    "${{ env.BASE }}",
  ])("checkout of %s: safe", (ref) => {
    const a = wf(checkout(ref) + npm, "env:\n  BASE: ${{ github.event.pull_request.base.sha }}\n");
    expect(a.risk).toBe("safe");
    expect(a.fix).toBe("split-or-allow");
  });

  it("default checkout: safe", () => {
    expect(wf("      - uses: actions/checkout@v6\n" + npm).risk).toBe("safe");
  });

  it.each([
    [["gh pr diff ${{ github.event.number }} | git apply"]],
    [["gh pr diff 1 --patch | git am"]],
    [["gh pr diff 1 > pr.patch", "git apply pr.patch"]],
    [["curl -L ${{ github.event.pull_request.diff_url }} | patch -p1"]],
    [["gh pr checkout ${{ github.event.number }}"]],
    [["git fetch origin pull/${{ github.event.number }}/head:pr", "git checkout pr"]],
    [["git fetch origin \\", "  pull/${{ github.event.number }}/head"]],
    [["git -C src fetch origin pull/$PR/head"]],
    [['git fetch origin "pull/${PR_URL##*/}/head:pr"']],
    [['git fetch origin "pull/$(jq -r .number "$GITHUB_EVENT_PATH")/head"']],
    [["curl -L https://github.com/o/r/pull/${{ github.event.number }}.patch | git am"]],
    [["git remote add fork ${{ github.event.pull_request.head.repo.clone_url }}", "git fetch fork", "git merge fork/main"]],
    [["gh repo clone ${{ github.event.pull_request.head.repo.full_name }} pr"]],
    [['SHA="${{ github.event.pull_request.head.sha }}"', 'git checkout "$SHA"']],
    [["HEAD_SHA=${{ github.event.pull_request.head.sha }}", 'REF="$HEAD_SHA"', 'git checkout "$REF"']],
    [["REF=${{ github.event.pull_request.head.sha }}", "git checkout $REF", "REF=main"]],
    [['git checkout "$GITHUB_HEAD_REF"']],
    [["gh pr diff 1 | git apply && git diff --name-only"]],
    [['gh api repos/o/r/pulls/1 -H "Accept: application/vnd.github.v3.diff" | git apply']],
    [["gh -R ${{ github.repository }} pr checkout 1"]],
    [["curl -L https://github.com/o/r/archive/${{ github.event.pull_request.head.sha }}.tar.gz | tar xz"]],
    [["export REF=pull/${{ github.event.number }}/head", "git fetch origin $REF"]],
  ])("%j, then npm ci: unsafe", (lines) => {
    expect(wf(run(...lines) + npm).risk).toBe("unsafe");
  });

  it.each(["${{ github.event.pull_request.diff_url }}", "https://github.com/o/r/pull/${{ github.event.number }}.diff"])("a diff from %s in env, applied: unsafe", (url) => {
    expect(wf(run('curl -L "$DIFF_URL" | git apply') + npm, `env:\n  DIFF_URL: ${url}\n`).risk).toBe("unsafe");
  });

  it("a diff saved in one step and applied in the next: unsafe", () => {
    expect(wf(run("gh pr diff 1 > pr.patch") + run("git apply pr.patch") + npm).risk).toBe("unsafe");
  });

  it.each([
    [["gh pr diff 1 > pr.patch"]],
    [["gh pr diff 1 --name-only", "git apply fixes/ours.patch"]],
    [["git apply fixes/ours.patch"]],
    [["git fetch origin main", "git checkout ${{ github.event.pull_request.base.sha }}"]],
    [["git checkout -b bot-${{ steps.s.outputs.date }}"]],
    [["git checkout -b backport/${{ github.event.number }}"]],
    [['git switch --create "bot/${{ steps.s.outputs.date }}/x"']],
    [["git checkout -q -B bot/${{ github.event.number }} origin/main"]],
    [["git remote add upstream https://github.com/${{ github.repository }}", "git fetch upstream"]],
    [['BASE="${{ github.event.pull_request.base.sha }}"', 'git checkout "$BASE"']],
    [["git clone https://x:${{ secrets.TOKEN }}@github.com/o/docs"]],
    [["REF=v1", 'TAG="$REF"', 'git checkout "$TAG"', 'git fetch origin "$GITHUB_SHA"']],
    [["git clone https://x:${{ steps.app.outputs.token }}@github.com/o/docs"]],
  ])("%j, then npm ci: safe", (lines) => {
    expect(wf(run(...lines) + npm).risk).toBe("safe");
  });

  it.each(["git checkout ${{ steps.s.outputs.sha }}", "git fetch origin $SHA", "git checkout -b pr ${{ steps.s.outputs.sha }}", "REV=${{ steps.s.outputs.sha }}\n          git checkout $REV",
    "REV=${{ steps.s.outputs.sha }}\n          git checkout $REV\n          REV=main",
    "ID=$(gh pr view 1 --json headRefOid)\n          git checkout $ID",
    'ID="\n          $(cat sha)"\n          git checkout $ID',
    'REF=pull/; REF+=1/head; git fetch origin "$REF"',
    "git checkout $(cat sha.txt)",
    "git checkout `cat sha.txt`",
    'git checkout "$FROM_GITHUB_ENV"',
    'git checkout "${!NAME}"',
    `REF=\${{ format('{0}${"x".repeat(400)}', github.event.number) }}\n          git checkout $REF`,
    `git fetch origin pull/\${{ format('{0}${"x".repeat(400)}', github.event.number) }}/head`,
  ])(
    "%s, which can't be judged: review",
    (line) => {
      expect(wf(run(line) + npm, "env:\n  SHA: ${{ steps.s.outputs.sha }}\n").risk).toBe("review");
    },
  );

  it.each(["toJSON(github.event)", "toJSON(github)", "toJSON(github.event.pull_request)", "tojson( github.event.pull_request.head )", "format('{0}', toJSON(github.event))", "toJSON(github['event'])"])(
    "%s in run: unsafe",
    (expr) => {
      const a = wf(run(`echo '\${{ ${expr} }}'`));
      expect(a.risk).toBe("unsafe");
      expect(a.findings[0]!.message).toMatch(/toJSON\( *github/i);
    },
  );

  it.each(["format('PR: {0}', github.event.pull_request.title)", `format('{{"t":"{0}"}}', github.event.pull_request.title)`, "github.event.pull_request['title']"])("%s in run: unsafe", (expr) => {
    expect(wf(run(`echo "\${{ ${expr} }}"`)).risk).toBe("unsafe");
  });

  it.each([
    run("echo '${{ toJSON(github.event.pull_request.labels) }}'"),
    run("echo '${{ toJSON(github.event.pull_request.base) }}'"),
    '      - run: echo "$EVENT"\n        env:\n          EVENT: ${{ toJSON(github.event) }}\n',
    "      - uses: actions/github-script@v8\n        with:\n          script: const e = ${{ toJSON(github.event) }}\n",
  ])("toJSON that a PR author can't break out of: safe (%#)", (steps) => {
    expect(wf(steps).risk).toBe("safe");
  });

  it.each(["JSON.parse(`${{ toJSON(github.event) }}`)", "log(`event: ${{ toJSON(github.event) }}`)", "log('a', 'event: ${{ toJSON(github.event) }}')", "/* ${{ toJSON(github.event) }} */"])(
    "toJSON inside a string or comment in github-script: unsafe: %s",
    (js) => {
      expect(wf(`      - uses: actions/github-script@v8\n        with:\n          script: |\n            ${js}\n`).risk).toBe("unsafe");
    },
  );

  it.each(["core.setOutput('event', ${{ toJSON(github.event) }})", "const a = /`/; log(`event: ${{ toJSON(github.event) }}`)", `a.replace(/"/g, "") + "\${{ toJSON(github.event) }}"`])(
    "toJSON near a string in github-script, which can't be judged: review: %s",
    (js) => {
      const a = wf(`      - uses: actions/github-script@v8\n        with:\n          script: |\n            ${js}\n`);
      expect(a.findings[0]!.code).toBe("may-inject-script");
      expect(a.risk).toBe("review");
    },
  );

  it.each(["exec.exec('git', ['checkout', sha])", "execSync(`git fetch origin pull/${n}/head`)", "execSync('gh pr checkout 1')"])("github-script that gets code, %s: review", (js) => {
    expect(wf(`      - uses: actions/github-script@v8\n        with:\n          script: |\n            ${js}\n` + npm).risk).toBe("review");
  });

  const matrix = (m: string, ref: string) =>
    analyzeWorkflow(
      "x.yml",
      `on: pull_request_target\njobs:\n  a:\n    strategy:\n      matrix: ${m}\n    steps:\n      - uses: actions/checkout@v6\n        with: {ref: "\${{ ${ref} }}"}\n      - run: npm ci\n`,
    ).risk;

  it("a matrix with literal branches: safe", () => {
    expect(matrix("{branch: [main, v1]}", "matrix.branch")).toBe("safe");
    expect(matrix("{include: [{branch: main}, {branch: v1}]}", "matrix.branch")).toBe("safe");
    expect(matrix("{to: [{branch: main}]}", "matrix.to.branch")).toBe("safe");
  });

  it("a matrix that can't be judged: review", () => {
    expect(matrix("{branch: '${{ fromJSON(steps.s.outputs.x) }}'}", "matrix.branch")).toBe("review");
    expect(matrix("{branch: [main, '${{ steps.s.outputs.x }}']}", "matrix.branch")).toBe("review");
    expect(matrix("{branch: [main], include: '${{ fromJSON(steps.s.outputs.x) }}'}", "matrix.branch")).toBe("review");
    expect(matrix("'${{ fromJSON(steps.s.outputs.x) }}'", "matrix.branch")).toBe("review");
    expect(matrix("{branch: [main]}", "matrix.other")).toBe("review");
    expect(matrix("{branch: [main, refs/pull/1/head]}", "matrix.branch")).toBe("review");
  });

  it.each(["pull/${{ ", "${{ ", "${{ toJSON(github ", "pull/${a}", "pull/$(", "pull/", "git checkout -b ${{ a }}/", "A=${{ ", "://$(", "${{ toJSON(github) }}", " A=(", 'A="', "vnd.github.", "gh -R a ", "A=$B "])(
    "100 KB of %s takes no more than a moment",
    (part) => {
      const t = performance.now();
      const text = JSON.stringify("git fetch " + part.repeat(100_000 / part.length));
      wf(`      - run: ${text}\n      - uses: actions/github-script@v8\n        with:\n          script: ${text}\n`);
      expect(performance.now() - t).toBeLessThan(1500);
    },
    60_000,
  );

  it("100 KB of variables and git commands takes no more than a moment", () => {
    const lines = Array.from({ length: 3000 }, (_, i) => `V${i}=\${{ steps.s.outputs.x }}\ngit fetch a`).join("\n");
    const t = performance.now();
    expect(wf(`      - run: ${JSON.stringify(lines)}\n`).risk).toBe("safe");
    expect(performance.now() - t).toBeLessThan(1500);
  });
});

describe("fetchesPrCode", () => {
  const f = (s: string) => _internal.fetchesPrCode(s, new Set(["SHA"]));
  it.each([
    "gh pr checkout 12",
    "git fetch origin pull/12/head:pr",
    "git fetch origin refs/pull/12/merge",
    "git checkout ${{ github.event.pull_request.head.sha }}",
    "git clone ${{ github.event.pull_request.head.repo.clone_url }}",
    "git switch ${SHA}",
    "git worktree add ../pr ${{ env.SHA }}",
  ])("flags %s", (s) => expect(f(s)).toBe(true));
  it.each(["git fetch origin main", "echo pull/1/head", "git log -1", "gh pr diff 12"])("ignores %s", (s) => expect(f(s)).toBe(false));
});
