# pr-target-check

Find the GitHub Actions workflows that GitHub has **blocked since December 2, 2026**, and get a safe fix for each one.

```sh
npx github:ifurs/pr-target-check owner/repo
```

## What changed

Since December 2, 2026, GitHub blocks workflows triggered by `pull_request_target` in affected **public** repositories, unless an Actions event policy allows them ([changelog](https://github.blog/changelog/2026-12-02-github-actions-will-block-pull-request-target-by-default-in-affected-public-repo/)).

- Labelers, welcome bots, CLA checks and preview builds often use `pull_request_target`.
- A blocked run doesn't fail on the pull request. It shows up in the Actions tab as a `startup_failure` run with 0 jobs, and the PR gets no check at all, so it's easy to miss.
- Private and internal repositories, and GitHub Enterprise Server, aren't affected.

### Find your blocked runs

With the [GitHub CLI](https://cli.github.com/), this counts one repository's blocked runs per workflow file. Any read access is enough.

```sh
gh api --paginate "repos/OWNER/REPO/actions/runs?event=pull_request_target&status=startup_failure&created=>=2026-12-02&per_page=100" \
  --jq '.workflow_runs[].path' | sort | uniq -c
```

`pr-target-check` does this for you, for every workflow and every repository of an owner, and says what to change.

## Quick start

You need Node.js 22 or newer.

```sh
npx github:ifurs/pr-target-check                  # the repo in the current directory
npx github:ifurs/pr-target-check owner/repo       # one repo on GitHub
npx github:ifurs/pr-target-check --owner my-org   # every public repo of an org or user
```

To run a fixed release instead of the latest `main`, add the tag: `npx github:ifurs/pr-target-check#v0.2.0`. Release tags can't be moved or deleted.

The tool is **read-only**. It never changes anything on GitHub. When a fix needs a change on GitHub, it prints a command for you to review and run yourself.

## What it tells you

For each workflow that uses `pull_request_target`, you get three answers.

| Question | Possible answers |
|---|---|
| **1. Is it blocked?** | **Blocked now**: its `pull_request_target` runs since December 2 end in `startup_failure`.<br>**Runs**: its latest run since December 2 started, so something allows it.<br>**Blocked since December 2**: no event policy allows it, and there are no runs yet to confirm it.<br>**Keeps running**: a policy allows it.<br>**Blocked by a policy**: a policy doesn't allow `pull_request_target`.<br>**Not affected**: the repository is private or internal. |
| **2. Is it safe?** | **Likely unsafe**: it checks out the pull request's code and runs it, or puts PR text into a script.<br>**Check it**: it touches PR code, or calls code the tool can't see.<br>**Looks safe**: it doesn't check out or run PR code. |
| **3. What's the fix?** | **Switch** to `pull_request`.<br>**Split** into `pull_request` + `workflow_run`.<br>**Allow** only this file with an event policy (offered only for files that look safe). |

## Example

Output for a made-up repository, shortened:

```text
$ npx github:ifurs/pr-target-check your-org/website
your-org/website  (public)
  ✗ .github/workflows/labeler.yml
      Blocked now: 41 pull_request_target runs since December 2 ended in startup_failure, the latest
      on 2026-12-16. Blocked runs have 0 jobs and add no check to the pull request. Policies weren't
      checked: reading Actions policies needs admin access to the repository.
      Latest blocked run: https://github.com/your-org/website/actions/runs/…
      Looks safe: it doesn't check out or run pull request code.
        Asks for write access with the GITHUB_TOKEN.
      Fix:
        Split it into two workflows: `pull_request` does the untrusted part with no secrets, then a
        `workflow_run` workflow does the privileged part (comments, labels, secrets) without running PR code. …
        Or keep it as it is and allow only this file:
          echo '{"name":"Allow pull_request_target for labeler.yml", …}' | gh api --method POST …
  ✓ .github/workflows/welcome.yml
      Runs: its latest pull_request_target run (2026-12-17) started. So an event policy allows it, or
      GitHub's block doesn't cover this repository. …
      Latest run: https://github.com/your-org/website/actions/runs/…
      Looks safe: it doesn't check out or run pull request code.

2 pull_request_target workflows in 1 repository, 1 blocked, 41 blocked runs since December 2.
```

A workflow that checks out the pull request's code and then runs it gets this instead:

```text
  ✗ .github/workflows/pwn-request.yml
      Blocked now: 7 pull_request_target runs since December 2 ended in startup_failure, …
      Likely unsafe: it looks like it can run code from a pull request with this repository's token or secrets.
        - line 7: "actions/checkout@v6" checks out the pull request's code (${{ github.event.pull_request.head.sha }}).
        - line 10: "Install" runs commands after the pull request's code is checked out. …
      Fix:
        Don't allow this file as it is.
        Split it into two workflows: …
```

## Which fix to use

| If the workflow… | Do this |
|---|---|
| uses no secrets and needs no write access | **Switch** the trigger to `pull_request`. Fork PRs then get a read-only token, which is what you want for code you haven't reviewed. |
| needs secrets or write access (comments, labels, tokens) | **Split** it: a `pull_request` workflow does the untrusted part, then a `workflow_run` workflow does the privileged part without running PR code. [Guide and copy-paste example](docs/migrate.md). |
| looks safe and you want to keep it as it is | **Allow** only that file. The tool prints the `gh api` command that creates the policy. |
| looks unsafe | **Fix it first.** The tool never suggests allowing an unsafe file. |

There's one catch with switching. Depending on your fork-PR approval setting, `pull_request` runs from outside contributors may wait for a maintainer to click **Approve and run**. If the workflow has to run before that, and it never touches PR code, allow it instead.

The full guide covers all three fixes, with the mistakes people often make: [docs/migrate.md](docs/migrate.md).

## Tokens and access

| Situation | What happens |
|---|---|
| No token | Public repos still work, up to 60 GitHub API requests an hour. Workflows and run history are checked; policies aren't. |
| Token without admin access | Workflows and run history are checked. Policies can't be read, so a file with no runs since December 2 says *couldn't check* and assumes the default block. |
| Token with admin access to the repo | Everything is checked, including org and enterprise policies that apply to the repo. |

Run history wins over policies: a run that started since December 2 shows the file isn't blocked, and a `startup_failure` run shows it is, whatever the tool could or couldn't read about policies. Each file costs two extra API requests.

The tool looks for a token in `GH_TOKEN`, then `GITHUB_TOKEN`, then `gh auth token`.

## Options

| Option | What it does |
|---|---|
| `[path]` | Scan a local checkout (default: current directory). |
| `owner/repo …` | Scan repositories on GitHub (their default branch). |
| `--owner NAME` | Scan every public, non-archived repository of an org or user. `--org` works too. |
| `--markdown` | Print a Markdown report, for an issue or `$GITHUB_STEP_SUMMARY`. |
| `--json` | Print JSON (see [JSON output](#json-output)). |
| `--offline` | Local scan only. Don't ask GitHub about visibility, policies or runs. |
| `--verbose` | Show every finding, and repositories with nothing to report. |
| `-h`, `--help` / `-v`, `--version` | Help and version. |

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Nothing to do. |
| `1` | A workflow is blocked, or looks unsafe. |
| `2` | Error: bad arguments, or a repository couldn't be scanned. This wins over `1`. |

## Run it in CI

This workflow checks the repository every Monday and writes the report to the job summary. It fails while something still needs action.

```yaml
name: pr-target-check
on:
  workflow_dispatch:
  schedule:
    - cron: "0 6 * * 1"
permissions:
  contents: read
  actions: read   # run history
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce # v7.2.0
        with:
          node-version: 22
      - run: npx -y github:ifurs/pr-target-check#v0.2.0 "$GITHUB_REPOSITORY" --markdown >> "$GITHUB_STEP_SUMMARY"
        env:
          GH_TOKEN: ${{ github.token }}
```

The job's token can't read Actions policies, because that needs admin access. Run history still shows which files are blocked and which run. A file you've allowed that hasn't run since December 2 shows as *couldn't check*. To check policies too, use a token with admin access to the repository.

## JSON output

`--json` prints `{ "results": [ … ] }`, with one entry per repository. This is the stable way for scripts and AI agents to read the output.

```jsonc
{
  "results": [
    {
      "name": "owner/repo",
      "slug": "owner/repo",            // missing for a local folder without a GitHub remote
      "visibility": "public",          // public | private | internal, when known
      "scanned": 12,                   // workflow files read
      "note": "…",                     // optional: archived repo, fork, local-vs-remote source
      "error": "…",                    // optional: the repo couldn't be scanned
      "files": [                       // only files that use pull_request_target
        {
          "analysis": {
            "path": ".github/workflows/labeler.yml",
            "triggers": ["pull_request_target", "workflow_dispatch"],
            "risk": "safe",            // unsafe | review | safe
            "fix": "split-or-allow",   // switch | switch-or-allow | split | split-or-allow
            "findings": [
              { "code": "write-permissions", "severity": "info", "message": "…", "job": "…", "line": 7 }
            ],
            "error": "…"               // optional: the file couldn't be parsed
          },
          "policy": { "kind": "blocked-by-default" },
          "history": {                 // missing when not checked (offline, private repo); see historyError
            "since": "2026-12-02",
            "blocked": 41,             // pull_request_target runs since then that ended in startup_failure
            "latestBlocked": { "id": 123, "conclusion": "startup_failure", "date": "2026-12-16", "url": "…" },
            "latest": { "id": 123, "conclusion": "startup_failure", "date": "2026-12-16", "url": "…" }
          },
          "stopsRunning": true,        // it's blocked: its latest run since December 2 didn't start, or no policy allows it
          "needsAction": true,         // it's blocked, is unsafe, or a policy blocks one of its triggers
          "allowPolicy": { … }         // only when allowing is reasonable: the request body for the policy
        }
      ]
    }
  ]
}
```

`policy.kind` is one of:

| `kind` | Meaning | Extra fields |
|---|---|---|
| `allowed` | Every policy that targets the file allows `pull_request_target`. | `policies`, optional `otherBlocked` (the file's other triggers that the policy leaves out) |
| `blocked-by-policy` | A policy that targets the file doesn't allow it. | `policies`, optional `otherBlocked` |
| `blocked-by-default` | No policy targets the file, so GitHub's default block applies. | |
| `not-affected` | The repository isn't public. | `reason` |
| `unknown` | Policies couldn't be read. | `reason`, `isPublic` |

`findings[].code` is one of:

| `code` | Severity | Meaning |
|---|---|---|
| `runs-pr-code` | high | A `run:` step or local action (`uses: ./…`) runs after the PR's code is checked out, in the same job. |
| `script-injection` | high | PR text (`title`, `body`, `head.ref`, `github.head_ref`, …) is put straight into `run:` or `actions/github-script`. Also whole objects that contain it, like `toJSON(github.event)`. |
| `may-inject-script` | medium | The same whole objects in `actions/github-script`, with quotes nearby: harmful only inside a string. |
| `pr-checkout` | medium | `actions/checkout`, `git fetch`, `gh pr checkout` or a source archive gets the PR's code, or its diff (`gh pr diff`, `diff_url`, `….patch`) is applied. `env:` and variables set in the same script are followed. |
| `unknown-ref` | medium | `actions/checkout` or `git` gets a ref or repository that the tool can't judge, like `${{ steps.pr.outputs.sha }}`, `$(…)` or a variable set somewhere else. Also `git` or `gh pr checkout` inside `actions/github-script`. |
| `may-run-pr-code` | medium | A third-party action runs after the PR's code is checked out. |
| `unsafe-checkout-flag` | medium | `actions/checkout` sets `allow-unsafe-pr-checkout: true`. |
| `reusable-workflow` | medium | A job calls another workflow. The tool doesn't follow it. |
| `uses-secrets` | info | The workflow uses repository secrets. |
| `write-permissions` | info | It asks for write access with the `GITHUB_TOKEN`. |
| `default-permissions` | info | It has no `permissions:` block, so access depends on the repository's default setting. |

Risk comes from the findings. Any high finding makes a file `unsafe`. Any medium finding makes it `review`. Otherwise it's `safe`. Secrets or write access make the fix `split` instead of `switch`.

## Limits

- These are pattern checks, not a full analysis. They catch the common "check out the PR's code, then build it" pattern without flagging bots that only read the event data.
- A step that runs after a PR checkout but only reads files is still flagged, so read the finding.
- It isn't a shell interpreter. It knows the usual ways to get PR code (`git`, `gh`, `curl` of a GitHub archive or patch) and variables set as `NAME=value`. A ref it can't judge makes the file *Check it*, never *Looks safe*.
- It doesn't look inside other scripts (`./fetch-pr.sh`) or other actions that get the PR's code themselves, and it doesn't know other ways to download it.
- A `run:` step that gets the PR's code and runs it in the same step is *Check it*, not *Likely unsafe*.
- For wider Actions security checks, use [zizmor](https://docs.zizmor.sh/) or [CodeQL for Actions](https://docs.github.com/en/code-security/code-scanning) alongside this tool.
- How several event policies combine is inferred from GitHub's docs: every active policy that targets the file must allow `pull_request_target`. GitHub's policy **Insights**, which show the runs a policy would block, are the final word.
- A workflow file with a syntax error also ends in `startup_failure`. If a file shows as *Blocked now* while a policy allows it, check the file first.
- GitHub says the block applies to "affected" public repositories without defining them, so some public repos still run `pull_request_target` with no policy. Run history shows which: the file shows as *Runs*.
- Run history only looks at each file's own runs on its current name. Runs of a renamed or deleted workflow aren't counted.
- The printed policy command was tested against the live GitHub API on 2026-11-18. GitHub accepted it, and the tool then reported the file as allowed.

## Security

See [SECURITY.md](SECURITY.md) to report a problem privately. The most serious kind of bug here is a wrong *Looks safe*.

## License

MIT
