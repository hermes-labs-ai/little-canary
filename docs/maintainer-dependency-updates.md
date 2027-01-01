# Maintainer dependency updates

Dependabot checks GitHub Actions weekly and groups routine updates in
`.github/dependabot.yml`. It explicitly ignores `hermes-labs-ai/lintlang`.
The held compatibility probe is v0.7.1 at
`6aace2a175483757c64d7aa2105346d1cc34b857`; scheduled runs do not propose advancing
it. PR #69 documents discovery before this exclusion, not the current policy.

## Changing the held LintLang probe

Use a dedicated semantic-review PR. Verify the proposed release SHA against
upstream, compare its diagnostics and failure behavior on our agent instructions,
and review the compatibility impact. Update the workflow's immutable SHA and
version comment, `PINNED_LINTLANG_REF` in
`tests/test_lintlang_dependency_contract.py`, and this guide together.
`UNAPPROVED_LINTLANG_REF` records a rejected pair for the negative control; it
is not an automatically advancing latest-release pointer. A newer release alone
does not authorize changing the held pair. Tests require exactly one approved
LintLang invocation across workflows and local action manifests, including
tracked composites under build, dist, node_modules or .venv directories. Git's
index, rather than directory names, separates repository manifests from unrelated
ignored environment output. Nonignored new manifests are checked before commit.

## Requests compatibility

The project dependencies and `requirements.txt` must agree on exactly two
Requests requirements: Python below 3.10 has a `<2.33` cap; Python 3.10 and above
has a `<3` cap. Compatible lower-bound updates may advance both manifests without
editing tests. Verify actual Python 3.9 resolution when changing its lower bound;
the structural contract does not prove an upstream version exists or supports it.

## Merge and release ownership

The author hands the final diff to an independent reviewer and controller.
Claude reviews Codex work and Codex reviews Claude work. A human maintainer
can review either. Assign an independent internal reviewer for external and
Dependabot work. The author cannot approve the work, act for the
controller on findings or merge.

Copilot, Sourcery and CodeRabbit are optional. Enforce rulesets, protection
and maintainer holds. A pending invitation alone is informational. Stop for
missing required approvals, visible pending reviews, changes requested or
unresolved threads, even outdated ones. Other users' private drafts are
invisible to the API.

The classic policy on `main` requires zero approvals and permits owner or
admin bypass. The active **Protect main** ruleset separately enforces pull
requests and required checks with no bypass actors. Recheck both policies
before integration. Never exercise a bypass. Even for an elevated token,
the guard holds unless GitHub reports `CLEAN`, `UNSTABLE` or `HAS_HOOKS`
on the live PR. Every required check and independent review still applies.

### Pass one verified decision to the guard

Use POSIX with directory-relative, no-follow opens. The authenticated
controller needs GitHub write access. Verify the default branch, tip and
review. Store private JSON outside Git in one controller-owned directory
(`0700`, regular files `0600`). Use absolute paths without links.

```json
{
  "repo": "hermes-labs-ai/little-canary",
  "pr": 155,
  "branch": "main",
  "base": "<LIVE_TARGET_SHA>",
  "head": "<REVIEWED_HEAD_SHA>",
  "maker": "claude",
  "reviewer": "codex",
  "decision": "PASS",
  "controller": "<GITHUB_LOGIN>",
  "directory_id": "<DEVICE>:<INODE>",
  "evidence": "<review reference and verified regression result>"
}
```

Use distinct `claude`, `codex` or `human` roles. Makers may also be
`external` or `dependabot`. Never use a PR-supplied file or path.

No self-approval. If Claude and Codex share a maintainer login, verify
native review, successful exit, exact comparison, verdict and attribution
for every maker's portion. Keep a separate private PASS record with the
same comparison, roles, controller, verified `evidence` and a `sessions` object.

```json
{
  "maker": "<AUTHOR_SESSION>",
  "reviewer": "<REVIEW_SESSION>",
  "controller": "<CONTROLLER_SESSION>",
  "completion_sha256": "<NATIVE_RESULT_SHA256>"
}
```

Require distinct sessions. For historical work without a maker session use
`sessions.source_commit` instead and document provenance. Name this file
`review-<sha256>.json` beside the decision. Set `native_review_sha256` in
the decision to that lowercase file digest. The guard checks account and
file binding. The controller authenticates the handoff. Exclude authoring
processes and never publish evidence. Hold if separation is uncertain.

Set `directory_id` from the controller's canonical private directory.

```bash
python3 -c 'import os,sys; s=os.stat(sys.argv[1]); print(f"{s.st_dev}:{s.st_ino}")' "$PRIVATE_DIRECTORY"
```

Only `--merge --review-file` consumes the decision and needs `directory_id`.
Before contacting GitHub the guard verifies the directory and exclusively
creates an empty private `.little-canary-used-<digest>` marker beside the
record. Crashes and comment deletions do not reset it. Retain both for
audit. Never remove the marker or copy the decision for reuse.

After failure, read back the PR and target first. Inspect the attempt,
resolve objections and repeat the read-only check. If still needed, issue
a new decision in the same directory with a fresh attempt ID in `evidence`.

### Unattended Dependabot review

Only verified Dependabot PRs from this repository to its default branch
qualify. Post a separate PR comment. Never publish the private file.
Put the marker first and JSON with `"maker": "dependabot"` on the next line.

```text
<!-- little-canary-independent-review/v1 -->
```

Add `"run_id": "<GITHUB_RUN_ID>"` and `"run_attempt": "<GITHUB_RUN_ATTEMPT>"`
as decimal strings from the active controller. The notification ID differs.
Retries need a new record because restarts cannot recover vanished objections.
The guard verifies repository, workflow, job and default-branch revision.
Use private review elsewhere. Local reads cannot authorize this job.

Follow [the dispatch steps](#automation-retries-and-limits). Wait for the
verified guard log. After reading the latest issue comment, the guard
requires an unedited decision for this attempt newer than every comment
observed, even a vanished HOLD. Preposted decisions cannot activate on
retry. All observed comments must remain unchanged through the final
recheck. Waiting and the 120-second quiet window share 15 minutes.

- **Evidence.** Omit private paths, `controller`, `native_review_sha256`,
  `sessions`, `directory_id`, `activity_digest` and `recovery_comment`, even
  if null. If timestamps tie, inspect and post a fresh, later decision.
- **Publisher.** Require a GitHub user distinct from the author.
  Verify owner, member or collaborator status and write
  access at publication. Check revocations across runs. The guard sees
  only current access. Revocation stops the attempt. Inspect history and
  issue a fresh record even if access returns.
- **Decision.** Dispositions come first. The latest marker by GitHub
  creation time must match this comparison. Earlier passes cannot cure
  misplaced, unverified, edited, stale, malformed or incomplete records.
  Withdraw with a fresh `"decision": "HOLD"`. Never edit or delete records.
- **Discussion.** Read it all immediately before and after posting.
  If anything was missed, post HOLD and inspect it. Any new issue or
  inline comment, edit or observed deletion at or after acceptance needs
  inspection and a fresh decision, even on bot summaries or resolved
  threads. Deletion events omit the text.

### Recover a private decision

Inspect history, including edits and deletions. Resolve objections.
Hold if history is uncertain. Never combine the following fields.
Omit both if there is no activity.

- **No surviving marker.** Finish dispositions. For comments or deletions,
  the read-only guard reports `activity_digest` before polling. Include it
  and inspection `evidence` in a fresh private decision. Changing any issue
  comment or inline reply invalidates the digest.
- **Visible marker.** The controller posts a fresh marker with `repo`, `pr`,
  `head`, `branch`, `base`, public `evidence` explaining the correction and
  `"decision": "LOCAL_ONLY"`. This grants no approval. In a fresh matching
  private decision identify that correction with
  `"recovery_comment": "<GRAPHQL_COMMENT_ID>"`.

### Handle findings from any reviewer

Read issue comments, threads and formal reviews. Quota refusals indicate
unavailability. Give a no-action reason when one appears in a review body.

Every nonempty review body also holds readiness until the controller explicitly
disposes it. The guard does not guess whether free-form English contains a
finding, so even a clean summary needs disposition. After reading the body and
verifying each finding, the independent controller posts a native PR comment:

```text
<!-- little-canary-review-disposition/v1 -->
{"head":"<REVIEWED_HEAD_SHA>","reviews":[{"id":"<GRAPHQL_REVIEW_ID>","digest":"<REVIEW_DIGEST>","disposition":"addressed","evidence":"<fix/tests, or reason no action is needed>"}]}
```

Use `addressed` for verified fixes or `no-action` with a concrete reason. The
read-only guard reports the review ID and digest for undisposed bodies. The
digest covers the complete review object read from GitHub; a review edit or a
new PR head invalidates the disposition. One comment may dispose multiple
reviews. Only GitHub-reported OWNER, MEMBER or COLLABORATOR comments qualify.
The authoring session must not post controller dispositions. GitHub account
membership cannot prove Codex session separation; that separation is enforced
by the Hermes session instructions, and the controller remains responsible for
the evidence it records. A disposition never overrides an unresolved thread,
change request, missing independent decision, or failed check.

The independent controller invokes the trusted guard with `--merge`, which
observes a 120-second quiet window, confirms complete review/check state again,
then rechecks immediately before a synchronous GitHub PR merge with the
reviewed `sha` and `merge_method=squash`. Require an explicit merge response
matching independent readback. No queue, asynchronous or admin fallback.

```bash
python3 -I scripts/check_pr_readiness.py --repo hermes-labs-ai/little-canary \
  --pr <PR_NUMBER> --head <REVIEWED_HEAD_SHA> --review-file <ABSOLUTE_PRIVATE_RECEIPT_PATH> --merge
```

Use the trusted base guard from the checkout root. Retain the original
comparison, decision and review before squash changes the base.

- **Private.** Omit `--merge` on the open PR and keep the read-only result.
- **Unattended.** Keep `pre_merge`, flushed after final checks and before
  dispatch. It binds comparison, attempt and decision to the review and
  required-check digests. It proves readiness only. Confirm `verified_merge`
  separately before handback.

Before release the independent controller verifies the merged PR,
destination ref, squash parent against the reviewed base, tested tree and
attribution. Hold release until fresh main CI passes on that commit even
when `GITHUB_TOKEN` suppresses push workflows.

Every API call is bounded by 30 seconds or the remaining overall
15-minute deadline, whichever is shorter. A fetch returning after the deadline
cannot grant readiness. Any observed activity restarts the quiet window or holds
the current attempt. Missing reviews, API errors, and incomplete pagination fail
closed. GitHub does not support an atomic review-state condition on the merge
API. The guard rechecks inline replies, then all review, thread, request,
comment and check pages in one bounded GraphQL read with publisher, head,
target branch and tip, native decision and required contexts. Any change
or loss of an observed comment, reply or review (even empty and pending)
requires inspection and a fresh decision.

Keep one writer. Changes can race the final reads. Reject queues and
pending auto-merge that could outlive them. Require strict checks and
compare commits to prove the head contains the live target. The guard
verifies merged PR, destination, squash parent and tree. Readback can lag.
On uncertainty or mismatch read the PR and destination without writing.
Resolve discrepancies before any retry.

Required checks come from the classic branch policy and the exact commit's
status rollup, using GitHub's required-check app binding. Only the latest attempt
of each required check identity is evaluated. All configured contexts must be
present and successful; `SKIPPED` and `NEUTRAL` hold coverage readiness. A missing
classic policy holds explicitly rather than inferring completeness from whatever
checks happen to be present. A ruleset migration must update this query first.

## Automation retries and limits

Review submission/edit/dismissal and inline-comment events select their workflow
and action implementations from the PR merge context. Checking out base contents
does not make those implementations trusted. `dependabot-auto-merge.yml` therefore
retains these retry events as an unprivileged notification: no token permissions,
actions, checkout, artifacts, or merge command.

The separate `dependabot-merge-controller.yml` uses
[`workflow_run`](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#workflow_run),
which selects its workflow and commit from the default branch. Its read-only job
checks the source run through the GitHub API, including path, event, attempt,
successful completion, repository identity, exactly one associated PR, and the
current same-repository Dependabot head targeting the default branch. Missing,
ambiguous, forked, stale, or mismatched context holds; PR artifacts and outputs
cannot choose the target. The existing pinned metadata bundle runs only in this
read-only job under Node 24, using an API-verified PR payload and its existing
commit verification. A child process supplies the payload path because the
Actions runner overwrites `GITHUB_EVENT_PATH` for JavaScript `uses:` steps.
All five bundle inputs are explicit: the two verification-skip booleans are
false; optional alert/compatibility lookups are empty strings. The pinned bundle
reads those optional switches as strings, so the nonempty string `false` would
enable extra API lookups. The exact bundle's loopback API check classifies patch
and major updates and rejects an unsigned commit; it is offline adapter evidence.
Only explicit minor/patch metadata admits the write job.

The write job executes no checkout, third-party action, cache, artifact, or PR
code. It downloads the guard from the controller's own default-branch commit
(`github.sha`), runs it in Python isolated mode, and binds its merge to the
validated head. All existing review, check, disposition, and quiet-window holds
still apply. A per-PR concurrency group cancels superseded write jobs.
Actions has no thread-resolution trigger. The guard polls for resolutions.
Acceptance comments cannot start jobs.

1. Compare live head and target. Resolve objections and post verified dispositions.
2. Check Actions. Reuse the matching controller or await its pending notification.
   If neither is active, verify the eligible notification against the head
   and rerun once. Recheck Actions before retrying an uncertain dispatch.
3. Match the active `auto-merge` job's logged PR, head and base to GitHub.
   Allow 120 seconds plus full reads. Check for an applicable decision
   since startup. If absent, inspect discussion and post for that attempt.
4. Reread record and discussion. Confirm that attempt finishes a fresh
   120-second quiet window and verifies the merge. On timeout or
   supersession restart at step 1. Never reuse a prior PASS.

```bash
gh run list --workflow dependabot-merge-controller.yml --repo hermes-labs-ai/little-canary
gh run list --workflow dependabot-auto-merge.yml --repo hermes-labs-ai/little-canary
# Only for step 2, after verifying that no matching run is active.
gh run rerun <NOTIFICATION_RUN_ID> --repo hermes-labs-ai/little-canary
```

The source run's head must still match the live PR. This two-workflow path becomes
active only after the controller and its scripts exist on the default branch;
offline tests cannot certify deployment. On activation verify that the token
can read protection, target queue, repository permissions and the publisher
in the closing query. Unreadable fields or missing acceptance hold the job.
If policy is unreadable before the attempt log, withhold acceptance and any
readiness claim. Confirm the job stopped and no other writer is active.
The independent controller may then use the private route with an account
authorized to verify full policy. Keep every check and hold. Reruns grant
no extra permissions or time.

This is an executable guard in Dependabot and an instruction for Hermes sessions.
Check live branch rules independently before integration. PR #155's timing remains a regression
fixture: Sourcery's findings preceded merge by three seconds and Copilot followed.
