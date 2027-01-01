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

The author hands the final diff to a separate reviewer and merge controller.
Codex reviews changes written by Claude and Claude reviews changes written by
Codex. A human maintainer can review independently. For outside or Dependabot
changes, use an independent internal reviewer. The author cannot supply the
decision, resolve findings on the controller's behalf or execute the merge.

Copilot, Sourcery and CodeRabbit are optional second opinions. No specific
provider must submit a review. Honor effective rulesets, branch protection and
explicit maintainer holds. A pending invitation alone is informational. A
required approval still outstanding, visible pending review, request for
changes or unresolved thread (even outdated) stops the merge. The GitHub API
cannot expose other users' private draft reviews.

The classic policy on `main` requires zero approvals and permits owner or
admin bypass. The active **Protect main** ruleset separately enforces pull
requests and required checks with no bypass actors. Recheck both policies
before integration. Never exercise a bypass. Even for an elevated token,
the guard holds unless GitHub reports `CLEAN`, `UNSTABLE` or `HAS_HOOKS`
on the live PR. Every required check and independent review still applies.

### Pass one verified decision to the guard

Use the existing independent review of this exact comparison. The controller
verifies the reviewer, checks the evidence and records the result as JSON in a
private file outside any Git checkout. Create a controller-owned directory
with mode `0700` and a regular file with mode `0600`. Pass the absolute path
without symlinks in any component or a hard link. The example uses placeholders for both commit
IDs. Verify the live default branch and its tip before issuing the record.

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
  "directory_id": "<DEVICE>:<INODE>",
  "evidence": "<review reference and verified regression result>"
}
```

Use `claude`, `codex` or `human` for the reviewer. The maker may also be
`external` or `dependabot`. The roles must differ. Keep the record under
controller control. Never source the file or its path from the PR. The guard
checks the decision, comparison and role labels on each read. It cannot
prove who conducted a local review. The controller must verify that separately.

Use one canonical private directory for each controller. At issuance, get
the device and inode from that directory and put the result in `directory_id`.

```bash
python3 -c 'import os,sys; s=os.stat(sys.argv[1]); print(f"{s.st_dev}:{s.st_ino}")' "$PRIVATE_DIRECTORY"
```

Read-only checks do not require this field or consume the decision. With
`--merge --review-file`, the guard verifies the directory identity and creates
an empty, private `.little-canary-used-<digest>` file beside the original
before contacting GitHub. Only one attempt can claim that exact record, even
if the process stops or a comment later disappears. Keep the decision and
its marker for audit. Never remove the marker or copy a decision elsewhere
to replay it.

After a failed attempt, first verify the PR and target ref without writing.
Inspect the prior attempt, resolve any objections and repeat the read-only
check. Only if the PR still needs integration, issue a new private decision
in the same directory with a fresh attempt reference in `evidence`. Preserve
the original comparison and review for release handback.

The unattended Dependabot job uses no local file. Only for a same-repository
PR from the verified Dependabot bot targeting the default branch, a controller
with repository write access can publish the record with `"maker": "dependabot"`
as a PR comment starting with this line, followed by the JSON on the next line.

```text
<!-- little-canary-independent-review/v1 -->
```

Add `"run_id": "<GITHUB_RUN_ID>"` and `"run_attempt": "<GITHUB_RUN_ATTEMPT>"`
as decimal strings for the **active merge controller job**. The notification
run has a different ID. A restarted job cannot recover vanished objections
from earlier runs, so every replacement or retry needs a fresh record.
The guard checks the verified repository, workflow, job and default-branch
revision. Outside that job, use the private controller route. A read-only
local invocation cannot authorize an unattended attempt.

Wait for the verified guard log line before posting. The guard first reads
the latest issue comment, then waits for a newer, unedited record for this
attempt. The record must be newer than every comment observed while waiting,
even if a later HOLD disappears. A preposted record cannot activate on retry.
All comments seen while waiting, including the new decision, must survive
every full observation and the final recheck. This wait and
the 120-second quiet window share the same 15-minute deadline.

Use public evidence only. Never publish private paths. Public records
containing `directory_id`, `activity_digest` or `recovery_comment` are invalid
even if the value is null. The latest marked comment by GitHub creation
time must be unedited and match the current comparison. A stale, malformed
or incomplete record holds even if an earlier record passed. Conflicting
records with the same timestamp also hold. Withdraw acceptance by posting
a new record with `"decision": "HOLD"`. Never edit or delete an earlier
record to withdraw it. A misplaced marker or a marker from an unverified
publisher holds the comparison. Post dispositions first, then acceptance.
Read the full discussion immediately before and after issuing the record.
If anything went unseen, post a new HOLD and inspect it. A new issue or
inline comment, edit or observed deletion at or after acceptance requires
inspection and a fresh decision, even on a resolved thread or bot summary.
The deletion event does not reveal the missing text.
Only an owner, member or collaborator with verified write access qualifies.
If the latest publisher lacks write access, the attempt stops. Inspect
the history and issue a fresh record before retrying, even if access was
restored. The guard checks current permissions. It cannot establish past
permissions or remember an earlier run. The controller must verify authority
at publication and check for revocations across runs.
Use one route per comparison. Conflicting records block integration.

On an ordinary PR, a comment can raise a hold and an edit or deletion can
hide one. With no surviving marker, finish dispositions and run the read-only
guard. When comments or deletions exist, it reports `activity_digest` before
polling. Inspect the history, resolve objections, then issue a fresh private
decision with that digest and the inspection in `evidence`. Any change to
issue comments or inline replies invalidates the digest. If the history
cannot be established, hold.

If a marker is still visible when switching to private review, the controller must resolve
the history and post a fresh marker with `repo`,
`pr`, `head`, `branch`, `base`, public `evidence` explaining the correction
and `"decision": "LOCAL_ONLY"`. Obtain a fresh private decision for this
comparison and add `"recovery_comment": "<GRAPHQL_COMMENT_ID>"` naming that
correction to the private JSON. The correction alone cannot grant acceptance.
Use either `recovery_comment` for a visible marker or `activity_digest` for
unmarked activity. Never include both. Omit both when there is no activity.

### Handle findings from any reviewer

Read issue comments and review threads as well as formal reviews. Treat a
quota refusal as unavailable. If GitHub records it as a review body, document
the reason for taking no action just as for any other informational review.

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
then performs a fresh final recheck immediately before its head-matched merge.
Each check ends with a live GraphQL read of the head, target branch and tip,
native decision and required contexts. The guard uses GitHub's synchronous
pull request merge endpoint with the reviewed `sha` and `merge_method=squash`.
There is no asynchronous, queue or admin fallback. Only an explicit merge
response with the same commit as the independent readback can succeed.

```bash
python3 -I scripts/check_pr_readiness.py --repo hermes-labs-ai/little-canary \
  --pr <PR_NUMBER> --head <REVIEWED_HEAD_SHA> --review-file <ABSOLUTE_PRIVATE_RECEIPT_PATH> --merge
```

Run from the checkout root using the trusted base version of the guard.
For private review, omit `--merge` while the PR is open and retain the
read-only result. For unattended review, retain the active job's `pre_merge`
record flushed after final verification and before any merge request. It
binds the exact comparison, attempt and decision to the observed review
and required-check digests. It proves readiness only. Verify a separate
`verified_merge` result before handback. After a squash merge the original base has changed.
Before release handback, verify the merged PR and destination ref on GitHub,
confirm that the squash commit has the reviewed base as its parent and the
tested tree, check attribution and verify fresh main CI on that commit.
Merges by `GITHUB_TOKEN` normally do not trigger push workflows. The independent
controller must verify main separately and hold release until CI is confirmed.
Preserve the original decision with its original comparison.

Every API call is bounded by 30 seconds or the remaining overall
15-minute deadline, whichever is shorter. A fetch returning after the deadline
cannot grant readiness. Any observed activity restarts the quiet window or holds
the current attempt. Missing reviews, API errors, and incomplete pagination fail
closed. GitHub does not support an atomic review-state condition on the merge
API. The guard checks inline replies again, then confirms the exact review,
thread, request, comment and check pages with the publisher and target in one
bounded query. A missing issue comment or inline reply stops the attempt,
as does any change or loss of an observed nonempty review. Inspect the
history and obtain a fresh decision before retrying.
A change after each source's final read and before GitHub
merges remains possible. Keep one writer on the target. The guard rejects merge
queues and pending auto-merge requests because a deferred merge could
outlive the final review check. The guard requires strict
up-to-date checks and compares the exact commits to confirm the head
contains the live target. It verifies the merged PR, destination, squash
parent and tree before reporting success. A successful merge may take time
to appear in GitHub's readback. If the result is uncertain or differs from
the accepted comparison, recheck the PR and destination without writing.
Resolve any discrepancy before considering a retry.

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
GitHub Actions has no review-thread-resolution trigger. The running guard
observes resolutions while polling. An acceptance comment does not start a run.

1. Read the PR and compare the exact head and target. Resolve all objections
   and post verified dispositions. Check for existing runs before retrying.
2. Reuse the matching live Dependabot merge controller. If its notification
   is already pending, wait for that run. Only if neither is active, verify
   the existing eligible notification against the PR head and rerun it once.
   Recheck Actions before retrying any uncertain dispatch.
3. Open the controller's active `auto-merge` job. Match the guard's logged
   PR, head and base against GitHub. Use its `run_id` and `run_attempt`.
   Check for an existing decision posted after the guard started. If none
   applies, inspect the discussion and post the verified decision for that
   one attempt. Keep at least 120 seconds plus time for full reads available.
4. Reread the record and the discussion. Confirm the same attempt completes
   a fresh 120-second quiet window and verifies the merge. If it times out
   or is superseded, return to step 1. Never reuse a past attempt's PASS.

```bash
gh run list --workflow dependabot-merge-controller.yml --repo hermes-labs-ai/little-canary
gh run list --workflow dependabot-auto-merge.yml --repo hermes-labs-ai/little-canary
# Only for step 2, after verifying that no matching run is active.
gh run rerun <NOTIFICATION_RUN_ID> --repo hermes-labs-ai/little-canary
```

The source run's head must still match the live PR. This two-workflow path becomes
active only after the controller and its scripts exist on the default branch;
offline tests do not certify a deployed privileged run. On first activation
confirm the workflow token can read branch protection, the target queue,
repository permissions and the publisher in the closing comment query.
An unreadable field holds the run. If branch policy cannot be read before
the guard logs its attempt, do not post acceptance or claim unattended
readiness. Confirm the job stopped and no other writer is active. The
independent controller may use the private route above with an authorized
account that can verify the complete policy. Preserve all checks and holds.
Missing independent acceptance holds the job. A rerun does not increase
token permissions or waive the deadline.

This is an executable guard in Dependabot and an instruction for Hermes sessions.
Check live branch rules independently before integration. PR #155's timing remains a regression
fixture: Sourcery's findings preceded merge by three seconds and Copilot followed.
