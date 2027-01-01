"""Offline proof that successful bot checks cannot hide late review findings."""

import json
import subprocess
from copy import deepcopy
from pathlib import Path

import pytest
import yaml

from scripts import check_pr_readiness as guard

HEAD = "ab0e8583e0afcc0417227d25c67aa151bf1597df"


def review(author, submitted, state="COMMENTED", head=HEAD):
    return {"id": author, "author": {"login": author}, "submittedAt": submitted,
            "state": state, "commit": {"oid": head}, "body": ""}


BASE = "a" * 40
MERGE_ARGS = ("api", "--method", "PUT", "repos/owner/repo/pulls/155/merge",
              "-f", "sha=" + HEAD, "-f", "merge_method=squash")


@pytest.fixture(autouse=True)
def controller_environment(monkeypatch):
    # Never use the real workflow's identity in offline examples.
    fields = {"ACTIONS": "true", "EVENT_NAME": "workflow_run", "REPOSITORY": "owner/repo",
              "JOB": "auto-merge", "RUN_ID": "701", "RUN_ATTEMPT": "1", "SHA": BASE,
              "WORKFLOW_REF": "owner/repo/.github/workflows/dependabot-merge-controller.yml@refs/heads/main"}
    for key, value in fields.items():
        monkeypatch.setenv("GITHUB_" + key, value)


def decision(**changes):
    return {"repo": "owner/repo", "pr": 155, "head": HEAD, "base": BASE, "branch": "main",
            "maker": "claude", "reviewer": "codex", "decision": "PASS",
            "evidence": "Checked exact diff and repeated the regression test.", **changes}


def ready_state():
    return {"head": HEAD, "repo": "owner/repo", "pr": 155, "branch": "main", "base": BASE, "dependabot": False,
            "repository_id": "repository",
            "acceptance": {"reviewer": "codex", "digest": guard.fingerprint(decision())},
            "reviewDecision": None, "mergeStateStatus": "CLEAN", "deletion": None, "reviews": [
        review("sourcery-ai", "2026-10-20T19:00:46Z"),
        review("copilot-pull-request-reviewer", "2026-10-20T19:01:20Z"),
    ], "reviewRequests": [], "reviewThreads": [],
        "required_contexts": ["test"],
        "comments": [],
        "checks": [{"__typename": "CheckRun", "name": "test", "isRequired": True,
                    "databaseId": 1, "startedAt": "2026-10-20T19:00:00Z",
                    "checkSuite": {"app": {"id": "trusted-app"}},
                    "status": "COMPLETED", "conclusion": "SUCCESS"}], "comment_activity": []}


def test_pr155_successful_check_before_and_after_late_reviews_stays_held():
    # Sourcery submitted three findings at 19:00:46. Merge was at 19:00:49,
    # the same second its check became green. Copilot followed at 19:01:20.
    at_merge = ready_state()
    at_merge["reviews"] = at_merge["reviews"][:1]
    at_merge["reviewThreads"] = [
        {"id": f"sourcery-{index}", "isResolved": False, "isOutdated": False} for index in range(3)
    ]
    reasons = guard.holds(at_merge)
    assert any("unresolved" in reason for reason in reasons)
    assert all(thread["id"] in reasons[0] for thread in at_merge["reviewThreads"])
    after_merge = ready_state()
    after_merge["reviewThreads"] = at_merge["reviewThreads"] + [
        {"id": f"copilot-{index}", "isResolved": False, "isOutdated": False} for index in range(2)
    ]
    assert any("unresolved" in reason for reason in guard.holds(after_merge))


@pytest.mark.parametrize("case", ["stale", "missing", "pending", "requested", "changes", "outdated", "checks"])
def test_readiness_fails_closed(case):
    state = ready_state()
    if case == "stale":
        state["acceptance"] = guard.validate_acceptance(state, decision(head="older-head"))
    elif case == "missing":
        state["acceptance"] = None
    elif case == "pending":
        state["reviews"].append(review("reviewer", None, "PENDING"))
    elif case == "requested":
        state["reviewDecision"] = "REVIEW_REQUIRED"
    elif case == "changes":
        state["reviews"].extend([review("reviewer", "now", "CHANGES_REQUESTED"),
                                  review("reviewer", "later", "COMMENTED")])
    elif case == "outdated":
        state["reviewThreads"] = [{"id": "old", "isResolved": False, "isOutdated": True}]
    else:
        state["checks"][0]["status"] = "IN_PROGRESS"
    assert guard.holds(state)


def test_zero_threads_and_actual_head_reviews_can_pass():
    assert guard.holds(ready_state()) == []


class Clock:
    def __init__(self):
        self.time = 0

    def now(self):
        return self.time

    def sleep(self, seconds):
        self.time += seconds


def test_new_review_activity_restarts_final_quiet_window():
    clock = Clock()

    def fetch():
        state = ready_state()
        if clock.time >= 45:
            state["comment_activity"] = [{"id": 1, "updated_at": "new edit"}]
        return state

    guard.wait_until_ready(fetch, 60, 150, now=clock.now, sleep=clock.sleep)
    assert clock.time == 105


@pytest.mark.parametrize("public", [False, True])
@pytest.mark.parametrize("revision", ["", " \n", None])
def test_observed_review_cannot_be_erased(monkeypatch, tmp_path, public, revision):
    clock = Clock()
    mock_github(monkeypatch)
    receipt = None if public else write_receipt(tmp_path)

    def fetch():
        state = ready_state()
        if public:
            state.update(dependabot=True, comments=[native_comment()])
        if clock.time >= 15 and (clock.time < 30 or revision is not None):
            state["reviews"].append(dict(review("other", "now"), body="Hold" if clock.time < 30 else revision))
        state["acceptance"] = guard.independent_review(state, review_file=receipt)
        assert state["acceptance"]
        return state

    with pytest.raises(ValueError, match="review revised"):
        guard.wait_until_ready(fetch, 120, 270, now=clock.now, sleep=clock.sleep)
    assert clock.time == 30


def test_acceptance_arriving_after_green_checks_cannot_finish_early():
    clock = Clock()

    def fetch():
        state = ready_state()
        if clock.time < 45:
            state["acceptance"] = None
        return state

    guard.wait_until_ready(fetch, 60, 150, now=clock.now, sleep=clock.sleep)
    assert clock.time == 105


def test_timeout_never_waives_missing_review():
    clock = Clock()
    state = ready_state()
    state["acceptance"] = None
    with pytest.raises(ValueError, match="missing independent review"):
        guard.wait_until_ready(lambda: state, 60, 60, now=clock.now, sleep=clock.sleep)


def write_receipt(tmp_path, **changes):
    path = tmp_path / "review.json"
    parent = tmp_path.stat()
    changes.setdefault("directory_id", f"{parent.st_dev}:{parent.st_ino}")
    path.touch(mode=0o600)
    path.write_text(json.dumps(decision(**changes)), encoding="utf-8")
    return path


DEPENDABOT = {"__typename": "Bot", "login": "dependabot", "databaseId": 49699333}


def native_comment(**changes):
    record = decision(**{"maker": "dependabot", "run_id": "701", "run_attempt": "1", **changes})
    return {"author": {"login": "controller"}, "authorAssociation": "MEMBER", "lastEditedAt": None,
            "createdAt": "2026-12-31T12:00:00Z", "id": "first",
            "body": guard.ACCEPTANCE_MARKER + "\n" + json.dumps(record)}


def live_repository():
    return {"id": "repository", "nameWithOwner": "owner/repo", "defaultBranchRef": {"name": "main"}, "mergeQueue": None,
            "pullRequest": {
                "headRefOid": HEAD, "state": "OPEN", "isDraft": False, "updatedAt": "then", "mergeStateStatus": "CLEAN",
                "isInMergeQueue": False, "mergeQueueEntry": None, "autoMergeRequest": None,
                "timelineItems": {"nodes": []},
                "author": {"__typename": "User", "login": "maintainer"},
                "headRepository": {"id": "repository"}, "reviewDecision": None,
                "baseRef": {"name": "main", "target": {"oid": BASE},
                            "branchProtectionRule": {"requiresStatusChecks": True, "requiresStrictStatusChecks": True,
                                                     "requiredStatusCheckContexts": ["test"]}}}}


def merged_repository():
    return {"id": "repository", "nameWithOwner": "owner/repo",
            "defaultBranchRef": {"name": "main", "target": {"oid": "squash"}},
            "object": {"oid": HEAD, "tree": {"oid": "tree"}},
            "pullRequest": {"merged": True, "headRefOid": HEAD, "baseRefName": "main",
                            "mergeCommit": {"oid": "squash", "tree": {"oid": "tree"},
                                            "parents": {"totalCount": 1, "nodes": [{"oid": BASE}]}}}}


def mock_github(monkeypatch, *, last=None, author=None, comments=(), late_thread=False, source="repository",
                comparison=None, inline=(), merge_status="CLEAN", latest=None):
    seen = []
    after_checks = False
    observed = {}

    def gh(*args, **kwargs):
        nonlocal after_checks
        seen.append(args)
        if args[:2] == ("api", "graphql"):
            query = args[3]
            if query == "query=" + guard.MERGE_QUERY:
                return {"data": {"repository": merged_repository()}}
            if query == "query=" + guard.CHECKS_QUERY:
                after_checks = True
                more = late_thread and "cursor=checks-next" not in args
                alias = "contexts_1" if "cursor=checks-next" in args else "contexts_0"
                observed[alias] = {"nodes": [] if more else ready_state()["checks"],
                                   "pageInfo": {"hasNextPage": more, "endCursor": "checks-next" if more else None}}
                return {"data": {"repository": {"object": {"oid": HEAD, "statusCheckRollup": {
                    "contexts": observed[alias]}}}}}
            assert "baseRef { name target { oid }" in query
            assert "mergeQueue(branch:$branch)" in query
            if after_checks:
                assert "branch=main" in args
            repo = live_repository()
            pr = repo["pullRequest"]
            assert "mergeStateStatus" in query
            pr["mergeStateStatus"] = merge_status
            pr["headRepository"]["id"] = source
            if author:
                pr["author"] = author
            if "comments(last:1" in query:
                nodes = latest() if latest else list(comments)[-1:]
                pr["comments"] = {"nodes": nodes, "pageInfo": {"hasNextPage": False, "endCursor": None}}
                return {"data": {"repository": repo}}
            connection = "comments" if after_checks else next(
                name for name in guard.CONNECTIONS if name + "(first:" in query)
            second_page = "cursor=next" in args
            nodes = list(comments) if connection == "comments" else []
            if inline and connection == "reviewThreads":
                nodes = [{"id": "resolved", "isResolved": True}]
            if "confirm=true" in args:
                assert "publisher=controller" in args and connection == "comments"
                assert "collaborators(" in query and "@include(if:$confirm)" in query
                repo["collaborators"] = {"edges": [{"permission": "WRITE", "node": {"login": "controller"}}]}
            else:
                assert "confirm=false" in args
            if second_page:
                nodes = [{"id": "late-thread", "isResolved": False}]
            more = connection == "reviewThreads" and late_thread and not second_page
            pr[connection] = {"nodes": nodes, "pageInfo": {"hasNextPage": more, "endCursor": "next"}}
            if connection == "comments" and after_checks:
                after_checks = False
                repo["closingHead"] = {"oid": HEAD, "statusCheckRollup": {}}
                for alias, page in observed.items():
                    if alias == "comments_0":
                        continue
                    assert alias + ":" in query
                    if alias.startswith("contexts_"):
                        repo["closingHead"]["statusCheckRollup"][alias] = deepcopy(page)
                    else:
                        pr[alias] = deepcopy(page)
                observed.clear()
                if last:
                    last(pr)
            else:
                observed[f"{connection}_{int(second_page)}"] = pr[connection]
            return {"data": {"repository": repo}}
        if args[:2] == ("api", "--paginate"):
            return [[], deepcopy(inline)]
        if args == ("api", f"repos/owner/repo/compare/{BASE}...{HEAD}?per_page=1"):
            return {"status": "ahead", "ahead_by": 1, "behind_by": 0, "base_commit": {"sha": BASE},
                    "merge_base_commit": {"sha": BASE}, **(comparison or {})}
        if args[:2] == ("api", "repos/owner/repo/collaborators/controller/permission"):
            return {"permission": "write"}
        pytest.fail(f"unexpected GitHub invocation: {args[:2]}")

    monkeypatch.setattr(guard, "gh_json", gh)
    return seen


@pytest.mark.parametrize("comparison", [
    {"status": "diverged", "behind_by": 1}, {"status": "behind"}, {"ahead_by": 0}, {"behind_by": 1},
    {"base_commit": {"sha": "other"}}, {"merge_base_commit": {"sha": "earlier"}},
])
def test_strict_policy_alone_cannot_prove_head_contains_live_target(monkeypatch, comparison):
    mock_github(monkeypatch, author=DEPENDABOT, comments=[native_comment()], comparison=comparison)
    with pytest.raises(ValueError, match="contain the live target"):
        guard.snapshot("owner/repo", 155, HEAD)


def test_snapshot_reads_every_thread_page(monkeypatch, tmp_path):
    inline = [{"id": 1, "created_at": "then", "updated_at": "now", "body": "edit"}]
    seen = mock_github(monkeypatch, late_thread=True, inline=inline)
    state = guard.snapshot("owner/repo", 155, HEAD)
    assert state["reviewThreads"][-1]["id"] == "late-thread"
    assert state["comment_activity"][0]["updated_at"] == "now"
    assert any("cursor=next" in args for args in seen)
    assert 'reviewThreads_1: reviewThreads(first:100, after:"next")' in seen[-1][3]
    assert 'contexts_1: contexts(first:100, after:"checks-next")' in seen[-1][3]

    receipt = write_receipt(tmp_path, activity_digest=state["activity_digest"])
    with_receipt = guard.snapshot("owner/repo", 155, HEAD, review_file=receipt)
    assert with_receipt["acceptance"]["reviewer"] == "codex"
    assert any("unresolved" in hold for hold in guard.holds(with_receipt))


@pytest.mark.parametrize(("mutate", "reason"), [
    (lambda pr: pr.update(isInMergeQueue=True), "merge queue"),
    (lambda pr: pr.update(mergeQueueEntry={"id": "queued"}), "merge queue"),
    (lambda pr: pr.update(autoMergeRequest={"enabledAt": "now"}), "auto-merge"),
    (lambda pr: pr.update(headRefOid="other"), "head changed"),
    (lambda pr: pr["baseRef"]["target"].update(oid="other"), "target changed"),
    (lambda pr: pr["baseRef"].update(name="other"), "target changed"),
    (lambda pr: pr.update(reviewDecision="CHANGES_REQUESTED"), "review decision changed"),
    (lambda pr: pr.update(reviewDecision="REVIEW_REQUIRED"), "review decision changed"),
    (lambda pr: pr.update(mergeStateStatus="BLOCKED"), "merge status changed"),
    (lambda pr: pr.update(isDraft=True), "non-draft"),
    (lambda pr: pr.update(state="CLOSED"), "open"),
    (lambda pr: pr.update(state="MERGED"), "open"),
    (lambda pr: pr.update(updatedAt="later"), "activity changed"),
    (lambda pr: pr["timelineItems"]["nodes"].append({"createdAt": "now", "id": "d"}), "comment deleted"),
    (lambda pr: pr["timelineItems"].update(nodes=None), "Incomplete comment deletion"),
    (lambda pr: pr["timelineItems"].update(nodes=[None]), "Incomplete comment deletion"),
    (lambda pr: pr["timelineItems"].update(nodes=[{}]), "Incomplete comment deletion"),
    (lambda pr: pr["baseRef"]["branchProtectionRule"].update(requiresStrictStatusChecks=False), "Strict"),
    (lambda pr: pr["baseRef"]["branchProtectionRule"].update(requiredStatusCheckContexts=[]), "checks changed"),
])
def test_final_graphql_read_after_checks_rejects_drift(monkeypatch, tmp_path, mutate, reason):
    mock_github(monkeypatch, last=mutate)
    with pytest.raises(ValueError, match=reason):
        guard.snapshot("owner/repo", 155, HEAD, review_file=write_receipt(tmp_path))


def test_no_dispatch_to_queue_enabled_target_even_when_not_yet_queued(monkeypatch):
    repo = live_repository()
    repo["mergeQueue"] = {"id": "queue"}
    monkeypatch.setattr(guard, "gh_json", lambda *a, **kw: {"data": {"repository": repo}})
    with pytest.raises(ValueError, match="merge queue"):
        guard.snapshot("owner/repo", 155, HEAD)


@pytest.mark.parametrize("route", ["local", "dependabot"])
@pytest.mark.parametrize("status", ["CLEAN", "UNSTABLE", "HAS_HOOKS", "BLOCKED", "BEHIND", "DIRTY", "UNKNOWN", None])
def test_merge_status_is_an_independent_hold_on_both_routes(monkeypatch, tmp_path, route, status):
    native = route == "dependabot"
    mock_github(monkeypatch, author=DEPENDABOT if native else None, comments=[native_comment()] if native else [],
                merge_status=status)
    receipt = None if native else write_receipt(tmp_path)
    state = guard.snapshot("owner/repo", 155, HEAD, review_file=receipt)
    if status in ("CLEAN", "UNSTABLE", "HAS_HOOKS"):
        assert not guard.holds(state)
        state["reviews"].append(review("person", None, state="PENDING"))
        assert any("pending" in reason for reason in guard.holds(state))
    else:
        assert any("merge status" in reason for reason in guard.holds(state))
        with pytest.raises(ValueError, match="Readiness changed"):
            guard.merge_ready_pr("owner/repo", 155, HEAD, state, deadline=float("inf"), review_file=receipt)


@pytest.mark.parametrize("route", ["local", "dependabot"])
def test_withdrawal_during_final_graphql_read_prevents_merge(monkeypatch, tmp_path, route):
    receipt = write_receipt(tmp_path) if route == "local" else None
    calls = 0

    def withdraw(pr):
        nonlocal calls
        calls += 1
        if calls == 4:  # second read of merge_ready_pr's final snapshot
            if receipt:
                write_receipt(tmp_path, decision="HOLD")
            else:
                pr["comments"]["nodes"].append(native_comment(decision="HOLD"))

    if receipt:
        mock_github(monkeypatch, last=withdraw)
    else:
        mock_github(monkeypatch, author=DEPENDABOT, comments=[native_comment()], last=withdraw)
    state = guard.snapshot("owner/repo", 155, HEAD, review_file=receipt)
    assert guard.holds(state) == []
    monkeypatch.setattr(guard, "gh_run", lambda *a, **kw: pytest.fail("attempted merge after withdrawal"))
    with pytest.raises(ValueError, match="comments changed|decision changed"):
        guard.merge_ready_pr("owner/repo", 155, HEAD, state, deadline=float("inf"), review_file=receipt)


@pytest.mark.parametrize("route", ["local", "dependabot"])
def test_resolved_thread_edits_require_fresh_acceptance(monkeypatch, tmp_path, route):
    inline = [{"id": 1, "created_at": "2026-12-31T11:59:00Z", "updated_at": "2026-12-31T11:59:40Z",
               "body": "Original"}]
    comments = [native_comment()] if route == "dependabot" else []
    mock_github(monkeypatch, author=DEPENDABOT if comments else None, comments=comments, inline=inline)
    receipt = None
    if route == "local":
        before = guard.snapshot("owner/repo", 155, HEAD)
        receipt = write_receipt(tmp_path, activity_digest=before["activity_digest"])
    before = guard.snapshot("owner/repo", 155, HEAD, review_file=receipt)
    assert guard.holds(before) == []
    inline[0].update(body="Wait until I check this", updated_at="2026-12-31T12:00:01Z")
    changed = guard.snapshot("owner/repo", 155, HEAD, review_file=receipt)
    assert changed["reviewThreads"][0]["isResolved"] and changed["acceptance"] is None
    if route == "local":
        receipt = write_receipt(tmp_path, activity_digest=changed["activity_digest"])
        inline[0].update(body="Another objection at the same timestamp")
        assert guard.snapshot("owner/repo", 155, HEAD, review_file=receipt)["acceptance"] is None
        inline[0].update(body="Wait until I check this")
    else:
        comments.append(dict(native_comment(), id="fresh", createdAt="2026-12-31T12:00:02Z"))
    assert not guard.holds(guard.snapshot("owner/repo", 155, HEAD, review_file=receipt))


@pytest.mark.parametrize("change", ["revoked", "wrong_user", "withdrawal", "SKIPPED", "NEUTRAL",
                                    "new_page", "thread", "review", "request"])
def test_closing_read_checks_publisher_and_comments_together(monkeypatch, change):
    reads = 0

    def finish_comments(pr):
        nonlocal reads
        reads += 1

    seen = mock_github(monkeypatch, author=DEPENDABOT, comments=[native_comment()], last=finish_comments)
    original = guard.gh_json

    def revoke(*args, **kwargs):
        response = original(*args, **kwargs)
        if reads == 4 and "confirm=true" in args:
            repo = response["data"]["repository"]
            if change == "withdrawal":
                repo["pullRequest"]["comments"]["nodes"].append(native_comment(decision="HOLD"))
            elif change in ("SKIPPED", "NEUTRAL"):
                repo["closingHead"]["statusCheckRollup"]["contexts_0"]["nodes"][0]["conclusion"] = change
            elif change == "new_page":
                repo["closingHead"]["statusCheckRollup"]["contexts_0"]["pageInfo"]["hasNextPage"] = True
            elif change in ("thread", "review", "request"):
                connection = {"thread": "reviewThreads", "review": "reviews", "request": "reviewRequests"}[change]
                repo["pullRequest"][connection + "_0"]["nodes"].append({"id": "late"})
            elif change == "wrong_user":
                repo["collaborators"]["edges"][0]["node"]["login"] = "controller2"
            else:
                repo["collaborators"]["edges"][0]["permission"] = "READ"
        return response

    monkeypatch.setattr(guard, "gh_json", revoke)
    state = guard.snapshot("owner/repo", 155, HEAD)
    assert guard.holds(state) == []
    monkeypatch.setattr(guard, "gh_run", lambda *a, **kw: pytest.fail("attempted merge after access loss"))
    with pytest.raises(ValueError, match="fresh record|changed"):
        guard.merge_ready_pr("owner/repo", 155, HEAD, state, deadline=float("inf"))
    assert "confirm=true" in seen[-1]


@pytest.mark.parametrize("new_run,new_attempt", [("702", "1"), ("701", "2")])
def test_observed_inline_objection_cannot_disappear_and_revive_old_pass(monkeypatch, new_run, new_attempt):
    clock = Clock()
    monkeypatch.setattr(guard, "gh_json", lambda *a, **kw: {"permission": "write"})

    def fetch():
        state = ready_state()
        state.update(dependabot=True, comments=[native_comment()])
        if clock.time == 45:
            state["comment_activity"] = [{"id": 1, "created_at": "2026-12-31T12:00:01Z",
                                          "updated_at": "2026-12-31T12:00:01Z", "body": "Hold the merge."}]
        state["acceptance"] = guard.independent_review(state)
        return state

    with pytest.raises(ValueError, match="removed"):
        guard.wait_until_ready(fetch, 120, 300, now=clock.now, sleep=clock.sleep)
    monkeypatch.setenv("GITHUB_RUN_ID", new_run)
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", new_attempt)
    replacement = fetch()
    assert replacement["acceptance"] is None
    replacement["comments"].append(dict(native_comment(run_id=new_run, run_attempt=new_attempt), id="new",
                                         createdAt="2026-12-31T12:00:02Z"))
    replacement["acceptance"] = guard.independent_review(replacement)
    start = clock.time
    guard.wait_until_ready(lambda: replacement, 120, 300, now=clock.now, sleep=clock.sleep)
    assert clock.time - start == 120


@pytest.mark.parametrize("key,value", [
    ("ACTIONS", ""), ("RUN_ID", ""), ("RUN_ATTEMPT", ""), ("RUN_ID", "0"), ("RUN_ATTEMPT", "x"),
    ("REPOSITORY", "wrong/repo"), ("EVENT_NAME", "pull_request"), ("JOB", "context"),
    ("WORKFLOW_REF", "other"), ("SHA", "old"),
])
def test_no_unattended_acceptance_outside_the_verified_attempt(monkeypatch, tmp_path, key, value):
    monkeypatch.setenv("GITHUB_" + key, value)
    state = ready_state()
    state.update(dependabot=True, comments=[native_comment()])
    monkeypatch.setattr(guard, "gh_json", lambda *a, **kw: {"permission": "write"})
    assert guard.independent_review(state) is None
    state["comments"] = []
    local = write_receipt(tmp_path, maker="dependabot")
    assert guard.independent_review(state, review_file=local)["reviewer"] == "codex"


def test_inline_edit_after_permission_lookup_is_seen_before_dispatch(monkeypatch):
    inline = [{"id": 4329030001, "created_at": "2026-10-20T19:00:47Z", "updated_at": "2026-10-20T19:00:47Z",
               "body": "Initial finding"}]
    mock_github(monkeypatch, author=DEPENDABOT, comments=[native_comment()], inline=inline)
    before = guard.snapshot("owner/repo", 155, HEAD)
    original = guard.gh_json

    def changed(*args, **kwargs):
        response = original(*args, **kwargs)
        if args[1].endswith("/controller/permission"):
            inline[0].update(body="Reopening the objection", updated_at="2026-12-31T12:00:01Z")
        return response

    monkeypatch.setattr(guard, "gh_json", changed)
    monkeypatch.setattr(guard, "gh_run", lambda *a, **kw: pytest.fail("merged after inline edit"))
    with pytest.raises(ValueError, match="Inline review comments changed"):
        guard.merge_ready_pr("owner/repo", 155, HEAD, before, deadline=float("inf"))


def test_replaced_review_invitation_restarts_stability_window():
    assert "requestedReviewer { __typename ... on Node { id } }" in guard.CONNECTIONS["reviewRequests"]
    clock = Clock()

    def fetch():
        state = ready_state()
        identity = "a" if clock.time < 105 else "b"
        state["reviewRequests"] = [{"id": identity, "requestedReviewer": {"__typename": "User", "id": identity}}]
        return state

    guard.wait_until_ready(fetch, 120, 270, now=clock.now, sleep=clock.sleep)
    assert clock.time == 225


def test_duplicate_decision_fields_hold_both_routes(monkeypatch, tmp_path):
    receipt = write_receipt(tmp_path)
    receipt.write_text('{"decision": "HOLD", ' + json.dumps(decision())[1:], encoding="utf-8")
    with pytest.raises(ValueError, match="Duplicate field"):
        guard.independent_review(ready_state(), review_file=receipt)
    comment = native_comment()
    comment["body"] = comment["body"].replace("{", '{"decision": "HOLD", ')
    mock_github(monkeypatch, author=DEPENDABOT, comments=[comment])
    assert guard.snapshot("owner/repo", 155, HEAD)["acceptance"] is None


@pytest.mark.parametrize("route", ["local", "dependabot"])
def test_controller_cli_preserves_null_decision_and_120_second_window(monkeypatch, tmp_path, capsys, route):
    # #220: gh pr view returns "" for GraphQL null. Never overwrite the native decision.
    args = ["guard", "--repo", "owner/repo", "--pr", "155", "--head", HEAD, "--merge"]
    if route == "local":
        mock_github(monkeypatch)
        args.extend(["--review-file", str(write_receipt(tmp_path))])
    else:
        older = dict(native_comment(decision="HOLD"), id="old", createdAt="2026-12-31T11:59:00Z")
        current = native_comment()
        arrivals = iter([[older], [current]])
        mock_github(monkeypatch, author=DEPENDABOT, comments=[older, current], latest=lambda: next(arrivals))
    clock = Clock()
    wait = guard.wait_until_ready
    monkeypatch.setattr(guard, "wait_until_ready", lambda *a: wait(*a, now=clock.now, sleep=clock.sleep))
    monkeypatch.setattr("sys.argv", args)
    merges = []
    original = guard.gh_json

    def github(*args, **kwargs):
        if args[:3] == ("api", "--method", "PUT"):
            merges.append((clock.time, args))
            return {"merged": True, "sha": "squash"}
        return original(*args, **kwargs)

    monkeypatch.setattr(guard, "gh_json", github)
    monkeypatch.setattr(guard, "gh_run", lambda *a, **kw: pytest.fail("unexpected CLI operation"))
    assert guard.main() == 0
    assert merges == [(120, MERGE_ARGS)]
    captured = capsys.readouterr()
    diagnostic = captured.err
    if route == "local":
        assert diagnostic == ""
        assert "phase" not in json.loads(captured.out)
    else:
        start, proof = map(json.loads, diagnostic.splitlines())
        result = json.loads(captured.out)
        assert result["phase"] == "verified_merge" and result["merged"] and result["integration"]["commit"] == "squash"
        assert proof["acceptance"] == result["acceptance"] and proof["required_checks"] == result["required_checks"]
        assert start == {"pr": 155, "head": HEAD, "base": BASE, "run_id": "701", "run_attempt": "1"}
        assert proof["quiet_seconds"] == 120 and not proof["merged"]


@pytest.mark.parametrize("key", ["directory_id", "activity_digest", "recovery_comment"])
@pytest.mark.parametrize("value", [None, "unrelated"])
def test_public_records_never_mix_private_fields(monkeypatch, key, value):
    marked = native_comment(**{key: value})
    mock_github(monkeypatch, author=DEPENDABOT, comments=[marked])
    assert guard.snapshot("owner/repo", 155, HEAD)["acceptance"] is None
    assert guard.marker_record(marked) is None  # same parser at publication and recovery


@pytest.mark.parametrize("failure", ["drift", "attempt", "flush", "deadline", "response"])
def test_unattended_proof_precedes_dispatch_and_never_proves_merge(monkeypatch, failure):
    state, events = ready_state(), []
    state.update(dependabot=True, comments=[native_comment(evidence="private detail")])
    monkeypatch.setattr(guard, "gh_json", lambda *a, **kw: {"permission": "write"})
    state["acceptance"] = guard.independent_review(state)
    publication = {"run_id": "701", "run_attempt": "1", "comment_id": "first"}
    if failure == "attempt":
        publication["comment_id"] = "other"
    confirmed = dict(state, head="other") if failure == "drift" else state
    monkeypatch.setattr(guard, "snapshot", lambda *a, **kw: confirmed)

    def emit(payload, **kwargs):
        assert kwargs["flush"] and "private detail" not in payload
        events.append("proof")
        proof = json.loads(payload)
        assert proof["phase"] == "pre_merge" and not proof["write_attempted"]
        assert proof["quiet_seconds"] == 135 and proof["required_checks"] and proof["reviews"]
        assert proof["acceptance"]["digest"] == state["acceptance"]["digest"]
        if failure == "flush":
            raise OSError("unavailable")
        if failure == "deadline":
            monkeypatch.setattr(guard.time, "monotonic", lambda: float("inf"))

    monkeypatch.setattr(guard, "print", emit, raising=False)
    monkeypatch.setattr(guard, "gh_json", lambda *a, **kw: events.append(a) or {"merged": False})
    with pytest.raises((ValueError, OSError)):
        guard.merge_ready_pr("owner/repo", 155, HEAD, state, deadline=10**12,
                             publication=publication, quiet_seconds=135)
    assert events == {"response": ["proof", MERGE_ARGS], "flush": ["proof"], "deadline": ["proof"]}.get(failure, [])


def test_no_unattended_merge_without_controller_identity(monkeypatch, capsys):
    monkeypatch.delenv("GITHUB_RUN_ATTEMPT")
    mock_github(monkeypatch, author=DEPENDABOT, comments=[native_comment()])
    monkeypatch.setattr("sys.argv", ["guard", "--repo", "owner/repo", "--pr", "155", "--head", HEAD, "--merge"])
    monkeypatch.setattr(guard, "merge_ready_pr", lambda *a, **kw: pytest.fail("unexpected dispatch"))
    assert guard.main() == 1
    assert "active Dependabot controller attempt" in capsys.readouterr().err


def test_current_attempt_label_cannot_activate_record_published_before_start(monkeypatch):
    clock = Clock()
    old = native_comment()
    mock_github(monkeypatch, author=DEPENDABOT, comments=[old])
    monkeypatch.setattr(guard.time, "monotonic", clock.now)
    with pytest.raises(ValueError, match="timeout"):
        guard.await_publication("owner/repo", 155, HEAD, deadline=30, sleep=clock.sleep)
    assert clock.time == 30


def test_preflight_accepts_only_new_marker_and_refuses_supersession(monkeypatch):
    clock = Clock()
    old = native_comment()
    newer = dict(old, createdAt="2026-12-31T12:00:01Z", id="new")
    arrivals = iter([[old], [old], [newer]])
    mock_github(monkeypatch, author=DEPENDABOT, latest=lambda: next(arrivals))
    monkeypatch.setattr(guard.time, "monotonic", clock.now)
    publication = guard.await_publication("owner/repo", 155, HEAD, deadline=60, sleep=clock.sleep)
    assert publication["comment_id"] == "new"
    mock_github(monkeypatch, author=DEPENDABOT, comments=[old])
    old_state = guard.snapshot("owner/repo", 155, HEAD)
    with pytest.raises(ValueError, match="controller attempt"):
        guard.merge_ready_pr("owner/repo", 155, HEAD, old_state, deadline=60, publication=publication)


@pytest.mark.parametrize("when", ["2026-12-31T12:00:01Z", "2026-12-31T12:00:02Z"])
def test_observed_hold_disappearing_before_publication_never_revives_pass(monkeypatch, when):
    clock = Clock()
    old = dict(native_comment(), id="stale", createdAt=when)
    hold = dict(native_comment(decision="HOLD"), id="stop", createdAt="2026-12-31T12:00:02Z")
    fresh = dict(native_comment(), id="fresh", createdAt="2026-12-31T12:00:03Z")
    polls = iter([[], [hold], [old], [fresh]])
    mock_github(monkeypatch, author=DEPENDABOT, latest=lambda: next(polls))
    monkeypatch.setattr(guard.time, "monotonic", clock.now)
    assert guard.await_publication("owner/repo", 155, HEAD, deadline=60, sleep=clock.sleep)["comment_id"] == "fresh"


def test_preflight_disappearance_before_full_snapshot_stops_attempt(monkeypatch, capsys):
    clock = Clock()
    old = dict(native_comment(), body="Please hold", createdAt="2026-12-31T11:59:59Z", id="removed")
    fresh = native_comment()
    polls = iter([[old], [fresh]])
    mock_github(monkeypatch, author=DEPENDABOT, comments=[fresh], latest=lambda: next(polls))
    wait = guard.wait_until_ready
    monkeypatch.setattr(guard, "wait_until_ready", lambda *a: wait(*a, now=clock.now, sleep=clock.sleep))
    monkeypatch.setattr(guard, "merge_ready_pr", lambda *a, **kw: pytest.fail("lost preflight history"))
    monkeypatch.setattr("sys.argv", ["guard", "--repo", "owner/repo", "--pr", "155", "--head", HEAD, "--merge"])
    assert guard.main() == 1
    assert "removed" in capsys.readouterr().err


def test_private_merge_attempt_cannot_replay_after_disappearing_objection(monkeypatch, tmp_path, capsys):
    receipt = write_receipt(tmp_path)
    original = receipt.read_bytes()
    comments = []
    clock = Clock()
    wait = guard.wait_until_ready
    monkeypatch.setattr(guard, "wait_until_ready", lambda *a: wait(*a, now=clock.now, sleep=clock.sleep))

    def observe(*a, **kw):
        state = ready_state()
        state["comment_activity"] = list(comments)
        state["acceptance"] = guard.independent_review(state, review_file=receipt)
        return state

    monkeypatch.setattr(guard, "snapshot", observe)
    monkeypatch.setattr(guard, "merge_ready_pr", lambda *a, **kw: pytest.fail("stale decision reached dispatch"))
    args = ["guard", "--repo", "owner/repo", "--pr", "155", "--head", HEAD, "--review-file", str(receipt)]
    monkeypatch.setattr("sys.argv", args)
    assert guard.main() == 0
    assert list(tmp_path.iterdir()) == [receipt]
    args.append("--merge")
    comments.append({"id": 1, "body": "Please hold."})
    assert guard.main() == 1
    comments.clear()
    assert guard.main() == 1
    assert "already used" in capsys.readouterr().err
    assert receipt.read_bytes() == original
    used, = set(tmp_path.iterdir()) - {receipt}
    assert used.stat().st_size == 0 and not used.stat().st_mode & 0o077
    args.pop()
    assert guard.main() == 0  # audit remains read-only
    assert set(tmp_path.iterdir()) == {used, receipt}


def test_private_claim_is_exclusive_across_filenames_and_preserves_new_issuance(tmp_path):
    from concurrent.futures import ThreadPoolExecutor

    path = write_receipt(tmp_path)
    record = guard.private_receipt(path)
    duplicate = tmp_path / "duplicate.json"
    duplicate.touch(mode=0o600)
    duplicate.write_text(json.dumps(record, indent=2), encoding="utf-8")
    target = {"repo": "owner/repo", "pr": 155, "head": HEAD, "decision": "PASS"}

    def claim(file):
        try:
            guard.private_receipt(file, claim=target)
            return True
        except ValueError as error:
            assert "already used" in str(error)
            return False

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sum(pool.map(claim, [path, duplicate])) == 1
    assert guard.private_receipt(path) == guard.private_receipt(duplicate) == record
    fresh = tmp_path / "fresh.json"
    fresh.touch(mode=0o600)
    fresh.write_text(json.dumps(dict(record, evidence="Rechecked objections on attempt two")), encoding="utf-8")
    assert claim(fresh)
    assert not claim(path)
    archive = tmp_path / "archive"
    archive.mkdir(mode=0o700)
    moved = path.rename(archive / path.name)
    with pytest.raises(ValueError, match="directory"):
        guard.private_receipt(moved, claim=target)
    assert list(archive.iterdir()) == [moved]
    assert guard.private_receipt(moved) == record  # retained read-only evidence
    moved.write_text(json.dumps(decision()), encoding="utf-8")
    with pytest.raises(ValueError, match="directory"):
        guard.private_receipt(moved, claim=target)


def test_local_diagnostic_digest_for_dependabot_with_no_receipt(monkeypatch):
    monkeypatch.delenv("GITHUB_ACTIONS")
    mock_github(monkeypatch, author=DEPENDABOT, comments=[dict(native_comment(), body="Disposition")])
    state = guard.snapshot("owner/repo", 155, HEAD)
    assert state["acceptance"] is None
    assert any(state["activity_digest"] in reason for reason in guard.holds(state))


@pytest.mark.parametrize("author", [None, dict(DEPENDABOT, __typename="User"),
                                    dict(DEPENDABOT, databaseId=1), dict(DEPENDABOT, login="other")])
def test_native_comment_is_not_acceptance_for_other_authors(monkeypatch, author):
    mock_github(monkeypatch, author=author, comments=[native_comment()])
    assert guard.snapshot("owner/repo", 155, HEAD)["acceptance"] is None


def test_native_comment_requires_same_repo_and_dependabot_record(monkeypatch):
    mock_github(monkeypatch, author=DEPENDABOT, source="fork", comments=[native_comment()])
    assert guard.snapshot("owner/repo", 155, HEAD)["acceptance"] is None
    mock_github(monkeypatch, author=DEPENDABOT, comments=[native_comment(maker="claude")])
    assert guard.snapshot("owner/repo", 155, HEAD)["acceptance"] is None

def activity_workflow():
    return yaml.safe_load((Path(__file__).parents[1] / ".github/workflows/dependabot-auto-merge.yml").read_text())


def controller_workflow():
    return yaml.safe_load((Path(__file__).parents[1] / ".github/workflows/dependabot-merge-controller.yml").read_text())


def assert_activity_workflow(workflow):
    assert workflow["permissions"] == {}
    triggers = workflow.get("on", workflow.get(True))
    assert set(triggers) == {"pull_request", "pull_request_review", "pull_request_review_comment"}
    assert triggers["pull_request_review"]["types"] == ["submitted", "edited", "dismissed"]
    assert triggers["pull_request_review_comment"]["types"] == ["created", "edited", "deleted"]
    for job in workflow["jobs"].values():
        assert job.get("permissions", {}) == {}
        assert job["steps"] == [{"run": ":"}]


@pytest.mark.parametrize("event", ["pull_request", "pull_request_review", "pull_request_review_comment"])
def test_pr_context_events_have_no_write_authority(event):
    workflow = activity_workflow()
    assert event in workflow.get("on", workflow.get(True))
    for job in workflow["jobs"].values():
        permissions = job.get("permissions", workflow["permissions"])
        assert isinstance(permissions, dict)
        assert "write" not in permissions.values()
        assert all("uses" not in step for step in job["steps"])
    assert_activity_workflow(workflow)


def assert_controller_workflow(workflow):
    assert workflow["permissions"] == {}
    triggers = workflow.get("on", workflow.get(True))
    assert triggers == {"workflow_run": {"workflows": ["Dependabot review activity"], "types": ["completed"]}}
    assert set(workflow["jobs"]) == {"context", "auto-merge"}
    context = workflow["jobs"]["context"]
    assert context["permissions"] == {"actions": "read", "contents": "read", "pull-requests": "read"}
    assert context["outputs"] == {
        "pr": "${{ steps.context.outputs.pr }}", "head": "${{ steps.context.outputs.head }}",
        "update-type": "${{ steps.metadata.outputs.update-type }}",
    }
    assert len(context["steps"]) == 3
    validate, node, metadata = context["steps"]
    assert validate["id"] == "context" and "uses" not in validate
    assert validate["env"]["CONTROLLER_SHA"] == "${{ github.sha }}"
    assert validate["run"].strip().splitlines() == [
        'gh api --method GET -H \'Accept: application/vnd.github.raw+json\' "repos/$REPOSITORY/contents/scripts/dependabot_merge_context.py?ref=$CONTROLLER_SHA" > "$RUNNER_TEMP/little-canary-merge-context.py"',
        'python3 -I "$RUNNER_TEMP/little-canary-merge-context.py"',
    ]
    assert metadata["id"] == "metadata"
    action, pin = node["uses"].split("@")
    assert action == "actions/setup-node" and len(pin) == 40 and set(pin) <= set("0123456789abcdef")
    assert node["with"] == {"node-version": "24.21.0"}
    assert "uses" not in metadata
    pin = metadata["env"]["METADATA_REF"]
    assert len(pin) == 40 and set(pin) <= set("0123456789abcdef")
    assert metadata["run"].strip().splitlines() == [
        'gh api --method GET -H \'Accept: application/vnd.github.raw+json\' "repos/dependabot/fetch-metadata/contents/dist/index.js?ref=$METADATA_REF" > "$RUNNER_TEMP/little-canary-fetch-metadata.cjs"',
        'python3 -I "$RUNNER_TEMP/little-canary-merge-context.py" --metadata',
    ]
    job = workflow["jobs"]["auto-merge"]
    assert job["needs"] == "context"
    assert job["if"] == 'contains(fromJSON(\'["version-update:semver-minor", "version-update:semver-patch"]\'), needs.context.outputs.update-type)'
    assert job["permissions"] == {"checks": "read", "statuses": "read", "contents": "write", "pull-requests": "write"}
    assert job["concurrency"] == {
        "group": "dependabot-merge-${{ needs.context.outputs.pr }}", "cancel-in-progress": True
    }
    assert len(job["steps"]) == 1
    step, = job["steps"]
    assert "uses" not in step
    assert step["env"] == {
        "REPOSITORY": "${{ github.repository }}", "PR_NUMBER": "${{ needs.context.outputs.pr }}",
        "HEAD_SHA": "${{ needs.context.outputs.head }}", "CONTROLLER_SHA": "${{ github.sha }}",
        "GH_TOKEN": "${{ secrets.GITHUB_TOKEN }}",
    }
    assert step["run"].strip().splitlines() == [
        'gh api --method GET -H \'Accept: application/vnd.github.raw+json\' "repos/$REPOSITORY/contents/scripts/check_pr_readiness.py?ref=$CONTROLLER_SHA" > "$RUNNER_TEMP/little-canary-review-guard.py"',
        'gh pr checks --required --watch --fail-fast "$PR_NUMBER" --repo "$REPOSITORY"',
        'python3 -I "$RUNNER_TEMP/little-canary-review-guard.py" --repo "$REPOSITORY" --pr "$PR_NUMBER" --head "$HEAD_SHA" --merge',
    ]


def test_dependabot_controller_runs_trusted_guard_with_check_read_permissions():
    assert_controller_workflow(controller_workflow())


def test_second_head_checkout_is_a_failing_controller_control():
    workflow = controller_workflow()
    steps = workflow["jobs"]["auto-merge"]["steps"]
    steps.insert(0, {"uses": "actions/checkout@" + "a" * 40,
                     "with": {"ref": "${{ github.event.workflow_run.head_sha }}"}})
    with pytest.raises(AssertionError):
        assert_controller_workflow(workflow)


@pytest.mark.parametrize("permission", ["checks", "statuses"])
def test_missing_check_read_permission_is_a_failing_control(permission):
    workflow = controller_workflow()
    del workflow["jobs"]["auto-merge"]["permissions"][permission]
    with pytest.raises((AssertionError, KeyError)):
        assert_controller_workflow(workflow)


@pytest.mark.parametrize("action", ["actions/checkout", "dependabot/fetch-metadata"])
def test_pr_selected_action_cannot_run_with_write_authority(action):
    workflow = activity_workflow()
    workflow["permissions"] = {"contents": "write", "pull-requests": "write"}
    workflow["jobs"]["notify"]["steps"].insert(0, {"uses": action + "@" + "b" * 40})
    with pytest.raises(AssertionError):
        assert_activity_workflow(workflow)


@pytest.mark.parametrize("event", ["pull_request", "pull_request_review", "pull_request_review_comment"])
def test_write_controller_cannot_be_selected_by_pr_context(event):
    workflow = controller_workflow()
    workflow["on" if "on" in workflow else True] = {event: None}
    with pytest.raises(AssertionError):
        assert_controller_workflow(workflow)


@pytest.mark.parametrize("job", ["context", "auto-merge"])
def test_controller_cannot_load_executables_from_source_run_sha(job):
    workflow = controller_workflow()
    workflow["jobs"][job]["steps"][0]["env"]["CONTROLLER_SHA"] = "${{ github.event.workflow_run.head_sha }}"
    with pytest.raises(AssertionError):
        assert_controller_workflow(workflow)


def test_metadata_action_cannot_receive_merge_authority():
    workflow = controller_workflow()
    workflow["jobs"]["context"]["permissions"]["contents"] = "write"
    with pytest.raises(AssertionError):
        assert_controller_workflow(workflow)


def test_unvalidated_source_output_cannot_select_merge_head():
    workflow = controller_workflow()
    workflow["jobs"]["context"]["outputs"]["head"] = "${{ github.event.workflow_run.head_sha }}"
    with pytest.raises(AssertionError):
        assert_controller_workflow(workflow)


@pytest.mark.parametrize("action", ["actions/download-artifact", "actions/cache"])
def test_privileged_job_cannot_consume_untrusted_executable_state(action):
    workflow = controller_workflow()
    workflow["jobs"]["auto-merge"]["steps"].insert(0, {"uses": action + "@" + "a" * 40})
    with pytest.raises(AssertionError):
        assert_controller_workflow(workflow)


def test_missing_metadata_must_not_default_to_merge_eligibility():
    workflow = controller_workflow()
    workflow["jobs"]["auto-merge"]["if"] = "needs.context.outputs.update-type != 'version-update:semver-major'"
    with pytest.raises(AssertionError):
        assert_controller_workflow(workflow)


@pytest.mark.parametrize("state", ["DISMISSED", "APPROVED"])
def test_dismissed_or_approved_change_requests_do_not_hold(state):
    snapshot = ready_state()
    snapshot["reviews"].append(review("reviewer", "now", state))
    assert guard.holds(snapshot) == []


def test_missing_required_context_is_not_hidden_by_other_green_checks():
    state = ready_state()
    state["required_contexts"].append("missing test")
    assert "required checks are missing" in guard.holds(state)


def test_checks_are_queried_by_commit_and_incomplete_pagination_fails_closed(monkeypatch):
    calls = []

    def gh(*args, **kwargs):
        calls.append(args)
        assert "head=" + HEAD in args
        return {"data": {"repository": {"object": {"oid": HEAD, "statusCheckRollup": {
            "contexts": {"nodes": [], "pageInfo": {"hasNextPage": True, "endCursor": None}}
        }}}}}

    monkeypatch.setattr(guard, "gh_json", gh)
    with pytest.raises(ValueError, match="Incomplete check pagination"):
        guard.commit_checks("owner/repo", 155, HEAD)
    assert "object(expression:$head)" in calls[0][3]


def test_check_rerun_restarts_quiet_window():
    clock = Clock()

    def fetch():
        state = ready_state()
        if clock.time >= 45:
            state["checks"][0]["id"] = "rerun-on-same-head"
        return state

    guard.wait_until_ready(fetch, 60, 150, now=clock.now, sleep=clock.sleep)
    assert clock.time == 105


def test_same_name_check_from_unrequired_app_cannot_replace_required_check():
    state = ready_state()
    state["checks"][0]["isRequired"] = False
    assert "required checks are missing" in guard.holds(state)


@pytest.mark.parametrize("connection", list(guard.CONNECTIONS))
@pytest.mark.parametrize("failure", ["api", "cursor"])
def test_incomplete_review_data_fails_closed(monkeypatch, connection, failure):
    def gh(*args, **kwargs):
        query = args[3]
        selected = next(name for name in guard.CONNECTIONS if name + "(first:" in query)
        if selected == connection and failure == "api":
            return {"errors": [{"message": "unavailable"}], "data": None}
        repo = live_repository()
        repo["pullRequest"][selected] = {"nodes": [], "pageInfo": {
            "hasNextPage": selected == connection, "endCursor": None}}
        return {"data": {"repository": repo}}
    monkeypatch.setattr(guard, "gh_json", gh)
    with pytest.raises(ValueError, match="GraphQL returned errors|Incomplete review pagination"):
        guard.snapshot("owner/repo", 155, HEAD)


def test_no_hosted_submission_or_optional_invite_is_needed():
    state = ready_state()
    state["reviews"] = []
    state["reviewRequests"] = [{"requestedReviewer": {"__typename": "Bot"}}]
    assert guard.holds(state) == []
    state["reviewDecision"] = "REVIEW_REQUIRED"
    assert guard.holds(state)


def test_quota_notice_never_supplies_acceptance_or_silences_a_finding():
    state = ready_state()
    state["acceptance"] = None
    notice = state["reviews"][1]
    notice["body"] = "Copilot was unable to review this pull request."
    notice["commit"] = None
    assert any("undisposed" in reason for reason in guard.holds(state))
    state["comments"] = [disposition(state, notice)]
    assert guard.holds(state) == ["missing independent review for current head and target"]
    state["acceptance"] = guard.validate_acceptance(state, decision())
    assert guard.holds(state) == []


@pytest.mark.parametrize("override", [
    {"head": "old"}, {"base": "old"}, {"branch": "other"}, {"pr": 156}, {"repo": "fork/repo"},
    {"decision": "HOLD"}, {"evidence": "  "}, {"reviewer": "claude"}, {"reviewer": "copilot"},
    {"maker": "codex"}, {"maker": None}, {"reviewer": None},
])
def test_independent_decision_is_bound_to_the_comparison(override):
    assert guard.validate_acceptance(ready_state(), decision(**override)) is None


def test_receipt_from_checkout_is_not_controller_evidence(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    with pytest.raises(ValueError, match="outside the checkout"):
        guard.independent_review(ready_state(), review_file=Path(__file__))


@pytest.mark.parametrize("case", ["mode", "parent", "link", "dir-link", "hardlink", "checkout"])
def test_local_receipt_must_be_private(tmp_path, case):
    directory = tmp_path / "private"
    directory.mkdir(mode=0o700)
    receipt = write_receipt(directory)
    if case == "mode":
        receipt.chmod(0o644)
    elif case == "parent":
        directory.chmod(0o755)
    elif case == "link":
        link = tmp_path / "link"
        link.symlink_to(receipt)
        receipt = link
    elif case == "dir-link":
        alias = tmp_path / "archive"
        alias.symlink_to(directory, target_is_directory=True)
        receipt = alias / receipt.name
    elif case == "hardlink":
        guard.os.link(receipt, tmp_path / "hardlink")
    else:
        (directory / ".git").touch()
    with pytest.raises(ValueError, match="private|symlink|outside the checkout"):
        guard.independent_review(ready_state(), review_file=receipt)

def test_local_cross_review_rechecks_private_evidence(tmp_path):
    state = ready_state()
    for maker, reviewer in [("claude", "codex"), ("codex", "claude")]:
        receipt = write_receipt(tmp_path, maker=maker, reviewer=reviewer)
        assert guard.independent_review(state, review_file=receipt)["reviewer"] == reviewer
    receipt.write_text(json.dumps(decision(base="old")), encoding="utf-8")
    assert guard.independent_review(state, review_file=receipt) is None
    receipt.unlink()
    with pytest.raises(OSError):
        guard.independent_review(state, review_file=receipt)


def test_native_controller_receipt_requires_write_access_and_current_pass(monkeypatch, tmp_path):
    state = ready_state()
    state["dependabot"] = True
    comment = native_comment()
    state["comments"] = [comment]
    monkeypatch.setattr(guard, "gh_json", lambda *args, **kwargs: {"permission": "read"})
    with pytest.raises(ValueError, match="fresh record"):
        guard.independent_review(state)
    monkeypatch.setattr(guard, "gh_json", lambda *args, **kwargs: {"permission": "write"})
    comment = dict(comment, id="fresh", createdAt="2026-12-31T12:00:00Z")
    state["comments"] = [comment]
    assert guard.independent_review(state)["reviewer"] == "codex"
    receipt = write_receipt(tmp_path, maker="dependabot", reviewer="claude")
    assert guard.independent_review(state, review_file=receipt) is None
    comment["authorAssociation"] = "NONE"
    with pytest.raises(ValueError, match="fresh record"):
        guard.independent_review(state)
    comment["authorAssociation"] = "MEMBER"
    later = "2026-12-31T12:00:01Z"
    state["comments"].append(dict(comment, lastEditedAt="now", createdAt=later))
    assert guard.independent_review(state) is None
    for suffix in ("", "\n", "\nbad JSON", "\n" + json.dumps(decision(maker="dependabot", decision="HOLD"))):
        state["comments"][-1] = dict(comment, body=guard.ACCEPTANCE_MARKER + suffix, createdAt=later)
        assert guard.independent_review(state) is None


def test_lost_write_access_stops_polling_before_same_record_can_reactivate(monkeypatch):
    clock = Clock()
    permissions = iter(["write", "read", "write"])

    def fetch():
        state = ready_state()
        state.update(dependabot=True, comments=[native_comment()])
        state["acceptance"] = guard.independent_review(state)
        return state

    monkeypatch.setattr(guard, "gh_json", lambda *a, **kw: {"permission": next(permissions)})
    with pytest.raises(ValueError, match="fresh record"):
        guard.wait_until_ready(fetch, 120, 900, now=clock.now, sleep=clock.sleep)
    assert next(permissions) == "write"


@pytest.mark.parametrize("newer", [native_comment(decision="HOLD"), native_comment(head="old"),
                                   native_comment(base="old"), native_comment(reviewer="human")])
def test_native_receipt_chronology_and_conflicts(monkeypatch, newer):
    state = ready_state()
    state["dependabot"] = True
    monkeypatch.setattr(guard, "gh_json", lambda *args, **kwargs: {"permission": "write"})
    state["comments"] = [newer, native_comment()]
    assert guard.independent_review(state) is None  # conflicting decisions at the same time
    state["comments"][0] = dict(newer, createdAt="2026-12-31T12:00:01Z")
    if newer == native_comment(reviewer="human"):
        assert guard.independent_review(state)["reviewer"] == "human"
    else:
        assert guard.independent_review(state) is None  # latest withdrawal or stale decision
    state["comments"][1] = dict(native_comment(), createdAt="2026-12-31T12:00:02Z")
    assert guard.independent_review(state)["reviewer"] == "codex"


@pytest.mark.parametrize("event", ["blank", "prose", "edit", "delete"])
def test_later_controller_activity_cannot_restore_an_old_pass(monkeypatch, event):
    state = ready_state()
    state.update(dependabot=True, comments=[native_comment()])
    later = "2026-12-31T12:00:01Z"
    withdrawal = dict(native_comment(decision="HOLD"), id="second", createdAt=later)
    if event == "delete":
        state["deletion"] = {"createdAt": later, "id": "event"}
    else:
        if event == "edit":
            withdrawal.update(body="Record removed.", lastEditedAt=later)
        else:
            prefix = "\n" if event == "blank" else "Wait.\n"
            withdrawal["body"] = prefix + withdrawal["body"]
        state["comments"].append(withdrawal)
    monkeypatch.setattr(guard, "gh_json", lambda *args, **kwargs: {"permission": "write"})
    assert guard.independent_review(state) is None
    state["comments"].append(dict(native_comment(), id="third", createdAt="2026-12-31T12:00:02Z"))
    assert guard.independent_review(state)["reviewer"] == "codex"


@pytest.mark.parametrize("created", ["2026-12-31T12:00:00Z", "2026-12-31T12:00:01Z"])
def test_ordinary_comment_holds_until_fresh_decision_after_all_activity(monkeypatch, created):
    state = ready_state()
    edited = dict(native_comment(), author={"login": "reader"}, authorAssociation="NONE", id="earlier",
                  body="Bot summary", createdAt="2026-12-31T11:59:58Z", lastEditedAt="2026-12-31T11:59:59Z")
    state.update(dependabot=True, comments=[native_comment(), edited])

    def permission(api, endpoint, **kwargs):
        return {"permission": "write" if endpoint.endswith("/controller/permission") else "read"}

    monkeypatch.setattr(guard, "gh_json", permission)
    assert guard.independent_review(state)["reviewer"] == "codex"
    newer = dict(native_comment(), id="later", createdAt=created, body="Please hold this merge until I check.")
    state["comments"].insert(0, newer)
    assert guard.independent_review(state) is None
    state["comments"].append(dict(native_comment(), id="fresh", createdAt="2026-12-31T12:00:02Z"))
    assert guard.independent_review(state)["reviewer"] == "codex"


@pytest.mark.parametrize("erased", [True, False])
@pytest.mark.parametrize("association", ["MEMBER", "NONE", "CONTRIBUTOR"])
def test_loss_of_write_access_cannot_revive_a_pass(monkeypatch, erased, association):
    state = ready_state()
    hold = dict(native_comment(decision="HOLD"), author={"login": "former"}, authorAssociation=association,
                createdAt="2026-12-31T12:00:01Z")
    if erased:
        hold.update(body="Record removed.", lastEditedAt="2026-12-31T12:00:01Z")
    state.update(dependabot=True, comments=[native_comment(), hold])

    def permission(api, endpoint, **kwargs):
        return {"permission": "read" if endpoint.endswith("/former/permission") else "write"}

    monkeypatch.setattr(guard, "gh_json", permission)
    if erased:
        assert guard.independent_review(state) is None
    else:
        with pytest.raises(ValueError, match="fresh record"):
            guard.independent_review(state)
    state["comments"].append(dict(native_comment(), createdAt="2026-12-31T12:00:02Z"))
    assert guard.independent_review(state)["reviewer"] == "codex"


@pytest.mark.parametrize("event", ["marker", "erased", "deleted"])
def test_ordinary_pr_recovers_only_with_linked_private_receipt(monkeypatch, tmp_path, event):
    state = ready_state()
    state["comments"] = [native_comment(maker="claude", decision="HOLD")]
    if event == "erased":
        state["comments"][0].update(body="Marker removed", lastEditedAt="2026-12-31T12:00:00Z")
    elif event == "deleted":
        state.update(comments=[], deletion={"createdAt": "2026-12-31T12:00:00Z", "id": "event"})
    monkeypatch.setattr(guard, "gh_json", lambda *args, **kwargs: {"permission": "write"})
    receipt = write_receipt(tmp_path)
    assert guard.independent_review(state, review_file=receipt) is None
    correction = {k: v for k, v in decision(decision="LOCAL_ONLY").items() if k not in ("reviewer", "maker")}
    marker = dict(native_comment(), id="second", createdAt="2026-12-31T12:00:01Z",
                  body=guard.ACCEPTANCE_MARKER + "\n" + json.dumps(correction))
    state["comments"].append(marker)
    assert guard.independent_review(state) is None
    assert guard.independent_review(state, review_file=receipt) is None
    both = write_receipt(tmp_path, recovery_comment="second", activity_digest="unmarked")
    assert guard.independent_review(state, review_file=both) is None
    receipt = write_receipt(tmp_path, recovery_comment="second")
    assert guard.independent_review(state, review_file=receipt)["reviewer"] == "codex"
    marker["lastEditedAt"] = "2026-12-31T12:00:02Z"
    assert guard.independent_review(state, review_file=receipt) is None
    state["comments"] = []
    assert guard.independent_review(state, review_file=receipt) is None


@pytest.mark.parametrize("event", ["edit", "delete", "former_writer", "new_comment"])
def test_fresh_private_review_can_acknowledge_inspected_non_marker_activity(monkeypatch, tmp_path, event):
    state = ready_state()
    permission = "read" if event == "former_writer" else "write"
    monkeypatch.setattr(guard, "gh_json", lambda *args, **kwargs: {"permission": permission})
    if event == "new_comment":
        state["comments"] = [dict(native_comment(), body="Check this before merging.")]
    elif event != "delete":
        state["comments"] = [dict(native_comment(), body="Corrected spelling", lastEditedAt="now")]
    else:
        state["deletion"] = {"createdAt": "now", "id": "event"}
    state["acceptance"] = guard.independent_review(state, review_file=write_receipt(tmp_path))
    assert state["acceptance"] is None
    digest = state["activity_digest"]
    assert any(digest in reason for reason in guard.holds(state))
    with pytest.raises(ValueError, match=digest):
        guard.wait_until_ready(lambda: state, 120, 900, now=lambda: 0,
                               sleep=lambda _: pytest.fail("inspection needed before polling"))
    receipt = write_receipt(tmp_path, activity_digest=digest, evidence="Independently inspected corrected spelling")
    assert guard.independent_review(state, review_file=receipt)["reviewer"] == "codex"
    state["comments"].append(dict(native_comment(), id="new", body="Do not merge"))
    assert guard.independent_review(state, review_file=receipt) is None
    state["comments"].pop()
    state["deletion"] = {"createdAt": "now", "id": "next-event"}
    assert guard.independent_review(state, review_file=receipt) is None

@pytest.mark.parametrize("conclusion", ["SKIPPED", "NEUTRAL"])
def test_required_coverage_check_must_exercise_success(conclusion):
    state = ready_state()
    state["checks"][0]["conclusion"] = conclusion
    assert any("required check not passing" in reason for reason in guard.holds(state))


@pytest.mark.parametrize("seconds", [60, 119])
def test_cli_cannot_shorten_documented_quiet_window(monkeypatch, seconds):
    monkeypatch.setattr("sys.argv", ["guard", "--repo", "owner/repo", "--pr", "156",
                                     "--head", HEAD, "--quiet-seconds", str(seconds)])
    with pytest.raises(SystemExit) as error:
        guard.main()
    assert error.value.code == 2


def test_missing_classic_policy_is_explicit_hold(monkeypatch):
    def gh(*args, **kwargs):
        return {"data": {"repository": {"pullRequest": {
            "headRefOid": HEAD, "reviewDecision": None, "baseRef": {"branchProtectionRule": None}
        }}}}

    monkeypatch.setattr(guard, "gh_json", gh)
    with pytest.raises(ValueError, match="No classic required-context policy"):
        guard.snapshot("owner/repo", 156, HEAD)



def disposition(state, review_body, *, association="COLLABORATOR", head=HEAD):
    return {"authorAssociation": association, "body": guard.DISPOSITION_MARKER + "\n" + json.dumps({
        "head": head, "reviews": [{"id": review_body["id"], "digest": guard.fingerprint(review_body),
            "disposition": "addressed", "evidence": "Verified correction and adversarial regression test."}]
    })}


def test_body_only_findings_require_explicit_controller_disposition():
    state = ready_state()
    finding = state["reviews"][0]
    finding["body"] = "Material bug: bypasses dependency security. No inline thread was created."
    assert any("undisposed review body" in reason for reason in guard.holds(state))
    state["comments"].append(disposition(state, finding))
    assert guard.holds(state) == []


@pytest.mark.parametrize("mutation", ["head", "body", "outsider", "evidence", "digest", "malformed"])
def test_stale_forged_or_incomplete_disposition_cannot_clear_body_findings(mutation):
    state = ready_state()
    finding = state["reviews"][0]
    finding["body"] = "Finding without an inline thread"
    ack = disposition(state, finding)
    if mutation == "head":
        ack = disposition(state, finding, head="stale-head")
    elif mutation == "body":
        finding["body"] += " edited after disposition"
    elif mutation == "outsider":
        ack["authorAssociation"] = "CONTRIBUTOR"
    elif mutation == "malformed":
        ack["body"] = guard.DISPOSITION_MARKER + "\nnot JSON"
    else:
        record = json.loads(ack["body"].split("\n", 1)[1])
        record["reviews"][0][mutation] = ""
        ack["body"] = guard.DISPOSITION_MARKER + "\n" + json.dumps(record)
    state["comments"] = [ack]
    assert any("undisposed review body" in reason for reason in guard.holds(state))


@pytest.mark.parametrize("reverse", [False, True])
def test_newest_opinionated_review_wins_independent_of_api_order(reverse):
    state = ready_state()
    opinions = [review("reviewer", "2026-10-20T18:00:00Z", "APPROVED"),
                review("reviewer", "2026-10-20T19:00:00Z", "CHANGES_REQUESTED"),
                review("reviewer", "2026-10-20T19:01:00Z", "COMMENTED")]
    state["reviews"].extend(reversed(opinions) if reverse else opinions)
    assert "changes requested: reviewer" in guard.holds(state)


def test_successful_rerun_replaces_failed_run_for_same_required_identity():
    state = ready_state()
    older = deepcopy(state["checks"][0])
    older["conclusion"] = "FAILURE"
    state["checks"][0]["databaseId"] = 2
    state["checks"].append(older)
    assert guard.holds(state) == []


def test_queued_new_rerun_cannot_reuse_prior_success():
    state = ready_state()
    newer = deepcopy(state["checks"][0])
    newer.update(databaseId=2, startedAt=None, status="QUEUED", conclusion=None)
    state["checks"].append(newer)
    assert any("required check not passing" in reason for reason in guard.holds(state))


def test_late_ready_fetch_cannot_pass_after_timeout():
    clock = Clock()

    def fetch():
        if clock.time >= 60:
            clock.time = 151
        return ready_state()

    with pytest.raises(ValueError, match="timeout elapsed"):
        guard.wait_until_ready(fetch, 60, 150, now=clock.now, sleep=clock.sleep)


def test_slow_final_confirmation_cannot_bypass_timeout():
    clock = Clock()
    confirmations = 0

    def fetch():
        nonlocal confirmations
        if clock.time == 60:
            confirmations += 1
            if confirmations == 2:
                clock.time = 151
        return ready_state()

    with pytest.raises(ValueError, match="timeout elapsed during final confirmation"):
        guard.wait_until_ready(fetch, 60, 150, now=clock.now, sleep=clock.sleep)


def test_github_subprocess_uses_remaining_deadline_and_bounds_unscoped_calls(monkeypatch):
    timeouts = []
    monkeypatch.setattr(guard.time, "monotonic", lambda: 100)

    def run(*args, **kwargs):
        timeouts.append(kwargs["timeout"])
        return subprocess.CompletedProcess(args, 0, stdout="{}")

    monkeypatch.setattr(guard.subprocess, "run", run)
    guard.gh_json("api", "test", deadline=105)
    assert 0 < timeouts[0] <= 5
    guard.gh_json("api", "test")
    assert timeouts[1] == 30
    with pytest.raises(ValueError, match="timeout elapsed"):
        guard.remaining(100, now=lambda: 101)


@pytest.mark.parametrize("activity", ["reviews", "reviewThreads", "comments", "comment_activity", "reviewRequests"])
def test_snapshot_rechecks_all_review_activity_before_returning(monkeypatch, activity):
    calls = 0

    def fetch(*args, **kwargs):
        nonlocal calls
        calls += 1
        state = ready_state()
        if calls == 2:
            state[activity].append({"id": "new activity"})
        return state

    monkeypatch.setattr(guard, "_snapshot", fetch)
    with pytest.raises(ValueError, match="activity changed during readiness query"):
        guard.snapshot("owner/repo", 156, HEAD)


def test_late_thread_immediately_before_merge_prevents_merge(monkeypatch):
    initial = ready_state()
    changed = ready_state()
    changed["reviewThreads"] = [{"id": "late", "isResolved": False}]
    monkeypatch.setattr(guard, "snapshot", lambda *args, **kwargs: changed)
    monkeypatch.setattr(guard, "gh_run", lambda *args, **kwargs: pytest.fail("merge was attempted"))
    with pytest.raises(ValueError, match="Readiness changed before merge"):
        guard.merge_ready_pr("owner/repo", 156, HEAD, initial, deadline=float("inf"))


def test_controller_merge_rechecks_then_matches_exact_head(monkeypatch):
    state = ready_state()
    calls = []
    monkeypatch.setattr(guard, "snapshot", lambda *args, **kwargs: calls.append("recheck") or state)
    def github(*args, **kwargs):
        calls.append(args)
        if args == MERGE_ARGS:
            return {"merged": True, "sha": "squash"}
        return {"data": {"repository": merged_repository()}}

    monkeypatch.setattr(guard, "gh_json", github)
    monkeypatch.setattr(guard, "gh_run", lambda *a, **kw: pytest.fail("unexpected CLI operation"))
    result = guard.merge_ready_pr("owner/repo", 155, HEAD, state, deadline=float("inf"), review_file=Path("/test"),
                                  publication=state["acceptance"])
    assert calls[0] == "recheck"
    assert calls[1] == MERGE_ARGS
    assert len(calls) == 3
    assert result == {"commit": "squash", "parent": BASE, "tree": "tree"}


@pytest.mark.parametrize("mutation", [
    lambda repo: repo["pullRequest"]["mergeCommit"]["parents"]["nodes"][0].update(oid="other-base"),
    lambda repo: repo["pullRequest"]["mergeCommit"]["tree"].update(oid="other-tree"),
    lambda repo: repo["pullRequest"].update(merged=False),
    lambda repo: repo["pullRequest"].update(headRefOid="other-head"),
    lambda repo: repo["pullRequest"].update(baseRefName="other-branch"),
    lambda repo: repo["defaultBranchRef"]["target"].update(oid="other-tip"),
    lambda repo: repo.update(id="other-repo"),
])
def test_unconfirmed_merge_stops_for_reconciliation(monkeypatch, mutation):
    state, repo, calls = ready_state(), merged_repository(), []
    mutation(repo)
    monkeypatch.setattr(guard, "snapshot", lambda *a, **kw: state)
    def github(*args, **kwargs):
        if args == MERGE_ARGS:
            calls.append(args)
            return {"merged": True, "sha": "squash"}
        return {"data": {"repository": repo}}

    monkeypatch.setattr(guard, "gh_json", github)
    monkeypatch.setattr(guard, "gh_run", lambda *a, **kw: pytest.fail("unexpected CLI operation"))
    with pytest.raises(ValueError, match="Merge unconfirmed"):
        guard.merge_ready_pr("owner/repo", 155, HEAD, state, deadline=float("inf"), review_file=Path("/test"),
                             publication=state["acceptance"])
    assert len(calls) == 1


@pytest.mark.parametrize("response", [{"merged": False}, {"merged": True}, {"merged": True, "sha": "different"},
                                      {"queued": True}, {"message": "409 Conflict"}])
def test_no_deferred_or_repeat_dispatch_on_unconfirmed_response(monkeypatch, response):
    state, writes = ready_state(), []
    monkeypatch.setattr(guard, "snapshot", lambda *a, **kw: state)

    def github(*args, **kwargs):
        if args == MERGE_ARGS:
            writes.append(args)
            return response
        return {"data": {"repository": merged_repository()}}

    monkeypatch.setattr(guard, "gh_json", github)
    monkeypatch.setattr(guard, "gh_run", lambda *a, **kw: pytest.fail("unexpected CLI operation"))
    with pytest.raises(ValueError, match="Merge unconfirmed"):
        guard.merge_ready_pr("owner/repo", 155, HEAD, state, deadline=float("inf"), review_file=Path("/test"),
                             publication=state["acceptance"])
    assert writes == [MERGE_ARGS]



@pytest.mark.parametrize("diagnostic", ["GraphQL: Resource not accessible by integration",
                                        "base branch policy prohibits the merge", "required status check"])
def test_failed_merge_reports_only_known_diagnostic_and_requires_readback(monkeypatch, capsys, diagnostic, tmp_path):
    state, calls = ready_state(), []
    receipt = write_receipt(tmp_path)
    state["acceptance"] = guard.validate_acceptance(state, guard.private_receipt(receipt))
    monkeypatch.setattr("sys.argv", ["guard", "--repo", "owner/repo", "--pr", "155", "--head", HEAD,
                                    "--merge", "--review-file", str(receipt)])
    monkeypatch.setattr(guard, "wait_until_ready", lambda *args: state)
    monkeypatch.setattr(guard, "snapshot", lambda *a, **kw: state)

    def failed_merge(*args, **kwargs):
        calls.append(args)
        raise subprocess.CalledProcessError(1, ["gh", "api"], stderr=diagnostic + ": private detail")

    monkeypatch.setattr(guard, "gh_run", failed_merge)
    assert guard.main() == 1
    message = capsys.readouterr().err
    assert "Merge unconfirmed" in message and "Inspect GitHub before any retry" in message
    assert diagnostic in message and "private detail" not in message
    assert len(calls) == 1


def test_cli_subprocess_timeout_fails_closed_before_merge(monkeypatch, tmp_path):
    monkeypatch.setattr("sys.argv", ["guard", "--repo", "owner/repo", "--pr", "156", "--head", HEAD,
                                     "--merge", "--review-file", str(write_receipt(tmp_path, pr=156))])

    def timeout(*args, **kwargs):
        raise subprocess.TimeoutExpired(["gh", "api"], 30)

    monkeypatch.setattr(guard, "snapshot", timeout)
    monkeypatch.setattr(guard, "merge_ready_pr", lambda *args, **kwargs: pytest.fail("merge attempted after timeout"))
    assert guard.main() == 1



def test_browser_crlf_disposition_is_accepted():
    state = ready_state()
    state["reviews"][0]["body"] = "Finding without inline thread"
    ack = disposition(state, state["reviews"][0])
    ack["body"] = ack["body"].replace("\n", "\r\n")
    state["comments"] = [ack]
    assert guard.holds(state) == []



@pytest.mark.parametrize("diagnostic", [None, "GraphQL: Resource not accessible by integration",
                                        "gh: Resource not accessible by integration"])
def test_cli_github_failure_reports_diagnostic_and_never_merges(monkeypatch, capsys, diagnostic, tmp_path):
    monkeypatch.setattr("sys.argv", ["guard", "--repo", "owner/repo", "--pr", "156", "--head", HEAD,
                                     "--merge", "--review-file", str(write_receipt(tmp_path, pr=156))])

    def failure(*args, **kwargs):
        raise subprocess.CalledProcessError(1, ["gh", "api"], stderr=diagnostic)

    monkeypatch.setattr(guard, "snapshot", failure)
    monkeypatch.setattr(guard, "merge_ready_pr", lambda *args, **kwargs: pytest.fail("merge attempted after GitHub failure"))
    assert guard.main() == 1
    message = capsys.readouterr().err
    assert "non-zero exit status 1" in message
    if diagnostic:
        assert diagnostic in message


@pytest.mark.parametrize("reverse", [False, True])
def test_null_legacy_ids_without_full_ids_cannot_reuse_success(reverse):
    state = ready_state()
    prior = deepcopy(state["checks"][0])
    prior.update(id="prior-success", databaseId=None)
    queued = deepcopy(prior)
    queued.update(id="queued-rerun", status="QUEUED", conclusion=None, startedAt=None)
    state["checks"] = [queued, prior] if reverse else [prior, queued]
    assert any("ordering" in reason for reason in guard.holds(state))


@pytest.mark.parametrize("reverse", [False, True])
@pytest.mark.parametrize("full_ids", [(9, 10), ("9", "10"), ("9007199254740992", "9007199254740993")])
def test_full_ids_hold_new_queued_rerun_with_null_legacy_ids(reverse, full_ids):
    state = ready_state()
    prior = deepcopy(state["checks"][0])
    prior.update(id="prior-success", databaseId=None, fullDatabaseId=full_ids[0])
    queued = deepcopy(prior)
    queued.update(id="queued-rerun", fullDatabaseId=full_ids[1], status="QUEUED", conclusion=None, startedAt=None)
    state["checks"] = [queued, prior] if reverse else [prior, queued]
    assert any("required check not passing" in reason for reason in guard.holds(state))


@pytest.mark.parametrize("reverse", [False, True])
@pytest.mark.parametrize("older_status", ["FAILURE", "QUEUED", "SUCCESS"])
def test_full_ids_choose_latest_success_over_stale_attempt(reverse, older_status):
    state = ready_state()
    current = deepcopy(state["checks"][0])
    current.update(id="current-success", databaseId=None, fullDatabaseId="10")
    older = deepcopy(current)
    older.update(id="stale-attempt", fullDatabaseId="9", startedAt="2099-01-01T00:00:00Z")
    if older_status == "QUEUED":
        older.update(status="QUEUED", conclusion=None, startedAt=None)
    else:
        older["conclusion"] = older_status
    state["checks"] = [current, older] if reverse else [older, current]
    assert guard.holds(state) == []


@pytest.mark.parametrize("reverse", [False, True])
@pytest.mark.parametrize("unreliable_id", [None, 0, -1, True, 1.5, "not-an-id"])
def test_one_unorderable_required_attempt_holds_all_orders(reverse, unreliable_id):
    state = ready_state()
    prior = deepcopy(state["checks"][0])
    prior.update(id="prior-success", databaseId=None, fullDatabaseId="9")
    queued = deepcopy(prior)
    queued.update(id="queued-rerun", fullDatabaseId=unreliable_id, status="QUEUED", conclusion=None, startedAt=None)
    state["checks"] = [queued, prior] if reverse else [prior, queued]
    assert any("ordering" in reason for reason in guard.holds(state))


@pytest.mark.parametrize("reverse", [False, True])
def test_duplicate_full_id_cannot_order_conflicting_attempts(reverse):
    state = ready_state()
    prior = deepcopy(state["checks"][0])
    prior.update(id="prior-success", databaseId=None, fullDatabaseId="9")
    queued = deepcopy(prior)
    queued.update(id="queued-rerun", status="QUEUED", conclusion=None, startedAt=None)
    state["checks"] = [queued, prior] if reverse else [prior, queued]
    assert any("Ambiguous required check ordering" in reason for reason in guard.holds(state))


def test_rest_full_ids_are_paginated_and_bound_to_node_and_head(monkeypatch):
    state = ready_state()
    check = state["checks"][0]
    check.update(id="required-node", databaseId=None)
    calls = []

    def gh(*args, **kwargs):
        calls.append((args, kwargs))
        return [{"check_runs": [{"node_id": "same-name-untrusted", "name": "test", "id": 999, "head_sha": HEAD}]},
                {"check_runs": [{"node_id": "required-node", "id": 9007199254740993, "head_sha": HEAD}]}]

    monkeypatch.setattr(guard, "gh_json", gh)
    guard.with_full_check_ids("owner/repo", HEAD, state["checks"], deadline=123)
    assert check["fullDatabaseId"] == 9007199254740993
    assert calls == [(("api", "--paginate", "--slurp",
                      f"repos/owner/repo/commits/{HEAD}/check-runs?filter=all&per_page=100"), {"deadline": 123})]
    assert guard.holds(state) == []


@pytest.mark.parametrize("failure", ["unmatched-node", "wrong-head", "conflicting-node"])
def test_rest_full_id_failure_cannot_authorize_readiness(monkeypatch, failure):
    state = ready_state()
    check = state["checks"][0]
    check.update(id="required-node", databaseId=None)
    run = {"node_id": "required-node", "id": 10, "head_sha": HEAD}
    if failure == "unmatched-node":
        run["node_id"] = "same-name-untrusted-node"
    elif failure == "wrong-head":
        run["head_sha"] = "stale-head"
    runs = [run]
    if failure == "conflicting-node":
        runs.append({**run, "id": 11})
    monkeypatch.setattr(guard, "gh_json", lambda *args, **kwargs: [{"check_runs": runs}])
    if failure == "unmatched-node":
        guard.with_full_check_ids("owner/repo", HEAD, state["checks"])
        assert any("ordering" in reason for reason in guard.holds(state))
    else:
        with pytest.raises(ValueError, match="expected head|Conflicting full check ordering"):
            guard.with_full_check_ids("owner/repo", HEAD, state["checks"])


def test_full_id_collection_keeps_required_app_binding(monkeypatch):
    state = ready_state()
    untrusted = deepcopy(state["checks"][0])
    untrusted.update(id="untrusted-node", isRequired=False, databaseId=None, fullDatabaseId="999")
    state["checks"] = [untrusted]
    monkeypatch.setattr(guard, "gh_json", lambda *args, **kwargs: pytest.fail("non-required app triggered ID lookup"))
    guard.with_full_check_ids("owner/repo", HEAD, state["checks"])
    assert "required checks are missing" in guard.holds(state)


def test_commit_check_pages_hydrate_null_ids_before_selecting_latest(monkeypatch):
    state = ready_state()
    prior = deepcopy(state["checks"][0])
    prior.update(id="prior-node", databaseId=None)
    queued = deepcopy(prior)
    queued.update(id="queued-node", status="QUEUED", conclusion=None, startedAt=None)

    def gh(*args, **kwargs):
        if args[:2] == ("api", "graphql"):
            second = "cursor=next" in args
            return {"data": {"repository": {"object": {"oid": HEAD, "statusCheckRollup": {"contexts": {
                "nodes": [queued if second else prior],
                "pageInfo": {"hasNextPage": not second, "endCursor": None if second else "next"}
            }}}}}}
        return [{"check_runs": [{"node_id": "prior-node", "id": 9, "head_sha": HEAD}]},
                {"check_runs": [{"node_id": "queued-node", "id": 10, "head_sha": HEAD}]}]

    monkeypatch.setattr(guard, "gh_json", gh)
    state["checks"] = guard.commit_checks("owner/repo", 156, HEAD)
    assert [check["fullDatabaseId"] for check in state["checks"]] == [9, 10]
    assert any("required check not passing" in reason for reason in guard.holds(state))
