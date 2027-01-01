"""Merge/release guard for the independent controller; read-only unless --merge.

Missing independent acceptance fails closed. Every nonempty review body needs an explicit
controller disposition. API visibility does not include other users' private drafts.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from uuid import uuid4

Record = dict[str, Any]

ACCEPTANCE_MARKER = "<!-- little-canary-independent-review/v1 -->"
DISPOSITION_MARKER = "<!-- little-canary-review-disposition/v1 -->"
TRUSTED_ASSOCIATIONS = {"OWNER", "MEMBER", "COLLABORATOR"}
QUERY = """
query($owner:String!, $name:String!, $number:Int!, $cursor:String, $branch:String,
      $publisher:String, $confirm:Boolean!) {
  repository(owner:$owner,name:$name) {
    id nameWithOwner defaultBranchRef { name } mergeQueue(branch:$branch) { id }
    collaborators(query:$publisher, first:100) @include(if:$confirm) {
      edges { permission node { login } }
    }
    CLOSING_CHECKS
    pullRequest(number:$number) {
      state isDraft updatedAt
      isInMergeQueue mergeQueueEntry { id } autoMergeRequest { enabledAt }
      author { __typename login ... on Bot { databaseId } }
      headRepository { id }
      timelineItems(last:1, itemTypes:[COMMENT_DELETED_EVENT]) {
        nodes { ... on CommentDeletedEvent { id createdAt } }
      }
      headRefOid
      reviewDecision mergeStateStatus
      baseRef { name target { oid } branchProtectionRule {
        requiresStatusChecks requiresStrictStatusChecks requiredStatusCheckContexts
      } }
      CONNECTION(first:100, after:$cursor) {
        nodes { FIELDS }
        pageInfo { hasNextPage endCursor }
      }
      CLOSING_REVIEWS
    }
  }
}
"""
CONNECTIONS = {
    "reviews": "id state submittedAt updatedAt author { login } commit { oid } body",
    "reviewThreads": "id isResolved isOutdated",
    "reviewRequests": "id requestedReviewer { __typename ... on Node { id } }",
    "comments": "id author { __typename login } authorAssociation body createdAt updatedAt lastEditedAt",
}
MERGE_QUERY = """
query($owner:String!, $name:String!, $number:Int!, $head:String!) {
  repository(owner:$owner,name:$name) {
    id nameWithOwner defaultBranchRef { name target { oid } }
    object(expression:$head) { ... on Commit { oid tree { oid } } }
    pullRequest(number:$number) {
      merged headRefOid baseRefName
      mergeCommit { oid tree { oid } parents(first:2) { totalCount nodes { oid } } }
    }
  }
}
"""
CHECK_FIELDS = """
  __typename
  ... on CheckRun {
    id databaseId name status conclusion startedAt completedAt
    checkSuite { app { id } }
    isRequired(pullRequestNumber:$number)
  }
  ... on StatusContext {
    id context state createdAt isRequired(pullRequestNumber:$number)
  }
"""
CHECKS_QUERY = """
query($owner:String!, $name:String!, $number:Int!, $head:String!, $cursor:String) {
  repository(owner:$owner,name:$name) {
    object(expression:$head) {
      ... on Commit {
        oid
        statusCheckRollup {
          contexts(first:100, after:$cursor) {
            nodes { FIELDS }
            pageInfo { hasNextPage endCursor }
          }
        }
      }
    }
  }
}
""".replace("FIELDS", CHECK_FIELDS)


def remaining(deadline, *, now=None):
    clock = now or time.monotonic
    seconds = 30 if deadline is None else min(30, deadline - clock())
    if seconds <= 0:
        raise ValueError("Readiness timeout elapsed")
    return seconds


def gh_run(*args, deadline=None):
    return subprocess.run(["gh", *args], capture_output=True, text=True, check=True,
                          timeout=remaining(deadline))


def gh_json(*args, deadline=None):
    return json.loads(gh_run(*args, deadline=deadline).stdout)


def commit_checks(repo, number, head, *, deadline=None, pages=None):
    owner, name = repo.split("/", 1)
    checks = []
    cursor = None
    seen = set()
    while True:
        args = ["api", "graphql", "-f", "query=" + CHECKS_QUERY, "-f", "owner=" + owner,
                "-f", "name=" + name, "-F", f"number={number}", "-f", "head=" + head]
        if cursor:
            args += ["-f", "cursor=" + cursor]
        response = gh_json(*args, deadline=deadline)
        if response.get("errors"):
            raise ValueError("GitHub check query returned errors")
        commit = response["data"]["repository"]["object"]
        if commit["oid"] != head:
            raise ValueError("Check results do not belong to expected head")
        page = commit["statusCheckRollup"]["contexts"]
        if pages is not None:
            pages.append((cursor, fingerprint(page)))
        checks.extend(page["nodes"])
        info = page["pageInfo"]
        if not info["hasNextPage"]:
            return with_full_check_ids(repo, head, checks, deadline=deadline)
        cursor = info["endCursor"]
        if not cursor or cursor in seen:
            raise ValueError("Incomplete check pagination")
        seen.add(cursor)


def with_full_check_ids(repo, head, checks, *, deadline=None):
    # This GitHub GraphQL schema lacks CheckRun.fullDatabaseId, and its legacy
    # Int databaseId may be null. REST check-run.id is the full numeric ID.
    # Bind by node_id, never by a same-name check or by list position.
    missing = [check for check in checks if check["__typename"] == "CheckRun" and check["isRequired"]
               and check.get("fullDatabaseId") is None and check.get("databaseId") is None]
    if not missing:
        return checks
    needed = {check["id"] for check in missing}
    pages = gh_json("api", "--paginate", "--slurp",
                    f"repos/{repo}/commits/{head}/check-runs?filter=all&per_page=100", deadline=deadline)
    full_ids: dict[str, int] = {}
    for page in pages:
        for run in page["check_runs"]:
            node = run["node_id"]
            if node not in needed:
                continue
            if run["head_sha"] != head:
                raise ValueError("Full check ID does not belong to expected head")
            if node in full_ids and full_ids[node] != run["id"]:
                raise ValueError("Conflicting full check ordering IDs")
            full_ids[node] = run["id"]
    for check in missing:
        if check["id"] in full_ids:
            check["fullDatabaseId"] = full_ids[check["id"]]
    return checks


def check_run_order(check):
    value = check.get("fullDatabaseId")
    if value is None:
        value = check.get("databaseId")
    if (isinstance(value, bool) or not isinstance(value, (int, str))
            or (isinstance(value, str) and not (value.isascii() and value.isdecimal()))):
        raise ValueError("Required check ordering ID is unavailable: " + check["name"])
    order = int(value)
    if order <= 0:
        raise ValueError("Required check ordering ID is invalid: " + check["name"])
    return order


def closing_query(query: str, result: Record) -> str:
    # Replay exact pages, including order and cursors, before REST ID enrichment.
    reviews: list[str] = []
    checks: list[str] = []
    for name, pages in result["pages"].items():
        fields = CHECK_FIELDS if name == "contexts" else CONNECTIONS[name]
        for index, (cursor, _) in enumerate(pages):
            if name == "comments" and index == 0:
                continue  # The primary comments query already selects this page.
            selection = (f"{name}_{index}: {name}(first:100, after:{json.dumps(cursor)}) "
                         f"{{ nodes {{ {fields} }} pageInfo {{ hasNextPage endCursor }} }}")
            (checks if name == "contexts" else reviews).append(selection)
    head = (f"closingHead: object(expression:{json.dumps(result['head'])}) "
            "{ ... on Commit { oid statusCheckRollup { " + " ".join(checks) + " } } }")
    return query.replace("CLOSING_CHECKS", head).replace("CLOSING_REVIEWS", " ".join(reviews))


def verify_pages(result: Record, repository: Record) -> None:
    commit = repository["closingHead"]
    if commit["oid"] != result["head"]:
        raise ValueError("Check target changed during readiness query")
    for name, pages in result["pages"].items():
        parent = commit["statusCheckRollup"] if name == "contexts" else repository["pullRequest"]
        for index, (_, expected) in enumerate(pages):
            alias = "comments" if name == "comments" and index == 0 else f"{name}_{index}"
            if fingerprint(parent.get(alias)) != expected:
                raise ValueError(f"{name} changed during readiness query")


def _last_event(nodes: list[Record], label: str) -> Record | None:
    if (not isinstance(nodes, list) or len(nodes) > 1
            or any(not isinstance(n, dict) or not n.get("id") or not n.get("createdAt") for n in nodes)):
        raise ValueError(f"Incomplete {label} history")
    return nodes[0] if nodes else None


def read_pr(result: Record, *, connection: str, cursor: str | None = None, deadline: float | None = None,
            closing: bool = False, latest: bool = False) -> Record:
    """Check the same PR, target and native decision on every page and at close."""
    owner, name = result["repo"].split("/", 1)
    query = QUERY.replace("CONNECTION", connection).replace("FIELDS", CONNECTIONS[connection])
    if result.get("private"):
        query = query.replace("  repository(", "  viewer { login } repository(")
        query = query.replace("id nameWithOwner", "id nameWithOwner viewerPermission")
    if latest:
        query = query.replace("comments(first:100, after:$cursor)", "comments(last:1, before:$cursor)")
    query = closing_query(query, result) if closing else query.replace("CLOSING_CHECKS", "").replace("CLOSING_REVIEWS", "")
    args = ["api", "graphql", "-f", "query=" + query, "-f", "owner=" + owner, "-f", "name=" + name,
            "-F", f"number={result['pr']}"]
    if "branch" in result:
        args += ["-f", "branch=" + result["branch"]]
    publisher = result.get("publisher")
    if publisher:
        args += ["-f", "publisher=" + publisher, "-F", "confirm=true"]
    else:
        args += ["-F", "confirm=false"]
    if cursor:
        args += ["-f", "cursor=" + cursor]
    response = gh_json(*args, deadline=deadline)
    if response.get("errors"):
        raise ValueError("GitHub GraphQL returned errors")

    def bind(key: str, value: Any, label: str) -> None:
        if result.setdefault(key, value) != value:
            raise ValueError(f"{label} changed during readiness query")

    repository = response["data"]["repository"]
    if result.get("private"):
        login = response["data"]["viewer"]["login"]
        bind("viewer", login, "Private controller")
        if not login or repository["viewerPermission"] not in {"WRITE", "MAINTAIN", "ADMIN"}:
            raise ValueError("Private controller requires stable authenticated write access")
    if publisher and not any(edge["node"]["login"] == publisher and edge["permission"] in {"WRITE", "MAINTAIN", "ADMIN"}
                             for edge in repository["collaborators"]["edges"]):
        raise ValueError("Publisher no longer has verified write access. Inspect history and issue a fresh record")
    pr: Record = repository["pullRequest"]
    if pr["headRefOid"] != result["head"]:
        raise ValueError("PR head changed; obtain a new independent review")
    rule = pr["baseRef"]["branchProtectionRule"]
    if rule is None:
        raise ValueError("No classic required-context policy; refusing to infer completeness from reported checks")
    if rule["requiresStatusChecks"] is not True or rule["requiresStrictStatusChecks"] is not True:
        raise ValueError("Strict up-to-date checks are required for head-matched integration")
    if repository["nameWithOwner"] != result["repo"] or pr["state"] != "OPEN" or pr["isDraft"] is not False:
        raise ValueError("Expected an open, non-draft PR in the selected repository")
    target = pr["baseRef"]["target"]["oid"]
    branch = pr["baseRef"]["name"]
    if not target or not branch or not repository["id"]:
        raise ValueError("Missing target identity")
    bind("repository_id", repository["id"], "Repository")
    bind("base", target, "PR target")
    bind("branch", branch, "PR target")
    if branch != repository["defaultBranchRef"]["name"]:
        raise ValueError("PR does not target the default branch")
    # A deferred merge could outlive the last withdrawal check.
    if (repository["mergeQueue"] is not None or pr["isInMergeQueue"] is not False
            or pr["mergeQueueEntry"] is not None or pr["autoMergeRequest"] is not None):
        raise ValueError("Cannot use a merge queue or deferred auto-merge with this controller")
    # GraphQL preserves null. gh pr view would turn it into an empty string.
    bind("reviewDecision", pr["reviewDecision"], "GitHub review decision")
    bind("mergeStateStatus", pr["mergeStateStatus"], "GitHub merge status")
    bind("updatedAt", pr["updatedAt"], "PR activity")
    deletion = _last_event(pr["timelineItems"]["nodes"], "comment deletion")
    if result.setdefault("deletion", deletion) != deletion:
        raise ValueError("PR comment deleted during readiness query")
    contexts = rule["requiredStatusCheckContexts"]
    bind("required_contexts", contexts, "Required checks")
    # Trust the live PR identity, never the maker label in a comment.
    author = pr["author"] or {}
    if not author.get("login"):
        raise ValueError("PR author unavailable")
    bind("pr_author", author["login"], "PR author")
    dependabot = (author.get("__typename") == "Bot" and author.get("login") == "dependabot"
                  and author.get("databaseId") == 49699333
                  and (pr["headRepository"] or {}).get("id") == repository["id"])
    bind("dependabot", dependabot, "Dependabot identity")
    if closing:
        verify_pages(result, repository)
    return pr


def read_connection(result: Record, connection: str, *, deadline: float | None = None) -> list[Record]:
    nodes = []
    cursor = None
    seen = set()
    while True:
        pr = read_pr(result, connection=connection, cursor=cursor, deadline=deadline)
        page = pr[connection]
        result["pages"][connection].append((cursor, fingerprint(page)))
        nodes.extend(page["nodes"])
        if not page["pageInfo"]["hasNextPage"]:
            return nodes
        cursor = page["pageInfo"]["endCursor"]
        if not cursor or cursor in seen:
            raise ValueError("Incomplete review pagination")
        seen.add(cursor)


def inline_comments(repo: str, number: int, *, deadline: float | None = None) -> list[Record]:
    pages = gh_json("api", "--paginate", "--slurp", f"repos/{repo}/pulls/{number}/comments?per_page=100",
                    deadline=deadline)
    return [{key: comment[key] for key in ("id", "created_at", "updated_at", "body")}
            for page in pages for comment in page]


def _snapshot(repo, number, head, *, deadline=None, review_file=None):
    result = {"head": head, "repo": repo, "pr": number, "private": review_file is not None}
    result["pages"] = {name: [] for name in (*CONNECTIONS, "contexts")}
    for connection in CONNECTIONS:
        result[connection] = read_connection(result, connection, deadline=deadline)
    # Verify strict ancestry against the commits used by CI.
    base = result["base"]
    comparison = gh_json("api", f"repos/{repo}/compare/{base}...{head}?per_page=1", deadline=deadline)
    if (comparison["status"] != "ahead" or comparison["behind_by"] != 0 or comparison["ahead_by"] < 1
            or comparison["base_commit"]["sha"] != base or comparison["merge_base_commit"]["sha"] != base):
        raise ValueError("The reviewed head must contain the live target and be ahead of it")
    result["comment_activity"] = inline_comments(repo, number, deadline=deadline)
    result["checks"] = commit_checks(repo, number, head, deadline=deadline, pages=result["pages"]["contexts"])
    result["acceptance"] = independent_review(result, deadline=deadline, review_file=review_file)
    # Recheck inline edits before confirming all GraphQL pages together.
    if result["acceptance"] and inline_comments(repo, number, deadline=deadline) != result["comment_activity"]:
        raise ValueError("Inline review comments changed during readiness query")
    read_pr(result, connection="comments", deadline=deadline, closing=True)
    # No network wait between the closing query and the local file read.
    if review_file is not None and result["acceptance"] is not None:
        if _local_review(result, review_file)[1] != result["acceptance"]:
            raise ValueError("Private decision changed during readiness query")
    return result


def fingerprint(state: Any) -> str:
    return hashlib.sha256(json.dumps(state, sort_keys=True).encode()).hexdigest()


def snapshot(repo, number, head, *, deadline=None, review_file=None):
    # These are repeated observations, not an atomic GitHub transaction. Include
    # all review/body/thread/comment/check activity, rather than only the head.
    first = _snapshot(repo, number, head, deadline=deadline, review_file=review_file)
    confirmed = _snapshot(repo, number, head, deadline=deadline, review_file=review_file)
    if fingerprint(first) != fingerprint(confirmed):
        raise ValueError("Review or check activity changed during readiness query; restart the quiet window")
    return confirmed


def latest_required_checks(state):
    latest: dict[tuple, tuple[Any, Record]] = {}
    for check in state["checks"]:
        # isRequired includes GitHub's app binding; a same-name untrusted app
        # cannot stand in for a missing configured check.
        if not check["isRequired"]:
            continue
        name = check.get("name", check.get("context"))
        app = (check.get("checkSuite") or {}).get("app") or {}
        identity = (check["__typename"], name, app.get("id"))
        order = check_run_order(check) if check["__typename"] == "CheckRun" else check.get("createdAt") or ""
        if identity in latest and order == latest[identity][0] and check != latest[identity][1]:
            raise ValueError("Ambiguous required check ordering: " + name)
        if identity not in latest or order > latest[identity][0]:
            latest[identity] = (order, check)
    return [check for _, check in latest.values()]


def unique_fields(pairs: list[tuple[str, Any]]) -> Record:
    record = {}
    for key, value in pairs:
        if key in record:
            raise ValueError("Duplicate field in controller record")
        record[key] = value
    return record


def dispositions(state):
    accepted = set()
    for comment in state["comments"]:
        if comment["authorAssociation"] not in TRUSTED_ASSOCIATIONS:
            continue
        body = comment["body"].replace("\r\n", "\n")
        if not body.startswith(DISPOSITION_MARKER + "\n"):
            continue
        try:
            record = json.loads(body.split("\n", 1)[1], object_pairs_hook=unique_fields)
            if record["head"] != state["head"]:
                continue
            for item in record["reviews"]:
                if item["disposition"] in {"addressed", "no-action"} and item["evidence"].strip():
                    accepted.add((item["id"], item["digest"]))
        except (ValueError, KeyError, TypeError, AttributeError):
            continue
    return accepted


def private_receipt(path: Path, *, claim: Record | None = None, digest: str | None = None,
                    polling: bool = False) -> Record:
    """Read private evidence. Only an explicit merge claims it for one attempt."""
    if (os.name != "posix" or not {os.open, os.stat} <= os.supports_dir_fd or os.stat not in os.supports_follow_symlinks
            or not all(hasattr(os, key) for key in ("O_NOFOLLOW", "O_DIRECTORY", "O_NONBLOCK", "geteuid", "fsync"))):
        raise ValueError("Private review requires POSIX with secure directory-relative opens")
    if not path.is_absolute() or ".." in path.parts or path.resolve(strict=True) != path:
        raise ValueError("Expected an absolute, canonical non-symlink receipt path")
    if path.is_relative_to(Path(__file__).resolve().parents[1]):
        raise ValueError("Local receipt must be outside the checkout")
    # Open relative to each verified parent to prevent link swaps.
    flags = os.O_RDONLY | os.O_NOFOLLOW
    directory = os.open(path.anchor, flags | os.O_DIRECTORY)
    try:
        for part in path.parts[1:-1]:
            child = os.open(part, flags | os.O_DIRECTORY, dir_fd=directory)
            os.close(directory)
            directory = child
            try:
                os.stat(".git", dir_fd=directory, follow_symlinks=False)
            except FileNotFoundError:
                continue
            raise ValueError("Local receipt must be outside the checkout")
        parent = os.fstat(directory)
        if parent.st_uid != os.geteuid() or parent.st_mode & 0o077:
            raise ValueError("Receipt directory must be private to the controller")
        descriptor = os.open(path.name, flags | os.O_NONBLOCK, dir_fd=directory)
        with os.fdopen(descriptor, "rb") as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                    or info.st_uid != os.geteuid() or info.st_mode & 0o077):
                raise ValueError("Expected a private, controller-owned regular file")
            raw = stream.read()
            if digest and hashlib.sha256(raw).hexdigest() != digest:
                raise ValueError("Independent review record changed")
            record = json.loads(raw, object_pairs_hook=unique_fields)
            if not isinstance(record, dict):
                raise ValueError("Expected a private JSON object")
        name = ".little-canary-used-" + fingerprint(record)
        if claim is not None:
            if not claim.items() <= record.items():
                raise ValueError("Expected a matching private PASS before attempting a merge")
            if record.get("directory_id") != f"{parent.st_dev}:{parent.st_ino}":
                raise ValueError("Private decision must bind its original controller directory")
            # Claim before any network read. Keep the marker even on failure.
            try:
                marker = os.open(name, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600, dir_fd=directory)
            except FileExistsError as error:
                raise ValueError("Private receipt already used. Inspect prior attempt and issue a new decision") from error
            try:
                os.fsync(marker)
                os.fsync(directory)
            except OSError as error:
                raise ValueError("Claim sync failed. Inspect history before retry") from error
            finally:
                os.close(marker)
        elif polling and "directory_id" in record:
            try:
                os.stat(name, dir_fd=directory, follow_symlinks=False)
            except FileNotFoundError as error:
                raise ValueError("Use a read-only decision without directory_id") from error
        return record
    finally:
        os.close(directory)


@dataclass(frozen=True)
class ReviewSessions:
    controller: str
    reviewer: str
    completion_sha256: str
    maker: str | None = None
    source_commit: str | None = None

    def valid(self, head: str) -> bool:
        ids = [self.controller, self.reviewer]
        if self.maker is not None:
            if self.source_commit is not None:
                return False
            ids.append(self.maker)
        elif self.source_commit != head or not re.fullmatch("[0-9a-f]{40}", head):
            return False
        return (all(isinstance(i, str) and i.strip() for i in ids) and len({i.strip().casefold() for i in ids}) == len(ids)
                and bool(re.fullmatch("[0-9a-f]{64}", self.completion_sha256)))


def review_digest(state: Record) -> str:
    return fingerprint({k: state[k] for k in ("repo", "pr", "head", "branch", "base", "reviewDecision", "deletion")}
                       | {k: sorted(map(fingerprint, state[k])) for k in (*CONNECTIONS, "comment_activity")})


def _local_review(state: Record, path: Path) -> tuple[Record, Record | None]:
    """Shared accounts require a separate, controller-verified review record."""
    record = private_receipt(path, polling=True)
    if "directory_id" in record and record.get("review_digest") != review_digest(state):
        raise ValueError("Review state changed. Repeat read-only inspection")
    accepted = validate_acceptance(state, record)
    if not accepted:
        return record, None
    viewer = state["viewer"]
    if record.get("controller") != viewer:
        raise ValueError("Decision does not match the authenticated controller")
    if viewer.casefold() == state["pr_author"].casefold():
        digest = record.get("native_review_sha256")
        if {record["maker"], record["reviewer"]} != {"codex", "claude"} or not re.fullmatch("[0-9a-f]{64}", digest or ""):
            raise ValueError("PR author cannot self-approve")
        proof = private_receipt(path.with_name(f"review-{digest}.json"), digest=digest)
        if (not validate_acceptance(state, proof) or any(proof.get(k) != record[k] for k in ("controller", "maker", "reviewer"))
                or not ReviewSessions(**proof["sessions"]).valid(state["head"])):
            raise ValueError("Expected independently verified review evidence for the same comparison")
    return record, accepted


def controller_attempt(state: Record) -> dict[str, str] | None:
    """Only the trusted default-branch job can consume a public decision."""
    workflow = f"{state['repo']}/.github/workflows/dependabot-merge-controller.yml@refs/heads/{state['branch']}"
    expected = {"GITHUB_ACTIONS": "true", "GITHUB_EVENT_NAME": "workflow_run", "GITHUB_JOB": "auto-merge",
                "GITHUB_WORKFLOW_REF": workflow, "GITHUB_REPOSITORY": state["repo"], "GITHUB_SHA": state["base"]}
    if not state["dependabot"] or any(os.getenv(key) != value for key, value in expected.items()):
        return None
    attempt = {"run_id": os.getenv("GITHUB_RUN_ID", ""), "run_attempt": os.getenv("GITHUB_RUN_ATTEMPT", "")}
    if any(not value.isascii() or not value.isdecimal() or value.startswith("0") for value in attempt.values()):
        return None
    return attempt


def marker_record(comment: Record) -> Record | None:
    body = comment["body"].replace("\r\n", "\n")
    if comment["lastEditedAt"] is not None or not body.startswith(ACCEPTANCE_MARKER + "\n"):
        return None
    try:
        record = json.loads(body.partition("\n")[2], object_pairs_hook=unique_fields)
    except ValueError:
        return None
    if not isinstance(record, dict) or {"directory_id", "review_digest", "activity_digest", "recovery_comment",
                                        "controller", "native_review_sha256", "sessions"}.intersection(record):
        return None
    return record


def await_publication(repo: str, number: int, head: str, *, deadline: float,
                      observed: set[tuple[str, str]] | None = None,
                      sleep: Callable[[float], None] = time.sleep) -> dict[str, str]:
    """Wait for a new marker before starting the full stability checks."""
    def latest():
        state = {"head": head, "repo": repo, "pr": number}
        pr = read_pr(state, connection="comments", latest=True, deadline=deadline)
        remaining(deadline)
        attempt = controller_attempt(state)
        if not attempt:
            raise ValueError("Expected the active Dependabot controller attempt or a private --review-file")
        comment = _last_event(pr["comments"]["nodes"], "publication")
        if comment and observed is not None:
            observed.add(("comments", fingerprint(comment)))
        return state, attempt, comment

    initial, attempt, previous = latest()
    cutoff = previous["createdAt"] if previous else ""
    announcement = uuid4().hex
    print(json.dumps({"pr": number, "head": head, "base": initial["base"],
                      "announcement": announcement, **attempt}), file=sys.stderr, flush=True)
    while True:
        remaining(deadline)
        state, current, comment = latest()
        if current != attempt or state["repository_id"] != initial["repository_id"]:
            raise ValueError("Dependabot controller attempt changed")
        if comment and comment["createdAt"] > cutoff and comment["authorAssociation"] in TRUSTED_ASSOCIATIONS:
            record = marker_record(comment)
            if record and record.get("announcement") == announcement and attempt.items() <= record.items():
                accepted = validate_acceptance(state, record)
                if accepted:
                    return {**accepted, **attempt, "comment_id": comment["id"]}
        # Never roll back to an older PASS if an observed HOLD disappears.
        if comment:
            cutoff = max(cutoff, comment["createdAt"])
        sleep(min(15, remaining(deadline)))


def independent_review(state: Record, *, deadline: float | None = None, review_file: Path | None = None) -> Record | None:
    """Read the latest controller decision, never infer it from a bot's presence."""
    local = recovery = inspected = None
    if review_file is not None:
        receipt, local = _local_review(state, review_file)
        if local is None or {"recovery_comment", "activity_digest"} <= receipt.keys():
            return None
        recovery = receipt.get("recovery_comment")
        inspected = receipt.get("activity_digest")

    # Check the latest record even if the publisher lost access.
    comments, deletion, inline = state["comments"], state["deletion"], state["comment_activity"]
    if any(not c.get("createdAt") for c in comments):
        return None
    marked = sorted((c for c in comments if ACCEPTANCE_MARKER in c["body"]), key=lambda c: c["createdAt"])
    if marked:
        latest = marked[-1]
        cutoff = latest["createdAt"]
        if len(marked) > 1 and marked[-2]["createdAt"] == cutoff:
            return None
        author = latest.get("author") or {}
        login = author.get("login")
        if (not login or author.get("__typename") != "User" or latest["authorAssociation"] not in TRUSTED_ASSOCIATIONS
                or (not local and login.casefold() == state["pr_author"].casefold())):
            raise ValueError("Unverified publisher. Inspect history and issue a fresh record")
        permission = gh_json("api", f"repos/{state['repo']}/collaborators/{login}/permission", deadline=deadline)
        user = permission.get("user") or {}
        if user.get("login") != login or user.get("type") != "User" or permission["permission"] not in {"admin", "write", "maintain"}:
            raise ValueError("Publisher lacks verified write access. Inspect history and issue a fresh record")
        record = marker_record(latest)
        if local and login != state["viewer"]:
            return None
        if not record or inspected is not None or (deletion and deletion["createdAt"] >= cutoff):
            return None
        if any(not r.get(k) or r[k] >= cutoff for r in state["reviews"] for k in ("submittedAt", "updatedAt")):
            return None
        if any(not c[k] or c[k] >= cutoff for c in inline for k in ("created_at", "updated_at")):
            return None
        if any(c["lastEditedAt"] and c["lastEditedAt"] >= cutoff for c in comments):
            return None
        if any(c is not latest and c["createdAt"] >= cutoff for c in comments):
            return None
        state["publisher"] = login
        if local:
            if (recovery and recovery == latest["id"] and matches_comparison(state, record)
                    and record.get("decision") == "LOCAL_ONLY"):
                return local
            return None
        attempt = controller_attempt(state)
        native = validate_acceptance(state, record)
        if native and attempt and attempt.items() <= record.items():
            return {**native, **attempt, "comment_id": latest["id"]}
        return None
    if recovery:
        return None
    digest = None
    if comments or deletion or inline:
        digest = fingerprint({"deletion": deletion, "comments": sorted(map(fingerprint, comments)),
                              "inline": sorted(map(fingerprint, inline))})
    state["activity_digest"] = digest
    return local if inspected == digest else None


def matches_comparison(state: Record, record: Record | None) -> bool:
    return (isinstance(record, dict) and type(record.get("pr")) is int
            and all(record.get(key) == state[key] for key in ("repo", "pr", "head", "branch", "base"))
            and isinstance(record.get("evidence"), str) and bool(record["evidence"].strip()))


def validate_acceptance(state: Record, record: Record | None) -> dict[str, str] | None:
    if not record or not matches_comparison(state, record) or record.get("decision") != "PASS":
        return None
    maker, reviewer = record.get("maker"), record.get("reviewer")
    if (maker == "dependabot") != state["dependabot"]:
        return None
    if maker not in ("claude", "codex", "external", "dependabot", "human"):
        return None
    if reviewer not in ("claude", "codex", "human") or maker == reviewer:
        return None
    return {"reviewer": reviewer, "digest": fingerprint(record)}


def holds(state):
    reasons = []
    required = set(state["required_contexts"])
    try:
        checks = latest_required_checks(state)
    except ValueError as error:
        reasons.append(str(error))
        checks = []
    found = {check.get("name", check.get("context")) for check in checks}
    for check in checks:
        name = check.get("name", check.get("context"))
        passed = (check.get("status") == "COMPLETED" and check.get("conclusion") == "SUCCESS"
                  if check["__typename"] == "CheckRun" else check["state"] == "SUCCESS")
        if not passed:
            reasons.append("required check not passing: " + name)
    if not required or not required <= found:
        reasons.append("required checks are missing")
    if state["reviewDecision"] not in (None, "APPROVED"):
        reasons.append("GitHub review decision: " + state["reviewDecision"])
    if state["mergeStateStatus"] not in ("CLEAN", "UNSTABLE", "HAS_HOOKS"):
        reasons.append("GitHub merge status: " + str(state["mergeStateStatus"]))
    # Invitations affect stability. Pending submissions hold readiness.
    if not state.get("acceptance"):
        reasons.append("missing independent review for current head and target")
        if state.get("activity_digest"):
            reasons.append("inspect comments, edits and deletions before issuing a new private review, activity_digest="
                           + state["activity_digest"])
    unresolved = [thread["id"] for thread in state["reviewThreads"] if not thread["isResolved"]]
    if unresolved:
        reasons.append("unresolved review threads: " + ", ".join(unresolved))
    latest: dict[str, tuple[str, str]] = {}
    disposed = dispositions(state)
    for review in state["reviews"]:
        author = (review.get("author") or {}).get("login", "").removesuffix("[bot]")
        if review["state"] == "PENDING":
            reasons.append("visible pending review: " + author)
            continue
        # A general comment never retracts an opinionated change request.
        # Dismissed reviews have no standing. Do not depend on API traversal order.
        if review["state"] in {"APPROVED", "CHANGES_REQUESTED"}:
            order = review["submittedAt"] or ""
            if not order:
                reasons.append("review submission time is unavailable: " + review["id"])
            elif (author not in latest or order > latest[author][0]
                  or (order == latest[author][0] and review["state"] == "CHANGES_REQUESTED")):
                latest[author] = (order, review["state"])
        if review.get("body", "").strip() and (review["id"], fingerprint(review)) not in disposed:
            reasons.append(f"undisposed review body: {review['id']} digest={fingerprint(review)}")
    for author, (_, status) in latest.items():
        if status == "CHANGES_REQUESTED":
            reasons.append("changes requested: " + author)
    return reasons


def wait_until_ready(fetch: Callable[[], Record], quiet_seconds: float, timeout_seconds: float,
                     preflight: Iterable[tuple[str, str]] = (), *, now: Callable[[], float] = time.monotonic,
                     sleep: Callable[[float], None] = time.sleep) -> Record:
    deadline = now() + timeout_seconds
    previous = None
    quiet_since = now()
    seen = set(preflight)

    def observe() -> Record:
        state = fetch()
        # Keep observed revisions, including preflight comments and empty pending reviews.
        current = {(name, fingerprint(item)) for name in ("comments", "comment_activity", "reviews") for item in state[name]}
        if not seen <= current:
            raise ValueError("Observed comment removed or edited, or review revised. Inspect history and obtain a fresh decision")
        seen.update(current)
        return state

    while True:
        state = observe()
        observed = now()
        # Check the deadline before considering a late result ready.
        if observed >= deadline:
            raise ValueError("Readiness timeout elapsed: " + "; ".join(holds(state)))
        if state.get("activity_digest") and not state.get("acceptance"):
            raise ValueError("; ".join(holds(state)))
        current = fingerprint(state)
        if current != previous:
            quiet_since = observed
            previous = current
        if not holds(state) and observed - quiet_since >= quiet_seconds:
            # A fresh complete read must still agree at the end of the window.
            confirmed = observe()
            if now() >= deadline:
                raise ValueError("Readiness timeout elapsed during final confirmation")
            if fingerprint(confirmed) == current and not holds(confirmed):
                return confirmed
            quiet_since = now()
            previous = fingerprint(confirmed)
        sleep(min(15, deadline - now()))


def verify_merge(state: Record, *, deadline: float) -> dict[str, str]:
    """GitHub binds the source only. Never report success on another base or tree."""
    owner, name = state["repo"].split("/", 1)
    response = gh_json("api", "graphql", "-f", "query=" + MERGE_QUERY, "-f", "owner=" + owner,
                       "-f", "name=" + name, "-F", f"number={state['pr']}", "-f", "head=" + state["head"],
                       deadline=deadline)
    remaining(deadline)
    if response.get("errors"):
        raise ValueError("Incomplete merge readback")
    repo = response["data"]["repository"]
    target, head, pr = repo["defaultBranchRef"], repo["object"], repo["pullRequest"]
    commit = pr["mergeCommit"]
    if (repo["id"] != state["repository_id"] or repo["nameWithOwner"] != state["repo"]
            or pr["merged"] is not True or pr["headRefOid"] != state["head"] or head["oid"] != state["head"]
            or pr["baseRefName"] != state["branch"] or target["name"] != state["branch"]
            or not commit or not commit["oid"] or target["target"]["oid"] != commit["oid"]
            or commit["parents"]["totalCount"] != 1 or commit["parents"]["nodes"] != [{"oid": state["base"]}]
            or not head["tree"]["oid"] or head["tree"]["oid"] != commit["tree"]["oid"]):
        raise ValueError("Merged comparison differs from the reviewed result")
    return {"commit": commit["oid"], "parent": state["base"], "tree": commit["tree"]["oid"]}


def github_diagnostic(error: Exception) -> str:
    """Preserve known GitHub failure reasons without echoing arbitrary stderr."""
    if isinstance(error, OSError):
        return error.strerror or "Local controller I/O failed"
    if isinstance(error, subprocess.CalledProcessError) and error.stderr:
        for reason in ("GraphQL: Resource not accessible by integration", "gh: Resource not accessible by integration",
                       "base branch policy prohibits the merge",
                       "required status check", "pull request is not mergeable", "head branch was modified",
                       "rate limit exceeded", "repository rule violations"):
            if reason.lower() in error.stderr.lower():
                return f"{error}: {reason}"
    return str(error)


def public_proof(state: Record, quiet_seconds: int, integration: Record | None = None) -> Record:
    """Retain the open-PR observation without copying user-controlled text into Actions logs."""
    merged = integration is not None
    return {"phase": "verified_merge" if merged else "pre_merge", "write_attempted": merged, "ready": True,
            "merged": merged, "integration": integration, "pr": state["pr"], "base": state["base"],
            "head": state["head"], "quiet_seconds": quiet_seconds, "unresolved_threads": 0,
            "acceptance": {k: state["acceptance"][k] for k in ("digest", "run_id", "run_attempt", "comment_id")},
            "required_checks": [fingerprint(c) for c in latest_required_checks(state)],
            "reviews": [fingerprint(r) for r in state["reviews"]]}


def merge_ready_pr(repo: str, number: int, head: str, state: Record, *, deadline: float,
                   review_file: Path | None = None, publication: Record | None = None,
                   quiet_seconds: int = 120) -> dict[str, str]:
    # Recheck in the same process that sends the merge request.
    confirmed = snapshot(repo, number, head, deadline=deadline, review_file=review_file)
    remaining(deadline)
    if fingerprint(confirmed) != fingerprint(state) or holds(confirmed):
        raise ValueError("Readiness changed before merge; restart controller verification")
    if review_file is None:
        attempt = controller_attempt(confirmed)
        if (not attempt or not publication or publication != confirmed["acceptance"]
                or not publication.get("comment_id") or not attempt.items() <= publication.items()):
            raise ValueError("Missing acceptance for this Dependabot controller attempt")
        print(json.dumps(public_proof(confirmed, quiet_seconds)), file=sys.stderr, flush=True)
        remaining(deadline)
    elif not publication or publication.get("digest") != confirmed["acceptance"]["digest"]:
        raise ValueError("Private receipt changed after claim")
    try:
        # Synchronous only. Never queue a later merge.
        response = gh_json("api", "--method", "PUT", f"repos/{repo}/pulls/{number}/merge",
                           "-f", "sha=" + head, "-f", "merge_method=squash", deadline=deadline)
        if not isinstance(response, dict) or response.get("merged") is not True or not response.get("sha"):
            raise ValueError("GitHub did not confirm a synchronous merge")
        result = verify_merge(confirmed, deadline=deadline)
        if result["commit"] != response["sha"]:
            raise ValueError("Returned commit differs from the verified merge")
        return result
    except (KeyError, TypeError, ValueError, OSError, subprocess.SubprocessError) as error:
        raise ValueError("Merge unconfirmed. Inspect GitHub before any retry. " + github_diagnostic(error)) from error


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", required=True)
    parser.add_argument("--pr", type=int, required=True)
    parser.add_argument("--head", required=True)
    parser.add_argument("--review-file", type=Path, help="Trusted local controller receipt outside the checkout")
    parser.add_argument("--quiet-seconds", type=int, default=120)
    parser.add_argument("--timeout-seconds", type=int, default=900)
    parser.add_argument("--merge", action="store_true", help="Independent controller only: recheck and merge exact head")
    args = parser.parse_args()
    if args.quiet_seconds < 120 or args.timeout_seconds <= args.quiet_seconds:
        parser.error("quiet window must be at least 120 seconds and less than the timeout")
    deadline = time.monotonic() + args.timeout_seconds
    try:
        if os.getenv("GITHUB_ACTIONS") == "true" and (args.review_file or not args.merge):
            raise ValueError("Actions requires --merge without --review-file. Run diagnostics locally")

        publication = None
        preflight: set[tuple[str, str]] = set()
        if args.merge and args.review_file is None:
            publication = await_publication(args.repo, args.pr, args.head, deadline=deadline, observed=preflight)
        elif args.merge:
            target = {"repo": args.repo, "pr": args.pr, "head": args.head, "decision": "PASS"}
            publication = {"digest": fingerprint(private_receipt(args.review_file, claim=target))}
        elif args.review_file:
            private_receipt(args.review_file, polling=True)

        def fetch():
            state = snapshot(args.repo, args.pr, args.head, deadline=deadline, review_file=args.review_file)
            if publication and not publication.items() <= (state.get("acceptance") or {}).items():
                raise ValueError("Controller decision changed or withdrawn. " + "; ".join(holds(state)))
            return state

        state = wait_until_ready(fetch, args.quiet_seconds, deadline - time.monotonic(), preflight)
        merged = None
        if args.merge:
            merged = merge_ready_pr(args.repo, args.pr, args.head, state, deadline=deadline,
                                    review_file=args.review_file, publication=publication, quiet_seconds=args.quiet_seconds)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        print(github_diagnostic(error), file=sys.stderr)
        return 1
    if args.merge and args.review_file is None:
        print(json.dumps(public_proof(state, args.quiet_seconds, merged)))
        return 0
    print(json.dumps({"head": args.head, "merged": merged is not None, "integration": merged,
                      "acceptance": state["acceptance"], "base": state["base"], "review_digest": review_digest(state),
                      "unresolved_threads": sum(not thread["isResolved"] for thread in state["reviewThreads"]),
                      "quiet_seconds": args.quiet_seconds,
                      "reviews": [{"id": review["id"], "digest": fingerprint(review),
                                   "state": review["state"], "submittedAt": review["submittedAt"],
                                   "author": review["author"]} for review in state["reviews"]],
                      "required_checks": latest_required_checks(state)}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
