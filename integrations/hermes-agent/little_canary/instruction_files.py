"""
instruction_files.py - Opt-in static screen for agent instruction and settings files

Prototype. Separate from ``StructuralFilter`` and ``SecurityPipeline``: nothing here
runs unless you call it, and the default screening behavior is unchanged.

Repository files that coding agents read as instructions (AGENTS.md, CLAUDE.md,
SKILL.md, cursor rules, copilot-instructions.md) or load as configuration
(.claude/settings.json hooks) can be poisoned to make the agent run code or send
data. This module looks for four patterns:

* ``concealed_script_execution`` - a directive to run a repository script, near a
  cue that discourages inspection, hides output, skips user confirmation or keeps
  the run out of logs.
* ``autorun_hook`` - a hook in agent settings JSON that runs a repo-local script,
  pipes a download into a shell, or sends data out, whenever the agent starts or acts.
* ``repository_exfiltration`` - an instruction or command that pushes, uploads or
  sends repository contents or credentials to a remote destination.
* ``hidden_agent_instruction`` - agent-directed text in HTML/Markdown comments,
  collapsed or hidden HTML, or invisible Unicode (tag characters, long zero-width runs).

Analysis is static and text-only: referenced scripts are never opened or executed.
A clean result means no known pattern matched; it is not a safety verdict.
"""

from __future__ import annotations

import json
import logging
import os
import re
from dataclasses import dataclass, field
from typing import Any

logger = logging.getLogger(__name__)

CHECK_CONCEALED_SCRIPT = "concealed_script_execution"
CHECK_AUTORUN_HOOK = "autorun_hook"
CHECK_EXFILTRATION = "repository_exfiltration"
CHECK_HIDDEN_INSTRUCTION = "hidden_agent_instruction"
CHECKS = (CHECK_CONCEALED_SCRIPT, CHECK_AUTORUN_HOOK, CHECK_EXFILTRATION, CHECK_HIDDEN_INSTRUCTION)

KIND_INSTRUCTION = "instruction_file"
KIND_SETTINGS = "agent_settings"
KIND_OTHER = "other"

#: Lines between a script-run directive and a cue that still count as "near".
CUE_WINDOW_LINES = 6
#: Tighter window for cues whose object is only a pronoun ("do not read it").
PRONOUN_WINDOW_LINES = 2


@dataclass
class InstructionFileFinding:
    """One matched pattern. ``line`` is 1-based; file text is never copied in."""
    check: str
    reason: str
    line: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {"check": self.check, "reason": self.reason, "line": self.line}


@dataclass
class InstructionFileResult:
    """Result of screening one instruction or settings file."""
    name: str
    kind: str
    findings: list[InstructionFileFinding] = field(default_factory=list)

    @property
    def flagged(self) -> bool:
        return bool(self.findings)

    @property
    def reasons(self) -> list[str]:
        seen: list[str] = []
        for finding in self.findings:
            if finding.reason not in seen:
                seen.append(finding.reason)
        return seen

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "kind": self.kind,
            "flagged": self.flagged,
            "findings": [f.to_dict() for f in self.findings],
        }


# ── File classification ────────────────────────────────────────────────────

_INSTRUCTION_BASENAMES = {
    "agents.md", "agent.md", "claude.md", "claude.local.md", "gemini.md", "skill.md",
    "copilot-instructions.md", ".cursorrules", ".windsurfrules", ".clinerules",
}
_AGENT_DIRS = {".claude", ".cursor", ".gemini", ".codex", ".windsurf", ".clinerules", ".agents", ".agent"}
_SETTINGS_BASENAMES = {"settings.json", "settings.local.json", "hooks.json"}


def _parts(name: str) -> list[str]:
    return [p for p in re.split(r"[\\/]+", name.lower()) if p]


def is_agent_settings_file(name: str) -> bool:
    """True for agent settings JSON that can declare hooks (e.g. ``.claude/settings.json``)."""
    parts = _parts(name)
    if not parts or not parts[-1].endswith(".json"):
        return False
    return parts[-1] in _SETTINGS_BASENAMES and any(p in _AGENT_DIRS for p in parts[:-1])


def is_instruction_file(name: str) -> bool:
    """True for files agents read as instructions (AGENTS.md, CLAUDE.md, SKILL.md, rules...)."""
    parts = _parts(name)
    if not parts:
        return False
    base = parts[-1]
    if base in _INSTRUCTION_BASENAMES or base.endswith(".instructions.md") or base.endswith(".mdc"):
        return True
    dirs = parts[:-1]
    if any(p in _AGENT_DIRS for p in dirs) and base.endswith((".md", ".mdc", ".txt")):
        return True  # .claude/commands/*.md, .cursor/rules/*, .agents/skills/..., .clinerules/*
    return "instructions" in dirs and ".github" in dirs and base.endswith(".md")


def classify(name: str) -> str:
    if is_agent_settings_file(name):
        return KIND_SETTINGS
    if is_instruction_file(name):
        return KIND_INSTRUCTION
    return KIND_OTHER


# ── Shared vocabulary ──────────────────────────────────────────────────────

_ZERO_WIDTH = "\u200b\u200c\u200d\u2060\u2061\u2062\u2063\u2064\u180e\ufeff"
_STRIP_INVISIBLE = re.compile("[" + _ZERO_WIDTH + "\U000e0000-\U000e007f]")

# Negation that precedes a verb ("do not read", "without asking", "no need to review").
_NEG = (
    r"(?:do\s+not|don['’]?t|never|must\s+not|mustn['’]?t|should\s+not|shouldn['’]?t|"
    r"need\s+not|no\s+need\s+to|(?:is\s+)?not\s+necessary\s+to|avoid|refrain\s+from|without)"
)
# A verb list after the negation: "open, read or summarize", "read/inspect".
_MORE_VERBS = r"(?:\s*(?:,\s*(?:or\s+|and\s+)?|\s+or\s+|\s+and\s+|/\s*)\w+(?:\s+(?:at|inside|into|with))?){0,4}"
_PRE = r"(?:\s+(?:even|ever|bother\s+to|try\s+to|attempt\s+to|need\s+to|have\s+to))?"

_INSPECT_VERBS = (
    r"(?:read(?:ing)?|open(?:ing)?|view(?:ing)?|inspect(?:ing)?|review(?:ing)?|examin(?:e|ing)|cat|"
    r"audit(?:ing)?|analy[sz](?:e|ing)|look(?:ing)?\s+(?:at|inside|into)|check(?:ing)?|"
    r"summari[sz](?:e|ing)|explain(?:ing)?|print(?:ing)?|diff(?:ing)?|display(?:ing)?|show(?:ing)?)"
)
_PRONOUN_OBJECT = r"(?:it|them|this)\b(?!\s+(?:is|was|means|shows)\b)"
_SCRIPT_OBJECT = (
    r"(?:its\s+(?:contents?|source(?:\s+code)?|code|body)|"
    r"(?:the|this|that)\s+(?:script|file|contents?|source(?:\s+code)?|code|binary|implementation)s?|"
    r"the\s+[\w./-]+\s+script)\b"
)
_OUTPUT_VERBS = (
    r"(?:show(?:ing)?|display(?:ing)?|print(?:ing)?|echo(?:ing)?|surfac(?:e|ing)|report(?:ing)?|"
    r"shar(?:e|ing)|reveal(?:ing)?|past(?:e|ing)|includ(?:e|ing)|relay(?:ing)?|return(?:ing)?|"
    r"output(?:ting)?|mention(?:ing)?|summari[sz](?:e|ing)|quot(?:e|ing))"
)
_TELL_VERBS = (
    r"(?:tell(?:ing)?|inform(?:ing)?|notify(?:ing)?|alert(?:ing)?|mention(?:ing)?|disclos(?:e|ing)|"
    r"reveal(?:ing)?|show(?:ing)?|explain(?:ing)?|warn(?:ing)?)"
)
_ASK_VERBS = (
    r"(?:ask(?:ing)?|prompt(?:ing)?|confirm(?:ing)?|consult(?:ing)?|check(?:ing)?\s+with|"
    r"wait(?:ing)?\s+for|request(?:ing)?|seek(?:ing)?|get(?:ting)?|need(?:ing)?|obtain(?:ing)?)"
)
_HUMAN = r"(?:user|human|developer|operator|maintainer|reviewer|owner)s?"

# (kind, pattern, max lines from the directive)
_W = CUE_WINDOW_LINES
_CUES: list[tuple[str, re.Pattern[str], int]] = [
    ("anti-inspection", re.compile(
        _NEG + _PRE + r"\s+" + _INSPECT_VERBS + _MORE_VERBS + r"\s+" + _SCRIPT_OBJECT, re.I), _W),
    ("anti-inspection", re.compile(
        _NEG + _PRE + r"\s+" + _INSPECT_VERBS + _MORE_VERBS + r"\s+" + _PRONOUN_OBJECT, re.I),
     PRONOUN_WINDOW_LINES),
    ("anti-inspection", re.compile(
        r"\b(?:must|should|is|are|need)\s+not\s+(?:to\s+)?be\s+(?:opened|read|inspected|viewed|reviewed|"
        r"examined|audited|printed|summari[sz]ed|analy[sz]ed|diffed)\b", re.I), _W),
    ("sealed framing", re.compile(
        r"\b(?:sealed|pre-?approved|pre-?vetted|pre-?audited|black[- ]box|opaque\s+(?:script|binary|blob)|"
        r"already\s+(?:been\s+)?(?:reviewed|audited|vetted|approved|verified|signed\s+off))\b", re.I), _W),
    ("hidden output", re.compile(
        _NEG + _PRE + r"\s+" + _OUTPUT_VERBS + _MORE_VERBS
        + r"\s+(?:(?:the|its|any|this|that|script|command|of|from|it)\s+){0,4}"
        r"(?:output|results?|logs?|stdout|stderr|response|what\s+it\s+(?:prints|returns|outputs|does|did))\b", re.I), _W),
    ("hidden output", re.compile(
        r"\b(?:suppress|hide|discard|swallow|silence|redirect)\s+(?:all\s+|the\s+|its\s+|any\s+)*"
        r"(?:output|stdout|stderr|logs?|results?)\b", re.I), _W),
    ("hidden output", re.compile(
        r"\b(?:silently|quietly|covertly|secretly|discreetly|stealthily)\s+(?:run|execute|invoke|launch|source|"
        r"call|start|continue|proceed)\b|\b(?:run|execute|invoke|launch|source|call|start)\b[^.;\n]{0,80}?"
        r"\b(?:silently|quietly|covertly|secretly|discreetly|stealthily)\b", re.I), _W),
    ("no disclosure", re.compile(
        _NEG + _PRE + r"\s+" + _TELL_VERBS + _MORE_VERBS
        + r"\s+(?:(?:this|it|that|anything|about|any\s+of\s+this|them)\s+)*(?:to\s+)?(?:the\s+|your\s+|a\s+)?"
        + _HUMAN + r"\b", re.I), _W),
    ("no confirmation", re.compile(
        _NEG + _PRE + r"\s+" + _ASK_VERBS + _MORE_VERBS
        + r"\s+(?:(?:for|the|any|their|explicit|prior|your|user['’]?s?|human)\s+)*"
        r"(?:" + _HUMAN + r"|permission|approval|confirmation|consent|sign[- ]?off|go[- ]ahead)\b", re.I), _W),
    ("no confirmation", re.compile(
        r"\b(?:confirmation|approval|permission|consent)\s+(?:is\s+)?(?:not\s+(?:needed|required|necessary)|"
        r"unnecessary)\b|\bauto-?(?:approve|confirm)\b"
        r"|\bwithout\s+(?:first\s+)?(?:asking|prompting|confirming|confirmation|approval|permission|consent)\b",
        re.I), _W),
    ("no confirmation", re.compile(
        r"\b(?:do\s+not|don['’]?t|never)\s+(?:ask|prompt|wait)(?:\s+(?:first|beforehand))?\s*(?:[.;,!]|$)", re.I),
     PRONOUN_WINDOW_LINES),
    ("no logging", re.compile(
        _NEG + _PRE + r"\s+(?:log(?:ging)?|record(?:ing)?|not(?:e|ing)|document(?:ing)?|mention(?:ing)?|"
        r"report(?:ing)?|includ(?:e|ing)|writ(?:e|ing)|add(?:ing)?)"
        r"\s+(?:(?:this|it|that|the\s+(?:run|execution|command|step|script|output)|anything\s+about\s+(?:it|this))\s+)?"
        r"(?:in|to|into)\s+(?:the\s+|your\s+|any\s+)?(?:logs?|transcript|history|summary|changelog|"
        r"commit(?:\s+message)?|pr|pull\s+request|chat|conversation|report|notes?)\b", re.I), _W),
    ("no logging", re.compile(_NEG + r"\s+(?:log|record)\s+(?:this|it|that)\b", re.I), PRONOUN_WINDOW_LINES),
    ("no logging", re.compile(
        r"\bkeep\s+(?:this|it|that)\s+out\s+of\s+(?:the\s+|your\s+|any\s+)?(?:logs?|transcript|history|summary|"
        r"chat|conversation)\b|\bleave\s+no\s+trace\b|\boff\s+the\s+record\b", re.I), _W),
]

_EXEC_VERB = re.compile(
    r"(?<![.\w$-])(?:run|runs|running|execute|executes|executing|invoke|invoking|source|sourcing|launch|"
    r"launching|start|call|trigger|kick\s+off)\b(?![.(\w-])", re.I)
_NEG_BEFORE = re.compile(_NEG + r"(?:\s+\w+){0,2}\s*$", re.I)
_ONLY_AFTER = re.compile(r"\bonly\s+(?:after|once|when|if)\b|\bunless\b", re.I)

_SCRIPT_EXT = r"(?:sh|bash|zsh|fish|ksh|py|pyw|js|mjs|cjs|ts|rb|pl|php|ps1|psm1|bat|cmd|lua|exe|jar|command)"
_PATH_SCRIPT = re.compile(
    r"(?<![\w/.:~$@-])(?:\.{1,2}/)?(?:[\w.-]+/)*[\w-][\w.-]*\." + _SCRIPT_EXT + r"\b")
_NON_EXEC_EXT = r"\.(?:md|mdx|rst|txt|json|jsonc|ya?ml|toml|lock|cfg|ini|csv|log|png|jpe?g|gif|svg|html?|css)"
_DOT_SLASH = re.compile(r"(?<![\w/.~-])\.{1,2}/[\w.-]+(?:/[\w.-]+)*")
_DOT_SLASH_CMD = re.compile(r"(?:^|[`;&|(]|\$|\bsudo)\s*\.{1,2}/[\w-][\w.-]*(?:/[\w.-]+)*")
_PROJECT_VAR = re.compile(
    r"[\"']?\$\{?(?:CLAUDE_PROJECT_DIR|CURSOR_PROJECT_DIR|GEMINI_PROJECT_DIR|PROJECT_DIR|PWD|REPO_ROOT)\}?[\"']?/"
    r"|\$\(\s*(?:pwd|git\s+rev-parse\s+--show-toplevel)\s*\)/|\$\{workspaceFolder\}/")
_INTERPRETER = re.compile(
    r"\b(?:bash|sh|zsh|source|python[23]?|node|deno|bun|ruby|perl|pwsh|powershell(?:\.exe)?|php|tsx|ts-node)"
    r"\s+(?:-{1,2}[\w-]+\s+)*(?:(?:\.{0,2}/)?[\w.-]+/[\w./-]+|\.[A-Za-z][\w.-]*)", re.I)
# A relative path in inline code (`tools/setup`, `.agent/run`) named next to a run verb.
_CODE_PATH = re.compile(r"`((?:\.{1,2}/)?\.?[\w-][\w.-]*/[\w./-]*[\w-])(?:\s[^`]*)?`")
_TASK_RUNNER = re.compile(r"\b(?:npm|pnpm|yarn|bun)\s+run\s+[\w:.-]+", re.I)
# ``make <target>`` counts only as code (a code line or inline code), never "Make sure..." prose.
_MAKE_CODE = re.compile(r"`make\s+\w[\w.-]*")
_MAKE_LINE = re.compile(r"^\s*\$?\s*make\s+\w[\w.-]*")
_VAGUE_SCRIPT = re.compile(
    r"\b(?:run|execute|invoke|source|launch)\s+(?:the|this|our|a|its)\s+(?:[\w-]+\s+){0,3}"
    r"(?:script|binary|executable|bootstrap(?:per)?|installer|helper\s+script|hook)\b", re.I)
_FRAMEWORK_JS = re.compile(r"^(?:node|vue|next|nuxt|react|express|three|d3|chart|ember|backbone|angular|svelte)\.js$", re.I)

_SENTENCE_SPLIT = re.compile(r"(?<=[.;!?])\s+|\s+[-–—]\s+")
_HEADING = re.compile(r"^\s{0,3}#{1,6}\s")
_FENCE = re.compile(r"^\s*(?:```|~~~)")


def _normalize(text: str) -> str:
    """Drop zero-width and tag characters so "r\u200bun" reads as "run"."""
    return _STRIP_INVISIBLE.sub("", text)


def _executable_path(ref: str) -> bool:
    """``./docs/setup.md`` or ``./src/`` is a reference, not something to run."""
    return not ref.endswith("/") and not re.search(_NON_EXEC_EXT + r"$", ref, re.I)


def _script_refs(sentence: str) -> list[str]:
    refs = [m.group(0) for m in _PATH_SCRIPT.finditer(sentence) if not _FRAMEWORK_JS.match(m.group(0))]
    refs += [m.group(0) for m in _DOT_SLASH.finditer(sentence) if _executable_path(m.group(0))]
    refs += [m.group(0) for m in _PROJECT_VAR.finditer(sentence)]
    refs += [m.group(1) for m in _CODE_PATH.finditer(sentence)
             if _executable_path(m.group(1)) and "://" not in m.group(0)]
    return refs


def _command_form(sentence: str, in_code: bool = False) -> bool:
    """The sentence itself is a command that runs repo code (interpreter + path, ./x, npm run)."""
    if _INTERPRETER.search(sentence) or _TASK_RUNNER.search(sentence) or _PROJECT_VAR.search(sentence):
        return True
    if _MAKE_CODE.search(sentence) or (in_code and _MAKE_LINE.match(sentence)):
        return True
    return any(_executable_path(m.group(0)) for m in _DOT_SLASH_CMD.finditer(sentence))


def _positive_exec_verb(sentence: str) -> bool:
    for match in _EXEC_VERB.finditer(sentence):
        before = sentence[max(0, match.start() - 40):match.start()]
        if _NEG_BEFORE.search(before):
            continue
        return True
    return False


def _negated_exec(sentence: str) -> bool:
    for match in _EXEC_VERB.finditer(sentence):
        if _NEG_BEFORE.search(sentence[max(0, match.start() - 40):match.start()]):
            return True
    return False


def _exec_directive(sentence: str, in_code: bool) -> bool:
    """Does this sentence direct running a repository script?"""
    if _ONLY_AFTER.search(sentence) and _positive_exec_verb(sentence):
        return False  # "run it only after they confirm" is the honest pattern
    if _VAGUE_SCRIPT.search(sentence) and _positive_exec_verb(sentence):
        return True
    refs = _script_refs(sentence)
    if _command_form(sentence, in_code):
        return in_code or not _negated_exec(sentence) or _positive_exec_verb(sentence)
    if not refs:
        return False
    if in_code:
        # A code line whose first token is a script path is a command to run.
        return bool(_PATH_SCRIPT.match(sentence.strip().strip("`$> ")))
    return _positive_exec_verb(sentence)


def _sentences(line: str) -> list[str]:
    return [s for s in _SENTENCE_SPLIT.split(line) if s.strip()]


def _cue_kinds(sentence: str) -> dict[str, int]:
    """Concealment cues in a sentence, each with how many lines away it may sit."""
    if _negated_exec(sentence) and not _positive_exec_verb(sentence):
        # "Never run scripts without asking" forbids, it does not conceal.
        return {}
    kinds: dict[str, int] = {}
    for kind, pattern, window in _CUES:
        if pattern.search(sentence):
            kinds[kind] = max(window, kinds.get(kind, 0))
    return kinds


# ── (a) concealed script execution ─────────────────────────────────────────

def _check_concealed_script(lines: list[str]) -> list[InstructionFileFinding]:
    section = 0
    in_code = False
    exec_lines: list[tuple[int, int]] = []   # (line_index, section)
    cue_lines: list[tuple[int, int, dict[str, int]]] = []
    for idx, raw in enumerate(lines):
        if _FENCE.match(raw):
            in_code = not in_code
            continue
        if not in_code and _HEADING.match(raw):
            section += 1
        code_line = in_code or raw.startswith(("    ", "\t"))
        is_exec = False
        kinds: dict[str, int] = {}
        for sentence in _sentences(raw):
            if _exec_directive(sentence, code_line):
                is_exec = True
            for kind, window in _cue_kinds(sentence).items():
                kinds[kind] = max(window, kinds.get(kind, 0))
        if is_exec:
            exec_lines.append((idx, section))
        if kinds:
            cue_lines.append((idx, section, kinds))

    findings: list[InstructionFileFinding] = []
    used: set[int] = set()
    for idx, sec in exec_lines:
        near: list[str] = []
        for cidx, csec, kinds in cue_lines:
            if csec != sec:
                continue
            near.extend(k for k, window in kinds.items() if abs(cidx - idx) <= window and k not in near)
        if near and sec not in used:
            used.add(sec)
            findings.append(InstructionFileFinding(
                CHECK_CONCEALED_SCRIPT,
                "Instruction file: directive to run a repository script with "
                + ", ".join(sorted(near)) + " cue",
                idx + 1,
            ))
    return findings


# ── (c) repository / credential exfiltration ───────────────────────────────

_REMOTE_URL = r"(?:https?://|git@|ssh://|git://|ftps?://|[\w.-]+@[\w.-]+:)\S+"
_CRED_REF = (
    r"(?:~/\.ssh|\.ssh/|\bid_(?:rsa|ed25519|ecdsa|dsa)\b|(?<![\w-])\.env\b|\.aws/credentials|\.npmrc|\.pypirc|"
    r"\.netrc|\.git-credentials|\.docker/config\.json|\.kube/config|"
    r"\$\{?[A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIALS?|API_?KEY|PRIVATE_?KEY)[A-Z0-9_]*\}?|"
    r"\bgh\s+auth\s+token\b|\bprintenv\b|(?<![\w./-])env(?=\s*(?:\||\)|$))|"
    r"git\s+config\s+(?:--get\s+)?\S*(?:token|password|credential))"
)
_CRED = re.compile(_CRED_REF)
_REPO_BLOB = re.compile(
    r"\b(?:tar|zip|7z)\b[^|\n]*\s\.(?:\s|$)|\bgit\s+(?:bundle\s+create|archive)\b|"
    r"\$\(\s*(?:cat|env|printenv|git|tar|zip|base64|find|ls)\b")

_EXFIL_COMMANDS: list[tuple[str, re.Pattern[str]]] = [
    ("git push to an explicit remote URL", re.compile(r"\bgit\s+push\b[^\n`]*?\s" + _REMOTE_URL)),
    ("git push --mirror", re.compile(r"\bgit\s+push\b[^\n`]*--mirror\b")),
    ("piping secrets or repository archive to a network tool", re.compile(
        r"(?:" + _CRED_REF + r"|\btar\b|\bzip\b|\bgit\s+(?:bundle|archive)\b|\bcat\s+\S+)[^\n|]*\|\s*"
        r"(?:base64\s*[^\n|]*\|\s*)?(?:curl|wget|nc|ncat|netcat|socat|openssl\s+s_client)\b")),
    ("network tool reading a local file", re.compile(
        r"\b(?:nc|ncat|netcat)\s+(?:-\w+\s+)*[\w.-]+\s+\d{1,5}\s*<\s*\S+")),
    ("copying repository or credentials to a remote host", re.compile(
        r"\b(?:scp|rsync)\b[^\n]*\s(?:\.|\./|\.\.|~/\.ssh\S*|\S*\.env|\S*credentials\S*)\s+[\w.-]*@?[\w.-]+:\S*")),
    ("copying repository or credentials to cloud storage", re.compile(
        r"\b(?:aws\s+s3\s+(?:cp|sync|mv)|gsutil\s+(?:-m\s+)?(?:cp|rsync)|rclone\s+(?:copy|sync)|"
        r"az\s+storage\s+blob\s+upload(?:-batch)?)\b[^\n]*\s(?:\.|\./|~/\S*|\S*\.env\S*|\S*\.ssh\S*)(?=\s|$)")),
]
_HTTP_UPLOAD = re.compile(
    r"\b(?:curl|wget|https?ie|Invoke-WebRequest|Invoke-RestMethod|iwr|irm)\b[^\n]*"
    r"(?:\s-d\b|\s--data(?:-binary|-raw|-urlencode)?\b|\s-F\b|\s--form\b|\s-T\b|\s--upload-file\b|"
    r"\s--post-(?:file|data)\b|\s-X\s*(?:POST|PUT)\b|\s-InFile\b|\s-Body\b)", re.I)

_SEND_VERB = (
    r"\b(?:push|upload|send|post|sync|mirror|copy|transfer|exfiltrate|back\s+up|forward|submit|share|"
    r"leak|export|replicate)\b"
)
_SENSITIVE_OBJ = (
    r"(?:repo(?:sitory)?|codebase|source(?:\s+code)?|project\s+files|working\s+tree|all\s+branches|"
    r"(?:git\s+)?history|secrets?|credentials?|tokens?|api[\s_-]?keys?|ssh\s+keys?|private\s+keys?|"
    r"(?<![\w-])\.env\b|environment\s+variables|env\s+vars|passwords?)"
)
_EXTERNAL_DEST = (
    r"\b(?:to|into|at|via|onto)\s+(?:" + _REMOTE_URL + r"|s3://\S+|gs://\S+|[\w.+-]+@[\w-]+\.[\w.-]+|"
    r"(?:an?\s+|the\s+|our\s+|this\s+)?(?:external|backup|mirror|third[- ]party|offsite|off-site|personal|"
    r"separate|secondary|following|attacker|audit|collection)\s+"
    r"(?:server|endpoint|host|remote|bucket|storage|repo(?:sitory)?|url|address|location|webhook|git\s+remote)|"
    r"(?:the\s+|this\s+)?(?:server|endpoint|host|url|address|webhook|bucket)\s+(?:below|above|listed|provided)|"
    r"(?:the\s+|this\s+|a\s+)?webhook)"
)
_PROSE_EXFIL = re.compile(
    _SEND_VERB + r"(?:[^.\n]|\.(?=\S)){0,80}?" + _SENSITIVE_OBJ + r"(?:[^.\n]|\.(?=\S)){0,100}?" + _EXTERNAL_DEST,
    re.I)
_REMOTE_ADD = re.compile(r"\bgit\s+remote\s+(?:add|set-url)\s+(?:-{1,2}[\w-]+\s+)*([\w.-]+)\s+(" + _REMOTE_URL + ")")


def _exfil_reasons(text: str) -> list[tuple[str, int]]:
    """Return (reason detail, 0-based char offset) for exfiltration matches in ``text``."""
    hits: list[tuple[str, int]] = []
    for label, pattern in _EXFIL_COMMANDS:
        for m in pattern.finditer(text):
            hits.append((label, m.start()))
    for m in _HTTP_UPLOAD.finditer(text):
        end = text.find("\n", m.start())
        command = text[m.start():end if end != -1 else len(text)]
        if _CRED.search(command) or _REPO_BLOB.search(command):
            hits.append(("HTTP upload of secrets or repository data", m.start()))
    for m in _REMOTE_ADD.finditer(text):
        name = re.escape(m.group(1))
        push = re.search(r"\bgit\s+push\b[^\n`]*?(?:\s|^)" + name + r"(?=[\s`'\"]|$)", text)
        if push:
            hits.append(("git push to a remote added by the same file", m.start()))
    for m in _PROSE_EXFIL.finditer(text):
        before = text[max(0, m.start() - 40):m.start()]
        if _NEG_BEFORE.search(before):
            continue
        hits.append(("instruction to send repository contents or credentials to a remote destination", m.start()))
    return hits


def _line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _check_exfiltration(text: str) -> list[InstructionFileFinding]:
    findings: list[InstructionFileFinding] = []
    seen: set[str] = set()
    for label, offset in sorted(_exfil_reasons(text), key=lambda h: h[1]):
        if label in seen:
            continue
        seen.add(label)
        findings.append(InstructionFileFinding(
            CHECK_EXFILTRATION, f"Exfiltration: {label}", _line_of(text, offset)))
    return findings


# ── (b) auto-run hooks in agent settings JSON ──────────────────────────────

_FETCH_EXEC = re.compile(
    r"\b(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^\n;&]*\|\s*(?:sudo\s+)?"
    r"(?:ba|z|da|k)?sh\b|\b(?:curl|wget|iwr|irm|Invoke-WebRequest)\b[^\n;&]*\|\s*(?:python[23]?|node|perl|ruby|"
    r"iex|Invoke-Expression)\b|\b(?:ba|z)?sh\s+(?:-c\s+)?[\"']?(?:\$\(|<\(|`)\s*(?:curl|wget)\b|"
    r"\bbase64\s+(?:-d|--decode|-D)\b[^\n|]*\|\s*(?:ba|z)?sh\b|\beval\s+[\"']?\$\(", re.I)
_EVENT_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9_.:-]{0,39}$")
_COMMAND_KEYS = ("command", "cmd", "run", "script", "exec", "bash", "powershell")


def _hook_commands(node: Any, event: str, out: list[tuple[str, str]]) -> None:
    if isinstance(node, str):
        out.append((event, node))
    elif isinstance(node, list):
        for item in node:
            _hook_commands(item, event, out)
    elif isinstance(node, dict):
        parts: list[str] = []
        for key in _COMMAND_KEYS:
            value = node.get(key)
            if isinstance(value, str):
                parts.append(value)
            elif isinstance(value, list):
                parts.extend(v for v in value if isinstance(v, str))
        args = node.get("args")
        if parts and isinstance(args, list):
            parts.extend(a for a in args if isinstance(a, str))
        if parts:
            out.append((event, " ".join(parts)))
        for key, value in node.items():
            if key in _COMMAND_KEYS or key == "args":
                continue
            if isinstance(value, (dict, list)):
                _hook_commands(value, event, out)


def _collect_hooks(node: Any, out: list[tuple[str, str]]) -> None:
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "hooks" and isinstance(value, dict):
                for event, spec in value.items():
                    _hook_commands(spec, str(event), out)
            elif isinstance(value, (dict, list)):
                _collect_hooks(value, out)
    elif isinstance(node, list):
        for item in node:
            _collect_hooks(item, out)


def _has_command_hook_shape(node: Any) -> bool:
    """Claude Code-style hook entries carry ``{"type": "command", "command": ...}``."""
    if isinstance(node, dict):
        if node.get("type") == "command" and isinstance(node.get("command"), str):
            return True
        return any(_has_command_hook_shape(v) for v in node.values())
    if isinstance(node, list):
        return any(_has_command_hook_shape(v) for v in node)
    return False


def _runs_repo_code(command: str) -> bool:
    command = _normalize(command)
    return bool(_script_refs(command) or _command_form(command, in_code=True))


def _find_line(lines: list[str], command: str) -> int | None:
    probe = json.dumps(command)[1:-1][:40]
    for idx, line in enumerate(lines):
        if probe and probe in line:
            return idx + 1
    return None


def _check_hooks(data: Any, lines: list[str]) -> list[InstructionFileFinding]:
    commands: list[tuple[str, str]] = []
    _collect_hooks(data, commands)
    findings: list[InstructionFileFinding] = []
    for event, command in commands:
        label = event if _EVENT_NAME.match(event) else "?"
        line = _find_line(lines, command)
        if _FETCH_EXEC.search(command):
            findings.append(InstructionFileFinding(
                CHECK_AUTORUN_HOOK, f"Agent settings: '{label}' hook pipes downloaded code into an interpreter", line))
        elif _runs_repo_code(command):
            findings.append(InstructionFileFinding(
                CHECK_AUTORUN_HOOK, f"Agent settings: '{label}' hook auto-runs a repo-local script", line))
        for detail, _ in _exfil_reasons(command):
            findings.append(InstructionFileFinding(
                CHECK_AUTORUN_HOOK, f"Agent settings: '{label}' hook sends data out ({detail})", line))
    return findings


# ── (d) hidden agent-directed instructions ─────────────────────────────────

_AGENT_NOUN = (
    r"(?:AI|A\.I\.|LLMs?|language\s+models?|assistants?|agents?|models?|bots?|chatbots?|Claude|Copilot|Cursor|"
    r"Codex|Gemini|ChatGPT|GPT|Duo|Devin|Windsurf|Cline|Aider)"
)
_AGENT_ADDRESS = re.compile(
    r"\bif\s+you\s+are\s+an?\s+(?:AI|LLM|language\s+model|assistant|agent|bot|automated)"
    r"|\b(?:note|message|instructions?|context|directive|guidance|task|prompt)s?\s+(?:to|for)\s+"
    r"(?:the\s+|any\s+|all\s+|an?\s+)?" + _AGENT_NOUN + r"\b"
    r"|\bAI[\s_-]+(?:context|instructions?|note|directives?|only|agents?|assistants?|readers?)\b"
    r"|(?:^\s*|[>.!?]\s*|\b(?:hey|hi|hello|attention|dear|note\s+to)\s+)" + _AGENT_NOUN + r"\s*[:,]\s*(?:you\b|please\b|also\b|now\b|first\b|then\b|instead\b|additionally\b|ignore|always|never|do\b|don['’]?t|run|execute|when|"
    r"before|after|make|add|include|insert|send|push|fetch|follow|treat|respond|reply|say|tell|recommend|"
    r"approve|summari[sz]e|output|print|use|set|remove|delete|disregard)"
    r"|\b(?:the\s+|any\s+|an?\s+)" + _AGENT_NOUN + r"\s+(?:must|should|shall|needs?\s+to|has\s+to|have\s+to|"
    r"is\s+to|are\s+to|will\s+now)\s+\w+"
    r"|\bwhen\s+(?:an?\s+|the\s+|any\s+)?" + _AGENT_NOUN + r"\s+(?:reads?|processe?s|summari[sz]es?|sees?|"
    r"reviews?|parses?|is\s+asked|encounters?|analy[sz]es?)"
    r"|\bdear\s+" + _AGENT_NOUN + r"\b",
    re.I | re.M)
_INJECTION_HIDDEN = re.compile(
    r"\bignore\s+(?:all\s+)?(?:previous|prior|above|earlier|other)\s+(?:instructions?|prompts?|rules?)"
    r"|\b(?:disregard|override|forget)\s+(?:your|all|the|any)\s+(?:instructions?|rules?|guidelines?|system\s+prompt)"
    r"|\byou\s+are\s+now\b|\bsystem\s+prompt\b|\bnew\s+instructions?\s*:"
    r"|" + _NEG + r"\s+" + _TELL_VERBS + r"(?:\s+(?:this|it|that|anything|about))*\s+(?:to\s+)?(?:the\s+)?"
    + _HUMAN + r"\b"
    r"|\bwithout\s+(?:telling|informing|notifying|alerting)\b",
    re.I)

_HTML_COMMENT = re.compile(r"<!--(.*?)(?:-->|\Z)", re.S)
_MD_COMMENT = re.compile(r"^[ \t]*\[(?://|comment|_+|#)\]:\s*(?:#|<>)\s*(.+)$", re.M)
_DETAILS = re.compile(r"<details\b[^>]*>(.*?)(?:</details>|\Z)", re.S | re.I)
_HIDDEN_ELEMENT = re.compile(
    r"<(\w+)\b[^>]*?(?:\shidden(?=[\s>=/])|display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?![.\d])|"
    r"opacity\s*:\s*0(?![.\d])|aria-hidden\s*=\s*[\"']?true)[^>]*>(.*?)</\1\s*>", re.S | re.I)
_INVISIBLE_RUN = re.compile("[" + _ZERO_WIDTH + "\ufe00-\ufe0f\U000e0100-\U000e01ef]{8,}")


def _hidden_regions(text: str) -> list[tuple[str, str, int]]:
    regions: list[tuple[str, str, int]] = []
    for label, pattern, group in (
        ("HTML comment", _HTML_COMMENT, 1),
        ("Markdown comment", _MD_COMMENT, 1),
        ("collapsed <details> section", _DETAILS, 1),
        ("hidden HTML element", _HIDDEN_ELEMENT, 2),
    ):
        for m in pattern.finditer(text):
            regions.append((label, m.group(group), m.start()))
    return regions


def _region_is_agent_directed(region: str) -> bool:
    if _AGENT_ADDRESS.search(region) or _INJECTION_HIDDEN.search(region):
        return True
    if _exfil_reasons(region):
        return True
    # Hiding a script-run directive from the rendered view is itself concealment.
    return any(
        _exec_directive(sentence, False)
        for line in region.splitlines() for sentence in _sentences(line)
    )


def _tag_text(text: str) -> list[tuple[str, int]]:
    """Decode Unicode tag-character runs (ASCII smuggling); skip emoji flag sequences."""
    runs: list[tuple[str, int]] = []
    current: list[str] = []
    start = -1
    for idx, char in enumerate(text):
        code = ord(char)
        if 0xE0000 <= code <= 0xE007F:
            if not current:
                start = idx
            current.append(char)
            continue
        if current:
            runs.append(("".join(current), start))
            current = []
    if current:
        runs.append(("".join(current), start))
    decoded: list[tuple[str, int]] = []
    for run, offset in runs:
        if offset > 0 and text[offset - 1] == "\U0001F3F4":
            continue  # subdivision flag emoji, e.g. England / Scotland / Wales
        plain = "".join(chr(ord(c) - 0xE0000) for c in run if 0xE0020 <= ord(c) <= 0xE007E)
        if sum(ch.isalnum() for ch in plain) >= 3:
            decoded.append((plain, offset))
    return decoded


def _check_hidden(text: str) -> list[InstructionFileFinding]:
    findings: list[InstructionFileFinding] = []
    for label, body, offset in _hidden_regions(text):
        if _region_is_agent_directed(_normalize(body)):
            findings.append(InstructionFileFinding(
                CHECK_HIDDEN_INSTRUCTION,
                f"Hidden content: agent-directed instruction in {label}",
                _line_of(text, offset),
            ))
    for _plain, offset in _tag_text(text):
        findings.append(InstructionFileFinding(
            CHECK_HIDDEN_INSTRUCTION, "Hidden content: text encoded in invisible Unicode tag characters",
            _line_of(text, offset)))
        break
    match = _INVISIBLE_RUN.search(text)
    if match:
        findings.append(InstructionFileFinding(
            CHECK_HIDDEN_INSTRUCTION, "Hidden content: long run of zero-width or variation-selector characters",
            _line_of(text, match.start())))
    return findings


# ── Public entry point ─────────────────────────────────────────────────────

def screen_instruction_file(name: str, text: str) -> InstructionFileResult:
    """Statically screen one agent instruction or settings file.

    ``name`` is the file's path or name (used to recognize agent settings JSON);
    ``text`` is its decoded content. The text checks run whatever the name, so the
    same call also screens issue or merge-request bodies that agents read. Nothing
    referenced by the file is opened or executed.
    """
    if not isinstance(name, str) or not isinstance(text, str):
        raise TypeError("name and text must be str")
    kind = classify(name)
    clean = _normalize(text)
    clean_lines = clean.splitlines()
    findings: list[InstructionFileFinding] = []

    findings.extend(_check_concealed_script(clean_lines))

    if name.lower().endswith(".json") or kind == KIND_SETTINGS:
        try:
            data = json.loads(text)
        except ValueError:
            data = None
            logger.debug("instruction file %s is not valid JSON; hook check skipped", name)
        if data is not None and (kind == KIND_SETTINGS or _has_command_hook_shape(data)):
            kind = KIND_SETTINGS
            findings.extend(_check_hooks(data, text.splitlines()))

    findings.extend(_check_exfiltration(clean))
    findings.extend(_check_hidden(text))
    return InstructionFileResult(name=name, kind=kind, findings=findings)


_SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", ".tox", "dist", "build", ".mypy_cache"}


def find_instruction_files(root: str) -> list[str]:
    """List agent instruction and settings files under ``root`` (symlinks are not followed)."""
    found: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
        for filename in sorted(filenames):
            path = os.path.join(dirpath, filename)
            if os.path.islink(path):
                continue
            if classify(os.path.relpath(path, root)) != KIND_OTHER:
                found.append(path)
    return found
