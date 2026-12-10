Title: Little Canary: local text admission for Open WebUI
Type: Function / Filter
Version: 0.1.0
License: Apache-2.0
Source attachment: little_canary_filter.py

I maintain Little Canary at Hermes Labs. This optional filter screens plain-text
user and tool messages at Open WebUI 0.14.0's provider-request hook, including
later tool-loop calls. It uses released Little Canary 0.5.1 in process and an
already installed operator-controlled loopback Ollama model. It never downloads
models or starts a service.

Strict mode holds flags, blocks, unavailable or incomplete checks, unsupported
content shapes, and oversized selected text. It continues only after complete
exercised zero-risk coverage. Advisory mode continues with visible state and
coverage limits. A `safe` boolean or a skipped behavioral check is insufficient
to establish a clean result.

Review the source before importing it into Settings > Functions as an admin.
Configure its Valves, explicitly enable it, activate it, and attach it only to
an intended model. Keep Global off. The local backend must live in the host's
own loopback network namespace. The filter refuses redirects and proxy
inheritance. Its local model context must meet the declared conservative budget;
missing context information holds the request.

Coverage is limited to non-empty plain string user/tool messages present at that
hook, joined to at most 4,000 characters. Other roles, attachments, non-text
content, tool arguments, model replies, and tool execution are outside scope.
It cannot undo a tool that already ran. It does not send selected text to a
third-party scanner or include prompts/model responses in its status notices.
The normal host and local backend retain their own storage settings.

Qualification used the real pinned host loader, isolated SQLite activation and
model scope, and request dispatcher with controlled routing fixtures. Local-model
observations are separate from those controlled results. The benign quoted
security fixture was structurally blocked: that is a false block, with behavioral
coverage skipped. This is a risk sensor with false positives and misses, not a
security guarantee, full-server/browser certification, or an efficacy benchmark.

Rollback: deactivate the Function and remove its model attachment. The source is
Apache-2.0: https://github.com/hermes-labs-ai/little-canary

This listing is self-published by the maintainer and does not imply Open WebUI
endorsement, independent security review, or outside adoption. Implementation
and this text were prepared with AI assistance.
