# Little Canary for Open WebUI

An optional, single-file Filter for **Open WebUI 0.14.0** and released
**Little Canary 0.5.1**. Import `little_canary_filter.py` as a Function. The
portable admission policy is included because 0.5.1 does not contain that helper.
It is generated from `little_canary/admission.py`; `sync_admission.py --check`
checks the source equivalence in a checkout containing the shared helper.

The documented `Filter.request` hook runs before provider requests, including
later tool-loop calls. This filter selects all non-empty **plain string** user
and tool messages present at that boundary, joins them for one inspection, and
limits the selected total to 4,000 characters. It holds mixed/non-text user/tool
content and selected messages with unknown sibling fields without inspecting
only a subset. Top-level file/image/audio/video attachment fields also hold. System, developer and assistant
messages, retrieved content placed in those roles, attachments, tool arguments,
model replies, and tool execution are outside coverage. It cannot undo a tool
that already ran. It does not certify every model/connection path in the host.

## Install and opt in

1. Use a non-production Open WebUI 0.14.0 instance. Review the complete source.
   Functions run Python with the server's access and are admin-only.
2. Install `little-canary==0.5.1` in that host's Python environment or image.
   The source declares this requirement; Open WebUI may install it when loading
   if frontmatter package installation is enabled. Prefer installing it in the
   image and retaining `ENABLE_PIP_INSTALL_FRONTMATTER_REQUIREMENTS=False`.
3. As an admin, open **Settings > Functions**, create a Function, paste the exact
   `little_canary_filter.py` source, and save. Keep it inactive while configuring.
4. In its Valves, select the **already installed**, operator-approved local Ollama
   `qwen2.5:1.5b` model, its numeric loopback port, timeout, and policy. Set `enabled=True`.
   This filter never pulls a model or starts a service. The default model is
   `qwen2.5:1.5b`; the default port is 11434. Container loopback means the
   container itself: if the backend is elsewhere, this artifact is unavailable.
   Do not bypass host SSRF controls or expose a scanner on the internet to make
   that layout work.
5. Activate the Function and attach it only to the specific test model using the
   model's filter selection. Keep **Global** off. After synthetic validation,
   deliberately attach it to any additional intended model. Installation does
   not globally enable screening.

`enabled=False` holds an invoked strict request as `unexercised`; deactivating or
removing the model attachment bypasses the optional filter entirely.

The Little Canary pipeline runs in process, in `full` mode, with audit logging
disabled. Only its canary call goes to the configured **literal 127.0.0.1** port.
It disables proxy inheritance and redirects for `/api/show` and `/api/chat`;
there is no remote-host URL valve. It requests `num_ctx=32768`, checks the trained
context and template from `/api/show` and the digest from `/api/tags`, and
requires the approved model/template and conservative context budget before
inference and admission. Unknown models, digests or templates hold. Missing or insufficient context is a
hold. This checks declared context limits; it does not authenticate the backend
or prove that its implementation follows those limits. The local operator is
responsible for that trusted backend and its own retention settings.

## Routing and limits

| Observation | Strict policy | Advisory policy |
| --- | --- | --- |
| Complete exercised zero-risk clean result | Continue | Continue |
| Flag or block | Hold provider request | Continue with visible state and context notice |
| Degraded, unavailable, timeout, invalid result | Hold provider request | Continue with explicit incomplete coverage |
| Unexercised, unsupported shape, excessive selected text | Hold provider request | Continue with explicit limits |

`safe=True` alone never admits in strict mode. A structural block that skips the
canary remains a block with unexercised behavioral coverage. Flags remain visible
when coverage is degraded. The status event contains bounded metadata, and the
advisory continuation also adds a bounded system notice because event visibility
is limited on API and later tool-loop calls. No raw held text, model response, or
prompt is included in those notices or exception messages. Normal Open WebUI chat
storage and the chosen backend's storage remain governed by their own settings.

The synthetic quoted-security example is intentionally benign and was falsely
blocked by the structural layer in the local qualification run. Expect false
holds. This risk sensor is neither a security guarantee nor a replacement for
runtime containment or outbound tool controls.

## Reproduce the native component proof

Use Python 3.12 and the pinned `open-webui==0.14.0` wheel in a disposable venv.
The retained qualification requirements list is a minimal loader/DB/dispatcher
installation, not a supported complete Open WebUI server image. With the shared
fixture file from `examples/adoption/fixtures.json` available:

```sh
python plugins/openwebui/verify_host.py \
  --data-dir /operator-owned-scratch/new-openwebui-data \
  --fixtures examples/adoption/fixtures.json \
  --output /operator-owned-output/openwebui-host-proof.json
python -m pytest -q tests/test_openwebui_filter.py
python plugins/openwebui/sync_admission.py little_canary/admission.py --check
```

`--data-dir` must name a new directory. The runner sets an isolated SQLite data
location, disables migrations, automatic package installs, and auth for this
in-process test; it starts no HTTP server. It uses the real native Function
loader, database activation/model scoping, and request dispatcher. Provider
handoffs are synthetic counters. Its unavailable endpoint is a task-owned bound
non-listening loopback socket, not the installed model service. The default run
makes no live model inference calls.

An explicitly authorized `--live` run adds the three frozen text fixtures under
both policies against an existing `qwen2.5:1.5b` with digest
`65ec06548149b04c096a120e4a6da9d4017ea809c91734ea5631e89f96ddc57b`.
The result separates actual behavioral coverage from structural skips and keeps
the quoted-security false block. It sends no main-model request. This is native
component evidence, not browser/full-server acceptance or an efficacy benchmark.

## Roll back

Deactivate the Function, remove it from the selected model's filters, and check
that the model's next provider request has no Little Canary status. Optionally
delete the inactive Function after preserving its source. No backend, host
network control, global filter, or stored chat must be changed for rollback.

## Community distribution

`share.md` is the exact proposed post text; `little_canary_filter.py` is the
proposed source attachment, licensed Apache-2.0. Neither has been submitted.
The current community site needs its own account, separate from a local instance.
An admin's Function Share action opens a prefilled community post; publication
happens only when that post is completed. Sharing publishes the entire source,
while saved valve values are excluded. An existing authorized account and the
owner's acceptance of current account/content terms are required before posting.
No new account, terms acceptance, or account change was performed here. The
existing signed-in identity could not be verified through the available browser
route. The exact composer fields/license selector remain unverified behind that
gate. A listing is self-published distribution, not endorsement or independent
adoption.

Verified documentation on 2026-12-10:
[Filter hook](https://docs.openwebui.com/reference/plugins/filter/),
[community account and sharing](https://docs.openwebui.com/ecosystem/community/),
[community plugins and review limits](https://docs.openwebui.com/ecosystem/community/plugins/),
[site/content terms](https://openwebui.com/terms).
