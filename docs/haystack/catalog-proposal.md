Unsubmitted proposal draft for the current
[`new-integration.yml`](https://github.com/deepset-ai/haystack-integrations/blob/main/.github/ISSUE_TEMPLATE/new-integration.yml)
form. Submission remains held while released installation authority and live
behavioral qualification are unresolved. A maintainer's `approved` label would
be required before any catalog page PR.

Title: `[Integration]: Little Canary text Document screening`

### Stage

Discussion: no integration yet, checking if there's a need

There is an unreleased source prototype; the published package lacks this
Haystack component. This draft uses the discussion stage to avoid representing
the prototype as a released, adopted integration.

### Integration or project name

Little Canary

### Integration type

Custom Component

### Published package or repo (if it exists)

https://pypi.org/project/little-canary/

https://github.com/hermes-labs-ai/little-canary

Little Canary 0.5.1 is published; the Haystack adapter is not included in that
release. Add the exact public source link only after source publication.

### Need or proof of use

Haystack users may want to screen untrusted text Documents immediately before
indexing with a separately configured, powerless canary model and explicit
coverage receipts. Native metadata routing can enforce a supplied decision;
it does not itself generate this behavioral observation.

Our local prototype runs a real Haystack 3.6.0 Pipeline with an in-memory
DocumentWriter. Controlled synthetic checker results verify that strict policy
admits only complete, exercised, zero-risk checks and holds flag, block,
degraded, invalid, unsupported, and unexercised inputs. The source recipe also
shows that quoted security discussion can be structurally blocked. These are
our development tests, not outside use or a detection benchmark. The existing
local behavioral backend was unavailable, so incremental behavioral value is
not yet verified.

We are asking whether this narrow component would be useful to the community
before requesting a listing. A released installation path and linked runnable
source would accompany a later ready proposal.

### Short description

An optional Document component at one pre-index boundary. Strict policy routes
only complete, exercised, zero-risk results to `documents`; other outcomes go
to `held`. Advisory policy forwards all Documents with visible limitations.
The component preserves Document identity and metadata. It screens only text
content and does not authenticate documents, compare detector accuracy, or
control downstream tools and other branches.

Affiliation: Little Canary is maintained by Hermes Labs. This proposal draft
was prepared by agents under the owner's direction. It contains no outside
adoption claim.
