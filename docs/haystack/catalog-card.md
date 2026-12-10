---
layout: integration
name: Little Canary
description: Opt-in screening of text Documents with explicit behavioral coverage and held-document routing before a Haystack index writer.
authors:
    - name: Hermes Labs
      socials:
        github: hermes-labs-ai
pypi: https://pypi.org/project/little-canary/
repo: https://github.com/hermes-labs-ai/little-canary/tree/main/docs/haystack
report_issue: https://github.com/hermes-labs-ai/little-canary/issues
type: Custom Component
version: Haystack 3.6
toc: true
---

**Unsubmitted source draft.** The published 0.5.1 wheel does not contain this
component. Release availability and a maintainer-approved proposal are required
before using this page as a catalog contribution.

### **Table of Contents**

- [Overview](#overview)
- [Installation](#installation)
- [Usage](#usage)
- [License](#license)

## Overview

`DocumentCanary` is an optional text Document component placed immediately
before an index writer. It combines Little Canary's structural checks with an
optional powerless canary-model probe. Strict policy admits only complete,
exercised, zero-risk results. Flags, blocks, unavailable screening, unsupported
content, and unexercised coverage go to `held`. Advisory policy forwards all
documents while reporting limitations. The component never edits Documents or
their metadata.

Only `Document.content` is screened. Metadata, non-text content, other pipeline
branches, later generation, and tool execution are outside this boundary. This
is an experimental risk sensor, not authentication or a security guarantee.

## Installation

For this unreleased prototype, run from the integration's source checkout using
Python 3.11 or later:

```sh
python -m pip install -e . 'haystack-ai==3.6.0'
```

The base installation does not require Haystack. Live behavioral screening
requires an existing local model backend; the example below runs without one
and explicitly reports unexercised coverage.

## Usage

This integration introduces one component, `DocumentCanary`:

```python
from haystack import Document, Pipeline
from haystack.components.writers import DocumentWriter
from haystack.document_stores.in_memory import InMemoryDocumentStore
from little_canary.haystack import DocumentCanary

store = InMemoryDocumentStore()
pipeline = Pipeline()
pipeline.add_component("screen", DocumentCanary(pipeline_options={"enable_canary": False}))
pipeline.add_component("writer", DocumentWriter(store))
pipeline.connect("screen.documents", "writer.documents")
result = pipeline.run({"screen": {"documents": [Document(id="example", content="A synthetic report.")]}})
assert result["writer"]["documents_written"] == 0
assert result["screen"]["reports"][0]["state"] == "unexercised"
assert result["screen"]["held"][0].id == "example"
```

The runnable synthetic native-routing comparison, explicit live opt-in, and
coverage limitations are in the integration README. Local controlled routing
tests are development evidence, not outside adoption or a detection benchmark.
The recorded local canary run added exercised model-response risk metadata to
native supplied-metadata routing: the native route indexed all three synthetic
documents, while strict screening indexed the benign report and held the
override and quoted security discussion. The quoted discussion is a benign
false block. Both held texts also structurally block, so this does not establish
additional detection beyond structural checks. Exact source/fixture hashes,
backend/model digest, verified context capacity, settings, and latency are in
`live-observation.json`.

## License

Apache-2.0; see the Little Canary repository's `LICENSE`.
