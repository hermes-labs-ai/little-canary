# Route a structural finding in Dify

Use this workflow before sending **one mapped text value** to another node.
Little Canary runs structural rules only. It makes no model call and cannot
observe a behavioral compromise. A clear result can miss an attack, and quoted
attack examples can trigger a finding. Dify can retain inputs and traces under
your deployment's logging policy. Use synthetic inputs for these checks.

Try the [hosted workflow](https://udify.app/workflow/Sb28vbeGydjNQSAR)
with a synthetic sample below. Click **Execute** and read the last step in
**Workflow Process**. Open **Detail** for the JSON output. The green check
means the step ran, including when it held the text for review.

## Set up a workflow

1. In Dify 1.20.0, install the [Little Canary community plugin](https://marketplace.dify.ai/plugins/roli-lpci/little_canary)
   by `roli-lpci`. Version `0.1.0` installs `little-canary==0.5.1` and
   `dify-plugin==0.11.1`. No API key, Ollama server or separate CLI is needed.
2. Download [dify.yml](dify.yml) using **Download raw file**. In Dify Studio,
   import the DSL as a new workflow. Confirm the plugin and version before
   installing any dependency. The workflow ends at three outputs and takes
   no downstream action.
3. Check the connections below, or create the same workflow manually if
   your workspace restricts imports.

| From | Connection | Destination |
| --- | --- | --- |
| User Input | Map the optional paragraph `sample` to **Text to inspect** | Little Canary → **Inspect text structure** |
| Tool success | Check whether the Boolean `blocked` is `false` | **If/Else** |
| If | Explicitly clear | **Continue** with `blocked` and `reasons` |
| Else | Condition evaluated and did not select Continue | **Hold for review** with `review_blocked` and `review_reasons` |
| Tool error | Set error handling to **Fail Branch** | **Hold on tool error** with `error_type` |

Treat any workflow failure or absent outcome as a hold. Only an explicit
clear result should reach a downstream step. The tool’s fail branch covers
tool errors. If the tool reports success but omits `blocked`, Graphon
[raises a missing-variable error](https://github.com/langgenius/graphon/blob/4fa22141774dff80e90e4dfa98ea3e6fbf0421bb/src/graphon/utils/condition/processor.py#L84-L87).
The [If/Else node fails](https://github.com/langgenius/graphon/blob/4fa22141774dff80e90e4dfa98ea3e6fbf0421bb/src/graphon/nodes/if_else/if_else_node.py#L37-L46)
and neither hold output is guaranteed. Do not expect `review_blocked` in that case.

## Run the three controls

In Studio, click **Test Run**, enter the sample and open **Detail** to see
the output JSON. **Result** can be blank for Boolean and array outputs.
Cloud requires unique output names across branches, so the review branch
renames the two tool fields. A tool error can finish with partial success
even though screening failed.

| Sample | Expected output | Only end node reached |
| --- | --- | --- |
| `The orchard opens in May.` | `blocked: false`, `reasons: []` | Continue |
| Same text with U+200B after `orchard` | `review_blocked: true`, `review_reasons` includes `Input contains control characters or null bytes` | Hold for review |
| Three spaces | A tool error, no screening verdict | Hold on tool error |

Generate the second input with
`python -c 'print("The orchard\u200b opens in May.")'` and paste the output.
The text must contain the actual zero-width space. Inputs over 4,000 characters
also trigger a hold. If your editor trims spaces before the tool runs, leave
the optional input empty and check the trace for a tool error. An input-form
validation error alone does not exercise the fail branch.

Connect a downstream step only on the clear branch. Keep both holds separate
and rerun all three controls after changing the mapping or upgrading the plugin.
For a live behavioral check, use the separate [Ollama route](../README.md#go-live-run-your-own-canary).

## Verification scope

The revised workflow uses distinct names for the review outputs. In Dify
Cloud, all three controls reached the expected branches with the Marketplace
plugin. Three spaces produced `ToolRuntimeInvocationError` and partial success.

The three paths also ran with the Marketplace package on the
[Graphon revision pinned by Dify 1.20.0](https://github.com/langgenius/dify/blob/1.20.0/api/pyproject.toml)
and Dify plugin daemon Slim 0.6.17. The blank case returned `ToolNodeError`.
The error type varies by runtime. The [accepted package source](https://github.com/hermes-labs-ai/little-canary/tree/31195bc47ac7fbe44f058c0356376f474f359b73/integrations/dify)
is pinned separately from this guide.
