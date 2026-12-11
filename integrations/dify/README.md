# Little Canary for Dify

Little Canary is a workflow tool that inspects text for structural risk signals.
Use it as a Tool node before an LLM or another step that consumes untrusted text.
The plugin runs the structural filter from the released Little Canary 0.5.1
package. It has no model, API credentials, or external API requirements.

## Setup and use

1. Install Little Canary in Dify 1.20.0 or later. On a self-hosted instance you
   can also install a local `.difypkg` if your deployment permits local packages.
2. Add the **Inspect text structure** Tool node and map the text you wish to check.
3. Use **If/Else** with the `blocked` Boolean to route `true` to a hold or review
   branch. `reasons` contains the structural finding labels. Route tool errors
   to a hold or handle them through your workflow's error policy.

Plain text such as `The orchard opens in May.` returns `blocked: false` and an
empty `reasons` list. A text value longer than 4,000 characters returns
`blocked: true` and a length reason. Missing, blank, or non-text inputs fail
validation.

A `false` result means this check found no structural signal in the input.
The plugin can miss unsafe inputs and flag benign ones. The workflow owns
routing and downstream actions. See the [privacy statement](PRIVACY.md) for data
handling and the [source repository](https://github.com/hermes-labs-ai/little-canary)
for implementation and issue reporting.

## Build

From the Little Canary repository root, run
`dify plugin package integrations/dify -o little_canary.difypkg` with the Dify Plugin CLI.

Apache-2.0. Maintained by Hermes Labs. Contact `roli@hermes-labs.ai`.
