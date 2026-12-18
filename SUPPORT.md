# Get help with Little Canary

[Ask a usage question](https://github.com/hermes-labs-ai/little-canary/issues/new?template=question.md)
if a command, screening result or integration is unclear. GitHub issues are
public. Use a fictional example and leave out real prompts, logs, personal
data and credentials.

**Suspect a vulnerability?** Email [roli@hermes-labs.ai](mailto:roli@hermes-labs.ai)
privately. See the [security policy](SECURITY.md#reporting-a-vulnerability)
for what to include. Keep the report out of public issues.

## Check what ran

Run `little-canary --version` to identify your installed version.
`little-canary demo` replays recorded cases offline. It cannot tell you
whether your live backend or host integration is working.

For example, if a host continued after a flag, check the
[host capability matrix](docs/host-capability-matrix.md) for your version.
A host can show a warning even when it cannot stop a request. Include the
host version, the status you saw and the action you expected in your question.

- [Read the installation guide](https://littlecanary.ai/docs) for a first run.
- [Report a bug](https://github.com/hermes-labs-ai/little-canary/issues/new?template=bug_report.md)
  with steps to reproduce it and the expected and actual results.
- [Request a feature](https://github.com/hermes-labs-ai/little-canary/issues/new?template=feature_request.md)
  with the use case and the change you need.

## Help with a production integration

Questions and bug reports are free. There is no guaranteed response time.
If you want Hermes Labs to investigate a specific integration failure as
paid engineering work, [request a written quote](https://hermes-labs.ai/?lead_origin=little-canary-integration#written-brief).
Describe the host, what happened and what it blocks. Leave out files, links
and private data. The inquiry makes no commitment.
