# Security Policy

## Supported Versions

Security fixes target the latest stable release. Upgrade older installations
using [GitHub Releases](https://github.com/hermes-labs-ai/little-canary/releases/latest)
or [PyPI](https://pypi.org/project/little-canary/).

## Reporting a Vulnerability

**Do not open a public GitHub issue for security vulnerabilities.**

Report vulnerabilities privately by email to `roli@hermes-labs.ai`.

### What to Include

- Description of the vulnerability
- Steps to reproduce
- Potential impact
- Suggested fix (if any)

### Response expectations

Reports are handled on a best-effort basis. This project does not currently
promise a fixed acknowledgment or resolution service level.

### Disclosure Policy

We follow coordinated disclosure. After a fix is released, we will:
- Publish a GitHub Security Advisory
- Credit the reporter (with consent)
- Update the CHANGELOG

## Security Design Notes

Little Canary is a security risk sensor with a **fail-open** design: if an enabled canary or configured analysis dependency fails, routing may still return `safe=True`. The same result is marked `degraded=True`, reports the failed coverage state, and leaves the unavailable risk measurement as `null`. Treat degraded traffic as uninspected pass-through, not as a clean security verdict. Deployments should use `pipeline.health_check()` at startup and monitor readiness and degradation.

Little Canary gives the canary a text-in/text-out role. The host remains
responsible for tool permissions, credential isolation and enforcement. See
the [host capability matrix](docs/host-capability-matrix.md) for the coverage of
each integration. Use the library boundary alongside operating-system and host
controls.

The selected Ollama or OpenAI-compatible endpoint receives the input text.
An optional judge receives the input and the canary response. Treat remote
endpoints as data recipients and configure them through a trusted operator.
The default pipeline omits raw canary responses and signal evidence from
callback and serialized layer snapshots. Low-level probe and analysis objects
may include these fields. Optional audit logs store input hashes and verdict
metadata. Store audit and analysis data in access-controlled locations.

`little-canary serve` is a loopback HTTP adapter for trusted local callers. It
has no authentication or TLS. Keep it off public interfaces. If you expose it
through a proxy, enforce authentication, access and request limits there.

For networked deployments, use a [maintained Python release](https://devguide.python.org/versions/)
and current resolved HTTP dependencies. Python 3.9 remains installable for
legacy integrations. It cannot install the current security fixes for
[Requests](https://pypi.org/project/requests/2.33.0/) and
[urllib3](https://pypi.org/project/urllib3/2.8.0/).
