# Screen user text before a Microsoft Agent Framework model call

Register this middleware on a Python agent to check the user-message text
present on each chat request. Little Canary can stop a request with an unsafe
verdict before the model is called. Your application receives the check
result and reasons for skipped user content through the observation callback.

Install Python 3.11 or later and fetch this directory from the Little Canary
repository. From the directory, install the tested dependency versions:

```sh
python -m pip install 'agent-framework-core==1.26.0' 'little-canary==0.5.1'
```

Create the middleware next to your configured Agent Framework client:

```python
from agent_framework import Agent
from little_canary import SecurityPipeline

from middleware import make_screening_middleware

pipeline = SecurityPipeline(enable_canary=False)
screening = make_screening_middleware(pipeline.check, print)
agent = Agent(client=client, middleware=[screening])
```

The setup above only exercises the structural filter. Its observation records
canary coverage as `disabled`. Replace `print` with your application's
observation function. The example keeps message content out of these
observations. Review [Little Canary's model-backed setup](../../README.md#go-live-run-your-own-canary)
before turning on a model-backed canary. That setup sends the checked text
to the backend you configure.

Unsafe results always raise `agent_framework.MiddlewareFailure`, including
unsafe results with degraded or malformed coverage. A safe degraded verdict or
an unavailable check allows the original request to continue by default and
emits a coverage observation. Checker exceptions and invalid verdicts count
as unavailable. Set `block_on_degraded=True` to stop in these cases.
An allowed advisory is visible as `advisory_flagged`. The callback receives
coverage fields and the flag. If the callback fails, the log records the
exception type and routing still follows the verdict.

The middleware joins nonempty user-message text in request order with a
newline and calls the checker once. This can include prior user turns present
on the request and is subject to the configured Little Canary input length
limit. It leaves model messages untouched and marks non-text user content
as unscreened. Tool authorization remains with the host.

## Run the offline checks

```sh
python -m pip install pytest
python -m pytest -q test_middleware.py
```

The checks use installed Agent Framework dispatch and an in-process fake
model. They exercise the model-call boundary and coverage records with benign
inputs. Hermes Labs maintains this example. [Integration track and maintainer guidance](https://github.com/microsoft/agent-framework/issues/8218#issuecomment-6448165232)
