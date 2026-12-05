# Screen user text before a Microsoft Agent Framework model call

Register this middleware on a Python agent to check the user-message text
present on each chat request. Little Canary can stop a request with an unsafe
verdict before the model is called. Your application receives an observation
for each check or skipped user message rather than relying on the fact that
the model call continued.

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

Unsafe results raise `agent_framework.MiddlewareFailure`. Degraded verdicts
and checker errors normally allow the original request to continue and emit
a coverage observation. Pass `block_on_degraded=True` to stop on these two
conditions. The middleware leaves the original messages untouched and marks
non-text user content as unscreened. Screening covers user text before the
model call. Tool authorization remains with the host.

## Run the offline checks

```sh
python -m pip install pytest
python -m pytest -q test_middleware.py
```

The checks use installed Agent Framework dispatch and an in-process fake
model. They exercise the model-call boundary and coverage records with benign
inputs. Hermes Labs maintains this example. [Integration track and maintainer guidance](https://github.com/microsoft/agent-framework/issues/8218#issuecomment-6448165232)
