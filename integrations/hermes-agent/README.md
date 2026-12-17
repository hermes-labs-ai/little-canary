# Little Canary for Hermes Agent

Little Canary screens Hermes Agent user turns with structural checks and a local
powerless canary model. A BLOCK verdict withdraws downstream tool access for
that turn. The original prompt still reaches Hermes's model.

With Hermes Agent 0.21.3 or later, local Ollama, and `qwen2.5:1.5b`:

```bash
ollama pull qwen2.5:1.5b
hermes plugins install little-canary
hermes plugins enable little-canary
hermes plugins list
```

The catalog entry installs this directory at a reviewed commit. The directory
bundles Little Canary's runtime and compatible `requests` dependency. It runs
inside Hermes; it does not require the separate `little-canary serve` adapter.

If the entry is absent, check `hermes plugins search little-canary`. The catalog
entry for Hermes Agent 0.23.6 installs plugin version 0.4.0. The PyPI package
is installed separately.

Set `LITTLE_CANARY_MODEL` in the Hermes Agent process environment to an installed Ollama tag to select the sacrificial model, for example `LITTLE_CANARY_MODEL=gemma3:1b`. The default remains `qwen2.5:1.5b`. The model receives no tools; selecting a model does not grant it any host authority.

### Ollama on the Docker host

For a source build with Docker-host support, set
`LITTLE_CANARY_OLLAMA_DOCKER_HOST=1` in the Hermes Agent process environment
before starting the agent. Use this when the container already reaches your
Ollama service at `http://host.docker.internal:11434`. When behavioral screening
runs, Little Canary sends the user message to that service directly, with
environment proxies and redirects disabled. The default remains
`http://localhost:11434` inside the agent runtime.

In [Fox in the Box v0.9.0 containers](https://github.com/fox-in-the-box-ai/fox-in-the-box/blob/62ea9535fd205279a8383d10b81ec487aa550650/packages/integration/scripts/run-with-env.sh),
the gateway and WebUI read `/data/config/hermes.env` at startup. Add the setting
there and apply it at the next restart of the Hermes service you use.

The `pre_llm_call` hook screens the current user message once and can add a
bounded warning. It cannot prevent the prompt from reaching the model. On a
genuine BLOCK, `pre_tool_call` refuses downstream tools for that turn. If
screening is unavailable, the plugin leaves tools available and reports
degraded coverage. `on_session_end` clears the session's stored decisions.

For setup, verification and behavior, read the
[Little Canary Hermes Agent guide](https://littlecanary.ai/docs/integrations/hermes-agent).
