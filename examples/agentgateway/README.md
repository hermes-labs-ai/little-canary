# Audit one request field in agentgateway

This Hermes Labs example connects standalone agentgateway 1.8.1 to Little Canary 0.5.2 on loopback. The example defaults to audit with a scripted OpenAI-compatible model. It uses synthetic text and needs no provider credentials.

The adapter reads `body.messages[0].content` on the gateway's `/request` webhook. It checks a single normalized `user` message with nonblank UTF-8 text of at most 4,000 bytes. It posts only that string as `{"text":"…"}` to Little Canary's local `/check`. The gateway constructs the normalized string, which can combine text from the original message. Coverage ends at that string. Images, tool-call data, other messages, and model output are outside the example's scope.

## Run the local replay

Use Python 3.12 and an [agentgateway 1.8.1 release asset](https://github.com/agentgateway/agentgateway/releases/tag/v1.8.1). The macOS arm64 commands below verify the asset used in the test. Use the matching asset and checksum for another architecture.

```sh
curl -fL https://github.com/agentgateway/agentgateway/releases/download/v1.8.1/agentgateway-darwin-arm64 -o agentgateway
printf '%s  %s\n' '90351959e1d9ebf8f78eec915ea15100ef1d90eac2cbae5bb764e55aba5ce945' 'agentgateway' | shasum -a 256 -c
chmod u+x agentgateway
./agentgateway --validate-only --file examples/agentgateway/gateway.json
python3.12 examples/agentgateway/replay.py ./agentgateway
```

The replay starts the actual gateway binary with loopback listeners and ephemeral ports. The fixture checker supplies known verdicts. The scripted model counts `/v1/chat/completions` calls and checks the messages it received. The replay also measures warmed request latency for disabled and audit runs. Those timings include local HTTP and fixture work. They are specific to the machine and run.

| Inspection | Adapter result | Gateway with `action: audit` and `failureMode: failOpen` |
| --- | --- | --- |
| `clean` | Safe, both behavioral checks exercised, zero measured risk and no flag | Forwards the original request |
| `withheld` | Unsafe verdict, or an exercised check with a flag or positive risk. The adapter returns a reject action. | Audits the reject action and forwards the original request |
| `unavailable` | The adapter could not read the webhook payload, a checker call is active, or the checker fails, times out, or returns incomplete or invalid coverage. The adapter returns HTTP 503. | Forwards the original request after the webhook error |
| `unsupported` | The decoded webhook payload falls outside the supported message shape or text limit. The adapter skips the checker. | Forwards the original request |

The adapter logs `inspection=<state>` without prompt or verdict text. A gateway deadline can arrive before an adapter status. The replay shows the later inspection separately from the original routing outcome. With `failureMode: failClosed`, a webhook error or gateway deadline yields HTTP 503 even in audit mode. Set the webhook's `action` to `reject` to enforce `withheld`. The explicit reject control sends HTTP 403 and the scripted model receives zero calls. Unsupported input remains a pass action. [Agentgateway webhook contract](https://agentgateway.dev/docs/standalone/latest/documentation/llm/prompt-guards/webhooks/).

The adapter admits one checker call at a time. When the adapter's wait expires, it reports `unavailable` and keeps the inspection slot until that checker exchange ends. A second supported request received while the slot is occupied reports `unavailable` without calling the checker. The replay exercises both failure policies, recovery when the checker responds again, and removal while an exchange is still active. If the checker stops responding, restore or restart the private checker service to clear the active connection. The adapter can stop while the exchange is active.

## Exercise the pinned local canary

With [Ollama 0.40.22](https://github.com/ollama/ollama/releases/tag/v0.40.22) listening on `127.0.0.1:11434`, install `qwen2.5:1.5b` with `ollama pull qwen2.5:1.5b` (without it every inspection is `unavailable`) and verify that its full digest reported by `/api/tags` is `65ec06548149b04c096a120e4a6da9d4017ea809c91734ea5631e89f96ddc57b`. The replay checks the digest before and after the call. Use a fresh Python 3.12 environment for the released Little Canary package.

Use a local Ollama service you control. The replay connects to that existing service and relies on its reported version and model digest. Ollama handles the synthetic text and its own network settings.

```sh
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install little-canary==0.5.2
NO_PROXY=127.0.0.1 no_proxy=127.0.0.1 python examples/agentgateway/replay.py ./agentgateway --live
```

The extra control sends one synthetic inventory note through agentgateway, the adapter, and the real Little Canary HTTP checker in `block` mode. The production-model stand-in stays scripted. The result reports the one local Ollama `/api/chat` call, its inspection outcome, the HTTP result, and the downstream call count.

## Wire or remove the adapter

[`gateway.json`](gateway.json) points the `local-stub` model at `127.0.0.1:14001` and its request webhook at `127.0.0.1:14002`. To run those fixed ports with your own local synthetic model stub, start the Little Canary checker and the adapter in separate terminals, then start the gateway with the configuration file.

```sh
NO_PROXY=127.0.0.1 no_proxy=127.0.0.1 \
  little-canary serve --port 18421 --mode block --canary-model qwen2.5:1.5b --timeout 2.5
python3.12 examples/agentgateway/webhook.py --port 14002 --checker-port 18421 --timeout 3
./agentgateway --file examples/agentgateway/gateway.json
```

The sample gives the gateway a four-second webhook deadline and the adapter a three-second wait for the checker result. Set the adapter wait below the gateway deadline so an unavailable inspection can be recorded before the gateway routes the request. Keep the checker and the adapter bound to loopback. To remove the example, remove its request webhook from the model configuration, restart the gateway, and stop the adapter and checker. The uninstall control confirms that the original message still reaches the scripted model and that the checker and webhook listeners have closed.
