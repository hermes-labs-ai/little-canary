"""An explicit stdin screening command for the LLM CLI."""

import sys

import click
from llm import hookimpl

MAX_INPUT_CHARS = 4_000
MAX_INPUT_BYTES = 4 * MAX_INPUT_CHARS


def _read_stdin() -> str:
    stream = sys.stdin.buffer
    if stream.isatty():
        raise click.UsageError("Pipe or redirect UTF-8 text to stdin.")
    try:
        data = stream.read(MAX_INPUT_BYTES + 1)
        if len(data) > MAX_INPUT_BYTES:
            raise click.UsageError(f"Stdin exceeds {MAX_INPUT_BYTES} bytes.")
        text = data.decode("utf-8")
    except (OSError, UnicodeError):
        raise click.UsageError("Stdin must contain readable UTF-8 text.") from None
    if not text.strip():
        raise click.UsageError("Stdin must contain non-empty text.")
    return text


@click.command("little-canary")
@click.option("--stdin", "from_stdin", is_flag=True, help="Screen text from piped or redirected stdin.")
@click.option("--model", default="qwen2.5:1.5b", show_default=True, help="Installed local Ollama GGML model.")
@click.option(
    "--timeout",
    type=click.IntRange(1, 120),
    default=10,
    show_default=True,
    help="Seconds for the entire Ollama exchange, including the version check.",
)
@click.option(
    "--ollama-port",
    type=click.IntRange(1, 65535),
    default=11434,
    show_default=True,
    help="Port of Ollama on 127.0.0.1.",
)
@click.pass_context
def screen_stdin(ctx: click.Context, from_stdin: bool, model: str, ollama_port: int, timeout: int) -> None:
    """Screen text you supply on stdin and report the outcome."""
    if not from_stdin:
        raise click.UsageError("Pass --stdin and pipe or redirect the text to screen.")
    text = _read_stdin()
    try:
        from llm_little_canary_ollama import LoopbackOllamaProbe

        from little_canary import SecurityPipeline

        pipeline = SecurityPipeline(max_input_length=MAX_INPUT_CHARS, mode="block")
        pipeline.canary_probe = LoopbackOllamaProbe(model=model, port=ollama_port, timeout=timeout)
        verdict = pipeline.check(text)
    except Exception:
        click.echo("DEGRADED")
        ctx.exit(3)

    if not verdict.safe:
        click.echo("WITHHELD")
        ctx.exit(1)
    if verdict.degraded or verdict.canary_status != "exercised" or verdict.analysis_status != "exercised":
        click.echo("DEGRADED")
        ctx.exit(3)
    if verdict.advisory is not None and verdict.advisory.flagged:
        click.echo("WITHHELD")
        ctx.exit(1)
    click.echo("PASS")


@hookimpl
def register_commands(cli: click.Group) -> None:
    cli.add_command(screen_stdin)
