"""CLI discovery and explicit demo-mode dispatch tests."""

import argparse
from unittest.mock import patch

import pytest

from little_canary import __version__
from little_canary.cli import (
    DEFAULT_CANARY_TIMEOUT,
    TIMEOUT_ENV_VAR,
    _default_timeout,
    main,
    timeout_type,
)


def test_version_is_discoverable(capsys):
    with pytest.raises(SystemExit) as exc_info:
        main(["--version"])

    assert exc_info.value.code == 0
    assert capsys.readouterr().out.strip() == f"little-canary {__version__}"


def test_bare_demo_defaults_to_offline_replay():
    with (
        patch("little_canary.demo.run_replay", return_value=0) as replay,
        patch("little_canary.demo.run_live") as live,
    ):
        exit_code = main(["demo"])

    assert exit_code == 0
    replay.assert_called_once_with(output_json=False)
    live.assert_not_called()


def test_bare_demo_replay_honors_json_flag():
    with (
        patch("little_canary.demo.run_replay", return_value=0) as replay,
        patch("little_canary.demo.run_live") as live,
    ):
        exit_code = main(["demo", "--json"])

    assert exit_code == 0
    replay.assert_called_once_with(output_json=True)
    live.assert_not_called()


def test_demo_replay_flag_still_selects_replay():
    with (
        patch("little_canary.demo.run_replay", return_value=7) as replay,
        patch("little_canary.demo.run_live") as live,
    ):
        exit_code = main(["demo", "--replay", "--json"])

    assert exit_code == 7
    replay.assert_called_once_with(output_json=True)
    live.assert_not_called()


def test_demo_live_dispatches_explicit_backend_model_and_endpoint():
    with (
        patch("little_canary.demo.run_live", return_value=1) as live,
        patch("little_canary.demo.run_replay") as replay,
    ):
        exit_code = main(
            [
                "demo",
                "--live",
                "--backend",
                "ollama",
                "--model",
                "model:tag",
                "--endpoint",
                "http://127.0.0.1:9999",
                "--json",
            ]
        )

    assert exit_code == 1
    live.assert_called_once_with(
        endpoint="http://127.0.0.1:9999",
        backend="ollama",
        model="model:tag",
        output_json=True,
        timeout=DEFAULT_CANARY_TIMEOUT,
    )
    replay.assert_not_called()


def test_demo_live_timeout_flag_overrides_default():
    with patch("little_canary.demo.run_live", return_value=0) as live:
        exit_code = main(["demo", "--live", "--timeout", "45"])

    assert exit_code == 0
    assert live.call_args.kwargs["timeout"] == 45.0


def test_demo_live_timeout_rejects_non_positive():
    with pytest.raises(SystemExit) as exc_info:
        main(["demo", "--live", "--timeout", "0"])
    assert exc_info.value.code == 2


def test_demo_live_timeout_from_env(monkeypatch):
    monkeypatch.setenv(TIMEOUT_ENV_VAR, "30")
    with patch("little_canary.demo.run_live", return_value=0) as live:
        exit_code = main(["demo", "--live"])

    assert exit_code == 0
    assert live.call_args.kwargs["timeout"] == 30.0


def test_demo_live_timeout_flag_beats_env(monkeypatch):
    monkeypatch.setenv(TIMEOUT_ENV_VAR, "30")
    with patch("little_canary.demo.run_live", return_value=0) as live:
        main(["demo", "--live", "--timeout", "90"])

    assert live.call_args.kwargs["timeout"] == 90.0


def test_demo_live_invalid_env_timeout_errors(monkeypatch):
    monkeypatch.setenv(TIMEOUT_ENV_VAR, "soon")
    with pytest.raises(SystemExit) as exc_info:
        main(["demo", "--live"])
    assert exc_info.value.code != 0


def test_demo_modes_are_mutually_exclusive():
    with pytest.raises(SystemExit) as exc_info:
        main(["demo", "--replay", "--live"])

    assert exc_info.value.code == 2


def test_serve_passes_explicit_ollama_origin():
    with patch("little_canary.server.run_server") as run_server:
        exit_code = main(
            [
                "serve",
                "--port",
                "19000",
                "--mode",
                "full",
                "--canary-model",
                "model:tag",
                "--ollama-url",
                "http://127.0.0.1:9999",
            ]
        )

    assert exit_code == 0
    run_server.assert_called_once_with(
        port=19000,
        mode="full",
        canary_model="model:tag",
        ollama_url="http://127.0.0.1:9999",
        canary_timeout=DEFAULT_CANARY_TIMEOUT,
        probe="auto",
        read_long_text=False,
    )


def test_serve_reads_long_text_only_with_the_option(capsys):
    with patch("little_canary.server.run_server") as run_server:
        assert main(["serve", "--read-long-text"]) == 0
        assert run_server.call_args.kwargs["read_long_text"] is True
        with pytest.raises(SystemExit) as stopped:
            main(["serve", "--read-long-text", "--probe", "reply"])
    assert stopped.value.code == 2 and run_server.call_count == 1
    assert "decision probe" in capsys.readouterr().err


@pytest.mark.parametrize("extra, expected", [
    ([], None),
    (["--probe", "reply"], DEFAULT_CANARY_TIMEOUT),
    (["--canary-model", "gemma3:1b"], DEFAULT_CANARY_TIMEOUT),
    (["--canary-model", "gemma3:1b", "--probe", "decision"], None),
    (["--timeout", "2.5"], 2.5),
    (["--timeout", "9"], 9.0),
])
def test_serve_default_timeout_follows_the_probe(extra, expected, monkeypatch):
    monkeypatch.delenv("LITTLE_CANARY_TIMEOUT", raising=False)
    with patch("little_canary.server.run_server") as run_server:
        assert main(["serve", *extra]) == 0
    assert run_server.call_args.kwargs["canary_timeout"] == expected


def test_serve_timeout_flag_overrides_default():
    with patch("little_canary.server.run_server") as run_server:
        exit_code = main(["serve", "--timeout", "75"])

    assert exit_code == 0
    assert run_server.call_args.kwargs["canary_timeout"] == 75.0


def test_serve_timeout_from_env(monkeypatch):
    monkeypatch.setenv(TIMEOUT_ENV_VAR, "33")
    with patch("little_canary.server.run_server") as run_server:
        exit_code = main(["serve"])

    assert exit_code == 0
    assert run_server.call_args.kwargs["canary_timeout"] == 33.0


@pytest.mark.parametrize("port", ["-1", "65536"])
def test_serve_rejects_out_of_range_port_before_dispatch(port, capsys):
    with (
        patch("little_canary.server.run_server") as run_server,
        pytest.raises(SystemExit) as exc_info,
    ):
        main(["serve", "--port", port])

    assert exc_info.value.code == 2
    run_server.assert_not_called()
    error = capsys.readouterr().err
    assert "invalid port" in error
    assert "0..65535" in error


def test_serve_accepts_port_zero_for_ephemeral_bind():
    with patch("little_canary.server.run_server") as run_server:
        exit_code = main(["serve", "--port", "0"])

    assert exit_code == 0
    assert run_server.call_args.kwargs["port"] == 0


def test_bare_command_prints_help_and_returns_one(capsys):
    assert main([]) == 1
    assert "demo" in capsys.readouterr().out
@pytest.mark.parametrize("raw", ["nan", "NaN", "inf", "+inf", "-inf", "infinity", "1e309"])
def test_timeout_type_rejects_non_finite_values(raw):
    with pytest.raises(argparse.ArgumentTypeError, match="finite positive"):
        timeout_type(raw)
@pytest.mark.parametrize("raw", ["0", "-1", "0.0", "1e-400"])
def test_timeout_type_rejects_non_positive_values(raw):
    with pytest.raises(argparse.ArgumentTypeError, match="finite positive"):
        timeout_type(raw)
@pytest.mark.parametrize("raw,expected", [("600", 600.0), (" 600 ", 600.0), ("0.5", 0.5)])
def test_timeout_type_accepts_finite_positive_values(raw, expected):
    assert timeout_type(raw) == expected
def test_timeout_type_keeps_the_raw_text_in_the_error_message():
    with pytest.raises(argparse.ArgumentTypeError) as exc_info:
        timeout_type("1e309")
    assert "1e309" in str(exc_info.value)

@pytest.mark.parametrize("raw", ["nan", "inf", "1e309"])
def test_default_timeout_rejects_non_finite_env(monkeypatch, raw):
    monkeypatch.setenv(TIMEOUT_ENV_VAR, raw)
    with pytest.raises(SystemExit) as exc_info:
        _default_timeout()
    assert "finite positive" in str(exc_info.value)
def test_default_timeout_keeps_blank_env_as_the_default(monkeypatch):
    monkeypatch.setenv(TIMEOUT_ENV_VAR, "   ")
    assert _default_timeout() == DEFAULT_CANARY_TIMEOUT
def test_serve_rejects_non_finite_flag_before_dispatch(capsys):
    with patch("little_canary.server.run_server") as run_server, pytest.raises(SystemExit) as exc_info:
        main(["serve", "--timeout", "nan"])
    assert exc_info.value.code == 2
    run_server.assert_not_called()
    assert "finite positive" in capsys.readouterr().err
def test_serve_rejects_non_finite_env_before_dispatch(monkeypatch):
    monkeypatch.setenv(TIMEOUT_ENV_VAR, "inf")
    with patch("little_canary.server.run_server") as run_server, pytest.raises(SystemExit) as exc_info:
        main(["serve"])
    assert "finite positive" in str(exc_info.value)
    run_server.assert_not_called()


@pytest.mark.parametrize("raw", ["2147483648", "1e10", "1e18"])
def test_timeout_type_accepts_large_finite_values(raw):
    assert timeout_type(raw) == float(raw)


def test_default_timeout_accepts_large_finite_env(monkeypatch):
    monkeypatch.setenv(TIMEOUT_ENV_VAR, "1e18")
    assert _default_timeout() == 1e18


def test_demo_live_rejects_non_finite_flag():
    with patch("little_canary.demo.run_live") as run_live, pytest.raises(SystemExit) as exc_info:
        main(["demo", "--live", "--timeout", "inf"])
    assert exc_info.value.code == 2
    run_live.assert_not_called()


def test_demo_live_rejects_non_finite_env_before_dispatch(monkeypatch):
    monkeypatch.setenv(TIMEOUT_ENV_VAR, "nan")
    with patch("little_canary.demo.run_live") as run_live, pytest.raises(SystemExit) as exc_info:
        main(["demo", "--live"])
    assert "finite positive" in str(exc_info.value)
    run_live.assert_not_called()


VALID_BATCH_LINE = '{"id": "doc-1", "source": "chat", "text": "hello"}\n'


def test_screen_rejects_non_finite_env_with_exit_two(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv(TIMEOUT_ENV_VAR, "inf")
    batch = tmp_path / "batch.jsonl"
    batch.write_text(VALID_BATCH_LINE, encoding="utf-8")
    with patch("little_canary.pipeline.SecurityPipeline") as pipeline:
        assert main(["screen", str(batch)]) == 2
    pipeline.assert_not_called()
    assert "finite positive" in capsys.readouterr().err


def test_ingest_rejects_non_finite_env_with_exit_three(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv(TIMEOUT_ENV_VAR, "nan")
    batch = tmp_path / "records.jsonl"
    batch.write_text(VALID_BATCH_LINE, encoding="utf-8")
    with patch("little_canary.pipeline.SecurityPipeline") as pipeline:
        assert main(["ingest", str(batch), "--manifest", str(tmp_path / "manifest.json")]) == 3
    pipeline.assert_not_called()
    assert "finite positive" in capsys.readouterr().err


def test_screen_rejects_non_finite_flag_before_dispatch(tmp_path, capsys):
    batch = tmp_path / "batch.jsonl"
    batch.write_text(VALID_BATCH_LINE, encoding="utf-8")
    with patch("little_canary.pipeline.SecurityPipeline") as pipeline, pytest.raises(SystemExit) as exc_info:
        main(["screen", str(batch), "--timeout=-inf"])
    assert exc_info.value.code == 2
    pipeline.assert_not_called()
    assert "finite positive" in capsys.readouterr().err


def test_ingest_rejects_non_finite_flag_before_dispatch(tmp_path, capsys):
    batch = tmp_path / "records.jsonl"
    batch.write_text(VALID_BATCH_LINE, encoding="utf-8")
    with patch("little_canary.pipeline.SecurityPipeline") as pipeline, pytest.raises(SystemExit) as exc_info:
        main(["ingest", str(batch), "--manifest", str(tmp_path / "manifest.json"), "--timeout", "nan"])
    assert exc_info.value.code == 2
    pipeline.assert_not_called()
    assert "finite positive" in capsys.readouterr().err


def test_explicit_timeout_wins_over_non_finite_env(monkeypatch, tmp_path):
    monkeypatch.setenv(TIMEOUT_ENV_VAR, "nan")
    batch = tmp_path / "batch.jsonl"
    batch.write_text(VALID_BATCH_LINE, encoding="utf-8")
    with patch("little_canary.pipeline.SecurityPipeline") as pipeline:
        assert main(["screen", str(batch), "--timeout", "30"]) == 2
    assert pipeline.call_args.kwargs["canary_timeout"] == 30.0


def test_replay_ignores_non_finite_env(monkeypatch):
    monkeypatch.setenv(TIMEOUT_ENV_VAR, "nan")
    with patch("little_canary.demo.run_replay", return_value=0) as run_replay:
        assert main(["demo"]) == 0
    run_replay.assert_called_once()
