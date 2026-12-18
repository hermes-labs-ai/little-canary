"""The opt-in metadata read does not invoke generation or change defaults."""

from hashlib import sha256
from unittest.mock import Mock, patch

from little_canary.canary import CanaryProbe


def test_context_metadata_reads_declared_model_and_template():
    show = Mock(status_code=200)
    show.json.return_value = {"template": "template", "model_info": {
        "general.architecture": "qwen2", "qwen2.context_length": 32768,
    }}
    tags = Mock(status_code=200)
    tags.json.return_value = {"models": [{"name": "qwen2.5:1.5b", "digest": "digest"}]}
    probe = CanaryProbe(ollama_url="http://127.0.0.1:11434", timeout=7)
    with patch("little_canary.canary.requests.post", return_value=show) as post, patch(
        "little_canary.canary.requests.get", return_value=tags
    ) as get:
        result = probe.context_metadata()
    assert result["context_length"] == 32768 and result["model_digest"] == "digest"
    assert result["template_sha256"] == sha256(b"template").hexdigest()
    post.assert_called_once_with("http://127.0.0.1:11434/api/show", json={"model": "qwen2.5:1.5b"}, timeout=7)
    get.assert_called_once_with("http://127.0.0.1:11434/api/tags", timeout=7)
    assert probe.num_ctx is None


def test_context_metadata_unavailable_or_malformed_is_unset():
    with patch("little_canary.canary.requests.post", side_effect=ConnectionError):
        assert CanaryProbe().context_metadata() is None


def test_metadata_uses_direct_transport_when_configured():
    probe = CanaryProbe(direct_http=True)
    with patch("little_canary.canary.requests.Session") as factory:
        session = factory.return_value.__enter__.return_value
        session.request.return_value.status_code = 503
        assert probe.context_metadata() is None
        assert session.trust_env is False
        calls = session.request.call_args_list
        assert [c.args[0] for c in calls] == ["post", "get"]
        assert all(c.kwargs["allow_redirects"] is False for c in calls)


def test_metadata_rejects_duplicate_tags_and_invalid_architecture():
    info = {"general.architecture": "qwen2", "qwen2.context_length": 32768}
    show = Mock(status_code=200)
    show.json.return_value = {"template": "template", "model_info": info}
    tags = Mock(status_code=200)
    item = {"name": "qwen2.5:1.5b", "digest": "digest"}
    tags.json.return_value = {"models": [item, item]}
    with patch("little_canary.canary.requests.post", return_value=show), patch(
        "little_canary.canary.requests.get", return_value=tags
    ):
        assert CanaryProbe().context_metadata() is None
        tags.json.return_value = {"models": [item]}
        info["general.architecture"] = "bad arch"
        info["bad arch.context_length"] = 32768
        assert CanaryProbe().context_metadata() is None
