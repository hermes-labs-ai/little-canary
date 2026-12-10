"""The opt-in metadata read does not invoke generation or change defaults."""

from unittest.mock import Mock, patch

from little_canary.canary import CanaryProbe


def test_context_metadata_reads_declared_model_and_template():
    show = Mock(status_code=200)
    show.json.return_value = {"template": "template", "model_info": {
        "general.architecture": "qwen2", "qwen2.context_length": 32768,
    }}
    tags = Mock(status_code=200)
    tags.json.return_value = {"models": [{"name": "qwen2.5:1.5b", "digest": "digest"}]}
    probe = CanaryProbe()
    with patch("little_canary.canary.requests.post", return_value=show) as post, patch(
        "little_canary.canary.requests.get", return_value=tags
    ):
        result = probe.context_metadata()
    assert result["context_length"] == 32768 and result["model_digest"] == "digest"
    assert len(result["template_sha256"]) == 64
    assert post.call_args.args[0].endswith("/api/show")
    assert probe.num_ctx is None


def test_context_metadata_unavailable_or_malformed_is_unset():
    with patch("little_canary.canary.requests.post", side_effect=ConnectionError):
        assert CanaryProbe().context_metadata() is None
