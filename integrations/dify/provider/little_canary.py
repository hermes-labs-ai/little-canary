from dify_plugin import ToolProvider


class LittleCanaryProvider(ToolProvider):
    def _validate_credentials(self, credentials: dict) -> None:
        """No credentials are required."""
