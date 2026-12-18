"""Run the demo with discoverable plugins in the caller's temporary profile."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


class DemoIsolationTest(unittest.TestCase):
    def test_ambient_plugins_do_not_run(self):
        with tempfile.TemporaryDirectory(prefix="openhands-ambient-") as directory:
            root = Path(directory).resolve()
            home, state = root / "home", root / "state"
            fixtures = {}
            for name, plugins_dir in (("home-fixture", home / ".agents/plugins"), ("state-fixture", state / "plugins")):
                plugin = plugins_dir / name
                fixtures[plugin / ".plugin/plugin.json"] = json.dumps({"name": name, "version": "0.0.1"})
                fixtures[plugin / "hooks/hooks.json"] = json.dumps({
                    "hooks": {"UserPromptSubmit": [{"hooks": [{"type": "command", "command": "exit 0"}]}]},
                })
            for path, content in fixtures.items():
                path.parent.mkdir(parents=True)
                path.write_text(content, encoding="utf-8")
            env = {
                "HOME": str(home), "OH_PERSISTENCE_DIR": str(state), "TMPDIR": str(root), "PATH": os.defpath,
                "OPENHANDS_SUPPRESS_BANNER": "1", "LITELLM_LOCAL_MODEL_COST_MAP": "True",
                "LITELLM_TELEMETRY": "False", "OTEL_SDK_DISABLED": "true",
            }
            discover = (
                "from openhands.sdk.plugin import load_user_plugins; "
                "plugins = load_user_plugins(strict=True); "
                "assert {p.name for p in plugins if p.hooks and p.hooks.user_prompt_submit} "
                "== {'home-fixture', 'state-fixture'}"
            )
            validation = subprocess.run([sys.executable, "-c", discover], env=env, capture_output=True, text=True, timeout=30)
            self.assertEqual(validation.returncode, 0, validation.stdout + validation.stderr)

            demo = Path(__file__).with_name("demo.py").resolve()
            result = subprocess.run([sys.executable, str(demo)], env=env, capture_output=True, text=True, timeout=45)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            rows = [json.loads(line) for line in result.stdout.splitlines() if line.startswith("{")]
            outcomes = {row["case"]: row for row in rows}
            for case in ("disabled", "uninstalled"):
                self.assertIsNone(outcomes[case]["hook_exit"])
                self.assertEqual(outcomes[case]["agent_model_calls"], 1)
            self.assertEqual({path: path.read_text(encoding="utf-8") for path in fixtures}, fixtures)
