"""Execute a compiled configuration using the selected V2Ray backend."""
import json
from pathlib import Path
import subprocess
import tempfile


def execute(config, binary, check=False):
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "config.json"
        path.write_text(json.dumps(config), encoding="utf-8")
        operation = "test" if check else "run"
        return subprocess.run([binary, operation, "-config", str(path)]).returncode
