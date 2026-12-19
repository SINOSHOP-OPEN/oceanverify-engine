from pathlib import Path
from oceanverify.cli import main

ROOT = Path(__file__).resolve().parents[1]

def test_cli_validate_demo():
    assert main(["validate", str(ROOT / "examples/demo/verification.json"),
                 "--evidence-root", str(ROOT / "examples/demo")]) == 0
