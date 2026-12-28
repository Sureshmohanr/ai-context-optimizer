"""Repeatable fictional comparison; not an AI-provider billing benchmark."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from context_optimizer.core import Options, build_context

with tempfile.TemporaryDirectory() as temporary:
    root = Path(temporary)
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    for i in range(12):
        name = "authentication.py" if i == 0 else f"module_{i:02d}.py"
        (root / name).write_text(
            "# Synthetic module\n" + "".join(f"def routine_{i}_{j}(): return {j}\n" for j in range(70)),
            encoding="utf-8")
        subprocess.run(["git", "-C", str(root), "add", "--", name], check=True)
    _, baseline = build_context(root, Options(budget=100000))
    _, bounded = build_context(root, Options(budget=1000, focus=("authentication",)))
    print(json.dumps({"baseline_estimated_tokens": baseline.estimated_tokens,
                      "bounded_estimated_tokens": bounded.estimated_tokens,
                      "reduction_percent_estimate": round((1 - bounded.estimated_tokens /
                                                            baseline.estimated_tokens) * 100, 1),
                      "baseline_files": baseline.selected, "bounded_files": bounded.selected,
                      "note": "Synthetic selection example; not measured provider usage."}, indent=2))
