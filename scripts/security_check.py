"""Narrow AST-based policy checks for the optimizer's own source code."""
import ast
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1] / "context_optimizer"
NETWORK = {"socket", "requests", "http", "urllib", "ftplib", "paramiko", "aiohttp",
           "httpx", "openai", "anthropic", "webbrowser", "telnetlib"}
DANGEROUS = {"eval", "exec", "__import__", "compile"}
violations = []
for file in sorted(ROOT.glob("*.py")):
    tree = ast.parse(file.read_text(encoding="utf-8"), filename=file.name)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for item in node.names:
                if item.name.split(".")[0] in NETWORK:
                    violations.append((file.name, node.lineno, "network import"))
        elif isinstance(node, ast.ImportFrom) and node.module:
            if node.module.split(".")[0] in NETWORK:
                violations.append((file.name, node.lineno, "network import"))
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in DANGEROUS:
                violations.append((file.name, node.lineno, "dynamic execution"))
            if isinstance(node.func, ast.Attribute) and node.func.attr in {"system", "popen"}:
                violations.append((file.name, node.lineno, "shell execution"))
            if any(key.arg == "shell" and not (isinstance(key.value, ast.Constant)
                   and key.value.value is False) for key in node.keywords):
                violations.append((file.name, node.lineno, "shell flag"))
            if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
                if node.func.value.id == "subprocess":
                    if node.func.attr != "run" or not node.args or not isinstance(node.args[0], ast.List):
                        violations.append((file.name, node.lineno, "unexpected subprocess"))
                    elif not node.args[0].elts or not isinstance(node.args[0].elts[0], ast.Constant) or node.args[0].elts[0].value != "git":
                        violations.append((file.name, node.lineno, "non-git subprocess"))
if violations:
    for name, line, reason in violations:
        print(f"{name}:{line}: {reason}")
    sys.exit(1)
print("PASS: static policy checks (network imports, dynamic execution, shell flags, Git subprocess)")
