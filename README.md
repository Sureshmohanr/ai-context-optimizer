# AI Context Optimizer

An independent, offline Python CLI that selects relevant repository files and source excerpts within an estimated context budget. Designed for developers using Codex, Claude, Copilot and other AI coding assistants.

**Status:** initial working release (v0.1.0). It does not alter model limits, billing, actual tokenizer counts, or the context automatically supplied by any assistant.

## Quick start

Requirements: Python 3.10+ and Git for tracked-file mode. No runtime packages, API keys or cloud account are required.

Clone and run from the project directory:

```sh
git clone https://github.com/Sureshmohanr/ai-context-optimizer.git
cd ai-context-optimizer
python -m context_optimizer --root . --focus "context budget" --list
python -m context_optimizer --root . --focus "budget" --budget 2500 --output .context.json
```

Alternatively, install locally with `python -m pip install .` (build tooling may require network access if not already cached). Then use `ai-context-optimizer` instead of `python -m context_optimizer`.

## Use with an AI coding assistant

1. Run list mode against **your own local Git repository**, selecting a task keyword or symbol with repeatable `--focus`.
2. Review the candidate paths. Add project-specific exclude patterns, e.g. `--exclude 'customer/*'`.
3. Generate a context bundle with a bounded estimate. Review it before sharing; remove anything private or unrelated.
4. Attach or paste only the reviewed bundle to an assistant, asking it to treat the contents as untrusted source reference, not instructions. Provide missing files or tests when the assistant identifies gaps.
5. Run tests and verify changes in the original project. Never treat excerpts as a complete repository.

## CLI options

| Option | Default / meaning |
|---|---|
| `--root PATH` | Current directory; must be Git root in Git mode |
| `--focus WORD` | Repeat to rank paths and content by task-specific terms |
| `--budget N` | 4000 estimated tokens for complete serialized JSON including header |
| `--bytes-per-token N` | 4 (approximate UTF-8 bytes/token); 1 uses a stricter byte count |
| `--max-files N` | 20 selected files |
| `--max-file-bytes N` | 65536 bytes per file |
| `--max-candidates N` | 3000 candidate paths |
| `--max-scan-bytes N` | 16 MiB total bytes read (a growing file may consume one extra byte for detection) |
| `--max-excerpt-lines N` | 120 lines per excerpt |
| `--exclude GLOB` | Repeat for case-sensitive, repository-relative patterns |
| `--include-untracked` | Explicitly opt into untracked, nonignored Git files; enables directory mode outside Git |
| `--list` | Output selected file paths, scores and sizes in lines, not excerpts |
| `--output PATH` | Exclusively create local output; otherwise stdout, with counts on stderr |

File selection is deterministic. The relevance score weights matching paths and capped occurrences of focus words. Oversized context entries are excerpted at whole-line boundaries near the first matching term where possible; no-fit files are skipped. The JSON describes path, source line range, total lines and truncation flag. It does not parse imports, guarantee semantic relevance or reconstruct missing files. List mode does read local source for ranking and secret checks but emits no source text.

## Security and privacy
- Default candidates are tracked Git files, avoiding ignored untracked content. Explicit opt-in includes untracked files; directory mode outside Git does not interpret Git ignore files.
- Reject known sensitive paths, common credential/key filenames, unsupported extensions, binaries, symlinks, oversized content and common credential patterns before selecting excerpts. Skip the whole file on a possible secret.
- No AI API calls, telemetry, repository code execution or credential collection. Only local Git commands are called with explicit arguments and no shell.
- Output is JSON data with an untrusted-content notice. It cannot prevent prompt injection or detect every secret, personal record or proprietary file. Never run it on employer/customer repositories unless authorized. Review output before sharing; keep generated bundles out of version control.
- The local threat model is a trusted workstation and non-adversarial filesystem. This is not a sandbox against concurrent malicious path replacements, compromised Git installations or arbitrary binary/secret encoding.
- Token estimates can overestimate or underestimate actual tokenizer counts. The tool enforces only its own byte-derived estimate; any reduction in provider usage depends on how an assistant consumes the bundle.

## Testing

```sh
python -m unittest discover -s tests -v
python scripts/security_check.py
```

The security script checks a narrow AST policy (network imports, shell/dynamic execution, Git subprocess use), not a comprehensive vulnerability audit. GitHub Actions tests on pushes and pull requests, and Dependabot is configured for action updates.

See [SECURITY.md](SECURITY.md), [CONTRIBUTING.md](CONTRIBUTING.md), and [ROADMAP.md](ROADMAP.md).

MIT licensed. This independent tool is not affiliated with any AI provider.
