# Security policy

Use only on repositories you are authorized to inspect. Context bundles may still contain confidential information. Review any output before sharing and never commit generated bundles containing source or prompts.

## Controls and limitations
Tracked-only default, sensitive path exclusions, regular-file and symlink checks, strict UTF-8 and binary checks, bounded reads, heuristic credential screening, JSON serialization, exclusive output creation, no network code and narrow static policy checks. These reduce accidental disclosure; they are not comprehensive DLP, secret scanning, a sandbox, or an assurance of confidentiality. Prompt injection remains possible when another model processes repository content. A compromised Git executable or concurrent hostile filesystem is out of scope.

## Reporting
Use GitHub private vulnerability reporting if enabled. Otherwise contact the maintainer through the supplied professional profile to arrange a private report. Do not post credentials, real customer examples or exploitable detail publicly. Include a minimal synthetic reproduction, affected version, and proposed mitigation.
