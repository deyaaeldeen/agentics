# 🔒 Close Suspicious PRs

> For an overview of all available workflows, see the [main README](../README.md).

**Automatically detect and close pull requests that exhibit patterns associated with supply-chain attacks on CI/CD systems**

The [Close Suspicious PRs workflow](../workflows/close-suspicious-prs.md?plain=1) protects your repository from three categories of supply-chain attacks: metadata injection (shell/PowerShell payloads hidden in branch names, titles, or commit messages), CI/CD tampering (fork PRs modifying workflow files or build configuration), and dependency poisoning (fork PRs adding malicious npm lifecycle scripts).

Inspired by a [real-world supply-chain attack](https://github.com/nicolo-ribaudo/tc39-proposal-awaiting-js-attack-analysis) targeting open-source CI/CD pipelines.

## Installation

```bash
# Install the 'gh aw' extension
gh extension install github/gh-aw

# Add the workflow to your repository
gh aw add-wizard githubnext/agentics/close-suspicious-prs
```

This walks you through adding the workflow to your repository.

## How It Works

```mermaid
graph LR
    A[PR Opened/Updated] --> B[Gather Metadata]
    B --> C[Normalize Unicode]
    C --> D{Injection Patterns?}
    D -->|Yes| G[Label & Close PR]
    D -->|No| E{Fork PR?}
    E -->|Yes| F{CI/CD Files or<br/>Malicious Dependencies?}
    E -->|No| H[✅ Pass]
    F -->|Yes| G
    F -->|No| H
```

### Attack Categories Detected

| Category | Description | Applies To |
|----------|-------------|------------|
| **Metadata Injection** | Shell/PowerShell payloads in branch names, PR titles, bodies, commit messages, comments, reviews | All PRs |
| **CI/CD Tampering** | Modifications to workflow files, pipeline configs, CI scripts, build files | Fork PRs only |
| **Dependency Poisoning** | Malicious npm lifecycle scripts (preinstall, postinstall, etc.) with suspicious commands | Fork PRs only |

### Unicode Obfuscation Protection

The workflow normalizes text before scanning to defeat evasion techniques:
- Strips zero-width Unicode characters (ZWSP, ZWNJ, ZWJ, BOM, soft hyphen)
- Converts fullwidth ASCII variants to standard ASCII (e.g., `＄` → `$`)

## Usage

### Configuration

This workflow works out of the box with any repository. No additional configuration is required.

The workflow uses two labels:
- `suspicious-pr` — applied to PRs flagged for injection, CI/CD tampering, or dependency poisoning
- `suspicious-comment` — applied when a PR comment or review contains injection patterns

After editing, run `gh aw compile` to update the workflow and commit all changes to the default branch.

### Human in the Loop

- Review flagged PRs to verify findings before permanent deletion
- Monitor for false positives, especially in repos where branch names legitimately contain URLs
- Reopen PRs and remove labels if a detection was incorrect
- Adjust detection criteria if your repository has unusual naming conventions

## Learn More

- [GitHub Agentic Workflows Documentation](https://github.github.io/gh-aw/)
- [Supply-chain attack analysis (tc39 incident)](https://github.com/nicolo-ribaudo/tc39-proposal-awaiting-js-attack-analysis)
- [GitHub Security Best Practices](https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions)
