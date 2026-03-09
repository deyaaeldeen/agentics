# 🔒 Close Suspicious Issues

> For an overview of all available workflows, see the [main README](../README.md).

**Automatically detect and close issues that carry injection payloads targeting CI/CD systems**

The [Close Suspicious Issues workflow](../workflows/close-suspicious-issues.md?plain=1) scans newly opened or edited issues and comments for shell and PowerShell injection patterns. These payloads exploit CI steps that interpolate issue fields into shell commands via `${{ }}` expressions, turning issue titles and bodies into attack vectors.

## Installation

```bash
# Install the 'gh aw' extension
gh extension install github/gh-aw

# Add the workflow to your repository
gh aw add-wizard githubnext/agentics/close-suspicious-issues
```

This walks you through adding the workflow to your repository.

## How It Works

```mermaid
graph LR
    A[Issue Opened/Edited] --> B[Gather Content]
    B --> C[Normalize Unicode]
    C --> D{Injection Patterns?}
    D -->|Yes| E[Label & Close Issue]
    D -->|No| F[✅ Pass]
    G[Comment Created] --> H[Normalize Unicode]
    H --> I{Injection Patterns?}
    I -->|Yes| J[Label Comment Only]
    I -->|No| K[✅ Pass]
```

### What It Detects

- **Command substitution**: `$(...)` or backtick execution
- **PowerShell cmdlets**: `Invoke-Expression`, `Invoke-RestMethod`, `Invoke-WebRequest`, `Start-Process`, `DownloadString`, `DownloadFile`
- **Shell execution**: `curl ... | sh`, `wget ... | bash`, `bash -c`, `sh -c`
- **Unicode-obfuscated variants** of all the above (fullwidth characters, zero-width joiners)

### Event-Specific Behavior

| Event | Scanned Content | Action on Detection |
|-------|----------------|---------------------|
| `issues` (opened/edited) | Issue title + body | Close issue, add `suspicious-issue` label |
| `issue_comment` (created/edited) | Comment body only | Add `suspicious-comment` label (issue stays open) |

Comments are handled separately from issues to prevent misattribution — a malicious comment on a legitimate issue should not cause the issue to be closed.

## Usage

### Configuration

This workflow works out of the box with any repository. No additional configuration is required.

After editing, run `gh aw compile` to update the workflow and commit all changes to the default branch.

### Human in the Loop

- Review flagged issues to verify findings before permanent deletion
- Monitor for false positives, especially in repos where users commonly paste shell commands in bug reports
- Reopen issues and remove labels if a detection was incorrect

## Learn More

- [GitHub Agentic Workflows Documentation](https://github.github.io/gh-aw/)
- [GitHub Security Best Practices](https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions)
