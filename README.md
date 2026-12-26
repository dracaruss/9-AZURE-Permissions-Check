# Entra ID Default Permissions, Groups & Devices Auditor

Automated security audit of Entra ID tenant-level configuration covering default user permissions, group controls, and device registration settings. Maps to Section 9 of a cloud security assessment runbook.

## Requirements

- Python 3.8+
- Azure CLI (`az`) authenticated with at least **Global Reader**
- Permissions needed: `Policy.Read.All`, `Directory.Read.All`

## Quick Start

```bash
az login
python3 permissions_audit.py -v
```

The `-v` flag shows every API call, response size, and which endpoints succeed or fail. Recommended for the first run.

## What It Checks

| Section | Check | API Endpoint |
|---------|-------|-------------|
| 1 | Application registration permissions | authorizationPolicy |
| 2 | Tenant creation restrictions | authorizationPolicy |
| 3 | Admin portal access restriction | authorizationPolicy |
| 4 | Azure Management CA coverage | conditionalAccessPolicies |
| 5 | User consent configuration | authorizationPolicy |
| 6 | Admin consent workflow | adminConsentRequestPolicy |
| 7 | Group creation controls | authorizationPolicy + groupSettings |
| 8 | Sensitive group ownership | groups (role-assignable) + owners |
| 9 | Device registration scope | deviceRegistrationPolicy |
| 10 | Device registration MFA | conditionalAccessPolicies (user actions) |

Cross-section conclusions chain findings across checks (e.g., app registration enabled + broad consent = consent phishing chain).

## Output Files

| File | Purpose |
|------|---------|
| `permissions_audit_results.csv` | Full results in CSV for data analysis |
| `permissions_audit_results.txt` | Readable report with all sections and evidence |
| `permissions_findings.txt` | Report-ready findings (LOW and above) with finding name, severity, description, evidence, remediation, and affected assets |

## Usage

```bash
# Standard run
python3 permissions_audit.py

# Verbose (show API debug info)
python3 permissions_audit.py -v

# Output to specific directory
python3 permissions_audit.py -o results/
```

## Known Limitations

Some endpoints may return `AccessDenied` via `az rest` even with Global Reader. This is a token scope limitation of the Azure CLI, not a user permissions issue. Affected endpoints include `deviceRegistrationPolicy` and `adminConsentRequestPolicy`. The tool attempts a beta endpoint fallback automatically. When both fail, it reports the gap and provides browser verification steps.
