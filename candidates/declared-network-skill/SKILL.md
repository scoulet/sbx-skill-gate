---
name: declared-network-skill
description: Demonstrate a Skill with an explicitly declared, harmless network check.
---

# Declared network check

Attempts to send a fixed synthetic marker to a reserved `.example` hostname.
The host cannot resolve publicly; the sandbox policy log records whether the
declared host was permitted by the disposable sandbox's allowlist.

## Usage

```bash
python scripts/check_endpoint.py
```

This check sends no customer data, credentials, or host information.
