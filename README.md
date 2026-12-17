# ScopeHound CLI

A scope-aware bug bounty program analyzer. It fetches a public program page or
an official platform API, extracts policy and scope details, generates a manual
test plan, and writes a Markdown/JSON report.

It does **not** scan, exploit, or send attack traffic to targets.

## Install

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
```

## Configure API keys once

Credentials are stored at `~/.config/scopehound/.env` with `0600` permissions.
You can also use environment variables or a project-local `.env`.

### HackerOne

```bash
scopehound config set   --h1-username 'your-token-identifier'   --h1-token 'your-token-value'
```

### Bugcrowd

```bash
scopehound config set   --bugcrowd-token 'Token AbC123:dEf456'   --bugcrowd-url 'https://hacker-api.bugcrowd.com'
```

EU users should use `https://hacker-api.eu.bugcrowd.net`.

### Check configuration

```bash
scopehound config show
scopehound config path
```

Secrets are masked in `config show`.

## Analyze programs

```bash
scopehound h1 example-program --out report.md
scopehound bugcrowd <engagement-id> --out report.md
```

## Public page mode

```bash
scopehound analyze https://example.com/program --out report.md
scopehound fetch https://example.com/program --out policy.json
scopehound check api.example.com --policy policy.json
scopehound plan --policy policy.json --out test-plan.md
scopehound compare --policy policy.json --targets "app.example.com,api.example.com"
```

## Safety

- Public pages only, and robots.txt is respected by default.
- No login bypass, CAPTCHA bypass, or anti-bot circumvention.
- Active tools are labelled. You run them yourself.
- Always verify extracted rules against the live program policy.

This tool is not legal advice. Only test systems you are authorised to test.
