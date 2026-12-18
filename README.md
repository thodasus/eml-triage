# eml-triage

Triage a saved email without opening it. Point it at a `.eml` file and get the things that decide a phishing case: authentication results, header mismatches, where the links really go, and what is attached.

Built for SOC analysts and helpdesk staff who need a fast, offline read on a suspicious message — and for anyone who would rather not upload a customer's email to a website.

```console
$ eml-triage phish.eml

From        "Microsoft 365" <it-support@micros0ft-secure.com>
Reply-To    help@secure-billing.example
Subject     Action required: verify your account
Auth        SPF fail · DKIM none · DMARC fail
Links       3: hxxp://login[.]micros0ft-secure[.]com/verify, hxxps://xn--micros0ft-9ya[.]com/login, …
Attachments invoice.pdf, update.exe
Verdict     HIGH (score 9)

Signals
  HIGH   DMARC fail
  HIGH   Reply-To domain (secure-billing.example) differs from From (micros0ft-secure.com)
  HIGH   Punycode host hides its real name: xn--micros0ft-9ya.com
  HIGH   Executable or macro attachment: update.exe
  MEDIUM Link points at a raw IP address: 185.220.101.4
```

## Usage

```bash
# A saved message
node bin/eml-triage.js phish.eml

# From a pipe
cat phish.eml | node bin/eml-triage.js

# For a ticketing system or SIEM ingest
node bin/eml-triage.js phish.eml --json

# Show links raw instead of hxxp / [.] form
node bin/eml-triage.js phish.eml --no-defang
```

No installation, no dependencies, no network — Node 20 or newer.

## What it checks

| Check | Severity |
|---|---|
| SPF / DKIM / DMARC `fail`, `softfail`, `permerror` | high |
| Reply-To domain differs from From | high |
| Display name claims an address that is not the sender | high |
| Punycode host (`xn--`) | high |
| Link with credentials or a fake host before `@` | high |
| Executable or macro attachment (`.exe`, `.js`, `.hta`, `.docm`, …) | high |
| Return-Path domain differs from From | medium |
| Raw IP address as a link host | medium |
| Archive attachment (`.zip`, `.rar`, `.7z`, …) | medium |
| Link leaves the sender's domain, or uses plain HTTP | info |

Verdict: `low` (score 0), `medium` (1–2), `high` (3+), where high signals count 2 and medium count 1.

## Why offline matters

Suspicious mail is evidence. Uploading it to a third-party analyser can leak the recipient's address, internal headers and attachments. This tool reads the file locally and never makes a network request. It also never executes or renders anything — links are printed, not fetched.

## Honest limits

- **Headers only decide so much.** A message can pass SPF, DKIM and DMARC and still be phishing (a compromised legit sender). A low verdict is not "safe".
- **No attachment analysis.** Names and extensions only; nothing is opened or hashed.
- **Quoted-printable is decoded, base64 bodies are not.** Links hidden inside base64 MIME parts will be missed.
- **Public-suffix handling is naive** (`registrableDomain` takes the last two labels), so `mail.example.co.uk` reduces to `co.uk`. Fine for spotting obvious mismatches, not for a legal finding.
- **No reputation lookups.** No DNS, no blocklists, no sandbox. That is deliberate.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Low or medium risk |
| 1 | High risk |
| 2 | Usage or input error |

## Tests

```bash
node --test test/
```

## License

MIT
