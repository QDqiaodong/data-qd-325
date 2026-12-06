# Authenticated webhook inbox

The local HTTP handler verifies timestamp age and a sender-specific HMAC-SHA256 signature over the sender, event ID, timestamp and raw body. Verified bodies enter SQLite in the same transaction that arbitrates duplicate IDs. The first accepted event returns 201, a fresh identical retry returns 200, and a verified conflicting body returns 409. Malformed, stale or unauthenticated input cannot reach the inbox. The baseline uses one static key per sender, a single endpoint, permanent event identities, a 64 KiB request limit and an application-provided clock. Use a trusted local transport or terminate TLS externally. Pass real keys through your own secret management.

## Run locally

Python 3.9+ with the standard library. The demo uses a public fixture key, synthetic event bodies and true loopback HTTP transport.

```sh
python3 -m venv .venv
.venv/bin/python -m pip check
.venv/bin/python -B -m unittest -v
.venv/bin/python -B demo.py
```

Expected demonstration output

```text
created=201 changed=401 stale=401 replay=200 conflict=409 persisted=1
```
