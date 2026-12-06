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

## Disaster-recovery archives

`Inbox.write_archive(sink, *, scratch_dir)` exports the inbox to a binary
stream as UTF-8 JSON Lines:

```text
["webhook-inbox",1]
["sender","event","base64-body","pending"]
["sender","event","base64-body","committed"]
["end",count,sha256]
```

The digest is over the raw bytes of every event line, newline included, and
is lowercase hex. Every line ends with `\n`; the trailer is followed by EOF.
An archive holds at most 4096 events and each line at most 90 KiB; identities,
body sizes and states (`pending`/`committed`) follow the HTTP limits. Export
preserves receipt order, identities, body bytes and state (acknowledged events
included). The cut point is taken before the first byte reaches the sink:
events accepted after it are not exported, and acknowledgements after it do
not change the exported states. Capacity settings and claim tokens are not
transferred. Exporting more than 4096 events raises `ValueError` before output;
write failures propagate and the caller discards the partial sink.

`Inbox.restore_archive(source, *, now)` merges such a stream into the target.
It validates the whole stream (EOF, trailer digest and count, format, duplicate
identities within the archive, limits) before applying the merge in one
transaction: `restored`, or `conflict` when an existing identity has a different
body, `busy` when the merge would commit an event under a still-valid claim
(using the same clock semantics as `ack`; an invalid `now` raises `ValueError`),
or `capacity` when the merged pending charge exceeds the target limit and grew.
Rejections take `conflict` > `busy` > `capacity` priority and change no events,
states or quota. Identical bodies keep one event, committed if either side was;
archive-only events append in archive order. The target keeps accepting HTTP
events and serving retries/claims while restore reads, and a stalled archive
sink never blocks another process from accepting or acknowledging events.

Export streams one body at a time and uses no scratch space, so bodies larger
than the address-space limit (even incompressible ones) export successfully.
Restore spools bodies to a local temporary file, whose size is bounded by the
90 KiB line limit, so it also runs inside a 64 MiB address space.

