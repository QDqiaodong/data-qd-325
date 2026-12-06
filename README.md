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

## Subscriber fanout and online generations

`Inbox.replace_routes(routes)` atomically replaces the whole routing table.
`routes` maps each subscriber name to `(generation, selectors)`; a table has
at most 512 active subscribers and a database records at most 2048 distinct
`(subscriber, generation)` pairs cumulatively. `generation` is a strict int in
`1..2**31-1` (booleans are rejected) and `selectors` is a tuple of 1..4
`(sender, prefix)` rules. Subscriber and sender names use the event identifier
rule (`[A-Za-z0-9_-]{1,64}`); `prefix` is either empty (matches every event)
or follows the same rule. Senders match exactly and `prefix` matches the event
id by prefix; several rules hitting one subscription deliver the event only
once. An empty table stops all fanout. Every validation failure raises
`ValueError` before the old table is disturbed; the cumulative-pair limit is
enforced inside the replacement transaction so an over-limit replacement
rolls back. Re-installing a known `(subscriber, generation)` pair keeps its
assignment stream, batch and confirmation progress.

Every event accepted with status 201 is fanned out inside the same
transaction that inserts it: the route table visible at that commit point
decides all recipients. Verified retries (200/409), capacity rejections (503)
and signature failures never create deliveries. Switching a subscriber to a
new generation only affects events committed afterwards; history assigned to
an old generation is never moved, and removed/replaced subscriptions keep
reading their assigned events from the original generation.

`pull_delivery(subscriber, generation)` returns `None` when nothing is
deliverable, otherwise `(ticket, rows)` with at most 32
`(sender, event, body)` tuples in receipt order. Each pair has at most one
open batch: repeated pulls, concurrent pulls from threads or processes and
reopening the database all return the same ticket and rows. The ticket is a
random non-empty string unique in the database and is never reused.

`finish_delivery(subscriber, generation, ticket, done)` ends the open batch
and confirms exactly the entries named by `done`, a tuple of distinct
non-negative integer indices into the returned rows (booleans are not
integers). It returns `'committed'`. Unknown, ended or generation-mismatched
tickets return `'stale'` without changing state. Malformed arguments or an
index outside the valid batch raise `ValueError` atomically. Unconfirmed
batch entries and later assignments form the next batch in receipt order;
confirmed positions never reappear. Delivery state is fully separate from
the legacy `claim`/`ack` inbox leases in both directions.

Assignment streams are stored compactly per pair as LEB128 rowid-delta chunks
(zlib-compressed once sealed, with one small mutable tail) plus a
confirmation bitmap and the persisted open-batch position list, so a dense
fanout of 8192 events to 510 always-matching subscribers adds under 1 MiB of
persistent file size over the events-only database. Fanout tables are created
with `CREATE TABLE IF NOT EXISTS`, so existing databases open directly.
Disaster-recovery restore never backfills deliveries for archived events and
never alters existing subscription deliveries or progress.

