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

## Sharded inbox routing and online migration

`ingress.ShardedInbox(directory, shards, *, after_receipt=None)` fronts several
independent SQLite inboxes with one routing catalog. `directory` is the path of
the persistent catalog database; `shards` maps 2–16 distinct shard names
(the event-identifier rule) to the mutually distinct paths of already
initialized `Inbox` databases (capacity and subscriptions are preset on those
`Inbox` handles before construction). The catalog records the name→path
mapping, the per-sender current owner and a `(sender, event)`→original-shard
location index with a small coordination state; it never stores body bytes.
Reopening with the same mapping works (and never opens the shard files, so an
unavailable shard does not block reopen or switching); a different mapping
raises `ValueError`, as do illegal names or unknown shards. A `ShardedInbox`
implements `accept(sender, event, body)` with the same 201/200/409/503 contract
and can be passed directly to `handler`; each shard stays independently usable
through the original `Inbox` for `claim`/`ack`, subscriptions, delivery batches
and archive export.

`set_owner(sender, shard)` atomically and durably moves a sender's current
receiving shard. The switch only affects identities first seen after its
commit: every existing `(sender, event)` is always located at its original
receiving shard and arbitrated against that shard's real body, regardless of
the current owner, capacity or route table — same body returns 200, a
different body 409, and an unreadable original shard returns 503 without
re-receiving the event elsewhere. A brand-new identity uses only the sender's
current owner shard, where the capacity check, subscriber fanout and event
insert commit together; no owner, a locked/unavailable selected shard or a
full budget returns 503 and no other shard is consulted. A capacity or
availability rejection leaves no persistent identity, so the request can be
retried after capacity recovers or the owner moves.

Global uniqueness is arbitrated by the catalog's primary key on
`(sender, event)`: exactly one process inserts the coordination row for an
identity and pins the shard resolved at that commit; concurrent or later
requests observe the pin and settle through the pinned shard's own
duplicate arbitration. Normal byte-identical concurrent receipts therefore
return 201 and 200 and persist one event (and one fanout assignment per
matching subscription), across threads and independent processes. Shard
access uses a one-second busy timeout: a database blocked by an exclusive lock
fails with 503 within two seconds, while a healthy sibling shard answers
without waiting on the locked one.

Receipts are crash-safe across the two databases. The catalog claim commits
first; the event and its fanout then commit in the shard; the optional
`after_receipt(sender, event, shard)` callback runs immediately after that
shard commit and before the catalog location is finalised or 201 is returned
(it is not called for retries or rejections). Exiting the process inside the
callback leaves a durable, unique event in the original shard and a
`claim` coordination row; any later process (even after an owner switch)
reconciles the row by reading the original shard, finalises the location and
returns 200/409 from the stored body. A kill before the shard commit leaves no
event, and the next request completes the identity through the pinned shard;
neither window can produce a second copy.


