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

`ingress.ShardedInbox(directory, shards, *, after_receipt=None, before_receipt=None)`
fronts several independent SQLite inboxes with one routing catalog. `directory` is the path of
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

The optional `before_receipt(sender, event, shard)` callback runs for a
brand-new identity after the catalog coordination row has committed and the
original shard has been selected, but before any shard connection is opened and
therefore before the body is written. Pausing (or being killed) inside it holds
no library write lock — both the catalog and every shard stay writable from
other processes — and leaves no body behind. The existing `after_receipt`
boundary is unchanged.

## Ordered cross-shard consumption

`claim_ordered(senders, *, now, ttl=30)` gives one sequential consumer a
durable per-sender queue that spans owner switches. It is independent of every
shard's own `Inbox.claim`/`ack` leases and subscriber deliveries: ordering
state lives entirely in the catalog, which never stores a body, and neither
workflow mutates the other. The argument and clock ranges mirror
`Inbox.claim` (`senders` is a tuple of 1–6 distinct non-empty strings;
`now` in `0..2**63-301`, `ttl` in `1..300`; invalid arguments raise
`ValueError`). The call walks the senders in argument order, leases the head
event of the first ready sender and returns
`(token, (sender, event, body))`, or `None` when no sender can deliver. Each
sender has at most one event in flight, enforced by a partial unique index;
tokens are random, valid across processes and never reused.
`ack_ordered(token, *, now)` ends the lease and marks the identity delivered
using only the catalog — the original shard is never opened — and returns
`committed`. Unknown, ended or expired tokens return `stale`; an expired lease
lets the same head be reclaimed with a new token.

Only identities first received after the upgrade carry ordered progress. An
older catalog reopens directly: its existing rows keep a null sequence
position, never enter an ordered queue and never block later events. At most
100 000 such new identities are tracked per directory; once the budget is
exhausted new receipts answer 503 until progress frees no space (the limit is
on catalog identities, not bodies).

Ordering follows receipt order across migrations. When a sender changes owner,
receipts already pinned to the old shard are delivered before any receipt of
the new stage, even if the sender later moves back to the same shard. Between
two switches, non-overlapping identities keep their receipt order; the head of
a stage always blocks later stages until it is acknowledged, proven empty or
its lease expires. An interrupted receipt whose body did commit is located
from its original shard and still enters the queue. An interrupted receipt is
skipped only when two conditions both hold: its owning process is proven
ended (a deregistered instance or a heartbeat older than the one-second
liveness threshold), and the readable original shard holds no body; the
identity's retry is then arbitrated through the current owner. An exclusively
locked shard makes its sender skip within a shared two-second lock-wait budget
so healthy senders keep delivering, while already acknowledged items and
proven-empty receipts never block later events. The HTTP receipt semantics —
signature verification plus 200, 409, 201 and 503 — are unchanged throughout.

The catalog tables used for ordering are created with
`CREATE TABLE IF NOT EXISTS` (and the identity table gains nullable sequence
and instance columns plus a delivery-state column in place), so an existing
catalog upgrades on reopen without touching shard files.

## Multi-part change groups and atomic projections

A configuration publisher may split one multi-key update into several
webhook deliveries. `ingress.Projection(inbox, path, subscriber, generation,
*, after_publish=None)` binds a separate local SQLite database at `path` to
one `(subscriber, generation)` delivery pair of an `Inbox` (passed as a
handle or its database path). The bound generation exists solely for
projection consumption; `pump()` is its only consumer. A projection reopens
with the original arguments (mismatched bindings raise `ValueError`), other
processes may open it read-only at any time, and at most one `pump()` runs
per projection at a time — a concurrent attempt, in another process too,
raises `ProjectionBusy` (an advisory `flock` on a sidecar lock file).

Each delivery body is a UTF-8 JSON object with exactly the fields
`group,index,count,key,expect,value`. A group's identity is
`(sender, group)` with `group` and `key` following the event-identifier
rule; `count` is 1–2048, `index` is 0..count-1, `expect` is
0..2**31-2 (booleans are not integers) and `value` is a UTF-8 encodable
string. Parts may arrive out of order, a group may be larger than the
normal 32-row subscription batch and groups may interleave inside one
batch. A body that does not match the contract terminates nothing and
changes no projection state, but is durably taken over and can still be
acknowledged. For an unfinished group, an inconsistent part count, two
different contents for the same index, or two different indices updating
the same key terminate the whole group as `invalid`; byte-identical parts
count once, and a terminal group never reopens on a late part.

Publishable groups settle at the position where their parts first assemble,
and a complete group can publish while earlier groups are still missing
parts. At settlement every `expect` is compared against the current
projected version (a missing key reads as version 0): only when all
expectations match does the group atomically write each key's
`(expect+1, value)` and record `applied`; one mismatch records `conflict`
and writes nothing, not even the matching keys. `get(key)` returns the
current `(version, value)` or `None`; `outcome(sender, group)` returns
`applied`, `conflict`, `invalid` or `None` for an unknown/open group.

`pump()` snapshots the pair's assignment stream at call entry and advances
only the deliveries already assigned then, returning when the stream is
empty or groups are waiting on missing parts. A source delivery is
confirmed only after the target has its durable terminal result or a
durable takeover marker. The moment a group's terminal state first becomes
durable, `after_publish(sender, group, result)` runs — before the source
delivery that triggered the state is confirmed. Exiting the process inside
the callback leaves the outcome durable and the source batch unconfirmed;
reopening and pumping again resumes the remaining deliveries without
re-applying the group or reusing a stale version judgement, and the
callback is not fired twice. The normal 32-row subscription batches, main
queue, HTTP intake and retry semantics are unchanged. Parts are stored and
settled in bounded streaming batches, so a 1280-part group of roughly
60 KiB values publishes inside a 64 MiB address space, and stopping in the
missing-part state loses no part on reopen.

