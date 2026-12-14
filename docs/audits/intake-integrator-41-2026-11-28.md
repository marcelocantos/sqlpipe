# Integrator 41 audit intake — 2026-11-28

> Design principles: [../principles.md](../principles.md).

This is ledger and file work only. No builds, tests, gates, Pueue tasks, merges, daemon operations or remote Git actions ran. Findings are report-backed readings, not fresh reproductions. Unlabelled operational documentation contradictions were classified medium at intake; cosmetic wording and explicitly low findings were not promoted. No target was achieved.

Owner decisions and live-use holds: T2, T3.4, T26, T27, T28, T35, T50, T51, T53, T54. No policy choice was made. Context-only verdict notes do not choose those contracts.

Integrator 40’s held test fragment succeeded as T67–T75. Its qualified abstract-model and fuzz acceptance was retained: no claim that mkdir clears an existing corpus, no self-roundtrip-only semantic oracle, and no inference of an unadvertised TLC gate.

## Filed findings

| Target | Desired state |
|---|---|
| 🎯T76 | Published documentation accurately states the contract for “generate_migration and Database::migration return SQL, and the example passes that string to sqlite3_exec. The agent guide and the catalogue list generate_migration as a callable twin of the static method.” |
| 🎯T77 | Published documentation accurately states the contract for “When every bucket matches, NeedBucketsMsg is skipped.” |
| 🎯T78 | Published documentation accurately states the contract for “Standing invariant: CI on master last succeeded, and the only active target is 🎯T2.” |
| 🎯T79 | Published documentation accurately states the contract for “sqlpipe is a SQLite protocol, and the protocol version is 7.” |
| 🎯T80 | Published documentation accurately states the contract for “A non-null approve_ownership marks the peer as the server.” |
| 🎯T81 | Published documentation accurately states the contract for “Any change to a table a subscription reads re-evaluates that query.” |
| 🎯T82 | Published documentation accurately states the contract for “Schema mismatch is an error and is not auto-resolved.” |
| 🎯T83 | Published documentation accurately states the contract for “The catalogue is the public header, and class blocks show the constructors.” |
| 🎯T84 | Published documentation accurately states the contract for “QueryWatch::subscribe in the usage snippet returns something you treat as the result.” |
| 🎯T85 | Published documentation accurately states the contract for “The owner build lists two SQLite flags, and the file tree lists the public sources.” |
| 🎯T86 | Published documentation accurately states the contract for “About 107 surface items settle in 3 months, so 1.0 was eligible on 2026-10-06.” |
| 🎯T87 | Published documentation accurately states the contract for “sqldeep_transpile() matches sqldeep 0.8.0.” |
| 🎯T88 | Published documentation accurately states the contract for “The legacy handshake always continues into bucket hashes after Hello.” |
| 🎯T89 | Published documentation accurately states the contract for “🎯T34.1 and 🎯T34.2 are sibling work outside this tree, and 🎯T34.3–🎯T34.5 remain blocked on that work.” |
| 🎯T90 | Published documentation accurately states the contract for “The synced sqlift block is SQLite schema diffing.” |
| 🎯T91 | Published documentation accurately states the contract for “A Postgres Hello carries an engine byte after the protocol version.” |
| 🎯T92 | Published documentation accurately states the contract for “The 2026-11-16 remediation closes ENT-001 through ENT-010, and the hygiene validator passed.” |
| 🎯T93 | Published documentation accurately states the contract for “The fault suite's restart claim covers offline insert, update, and delete after reopening the file.” |
| 🎯T94 | Published documentation accurately states the contract for “The error table lists every ErrorCode.” |
| 🎯T95 | Published documentation accurately states the contract for “The two files need nothing installed beyond SQLite.” |
| 🎯T96 | Published documentation accurately states the contract for “HelloMsg.protocol_version must match kProtocolVersion.” |
| 🎯T97 | Published documentation accurately states the contract for “A changeset is a raw SQLite changeset blob. BucketHashesMsg is sent after the master's Hello.” |
| 🎯T98 | Published documentation accurately states the contract for “WithoutRowidTable means WITHOUT ROWID. A schema-mismatch callback that returns true recomputes fingerprints and retries. The hello comment describes the sequence skip and stops there.” |
| 🎯T99 | Published documentation accurately states the contract for “100k and 1M already-in-sync runs have no hard bound. Reconnect has no stall bound.” |

## Ledger verdicts

Changed existing records: 🎯T11, 🎯T11.1, 🎯T11.1.3, 🎯T11.4, 🎯T11.4.1, 🎯T11.4.2, 🎯T11.4.3, 🎯T11.4.4, 🎯T11.4.5, 🎯T41, 🎯T41.4, 🎯T7. Stale/duplicate rows already set aside retain that verdict; achieved-in-code rows were not achieved on an unrun check.

## Source reports

- filler/audit-ledger-2026-11-28; mcp:launch:07b5fdf1dee7c7cb5249e12927b9edafd43de86d68bf0408f284f236aec54dee. Reports: `doc-drift-2026-11-28.md`, `ledger-2026-11-28.md`. Copied from committed blobs without changing report bytes.
- filler/audit-tests-2026-11-28; mcp:launch:a56635431a57f22be2afb8813a9d2b7503ff93a5dc5fd512ddfc90e3a9a47222. Reports: `test-honesty-2026-11-28.md`. Copied from committed blobs without changing report bytes.

Ledger structural validation completed without errors; advisory graph warnings remain where reported. No command checks were executed.
