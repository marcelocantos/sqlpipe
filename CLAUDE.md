# sqlpipe

release_shipping: gated-push

## Delivery

Owner ships to `master` by gated push (`make gate`, then
`git push origin master`). The gate writes a per-clone tree attestation;
the pre-push hook checks that record instead of rerunning the suites.
Do not open an owner PR. Inbound PRs from others stay. After clone: `git config core.hooksPath scripts/hooks`.

## Gates

profile: library
override:
  - pr-workflow: skip
  - ci-green: skip

The owner gate is local `make gate` (ephemeral Docker Postgres +
`cv test` + Go tests (including the live Postgres binding) + Swift/Wasm
when those toolchains are on PATH).
`/release` runs that gate. There are no GitHub Actions workflows.
`make gate-linux` (Docker Ubuntu) and `make gate-windows` (Parallels
`hms-vm`) are optional extra OS checks; they are not part of `make gate`.
`cv test` alone still runs the SQLite suite and skips live Postgres if
`PG*` does not point at a server.

Streaming SQLite replication. Two-file C++ library: `dist/sqlpipe.h` +
`dist/sqlpipe.cpp` (sqlift + sqldeep bundled). C++23. Outgoing methods
return `OutMessage`, not bare `Message`. The owner gate runs `cv test`
and `cv example`.

## Tests

`cv test` compiles `tests/doctest_main.cpp` and these files. The same
list is in `AGENTS.md`. Do not cite a case count; read `cv test`.

- `test_bench.cpp`
- `test_database.cpp`
- `test_diff_sync.cpp`
- `test_fault_suite.cpp`
- `test_integration.cpp`
- `test_master.cpp`
- `test_peer.cpp`
- `test_peer_handshake_writes.cpp`
- `test_postgres_sync.cpp`
- `test_prediction_queue.cpp`
- `test_protocol.cpp`
- `test_query_watch.cpp`
- `test_replica.cpp`
- `test_stress.cpp`

@AGENTS.md
