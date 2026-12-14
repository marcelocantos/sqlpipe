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

The owner gate is local `make gate`: generated-code and docs checks, TLC
on the session machines, `cv test` against an ephemeral Docker Postgres,
the same suite under ASan and UBSan, Go tests (with `-race`, and the live
Postgres binding), Swift, Wasm with the TypeScript smoke, and the suite
again on Linux in Docker on the tracked tree staged via `git ls-files`
(not a full worktree directory copy). A suite whose toolchain is missing
fails the gate; `SQLPIPE_GATE_SKIP="swift wasm linux"` names the ones to
run without, and the attestation records what ran.
`/release` runs that gate. There are no GitHub Actions workflows.
`make gate-windows` (Parallels `hms-vm`) is an optional extra OS check
and is not part of `make gate`.
`cv test` alone still runs the SQLite suite and skips live Postgres if
`PG*` does not point at a server.

Streaming SQLite replication with an optional Postgres engine (protocol 8).
Two-file C++ library: `dist/sqlpipe.h` + `dist/sqlpipe.cpp` (sqlift +
sqldeep bundled). C++23. Outgoing methods return `OutMessage`, not bare
`Message`. Shipped C++ gate is `cv test`; `cv example` is owner-gated.

@AGENTS.md
