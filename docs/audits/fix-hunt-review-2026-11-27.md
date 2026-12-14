# Independent review of the 2026-11-26 fixes

*As of 2026-11-27; 🎯T34.1 and 🎯T34.3 later landed in this tree (see
`docs/audits/ledger-2026-11-28.md`).*

Reviewed branch `filler/fix-hunt-2026-11-26`, maker tip `4ecf45f`, against
merge base `f01a9b2` with local `master`. The starting worktree was clean;
there were no uncommitted files to classify or inherit. No maker commits
were rewritten. Review scripts, compiler shims and raw logs stayed outside
Git under the directory returned by `scratch-root`.

## Verdicts

Every original regression was rebuilt with its implementation temporarily
undone, retaining the tests, and then the implementation was restored byte
for byte. `cv -j 2 build/sqlpipe_tests` rebuilt each variant. The restored
original regression selection passed 10 cases and 89 assertions (Pueue
2032). The expanded native/live-Postgres selection passed 16 cases and 266
assertions (Pueue 2037).

| Target | Verdict | Deciding evidence |
| --- | --- | --- |
| 🎯T61 | Confirmed; coverage expanded | `./build/sqlpipe_tests --test-case='*descending INTEGER*'` with the rejection undone failed: `5=master` versus `5=master,9=local`, followed by the explicit failure that the descending key was replicated. New `review: rowid alias validation covers every role` passed for Master, Replica, Relay, and both Peer activation paths. Plain and explicit ascending keys remain aliases; SQLite's table-level `PRIMARY KEY(id DESC)` alias also remains accepted. Peers validate at activation, not their lazy constructor. |
| 🎯T62 | Repaired | Undo filter `*user trigger does not*,*replica-only trigger*`: 3 cases failed, 4 assertions; values were 21 rather than 11 and an extra audit row appeared. Expanded tests also reproduced trigger DELETE replay, erasure of a caller authorizer, and `RAISE(IGNORE)` dropping the incoming row. Trigger programs are now disabled/restored with SQLite's connection setting, preserving the authorizer. TEMP triggers, which SQLite deliberately leaves enabled, cause an explicit apply error. |
| 🎯T63 | Repaired | Undo filter `*top rowid bucket*`: 1 case failed, replica value remained `replica` rather than `master`. The maker's lower-end saturation shifted the upper bound of the clipped INT64_MIN bucket and overlapped its neighbor; the wire-range regression failed twice before repair. The corrected helper clips only the unrepresentable part of the mathematical bucket. Tests serialize/deserialize ordinary negative, zero, positive, default-size and signed-limit ranges. Live Postgres exercises the same bounds and actual replication. No message layout, protocol version, schema fingerprint, or ordinary bucket grid changed. |
| 🎯T64 | Confirmed; fixture repaired | Undo filter `*relay keeps the upstream*`: 1 case failed, both named keys were absent and reopen threw `changeset_apply: not an error`. The fixed path preserves upstream 3 / downstream 1, accepts the later update, and advances them to 4 / 2. The test now destroys Relay before closing its SQLite connection, so reopen does not leak the first connection. |
| 🎯T65 | Confirmed; fault injectors updated | Undo filter `*changeset apply failure*,*fault-suite: interrupted apply*`: 2 cases failed, 4 assertions; replicas remained Live instead of Error. Single and batched constraint failures, atomic row/sequence rollback, reset/re-handshake, recoverable sequence gaps, and hostile delete-name refusal are exercised through native SQLite APIs. Trigger-based fault injectors were replaced with a unique constraint or an authorizer denial, because correctly suppressed triggers cannot inject failure. Existing rollback checks remain; diff Error/Failed checks were strengthened. |
| 🎯T66 | Repaired | Undo filter `*schema mismatch*handshake*,*peer schema mismatch*`: 2 cases failed, 4 assertions; handshakes did not throw and peers remained Diffing. An additional test showed a throwing inner Replica apply left its Peer Live (3 instead of Error 4), because the normal forwarding check was bypassed. Peer now reflects that inner Error before rethrowing. Matching handshakes and the Master/Replica auto-migration-to-Init path remain covered. |

The original tests therefore detect their stated defects. The expanded
regressions found additional real failures rather than relying on the
maker's claims. No assertions were removed to admit a product failure, no
new skips were introduced, and no timing thresholds or wire fixtures were
changed. These are library-level product tests against real SQLite and,
for bucket arithmetic, ephemeral Postgres; a UI/provider journey is not
applicable to this C++ library change.

## Added commit

The review commit contains the three product repairs, the expanded tests,
updated limitations and target evidence. It follows all eight maker commits:

- `e94b833` Record silent replication divergences found on 2026-11-26.
- `9f5b478` Rename the defect hunt report to its real date.
- `6bc4e22` Reject a descending INTEGER PRIMARY KEY (🎯T61).
- `1bb09e8` Skip trigger writes during apply (🎯T62).
- `9f116b1` Include the top rowid bucket (🎯T63).
- `ddd2dc3` Separate relay sequences (🎯T64).
- `1bacd20` Latch replica apply failures (🎯T65).
- `4ecf45f` Surface schema mismatch from peer handshake (🎯T66).

## Gate evidence

`make gate` ran exactly once, from a script file, through Pueue group
`default`, task 2038. Review-only PATH shims limit `cv` and Swift builds to
two workers; Go uses `GOMAXPROCS=2` and `GOFLAGS=-p=2`.

The run checked docs and generated-wrapper lockstep, started isolated
Postgres, and ran the entire C++ suite. Output: **272 cases: 271 passed,
1 failed, 2 skipped; 22,294 assertions: 22,293 passed, 1 failed**. The failure
was `diff sync: delete-loop failure rolls back and restores FK (T21/F7)`:
its old trigger-based fault injector no longer threw after trigger
suppression was repaired. The replacement uses an authorizer denial and
also checks Error and retained rows. The full suite was not rerun.

Both timing-sensitive bench checks passed. Load averages at the gate's
start were 18.63 / 21.45 / 14.73; at its end, 11.58 / 17.60 / 14.20.

The corrected T21/F7 case, review regressions and remaining gate stages
ran separately under Pueue 2040, which exited 0:

- `./build/sqlpipe_tests --test-case='*T21/F7*,review:*,*signed bucket*'`:
  7 cases passed, 170 assertions passed.
- `cv example`: passed, including final row/sequence/state convergence.
- `cv fuzz`: 39,733 runs in 61 seconds, no failure.
- `./build/sqlpipe_tests --test-case='*fault-suite*'`: 13 cases passed,
  245 assertions passed.
- `GOWORK=off go test -count=1 ./...` and the live Postgres variant
  `SQLPIPE_TEST_POSTGRES=1 GOWORK=off go test -tags postgres -count=1 ./...`:
  both packages passed in both modes.
- `govulncheck ./...`: no vulnerabilities found.
- `swift test`: 3 tests passed, 0 failures.
- `cv wasm`, `npm audit --audit-level=high`, TypeScript compilation,
  FFI corpus and TypeScript smoke: passed; npm found 0 vulnerabilities.

Pueue 2041 independently undid only the Postgres bucket implementation,
retaining the new test: `./scripts/with-postgres.sh ./build/sqlpipe_tests
--test-case='postgres: signed bucket*'` failed 1 case and 5 of 15 assertions.
Restoring the exact source bytes and rebuilding passed that case and all
15 assertions. Thus the Postgres regression also detects the original
mechanism on a live server.

This is segmented validation, not a claim that the one full `make gate`
invocation passed or produced a clean gate attestation. The production
source used by 2038 and 2040 is identical; only the invalid fault injector
was corrected after the full run. Docs, wrapper lockstep and `git diff
--check` also pass. 🎯T61–🎯T66 were marked achieved with this qualified
oracle evidence, in the same local review commit.

## Skipped frontier and limits

- 🎯T50, 🎯T51, 🎯T53, 🎯T54: owner decisions, explicitly untouched. The two
  existing skipped reproductions remain skipped; this review added none.
- 🎯T2: release/settling decision; releases are forbidden by this brief.
- 🎯T30.10: full hygiene acceptance includes remote GitHub governance checks;
  this brief excludes remote-service work. Existing floors are unchanged;
  the successful local security stages do not certify this whole target.
- 🎯T35: deferred shared-file mode requiring a design decision.
- 🎯T34.1 / 🎯T34.2: dependency work in sibling sqldeep/sqlift repositories,
  outside the authorized worktree. The umbrella 🎯T34 and dependent
  🎯T34.3–🎯T34.5 remain blocked on that work and protocol/API decisions.
  The bucket arithmetic touched here was tested against live Postgres.
- TEMP-trigger apply is explicitly unsupported. Legacy relay `seq` values
  are not migrated; new keys intentionally force an upstream resync.
- The Master/Relay schema auto-migration overload remains untested, as
  already identified in the maker's implementation comments.
- Optional Linux/Windows gates and manual TLC were not run. No separate UI
  journey was claimed for this native library change.

There is no remaining eligible frontier work within this brief. No push,
PR, release, installation, deployment, service restart, physical device,
credential access, or owner-decision work occurred.
