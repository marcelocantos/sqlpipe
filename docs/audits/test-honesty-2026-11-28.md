# Test honesty, sqlpipe, 2026-11-28

> Design principles: [../principles.md](../principles.md).

By reading. Nothing was compiled, no test binary was run, and TLC was not run.

The question is whether a wrong replication protocol can still leave `cv test` and `make gate` green. The focus asked for was reorder, duplicate, drop, and restart oracles that do not compare the replica with itself; the fuzz and seed tests; and `formal/Convergence.tla` against the code it claims to model.

## Checks that do fail when the rows are wrong

These are the patterns the weaker tests should copy. They are cited so the findings below stay specific.

- [tests/test_fault_suite.cpp](tests/test_fault_suite.cpp) replays a `WriteLog` of the committed SQL onto a fresh database ([line 94](tests/test_fault_suite.cpp:94)) and also keeps a shadow database that is never a replica. Recovery ([line 224](tests/test_fault_suite.cpp:224)), endpoint restart ([line 300](tests/test_fault_suite.cpp:300)), best-effort loss ([line 418](tests/test_fault_suite.cpp:418)), and a reliable sequence gap ([line 426](tests/test_fault_suite.cpp:426)) compare the replica file to that log. The gap case checks that the early changeset is refused and that both the in-memory sequence and `_sqlpipe_meta` stay put.
- [tests/test_fault_suite.cpp](tests/test_fault_suite.cpp) `DelayedDatagramExchange` delivers every reliable message before a queued best-effort message ([line 742](tests/test_fault_suite.cpp:742)). The case requires `reorders >= 1` ([line 833](tests/test_fault_suite.cpp:833)) and then checks both peers against a write-log replay ([line 859](tests/test_fault_suite.cpp:859)). That is a real reorder oracle.
- [tests/test_convergence_interleave.cpp](tests/test_convergence_interleave.cpp) `rows_of_t` / `snapshot` read SQLite on the master and on the replica separately ([line 414](tests/test_convergence_interleave.cpp:414), [line 459](tests/test_convergence_interleave.cpp:459)). When that comparison runs, it is independent of `Replica::current_seq()`. The findings are about when it does not run, and about what happens first.
- [tests/test_diff_sync.cpp](tests/test_diff_sync.cpp) "stale DiffReady reports an interrupted round (T52)" reads the replica table for `'current'` and the persisted sequence ([line 305](tests/test_diff_sync.cpp:305)). The Postgres copy does the same ([tests/test_postgres_sync.cpp](tests/test_postgres_sync.cpp) line 224).
- Go `TestLinkMasterReplicaLossyDatagrams` refuses a run that dropped nothing ([go/sqlpipe/transport/transport_test.go](go/sqlpipe/transport/transport_test.go) line 262) and waits until the replica database contains the inserted text ([line 275](go/sqlpipe/transport/transport_test.go:275)).
- The wire corpus is a lock between the C++ encoder's bytes and a file the default run does not rewrite ([tests/test_wire_corpus.cpp](tests/test_wire_corpus.cpp) line 39). The Go test builds its own messages and compares `Serialize` to those bytes ([go/sqlpipe/wire_corpus_test.go](go/sqlpipe/wire_corpus_test.go) line 44). `SQLPIPE_WRITE_WIRE_CORPUS` is off in [scripts/gate.sh](scripts/gate.sh). That ratchet is honest.

## Findings

### 1. Overlapping rounds and a second replica in the same round fail the gate

Severity: high. The master keeps a single `pending_ranges` vector and clears it on every `BucketHashes` ([dist/sqlpipe.cpp](dist/sqlpipe.cpp) line 2054 and line 2230). Two in-flight rounds, or two replicas diffing at once, share that slot. A wrong reply can apply another round's patch, or the second probe can discard the first round's ranges. That is silent divergence, which is the failure this protocol exists to prevent.

The tests that drive it are quarantined:

```113:113:tests/test_diff_sync.cpp
TEST_CASE("convergence: simultaneous fan-out rounds (T50)" * doctest::skip()) {
```

```160:160:tests/test_diff_sync.cpp
TEST_CASE("convergence: overlapping and delayed round messages (T51)" * doctest::skip()) {
```

The comments at [line 111](tests/test_diff_sync.cpp:111) and [line 158](tests/test_diff_sync.cpp:158) say both are known failures and are not gate coverage. `cv test` is `./build/sqlpipe_tests` with no `--no-skip` ([cvfile](cvfile) line 34). Doctest counts a skip as skipped, and the gate does not fail on skips.

T51's third subcase is the dangerous one: a `DELETE` on the master, then an old `DiffReady` from before the delete ([line 203](tests/test_diff_sync.cpp:203)). The seeded harness never enters this schedule. `World::converge` returns immediately while any replica is in `DiffBuckets` or `DiffRows` ([tests/test_convergence_interleave.cpp](tests/test_convergence_interleave.cpp) line 242). Fan-out tests handshake one replica at a time ([tests/test_integration.cpp](tests/test_integration.cpp) line 946).

Smallest honest change: stop treating the skip as a pass. Until round identity exists, the gate should fail if those cases are still skipped, and a serialised stand-in should fail if a second probe erases the first round's ranges.

```cpp
// tests/test_diff_sync.cpp — replace the skip with a gate that the
// single-slot master actually meets. Delete the doctest::skip() cases
// only after this, or after a round id, is green.
TEST_CASE("convergence: a second probe does not discard the first round") {
    DB source, target;
    for (auto* db : {&source, &target})
        db->exec("CREATE TABLE t (id INTEGER PRIMARY KEY, val TEXT)");
    source.exec("INSERT INTO t VALUES (1, 'one')");
    MasterConfig config;
    config.changeset_queue_size = 0;
    Master master(source.db, config);
    Replica replica(target.db);
    sync_handshake(master, replica);

    auto first = replica.converge();
    auto need = master.handle_message(first.front().msg);
    auto rows = deliver(need, replica);
    REQUIRE(rows.messages.size() == 1);
    REQUIRE(replica.state() == Replica::State::DiffRows);

    auto second = replica.converge();
    auto answer = master.handle_message(rows.messages.front().msg);
    CHECK_FALSE(std::holds_alternative<ErrorMsg>(answer.front().msg));
    deliver(answer, replica);
    CHECK(replica.state() == Replica::State::Live);
    CHECK(target.query_val("SELECT val FROM t WHERE id = 1") == "one");
    // The second probe is a new round and must still be answerable.
    auto again = master.handle_message(second.front().msg);
    CHECK_FALSE(again.empty());
}
```

`query_val` is the helper already used in this file. If the current master returns `InvalidState` for the late `RowHashes`, this case fails, which is the point: the skip was hiding that.

### 2. A seeded run fails when streamed rows differ from the master before any repair diff

Severity: high. [tests/test_convergence_interleave.cpp](tests/test_convergence_interleave.cpp) is the suite's property test for reorder, duplicate, and loss: 1,024 seeds plus seed `20261120` and the named seed `20262079` ([line 652](tests/test_convergence_interleave.cpp:652)). The final snapshot compare is independent, and it runs only after `repair()`.

`repair` calls `converge()` and the comment states the consequence ([line 314](tests/test_convergence_interleave.cpp:314)): a diff copies rows out of the master's database, so it hides a flush that dropped them. The check that is supposed to run first skips any replica that is not already `Live` ([line 475](tests/test_convergence_interleave.cpp:475)). A replica wedged in `DiffRows`, `Init`, or `Error` contributes nothing. `repair` then builds a patch from the master, applies it, and `check_all_match` compares the replica to that same master ([line 453](tests/test_convergence_interleave.cpp:453)). A streaming bug that leaves the replica non-`Live` is repaired by the path under test and the seed goes green.

The "drop" is also not a drop. `deliver_random` fate 1 returns with the packet still queued ([line 286](tests/test_convergence_interleave.cpp:286)). Fate 0 duplicates, and a random index reorders. After at most 80 steps, `check_after_lossy_run` flushes and `drain()` delivers every remaining packet in queue order ([line 298](tests/test_convergence_interleave.cpp:298), [line 470](tests/test_convergence_interleave.cpp:470)). The header's "lossy network" ([line 13](tests/test_convergence_interleave.cpp:13)) is reorder, duplicate, and delay, then a perfect drain. Permanent loss is not in this oracle.

The stale-`DiffReady` motif swallows a throw and does not fail the test on it ([line 601](tests/test_convergence_interleave.cpp:601)). The value check that follows is real (`'after-stale'`). A `DiffReady` that throws for an unrelated reason still passes that motif.

Smallest honest change: split the schedule. Reorder and duplicate keep every packet, and that test requires every replica's `t` rows to match the master before `repair`. A second test erases a packet and is allowed to match only after `repair`. Schema changes stay on the repair path because a new table arrives only through a resync ([line 412](tests/test_convergence_interleave.cpp:412)). Do not `CHECK` a per-seed drop count: about 30 delivers at 10% is enough that some of the 1,024 seeds erase nothing, and that check would fail a correct product.

```cpp
// Reorder/duplicate schedule: delete Act::Schema from `acts`, and delete
// the fate == 1 branch so every packet remains queued. Before repair():
world.flush();
world.drain();
CHECK_FALSE(world.seq_went_backwards);
const std::string want_rows = rows_of_t(world.master_db.db);
for (int i = 0; i < World::kReplicas; ++i) {
    INFO("replica ", i, " state=", static_cast<int>(world.replica[i]->state()));
    CHECK(world.replica[i]->state() == Replica::State::Live);
    CHECK(rows_of_t(world.replica_db[i].db) == want_rows);
}

// True loss, one deterministic case rather than a 10% branch:
Packet lost = world.queue.at(index_of_a_changeset);
world.queue.erase(world.queue.begin() + index_of_a_changeset);
world.drain();
CHECK(rows_of_t(world.replica_db[0].db) != rows_of_t(world.master_db.db));
world.repair();
check_all_match(world);
```

The named seed `20262079` is inside `20261121`–`20262144`, so it repeats one loop iteration; it does not add an oracle.

### 3. TLC fails when the model allows a stale reply, a delete, or two in-flight messages

Severity: high. [formal/Convergence.tla](formal/Convergence.tla) is the only spec. [README.md](README.md) line 80 presents it as the convergence model. [hygiene.yaml](hygiene.yaml) `correctness.tlc-ci` is `informational` and "execution remains manual" ([line 119](hygiene.yaml:119)). [scripts/gate.sh](scripts/gate.sh) never calls TLC. [formal/tlc](formal/tlc) needs `formal/tla2tools.jar`, which [.gitignore](.gitignore) line 19 excludes. A passing TLC run is not evidence about this tree, and the model could not catch the bugs the C++ tests are about.

| What the implementation does | What the module does |
|---|---|
| `BucketHashes` → `NeedBuckets` → `RowHashes` → `DiffReady` (patchset plus per-table delete rowids), then live `ChangesetMsg` at `seq+1`. [dist/sqlpipe.cpp](dist/sqlpipe.cpp) line 2216 and line 2390. | One `probe` slot and one `response` slot ([formal/Convergence.tla](formal/Convergence.tla) line 29). The header calls this a lossy unordered channel ([line 4](formal/Convergence.tla:4)). One slot cannot reorder two messages, and nothing duplicates a message. |
| Stale `DiffReady` (`seq < replica seq`) is ignored when `Live`, and moves an in-round replica to `Error` ([dist/sqlpipe.cpp](dist/sqlpipe.cpp) line 5978). | `ReplicaRecv` assigns `r_data' = response.data` for every patch ([formal/Convergence.tla](formal/Convergence.tla) line 93). |
| Deletes and updates are ordinary writes. A stale patch must not resurrect a deleted row. | `Write` only inserts a fresh integer ([line 49](formal/Convergence.tla:49)). Rows have no values. |
| Queue replay sends every retained changeset after the replica's sequence, prefixed with an empty `NeedBuckets` and a `DiffReady` at the replica's sequence ([dist/sqlpipe.cpp](dist/sqlpipe.cpp) line 2090). Default queue length is 64 ([dist/sqlpipe.h](dist/sqlpipe.h) line 792). | `MasterRecv` chooses one queue entry and the payload is the entire row set ([formal/Convergence.tla](formal/Convergence.tla) line 81). `MaxQueueLen` is 3 ([formal/Convergence.cfg](formal/Convergence.cfg) line 3). |
| A changeset with `new_seq <= seq` is ignored; a gap throws and leaves the state alone ([dist/sqlpipe.cpp](dist/sqlpipe.cpp) line 5754). | A changeset with the wrong sequence is dropped on the floor ([formal/Convergence.tla](formal/Convergence.tla) line 99). |
| `Safety` would need "the replica's row values equal some prefix of the master's history, and a stale patch does not apply." | `Safety` is `r_data \subseteq m_data` ([line 138](formal/Convergence.tla:138)). Under insert-only growth every snapshot the master has ever sent remains a subset, including a stale one. The invariant holds for the bug T52 exists to catch. |

`Convergence` (`stopped ~> r_data = m_data`, [line 140](formal/Convergence.tla:140)) is a liveness claim about this toy. `LoseProbe` and `LoseResponse` are unfair; `Converge` is always enabled. Whether TLC accepts the property was not run. Acceptance would not transfer to [dist/sqlpipe.cpp](dist/sqlpipe.cpp).

Smallest honest change: stop using this module as a model of the implementation until the state is the real message set. A spec that can fail the stale-reply bug looks like this, and it should be the one TLC runs:

```tla
\* Replace Safety. Rows are [id, generation] so an update is visible.
\* ApplyPatch is enabled only when the reply's seq is the replica's seq
\* or newer, matching handle_diff_ready's refusal of an older history.
Safety ==
    \A row \in r_data :
        \E master_row \in m_data :
            master_row.id = row.id /\ master_row.gen = row.gen

ApplyPatch ==
    /\ response.type = "patch"
    /\ response.seq >= r_seq
    /\ r_data' = response.data
    /\ r_seq' = response.seq
    /\ response' = NONE
    /\ UNCHANGED <<m_data, m_seq, queue, probe, stopped>>
```

The channel has to be a sequence or a bag, with an action that swaps two messages and an action that copies one, or TLC still cannot see the `NeedBuckets`-after-`DiffReady` bug at [dist/sqlpipe.cpp](dist/sqlpipe.cpp) line 5702. Wire `formal/tlc Convergence` into a manual hygiene row only after that model has been run once and the command is written down. This audit did not run it.

### 4. A deserialize that returns the wrong message fails the fuzz smoke

Severity: high for a logic bug, because the gate treats this process as the fuzz oracle. [tests/fuzz_deserialize.cpp](tests/fuzz_deserialize.cpp) calls `deserialize` and `deserialize_peer` and swallows `sqlpipe::Error` ([line 13](tests/fuzz_deserialize.cpp:13)). The return is 0. A decoder that maps every input to a default `Message`, or that swaps two fields and does not crash, keeps the process alive. AddressSanitizer is on for this binary only ([cvfile](cvfile) line 63), so the 60-second smoke ([cvfile](cvfile) line 44, [scripts/gate.sh](scripts/gate.sh) line 32) fails on a sanitizer crash and on an unexpected C++ exception. It does not fail on a wrong parse.

The corpus directory is created empty in the build tree on every invocation (`mkdir -p build/fuzz-corpus`). `build/` is not source. A fresh gate spends 60 seconds on libFuzzer's own seeds. Nothing in the harness checks that a valid frame was ever produced. `handle_message`, changeset apply, and `converge` are outside the harness. The fixed frames in [tests/test_protocol.cpp](tests/test_protocol.cpp) line 365 cover four peer-length prefixes, not a mutation corpus.

Smallest honest change: round-trip any input that parses, and start from the frames the corpus test already considers valid.

```cpp
// tests/fuzz_deserialize.cpp, inside LLVMFuzzerTestOneInput, after each
// successful deserialize:
auto parsed = sqlpipe::deserialize(std::span<const uint8_t>(data, size));
auto again = sqlpipe::serialize(parsed);
auto parsed2 = sqlpipe::deserialize(again);
if (sqlpipe::serialize(parsed2) != again) __builtin_trap();
```

Keep the existing `catch (const sqlpipe::Error&)`. Do not catch `std::exception`. Point `cv fuzz` at a checked-in directory of `serialize` outputs for every `Message` alternative (the vectors in [tests/test_wire_corpus.cpp](tests/test_wire_corpus.cpp) line 12) so the 60 seconds mutate real frames. A trap on round-trip failure is the oracle the gate already knows how to run.

### 5. Queue replay that moves the sequence and omits the rows fails the reconnect test

Severity: medium. The rows are the property under test; the sequence is a header. [tests/test_master.cpp](tests/test_master.cpp) "changeset queue replay on reconnect" checks that the master emits changesets 3 and 4 ([line 382](tests/test_master.cpp:382)) and that `replica.current_seq()` is 4 and the state is `Live` ([line 394](tests/test_master.cpp:394)). It never reads `t`. `DB::int_value` is already in this file ([line 25](tests/test_master.cpp:25)). A hello that fast-forwards the sequence and a changeset that does not apply both leave this case green.

The size-0 fallback beside it ([line 398](tests/test_master.cpp:398)) checks that the first reply is a `HelloMsg` with `last_seq == -1` and stops. Row 2 is not required to appear on the replica.

Smallest honest change:

```cpp
for (const auto& om : reconnect_resp) replica.handle_message(om.msg);
CHECK(replica.current_seq() == 4);
CHECK(replica.state() == Replica::State::Live);
CHECK(replica_db.int_value("SELECT COUNT(*) FROM t") == 4);
CHECK(replica_db.int_value("SELECT val = 'c' FROM t WHERE id = 3") == 1);
CHECK(replica_db.int_value("SELECT val = 'd' FROM t WHERE id = 4") == 1);
```

For the size-0 case, drive `sync_handshake` after the hello and require `int_value(... id = 2 ...)` to be 1.

### 6. A convergence round that loses a changeset fails on the values, and a swallowed error fails the case

Severity: medium. Two cases in [tests/test_diff_sync.cpp](tests/test_diff_sync.cpp) document the hazard and then ignore it.

"live changeset during convergence round" ([line 825](tests/test_diff_sync.cpp:825)) leaves one changeset undelivered, converges, then applies the kept changeset inside `catch (...)` ([line 873](tests/test_diff_sync.cpp:873)). The comment allows a sequence gap or a duplicate. Any throw is success. The assertion is `count("t1") == 3` ([line 879](tests/test_diff_sync.cpp:879)). Three rows with the wrong text pass. "stale DiffReady after queue replay" ([line 963](tests/test_diff_sync.cpp:963)) catches `Error` and checks `count("t1") == 2`. A stale patch that deletes row 2 and inserts a different row 2 still counts as 2.

"repeated converge() calls are safe" ([line 776](tests/test_diff_sync.cpp:776)) sends a stale `BucketHashes` and checks that the master's reply is non-empty. The reply is never applied. An error message is non-empty. The comment says applying it is a no-op; the case does not apply it.

Smallest honest change: delete both `catch` blocks and compare text to the statements the test executed.

```cpp
for (const auto& om : kept) replica.handle_message(om.msg);
CHECK(replica.state() == Replica::State::Live);
CHECK(replica_db.query_val("SELECT val FROM t1 WHERE id = 1") == "a");
CHECK(replica_db.query_val("SELECT val FROM t1 WHERE id = 2") == "b");
CHECK(replica_db.query_val("SELECT val FROM t1 WHERE id = 3") == "c");

for (const auto& om : diff_resp) replica.handle_message(om.msg);
CHECK(replica_db.query_val("SELECT val FROM t1 WHERE id = 1") == "a");
CHECK(replica_db.query_val("SELECT val FROM t1 WHERE id = 2") == "b");
CHECK(replica_db.count("t1") == 2);

deliver(stale_resp, replica);
CHECK(replica.state() == Replica::State::Live);
CHECK(replica_db.query_val("SELECT val FROM t1 WHERE id = 1") == "a");
```

If a stale reply is specified to throw, `CHECK_THROWS` that code and then still require the two values. An empty `catch` cannot express either specification.

### 7. The Go peer adapter fails when a datagram overtakes a stream frame

Severity: medium. The C++ fault suite does reorder best-effort behind reliable. The Go adapter tests do not, and one fake makes the reorder impossible.

[go/sqlpipe/transport/transport_test.go](go/sqlpipe/transport/transport_test.go) `mockTransport` drops datagrams ([line 75](go/sqlpipe/transport/transport_test.go:75)) and never drops, reorders, or duplicates the stream. Channels are FIFO. Loss of the reliable path is untested here. The drop tests themselves are not vacuous: they require a non-zero drop count and the inserted text.

[go/sqlpipe/transport/peer_lifecycle_test.go](go/sqlpipe/transport/peer_lifecycle_test.go) says independent-channel reorder is a different target ([line 19](go/sqlpipe/transport/peer_lifecycle_test.go:19)) and then implements `SendDatagram` as `Send` on the ordered stream ([line 40](go/sqlpipe/transport/peer_lifecycle_test.go:40)). `RunPeer` still routes `BestEffort` through `SendDatagram`. Every peer lifecycle case therefore feeds `RunPeer` an ordered byte pipe. A bug that mishandles a `NeedBuckets` arriving after its `DiffReady` on the real two-channel adapter cannot fail these cases. `joinedTransport.SendDatagram` returns nil and discards the bytes ([line 265](go/sqlpipe/transport/peer_lifecycle_test.go:265)), so those cases also cannot observe a lost probe.

Smallest honest change: start the existing `startPeer` helper on `newLossyPair`, which already drops datagrams and leaves the stream FIFO. Keep `orderedTransport` for the Unix-socket adapter it documents.

```go
func TestRunPeerSurvivesDatagramLoss(t *testing.T) {
    c, s := openFilePeer(t, true), openFilePeer(t, false)
    cf, sf := make(chan struct{}, 1), make(chan struct{}, 1)
    ctx, cancel := context.WithCancel(t.Context())
    a, b := newLossyPair(1, 2)
    cd := startPeer(t, ctx, c, a, true, cf, nil)
    sd := startPeer(t, ctx, s, b, false, sf, nil)
    t.Cleanup(func() { cancel(); <-cd; <-sd })
    awaitPeer(t, "client live", c.live)
    awaitPeer(t, "server live", s.live)
    _, _, dropped, _ := a.stats()
    _, _, peerDropped, _ := b.stats()
    if dropped+peerDropped == 0 {
        t.Fatal("datagram loss did not happen")
    }
    if err := c.db.Exec("INSERT INTO c_rows VALUES (1, 'across')"); err != nil {
        t.Fatal(err)
    }
    cf <- struct{}{}
    awaitPeer(t, "row", func() bool { return s.count(t, "c_rows") == 1 })
}
```

`filePeer.count` returns a count, so follow it with `s.db.Query("SELECT val FROM c_rows WHERE id = 1")` and require `"across"`. A count of 1 with the wrong text is the same hole as finding 10. `c.db.Exec` needs the owner lock the other tests take before they touch the database.

### 8. A missed update fails the bench on the cell value, and the clock is not the oracle

Severity: medium. [cvfile](cvfile) line 23 compiles every `tests/test_*.cpp` into the binary `cv test` runs, so the benches are in the owner gate.

"diff sync 10k rows with 1% differences" updates every 100th name and score ([tests/test_bench.cpp](tests/test_bench.cpp) line 153) and then asserts `count("t1") == 10000` and `ms < 1000` ([line 172](tests/test_bench.cpp:172)). A diff that copies nothing leaves the count at 10,000, because the replica was populated with the same 10,000 inserts before the updates ([line 43](tests/test_bench.cpp:43)). The wall-clock bounds (`1000`, `5000`, `30000` at [line 115](tests/test_bench.cpp:115), [line 196](tests/test_bench.cpp:196), [line 220](tests/test_bench.cpp:220)) are properties of the machine that runs the gate. This audit's host is described as shared and loaded. A correct slow run fails; a wrong fast run passes the 1% case.

"continuous writes during handshake" also swallows every `Error` ([line 300](tests/test_bench.cpp:300)) and checks the count.

Smallest honest change: delete the `CHECK(ms < ...)` lines from the correctness suite. This file's `DB` has `count` and no cell reader; add the `query_val` already used in [tests/test_diff_sync.cpp](tests/test_diff_sync.cpp) line 37, and require one updated cell plus one untouched cell.

```cpp
std::string query_val(const char* sql) {
    sqlite3_stmt* stmt = nullptr;
    REQUIRE(sqlite3_prepare_v2(db, sql, -1, &stmt, nullptr) == SQLITE_OK);
    std::string result;
    if (sqlite3_step(stmt) == SQLITE_ROW && sqlite3_column_text(stmt, 0))
        result = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 0));
    REQUIRE(sqlite3_finalize(stmt) == SQLITE_OK);
    return result;
}

// In "1% differences", replace CHECK(ms < 1000.0) and the count-only check:
CHECK(replica.state() == Replica::State::Live);
CHECK(replica_db.query_val("SELECT name FROM t1 WHERE id = 1") == "updated_1");
CHECK(replica_db.query_val("SELECT score FROM t1 WHERE id = 1") == "999");
CHECK(replica_db.query_val("SELECT name FROM t1 WHERE id = 2") == "value_2");
```

`score` comes back as text through `sqlite3_column_text`. Timing can stay as a `MESSAGE`. It must not be a `CHECK` in `cv test`.

### 9. A Postgres case that did not connect fails

Severity: medium. Every live case under `#else` returns success when `PGPORT` is unset or `server_ready()` is false. The first one:

```178:181:tests/test_postgres_sync.cpp
    if (!std::getenv("PGPORT")) {
        MESSAGE("no isolated PGPORT — run with scripts/with-postgres.sh");
        return;
    }
```

The same return is at lines 256, 291, 314, 351, 382, 406, 424, 439, 471, 520, 536, and 568. Doctest then reports the case passed. [scripts/with-postgres.sh](scripts/with-postgres.sh) does export `PGPORT` ([line 68](scripts/with-postgres.sh:68)) and `make gate` uses it ([cvfile](cvfile) line 38). A `cv test` inside a failed wrapper, or a gate whose environment was dropped, still prints a green Postgres section. The compile-out stub ([line 20](tests/test_postgres_sync.cpp:20)) is one case whose body is a `MESSAGE`. The gate's `pq_def` turns Postgres on when libpq is installed ([cvfile](cvfile) line 20), so the stub is not what the owner gate compiles. The early `return` is.

Smallest honest change: in the gate, fail closed. In a bare `cv test`, skip so the summary cannot say passed.

```cpp
void require_postgres() {
    if (!std::getenv("PGPORT") || !server_ready()) {
        if (std::getenv("SQLPIPE_REQUIRE_POSTGRES"))
            FAIL("Postgres cases did not run");
        return; // caller must still abort the case; see below
    }
}
```

Prefer doctest's skip, which is visible, over `return`:

```cpp
if (!std::getenv("PGPORT")) {
    if (std::getenv("SQLPIPE_REQUIRE_POSTGRES")) FAIL("PGPORT is required");
    else MESSAGE("no PGPORT");
    return;
}
```

And in [scripts/gate.sh](scripts/gate.sh) before `cv test`:

```bash
: "${PGPORT:?postgres cases would pass without running}"
export SQLPIPE_REQUIRE_POSTGRES=1
```

`scripts/with-postgres.sh` already exits if the container never becomes ready, so this only closes the hole where the suite is invoked without that wrapper.

### 10. A restarted replica whose values differ from the write log fails

Severity: low. The fault-suite restart is honest (finding preamble). Two older cases are not.

[tests/test_integration.cpp](tests/test_integration.cpp) "crash recovery after aborted changeset" closes and reopens the files ([line 623](tests/test_integration.cpp:623)), handshakes, and checks `COUNT(*) == 2` ([line 641](tests/test_integration.cpp:641)). The inserted texts are `'hello'` and `'world'`. Two wrong rows pass. The name says the changeset was aborted; the body closes both connections only after a successful apply and a later flush. Nothing aborts a changeset.

"fan-out: 3 replicas all receive same data" checks each count is 2 and that the three sequences equal each other ([line 965](tests/test_integration.cpp:965)). It does not read a value and does not read `master.current_seq()`. Three replicas stuck at the same wrong sequence, with two empty-valued rows, pass. "replicas at different seqs" does check the lagging count and that a gap throws ([line 1131](tests/test_integration.cpp:1131)), then checks the catch-up count only.

Smallest honest change:

```cpp
sqlite3_prepare_v2(rdb, "SELECT val FROM t1 ORDER BY id", -1, &stmt, nullptr);
REQUIRE(sqlite3_step(stmt) == SQLITE_ROW);
CHECK(std::string(reinterpret_cast<const char*>(sqlite3_column_text(stmt, 0))) == "hello");
REQUIRE(sqlite3_step(stmt) == SQLITE_ROW);
CHECK(std::string(reinterpret_cast<const char*>(sqlite3_column_text(stmt, 0))) == "world");

CHECK(r1_db.query_val("SELECT val FROM t1 WHERE id = 1") == "hello");
CHECK(r1.current_seq() == master.current_seq());
```

## Ranked untested paths

Worst first. "Untested" means no gate case both triggers the path and checks an independent row oracle.

1. Two replicas, or two rounds, in flight on one master. `pending_ranges` is one slot ([dist/sqlpipe.cpp](dist/sqlpipe.cpp) line 2054). T50 and T51 would be that test and are skipped. A second probe's patch applied as if it answered the first round is the silent-divergence case.
2. Permanent drop, duplicate, and reorder in one schedule, judged before the repair diff. Today those three faults are separate: delay-and-reorder in the seed harness, best-effort drop plus a new `converge()` in the fault suite ([tests/test_fault_suite.cpp](tests/test_fault_suite.cpp) line 414), and a single reliable gap that must throw ([line 426](tests/test_fault_suite.cpp:426)). No case discards a reliable changeset forever and then reorders the diff that replaces it.
3. Go `RunPeer` on two channels. Datagrams are either ordered onto the stream or discarded. Duplicated datagrams are not produced by either fake.
4. Changeset-queue overflow. The default retains 64 changesets ([dist/sqlpipe.h](dist/sqlpipe.h) line 792). Replay is refused when `hello.last_seq` is older than the retained window ([dist/sqlpipe.cpp](dist/sqlpipe.cpp) line 2018) and the code falls through to a diff. No test sets a tiny queue, writes past it, and checks replica cells against a shadow. The TLA module's `MaxQueueLen = 3` is the only place that bound is exercised, and TLC is not run.
5. Fuzz or a property test over `handle_message` and `sqlite3changeset_apply`. The libFuzzer binary stops at `deserialize`.
6. Process death between `BEGIN` and `COMMIT` of an apply. The in-process unique-index failure does roll back rows and sequence ([tests/test_fault_suite.cpp](tests/test_fault_suite.cpp) line 315). A killed process and a reopened file are not that test. The integration "crash" case reopens after a clean close.
7. Wasm and Swift. [web/src/test/smoke.test.ts](web/src/test/smoke.test.ts) checks change counts, sequence numbers, and `count(*)` ([line 49](web/src/test/smoke.test.ts:49), [line 107](web/src/test/smoke.test.ts:107)), not cell text, and it has no reorder or restart. [swift/Tests/SqlpipeTests/SqlpipeTests.swift](swift/Tests/SqlpipeTests/SqlpipeTests.swift) checks one inserted `'hello'` on the server database ([line 81](swift/Tests/SqlpipeTests/SqlpipeTests.swift:81)) and then stops. Both are optional in the gate when the toolchain is missing ([scripts/gate.sh](scripts/gate.sh) line 54 and line 62).
8. Duplicate delivery of one `ChangesetMsg` (same sequence, second time) as a named case. The implementation returns before apply when `new_seq <= seq` ([dist/sqlpipe.cpp](dist/sqlpipe.cpp) line 5756). The seed harness can duplicate whatever is queued, but only a replica that finishes `Live` is checked, and only before the caveat in finding 2. There is no case whose only mutation is "deliver this blob twice" and whose oracle is the cell value.

## Coverage

Read in full: [formal/Convergence.tla](formal/Convergence.tla), [formal/Convergence.cfg](formal/Convergence.cfg), [formal/tlc](formal/tlc), [tests/fuzz_deserialize.cpp](tests/fuzz_deserialize.cpp), [tests/test_convergence_interleave.cpp](tests/test_convergence_interleave.cpp), [tests/test_fault_suite.cpp](tests/test_fault_suite.cpp), [tests/test_wire_corpus.cpp](tests/test_wire_corpus.cpp), [tests/test_protocol.cpp](tests/test_protocol.cpp) from the length-prefix regression to the end, [scripts/gate.sh](scripts/gate.sh), [scripts/with-postgres.sh](scripts/with-postgres.sh), [cvfile](cvfile), [go/sqlpipe/transport/transport_test.go](go/sqlpipe/transport/transport_test.go), [go/sqlpipe/wire_corpus_test.go](go/sqlpipe/wire_corpus_test.go), [web/src/test/smoke.test.ts](web/src/test/smoke.test.ts), [swift/Tests/SqlpipeTests/SqlpipeTests.swift](swift/Tests/SqlpipeTests/SqlpipeTests.swift).

Read in the regions that decide the oracle: [tests/test_diff_sync.cpp](tests/test_diff_sync.cpp) (T50, T51, the converge edge cases through the duplicate-`NeedBuckets` case, and the `bucket_size` mismatch case names), [tests/test_master.cpp](tests/test_master.cpp) (queue replay and the generated-column case), [tests/test_bench.cpp](tests/test_bench.cpp) (every case's assertions), [tests/test_stress.cpp](tests/test_stress.cpp) (the six cases; oracles are row-for-row compares of the two databases after an in-order `deliver`, which is independent and does not reorder), [tests/test_integration.cpp](tests/test_integration.cpp) (batch apply, the file reopen, and the fan-out cases), [tests/test_postgres_sync.cpp](tests/test_postgres_sync.cpp) (the skip returns, T52, and the duplicate `NeedBuckets` case), [dist/sqlpipe.cpp](dist/sqlpipe.cpp) (`handle_hello` queue replay, `handle_bucket_hashes`, `handle_row_hashes`, `apply_changeset`, `handle_need_buckets`, `handle_diff_ready`), [go/sqlpipe/transport/peer_lifecycle_test.go](go/sqlpipe/transport/peer_lifecycle_test.go) (the transport fakes and the test names).

Skimmed: [tests/test_replica.cpp](tests/test_replica.cpp), [tests/test_peer.cpp](tests/test_peer.cpp), [tests/test_prediction_queue.cpp](tests/test_prediction_queue.cpp), [tests/test_database.cpp](tests/test_database.cpp), [tests/test_query_watch.cpp](tests/test_query_watch.cpp), [tests/test_peer_handshake_writes.cpp](tests/test_peer_handshake_writes.cpp), [hygiene.yaml](hygiene.yaml) fuzz and TLC rows, [Makefile](Makefile). Grep only: Go `*_test.go` for reorder, duplicate, and skip; `doctest::skip` across `tests/`.

Did not reach: the bodies of [go/sqlpipe/serialize_test.go](go/sqlpipe/serialize_test.go), [go/sqlpipe/wrapper_test.go](go/sqlpipe/wrapper_test.go), [go/sqlpipe/transport/runpeer_test.go](go/sqlpipe/transport/runpeer_test.go) past the transport comment, [examples/loopback.cpp](examples/loopback.cpp), [examples/fault_consumer.cpp](examples/fault_consumer.cpp), the Postgres engine implementation in [dist/sqlpipe_pg.cpp](dist/sqlpipe_pg.cpp), and the vendored sqlift and sqldeep suites. Relay chain cases in [tests/test_integration.cpp](tests/test_integration.cpp) below the fan-out block were not read line by line.

Confirming command, not run: `./build/sqlpipe_tests --list-test-cases --test-case='*T50*|*T51*'` shows the skips, and `SQLPIPE_REQUIRE_POSTGRES= cv test` is the run that would show the Postgres cases passing without a server. TLC, if a jar is supplied later: `formal/tlc Convergence`.
