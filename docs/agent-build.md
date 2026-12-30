# Build and release

Read [the design principles](principles.md) before designing on sqlpipe.

## Build, tests and Go transport


```sh
make gate   # owner oracle: see "Tests" below for its stages
cv test-sanitize  # the C++ suite under ASan + UBSan, in parallel parts (scripts/test-sanitize.py)
cv test     # C++ doctest suite (tests/test_*.cpp)
cv wasm     # Wasm module (requires emscripten)
cv clean    # remove build/
cv fuzz     # libFuzzer: the decoder and the handlers (tests/fuzz_*.cpp); owner-gated
```

Build system is [cv](https://github.com/marcelocantos/cv) (`cvfile`).
Requires C++23, Docker, and govulncheck for the owner gate. Fuzz needs
a compiler with libFuzzer (Homebrew LLVM on macOS; clang++ on Linux).
SQLite is compiled with `-DSQLITE_ENABLE_SESSION
-DSQLITE_ENABLE_PREUPDATE_HOOK` (set in the cvfile). The cvfile builds at `-O1`:
unoptimised, the suite took eight times as long to run.

`cv example` runs a handshake and live insert/update/delete, checks final
convergence, and runs in the owner gate. Fuzz runs two harnesses, 60 seconds each, on an
instrumented core: the decoder, and the handlers after a real handshake
(with SQLite instrumented too). One allocation past 128 MiB or an input
that takes 10 seconds is a finding. `scripts/run-tlc.sh` model-checks the session
machines and runs in the owner gate (Java required; it fetches a pinned
`tla2tools.jar`). A pass is reused when every input to it is byte-identical to
one already recorded (see "TLC reuse" below); `SQLPIPE_GATE_FORCE=1 make gate`
(or `make gate-full`) runs every check again.

Logging is `SQLPIPE_LOG` → `LogCallback`.

### Go wrapper

```sh
cd go/sqlpipe
GOWORK=off go test ./...
```

Two modules: `go/sqlpipe`, the core, and `go/sqlpipe/transport/ws`, which
requires it and `github.com/coder/websocket`. In the repository a `replace`
builds ws against the core beside it; consumers get the version its `go.mod`
requires. `./...` does not cross into a nested module, so run tests and
`govulncheck` in both (`make go-test`, `make security`).

The core is a self-contained CGo module: vendored SQLite with session/preupdate flags.
`go.mod` names a `toolchain`, so the gate's tests and `govulncheck` run
on that Go release whatever the machine has installed. When the scan
reports a standard-library advisory fixed in a later release, raise that
line (`go mod edit -toolchain=goX.Y.Z`); it does not bind consumers.
Sources live in `go/sqlpipe/internal/c/` so `go get` works standalone.
Go retains `Serialize`/`Deserialize` for transport, ratcheted against a
native-generated corpus in `testdata/wire.json`; both use vendored LZ4.

`transport/` is the `Transport` interface and `Link` (stream plus datagram
channels, for QUIC-like stacks). Each `Link` runner (`RunMaster`,
`RunReplica`, `RunPeer`) makes every native call from its own loop under
`Link.OwnerLock`; the receiver goroutines only read. `transport/ws` is the one concrete
transport: `ws.Server` serves a Master to many replicas and makes every
call into it under its own lock (`Server.Flush`, not `Master.Flush`;
`Server.Close` before `Master.Close`), and `ws.Client` keeps a Replica
connected, redialling with backoff and converging on every connect.
`ws.Server.View` gives each connection its own `MasterView` (scoped
replication). Its tests run over a real socket. It imports the core's
`internal/reprobe`, so that package's API may only grow.

For TLC reuse see [the test guide](agent-tests.md).

### Swift wrapper

```sh
swift test
```

SPM package: `CSqlpipe` (C/C++) + `Sqlpipe` (Swift). The manifest is
`Package.swift` at the repository root, where SwiftPM looks for a
dependency's manifest; the sources are under `swift/`. It must not use
`unsafeFlags`, which SwiftPM refuses in a versioned dependency:
`scripts/check-swift-package.sh` builds an empty package against a clean
clone of HEAD by URL and version, and runs in the gate. `SyncPeer` is
bidirectional sync; `TruthReplica` is the prediction-capable replica.
`make gate` runs `swift test`; a machine without `swift` must name the
skip (`SQLPIPE_GATE_SKIP=swift`). Tests cover independent
peer log contexts and a native peer handshake followed by live insertion.

### Version strings

When bumping the version, update all of these:

1. `dist/sqlpipe.h` — `SQLPIPE_VERSION` + `_MAJOR`/`_MINOR`/`_PATCH`
2. `go/sqlpipe/types.go` — `Version` + `VersionMajor`/`VersionMinor`/`VersionPatch`,
   and the core version `go/sqlpipe/transport/ws/go.mod` and
   `tools/blobbench/go.mod` require (the gate fails if they differ):
   `go mod edit -require=github.com/marcelocantos/sqlpipe/go/sqlpipe@v<VERSION>`
   in each of those two directories
3. `web/package.json` — `"version"`
4. `STABILITY.md` — snapshot line + version macro table

After the release tag `v<VERSION>` exists, tag the Go modules:

```sh
make tag-go-modules VERSION=<VERSION>
```

There are two published modules, so two path-prefixed tags,
`go/sqlpipe/v<VERSION>` and `go/sqlpipe/transport/ws/v<VERSION>`; `go get`
finds neither without its tag. The target puts both on the release commit and
pushes them atomically. Use it instead of tagging by hand, including where the
`/release` skill's step 7 says to tag each Go module; the `go.mod` files under
`tools/` and `vendor/` are not published and get no tag.

The npm package is part of the release, in two steps. A failure in
either fails the release:

```sh
make publish-npm-preflight VERSION=<VERSION>  # before `gh release create`
make publish-npm VERSION=<VERSION>            # after it
```

`VERSION` has no leading `v` and must be given on the command line.
The `/release` skill runs both, as its steps 3a and 6a.

### Wasm (browser)

```sh
cv wasm
cd web && ./node_modules/.bin/tsc && node dist/test/smoke.test.js
```

**Reduced surface:** no prediction API. All bindings share HandleResult
framing: `[u32 count][[serialized msg][u8 delivery]]…`. Rebuild Wasm and
TS together. Smoke covers handshake + live insert + QueryWatch + converge
+ scoped replication. Every Wasm object is compiled with `-fexceptions`
(`wasm_cxxflags`): without it Emscripten drops the shim's catch blocks and
a native error reaches JavaScript as a `CppException`, not a
`SqlpipeError`. The smoke test requires a `SqlpipeError`.

`cv wasm` links the module twice: `build/wasm/sqlpipe.js` for a script
tag (the demos), and `web/dist/sqlpipe.mjs`, an ES module that ships in
the npm package and is what `createSqlpipe()` imports by default.
`scripts/check-npm-package.sh` packs `web/`, installs the tarball in an
empty project and runs `web/test-package.mjs` against it; the gate runs it.

Native and Wasm builds link the patched deepparser sources in
`go/sqlpipe/internal/c/deepparser`, refreshed by `scripts/bundle-deps.sh`.

## Dependencies

- **SQLite3** — `vendor/src/sqlite3.c` + `vendor/include/sqlite3.h`
- **LZ4** — `vendor/src/lz4.c` + `vendor/include/lz4.h`
- **sqlift** — submodule `vendor/github.com/marcelocantos/sqlift` (bundled into dist)
- **sqldeep** — submodule `vendor/github.com/marcelocantos/sqldeep` (bundled into dist)
- **deepparser** — submodule `vendor/github.com/marcelocantos/deepparser` (patched during bundling and linked separately)
- **doctest** — `vendor/include/doctest.h` (test only)
- **nlohmann/json** — `vendor/include/nlohmann/json.hpp`

Logging uses callbacks.
