# Convergence report

Evaluated: 2026-07-11 (ownership pass — reconcile graph with shipped product).

## Standing invariants

Local `cv test` passed on this date. Run `cv test` or `make gate` for current
results. There is no GitHub Actions workflow; the owner oracle is local
`make gate` (as of this report, not CI on master).

## Movement this pass

- **Retired 🎯T11** and nearly all children — unified Database + sqlift + sqldeep shipped long ago; graph was ~99 days stale.
- **Set aside 🎯T11.4** (+ children) — internal connection registry rejected; transport stays caller-owned.
- **Retired 🎯T3** (Wasm/TS path); **set aside 🎯T3.4** (npm publish deferred to deliberate 1.0-era decision).
- **Retired 🎯T12** — bench suite + `docs/bench-diff-sync.md` baselines; SLOs met with large margin.
- **Refreshed 🎯T2** context — last break v0.26.0 (2026-07-06); 1.0 eligible **2026-10-06**.
- **Restored value/cost** on 🎯T13 / 🎯T14 (were 0/0 and invisible to portfolio ranking).
- **Retired 🎯T10** — reframed off tern; lossy dual-channel Go transport tests + re-converge under datagram drop; removed `go/terntest`.

## Active frontier

For the current target graph and frontier, see `bullseye.yaml` and
`docs/audits/ledger-2026-11-28.md`. Product version and 1.0 settling clock:
`STABILITY.md` (currently v0.38.0; 4-month settling from the last breaking
change).

Achieved this pass: 🎯T10 (lossy dual-channel transport), 🎯T13 (Go FTS5/sqlift/sqldeep), 🎯T14 (bundle-deps sqlift header sync).

## Recommendation

*(Advice on 2026-07-11, not current contract.)* Hold for **🎯T2** settling
(eligible 2026-10-06 at that time); no other active library targets then.  
Optional follow-up from that pass: fix sqldeep FTS5 DDL rewrite (strips column list) so C++ can enable FTS5 the same way; Go skips transpile unless sqldeep syntax is present.

## Delivery

Project delivery: merged to master (default).
