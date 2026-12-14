# Local dependency patches

`scripts/bundle-deps.sh` applies two patches for T38 and one for sqlift.

- `deepparser-explain.patch` makes the reachable `EXPLAIN` rule legal and
  records the wrapped statement. The bundler regenerates `parse.c` and
  `parse.h` with the submodule's Lemon generator.
- `sqldeep-explain.patch` rewrites the statement inside the `EXPLAIN` node.

`sqlift-boundary.patch` (replica-faults round 4, 2026-12-15) is applied to
the copy of sqlift's `dist/sqlift.cpp`:

- Every C entry point also catches what is not a `std::exception`, and
  builds its error with `malloc` alone, so a handler for `std::bad_alloc`
  cannot throw again. `sqlift_db_wrap_exec` allocates with `nothrow`.
  The row callbacks handed to a host's `query` let nothing out.
- `extract` leaves out `sqlite_` tables by the literal prefix. As a LIKE
  pattern its `_` matched any character, so a table named `SQLite Users`
  was never extracted, created or fingerprinted.

`tests/test_third_review.cpp` fails without it.

Drop each patch when its upstream fix is in the corresponding submodule pin.
The bundler copies sqlift's PostgreSQL support as it is.
