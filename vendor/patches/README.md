# Local dependency patches

`scripts/bundle-deps.sh` applies two patches for T38.

- `deepparser-explain.patch` makes the reachable `EXPLAIN` rule legal and
  records the wrapped statement. The bundler regenerates `parse.c` and
  `parse.h` with the submodule's Lemon generator.
- `sqldeep-explain.patch` rewrites the statement inside the `EXPLAIN` node.

Drop each patch when its upstream fix is in the corresponding submodule pin.
The bundler copies sqlift directly, including its PostgreSQL support.
