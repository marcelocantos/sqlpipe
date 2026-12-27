# Subscriptions and time

Read [the design principles](principles.md) before designing on sqlpipe.

## Database subscriptions, SQL time, steps, clock and binding parity

- **Query subscriptions**: one way, on the database. `Database::subscribe`
  returns an RAII `Subscription` and calls back at once; for a raw handle
  a `Replica`, `Peer` or `Relay` writes to, make a `QueryWatch` and call
  `notify` when the handle result's `changes` is not empty. That is the one
  rule in every API (C++, C, Go, Swift, TypeScript), with no case for the
  replica's state: `changes` holds rows applied and, once, a table whose
  shape changed (`OpType::Schema`: a schema the replica adopted writes no
  row, yet `SELECT *` returns another column). A message that changed
  nothing has an empty `changes` and calls `on_changes` not at all, so a
  callback that converges again ends. The replica reports a schema change by
  comparing each tracked table's shape before and after the step
  (`Replica::Impl::schema_changed`); what the application altered itself
  between messages is read in silently first. There is no per-channel
  subscribe (removed in v0.42.0). A replica's scope comes from
  `Replica::set_scope_queries`, not from subscriptions.
- **Time in a subscribed query**: `sqlpipe_now('<step>')`
  (`detail::now_function`, registered per connection by
  `detail::connection_time`) returns the time floored to a UTC step and
  narrows the `detail::TimeWindow` of the evaluation under way
  (`detail::RecordedTime`); the window is published with the result. A
  subscription is due when the reading pinned for a notify
  (`detail::PinnedTime`) is outside its window, on either side.
  `next_time_boundary()` is the least `until`; `tick()` is
  `Invalidation::Time`, which evaluates what is due or owed and not the
  queries that run at every notify. The dependency is recorded by the call,
  not read from the SQL, so views, CTEs and computed steps need no parser.
  The refusal is the static half: `detail::builtin_clock` refuses a query
  that reads SQLite's clock (`kClockFunctions`, `kClockKeywords`,
  `kNowWords`; a test holds these lists to the vendored SQLite's source), in
  its own text, a view's or a bound value, each parameter by its own number
  (`ParameterPlaces`), at subscribe and at each re-analysis, and reports
  whether every time value is fixed (then the date functions count as
  pure). Limits and units are the constants above `parse_time_step`
  (`kMinTimeStepMs`, `kMaxTimeStepMs`, `kTimeUnits`). Every time given out
  is in one range, `kFirstTimeMs` to `kEndTimeMs` (the years 1678 to 2261,
  what a `time_point` of nanoseconds holds), checked in `now_function` and
  `set_time` and nowhere else. `detail::ConnectionTime` is read and written
  under the connection's mutex, which a notify or tick holds throughout. The
  clock is `sqlpipe::set_clock`; tests never sleep. A new time call goes in
  every binding, with a step for it in
  `go/sqlpipe/testdata/granular-time.json`, which all of them run. The C API's subscribe keeps
  what its initial evaluation produced for other subscriptions and hands
  it to the next notify (`sqlpipe_query_watch::carry`).
