// Copyright 2026 The sqlpipe Authors
// SPDX-License-Identifier: Apache-2.0
//
// The README's TypeScript quick start is this file between the markers;
// scripts/check-docs.py fails if the two differ, and
// scripts/check-npm-package.sh runs it against the packed tarball.
// quickstart:begin
import { createSqlpipe } from '@marcelocantos/sqlpipe';

const sp = await createSqlpipe();
const schema = 'CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)';
const masterDb = sp.openDatabase(':memory:');
const replicaDb = sp.openDatabase(':memory:');
masterDb.exec(schema);
replicaDb.exec(schema);
const master = sp.createMaster(masterDb);
const replica = sp.createReplica(replicaDb);

// Transport is yours: each message's `data` is the bytes to put on the
// wire. Here both ends are in one process.
function toMaster(messages) {
  for (const m of messages) toReplica(master.handleMessage(m.data));
}
function toReplica(messages) {
  for (const m of messages) toMaster(replica.handleMessage(m.data).messages);
}

// Connect, and reconnect, with converge: it finds whatever differs.
toMaster([replica.converge()]);

// Write on the master, then flush to send the change.
masterDb.exec("INSERT INTO notes VALUES (1, 'hello')");
toReplica(master.flush());

console.log(replicaDb.query('SELECT body FROM notes').rows); // [ [ 'hello' ] ]
// quickstart:end
