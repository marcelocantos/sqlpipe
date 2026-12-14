// Copyright 2026 The sqlpipe Authors
// SPDX-License-Identifier: Apache-2.0
//
// Run by scripts/check-npm-package.sh from an empty project that has
// installed the packed tarball. It imports the package by name, so it
// passes only if the tarball carries everything createSqlpipe() loads.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createSqlpipe, ReplicaState } from '@marcelocantos/sqlpipe';

const sp = await createSqlpipe();
// A stale Wasm object linked into a newer package would say otherwise.
const installed = JSON.parse(readFileSync(
  new URL('./node_modules/@marcelocantos/sqlpipe/package.json', import.meta.url), 'utf8'));
assert.equal(sp.version, installed.version,
  'the Wasm module and package.json disagree about the version');
const masterDb = sp.openDatabase(':memory:');
const replicaDb = sp.openDatabase(':memory:');
const schema = 'CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT)';
masterDb.exec(schema);
replicaDb.exec(schema);

const master = sp.createMaster(masterDb, {});
const replica = sp.createReplica(replicaDb, {});
sp.syncHandshake(master, replica);
assert.equal(replica.state, ReplicaState.Live);

masterDb.exec("INSERT INTO items VALUES (1, 'packed')");
const msgs = master.flush();
assert.equal(msgs.length, 1);
const result = replica.handleMessage(msgs[0].data);
assert.equal(result.changes.length, 1);
assert.equal(replica.currentSeq, 1n);
console.log(`sqlpipe ${sp.version} from the packed tarball: ok`);
