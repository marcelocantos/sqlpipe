// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package sqlpipe

// MessageTag identifies message types on the wire.
type MessageTag uint8

const (
	TagHello        MessageTag = 0x01
	TagChangeset    MessageTag = 0x03
	TagAck          MessageTag = 0x08
	TagError        MessageTag = 0x09
	TagBucketHashes MessageTag = 0x0A
	TagNeedBuckets  MessageTag = 0x0B
	TagRowHashes    MessageTag = 0x0C
	TagDiffReady    MessageTag = 0x0D
)

// Message is the interface satisfied by all protocol messages.
type Message interface {
	messageTag() MessageTag
}

// HelloMsg is sent by both sides during handshake to exchange schema state.
type HelloMsg struct {
	ProtocolVersion uint32
	SchemaVersion   SchemaVersion
	OwnedTables     []string // Sorted. Tables the sender wants to own (Peer mode).
	LastSeq         Seq      // Sender's current seq (-1 = not provided).
}

func (HelloMsg) messageTag() MessageTag { return TagHello }

// ChangesetMsg carries one changeset under one sequence number: what one
// Flush captured, or one part of it (Parts).
type ChangesetMsg struct {
	Seq  Seq
	Data Changeset
	// Scoped is set by a MasterView for a replica with a scope. Data is
	// then a patchset of the touched rows now in scope, and Deletes names
	// rows that are gone or have left the scope.
	Scoped  bool
	Deletes []TableDeletes
	// A changeset larger than one message carries goes as Parts messages
	// under one Seq, Part 0 to Parts-1, in order. A whole changeset has
	// Parts 0 (Go's zero value) or 1 (what C++ uses): both mean one
	// message, and neither is put on the wire. The replica applies the
	// parts together, in one transaction, once it has every part
	// (ChangesetMsg::parts in sqlpipe.h). Parts go only to a replica at
	// a version that takes them; a master that has served an older one
	// sends each part as a changeset of its own, under consecutive Seqs.
	Part  uint32
	Parts uint32
}

func (ChangesetMsg) messageTag() MessageTag { return TagChangeset }

// AckMsg acknowledges that the replica applied a changeset.
type AckMsg struct {
	Seq Seq
}

func (AckMsg) messageTag() MessageTag { return TagAck }

// ErrorMsg is a protocol-level error.
type ErrorMsg struct {
	Code                ErrorCode
	Detail              string
	RemoteSchemaVersion SchemaVersion // SchemaMismatch only.
	RemoteSchemaSQL     string        // SchemaMismatch only.
	Round               RoundID       // Diff round this error answers (0 = none).
}

func (ErrorMsg) messageTag() MessageTag { return TagError }

// RoundID identifies one diff round. The replica picks it when it sends
// BucketHashesMsg and the master echoes it in every answer. 0 means no round
// id, which is what a protocol-7 session carries; the id is on the wire only
// when non-zero.
type RoundID uint64

// BucketHashEntry is one bucket's hash in a BucketHashesMsg.
type BucketHashEntry struct {
	Table    string
	BucketLo int64  // Inclusive rowid lower bound.
	BucketHi int64  // Inclusive rowid upper bound.
	Hash     uint64 // XOR of fnv1a(rowid||row_hash) per row.
	RowCount int64
}

// BucketHashesMsg is sent by replica with per-table bucket hashes.
type BucketHashesMsg struct {
	Buckets         []BucketHashEntry
	LastSeq         Seq           // Sender's last applied seq (-1 = unknown).
	ProtocolVersion uint32        // Sender's protocol version (0 = legacy).
	SchemaVersion   SchemaVersion // Sender's schema fingerprint (0 = legacy).
	Round           RoundID       // This round's id (protocol 9; 0 otherwise).
	// Scope is the rows the replica holds; nil means every row. The master
	// compares only the rows it admits.
	Scope *Scope
}

func (BucketHashesMsg) messageTag() MessageTag { return TagBucketHashes }

// NeedBucketRange identifies a bucket range the master needs detail for.
type NeedBucketRange struct {
	Table string
	Lo    int64
	Hi    int64
}

// NeedBucketsMsg lists the buckets that differ and need row-level detail.
type NeedBucketsMsg struct {
	Ranges []NeedBucketRange
	Round  RoundID // Echo of BucketHashesMsg.Round.
}

func (NeedBucketsMsg) messageTag() MessageTag { return TagNeedBuckets }

// RowHashRun is a contiguous run of rowids with their hashes.
type RowHashRun struct {
	StartRowid int64
	Count      int64
	Hashes     []uint64
}

// RowHashesEntry holds row hashes for one bucket.
type RowHashesEntry struct {
	Table string
	Lo    int64
	Hi    int64
	Runs  []RowHashRun
}

// RowHashesMsg is sent by replica with per-row hashes for requested buckets.
type RowHashesMsg struct {
	Entries []RowHashesEntry
	Round   RoundID // The round these hashes belong to.
}

func (RowHashesMsg) messageTag() MessageTag { return TagRowHashes }

// TableDeletes is a per-table list of rowids to delete.
type TableDeletes struct {
	Table  string
	Rowids []int64
}

// DiffReadyMsg carries the computed diff (INSERT patchset + per-table deletes).
type DiffReadyMsg struct {
	Seq      Seq
	Patchset Changeset
	Deletes  []TableDeletes
	// Partial is true when the message carries part of a difference too
	// large for one message. The replica applies it and starts another
	// round. Sent only in a session at protocol version 9 or later.
	Partial bool
	Round   RoundID // Echo of BucketHashesMsg.Round.
	// Scoped is true when the diff was computed against a scope: the
	// replica holds part of the database and skips its foreign-key check.
	Scoped bool
	// Withheld counts rows the master holds that this diff leaves out
	// because no message carries one of them (Master.RowsTooLarge). Sent
	// only at a version that takes parts. A replica applying a complete
	// diff with rows withheld checks no foreign key for it and reports the
	// count (Replica.RowsWithheld).
	Withheld uint64
}

func (DiffReadyMsg) messageTag() MessageTag { return TagDiffReady }

// PeerMessage wraps a Message with a directional tag for peer-to-peer routing.
type PeerMessage struct {
	SenderRole SenderRole
	Payload    Message
}

// OutMessage pairs a Message with a transport delivery hint.
type OutMessage struct {
	Msg      Message
	Delivery Delivery
}

// PeerOutMessage pairs a PeerMessage with a transport delivery hint.
type PeerOutMessage struct {
	Msg      PeerMessage
	Delivery Delivery
}

// QueryFailure identifies a subscription that failed to produce rows.
type QueryFailure struct {
	ID      SubscriptionID
	Message string
}

// HandleResult is the return type for Replica.HandleMessage.
//
// Changes is what the call changed that a query can see: row changes
// applied, and a table whose shape changed (OpSchema; a replica that adopts
// a schema writes no row, but SELECT * over the table now returns another
// column). Empty means nothing a query reads is different. The rule for a
// QueryWatch is one line: call Notify when len(Changes) > 0.
type HandleResult struct {
	Messages []OutMessage
	Changes  []ChangeEvent
}

// PeerHandleResult is the return type for Peer.HandleMessage. Changes is
// as for HandleResult.
type PeerHandleResult struct {
	Messages []PeerOutMessage
	Changes  []ChangeEvent
}

// Config structs.

// MasterConfig configures a Master.
type MasterConfig struct {
	TableFilter *TableFilter // nil = track all tables.
	// SeqKey names this outgoing channel (default "seq"). Each Master and
	// Replica on one database needs its own: a key a live channel holds on
	// the connection is refused, so a Master and a Replica on one database
	// cannot both keep the default.
	SeqKey             string
	BucketSize         int64                  // Rows per bucket (default 1024).
	ChangesetQueueSize uint64                 // Max queued changesets (default 64). 0 = use default.
	OnProgress         ProgressCallback       // nil = no reporting.
	OnSchemaMismatch   SchemaMismatchCallback // nil = default behaviour.
	OnLog              LogCallback            // nil = discard log output.
	// OnFlush delivers this Master's changesets after each commit on its
	// connection; nil = manual Flush only. It runs synchronously on the
	// caller's stack, inside the call that committed: this Master's Exec,
	// another Master's Exec, Database.Exec, or HandleMessage on a Replica
	// or Peer on the same connection. When that call runs under a
	// transport Link's OwnerLock, the lock is held: do not take it here,
	// or the goroutine deadlocks. A write OnFlush makes through this
	// Master goes out in its next changeset, not in a nested OnFlush. If
	// OnFlush opens a transaction and returns inside it, Masters on the
	// connection not yet delivered wait until it ends. SQLite keeps one
	// commit hook per connection and sqlpipe sets it here: a hook the
	// application set before is replaced (logged at LogWarn), and one it
	// sets afterwards stays and silences OnFlush.
	OnFlush FlushCallback
	// Origin says which rows this database writes: OriginFixed or
	// OriginGranted. The Master then publishes only those, and Flush (or
	// Exec, when auto-flushing) fails, sending nothing, while a row written
	// here carries another origin. nil = publish every row, check none.
	Origin *Origin
	// OriginColumns names the origin column (table → column) of tables that
	// do not follow the naming convention.
	OriginColumns map[string]string
	// DiffChunkBytes bounds the patchset, in uncompressed bytes, that one
	// diff round builds; a larger difference goes over several rounds as
	// partial diffs. It bounds master memory and message size while a
	// replica catches up, which matters when rows are large (the chunks of
	// a big value, docs/design/large-values.md). 0 = default (16 MiB). A
	// round passes it only when it holds one row larger than it, and never
	// passes MaxChangesetBytes.
	DiffChunkBytes uint64
	// MaxFlushBytes is the most one Flush sends as a changeset. What is
	// beyond it goes by diff, in rounds of DiffChunkBytes: a replica applies
	// a changeset whole, so one of many megabytes keeps its connection to
	// itself, shows nothing until the end and starts again after a cut. A
	// reader may see part of a commit between two rounds. 0 = no such limit.
	MaxFlushBytes uint64
}

// SchemaPolicy is what a replica does when its master's schema differs
// from its own and no OnSchemaMismatch callback decides.
type SchemaPolicy uint8

const (
	// SchemaRefuse stops with SchemaMismatch and changes nothing. The
	// default: an application compiled against a schema owns it.
	SchemaRefuse SchemaPolicy = iota
	// SchemaAdopt migrates the replicated tables to the master's schema.
	SchemaAdopt
)

// ReplicaConfig configures a Replica.
type ReplicaConfig struct {
	OnConflict ConflictCallback // nil = ConflictAbort.
	// TableFilter names the tables this Replica writes; nil = all tables,
	// now and later. A table is written by at most one Replica on a
	// database, unless each owns a partition of it (Origin): one that
	// overlaps what another live Replica writes is refused, and a Replica
	// with no filter is the only one on its database.
	TableFilter *TableFilter
	// SeqKey names this incoming channel (default "seq", a Master's default
	// too). Each channel on one database needs its own.
	SeqKey           string
	BucketSize       int64                  // Rows per bucket (default 1024).
	OnProgress       ProgressCallback       // nil = no reporting.
	OnSchemaMismatch SchemaMismatchCallback // nil = default behaviour.
	OnLog            LogCallback            // nil = discard log output.
	// QueueWhilePredicting holds inbound truth while a prediction is
	// Drafting or Committed. Drain with EndPrediction (preferred).
	// Default false: next HandleMessage auto-clears a committed prediction.
	QueueWhilePredicting bool
	// SchemaPolicy says what to do about a schema mismatch when
	// OnSchemaMismatch is nil. The zero value refuses.
	SchemaPolicy SchemaPolicy
	// ProtocolVersion is the protocol version to offer. Zero means the
	// newest this build speaks. Set 7 to converge against a master older
	// than v0.38.0, which cannot read a newer round's messages.
	ProtocolVersion uint32
	// Origin is the partition this channel owns of each table that has an
	// origin column; several Replicas may then write one table. A row of
	// another origin is refused and nothing of the message is applied.
	// nil = the tables are this channel's whole.
	Origin *Origin
	// OriginColumns names the origin column (table → column) of tables that
	// do not follow the naming convention.
	OriginColumns map[string]string
	// Receiver is this database's own name as an origin ("mac"), which
	// signs the grants recorded in sqlpipe_origin_grant. "" records none.
	Receiver string
}

// PeerConfig configures a Peer.
type PeerConfig struct {
	OwnedTables map[string]bool // Tables this peer owns.
	TableFilter *TableFilter    // nil = all tables.
	// ApproveOwnership decides the tables the other side may own, on the
	// peer that accepts its hello. Without it a claim is refused
	// (ErrOwnershipReject) unless ApproveAnyOwnership is set: TableFilter
	// bounds a claim and approves nothing.
	ApproveOwnership ApproveOwnershipCallback
	OnConflict       ConflictCallback
	OnProgress       ProgressCallback
	OnSchemaMismatch SchemaMismatchCallback
	OnLog            LogCallback // nil = discard log output.
	// SchemaPolicy says what the inner Replica does about a schema
	// mismatch on the other side's tables when OnSchemaMismatch is nil.
	SchemaPolicy SchemaPolicy
	// ApproveAnyOwnership accepts any claim when ApproveOwnership is not
	// set: whoever connects may become master of every table it names
	// (within TableFilter, when that is set). The behaviour before
	// v0.46.0. Default false.
	ApproveAnyOwnership bool
}
