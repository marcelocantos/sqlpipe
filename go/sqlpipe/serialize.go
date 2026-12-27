// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package sqlpipe

import (
	"encoding/binary"
	"sort"
)

// SerializeChecked is Serialize, refusing a message larger than
// MaxMessageSize, which no receiver takes (Deserialize): the sender sees
// why, rather than send what will be dropped. Transports use it.
func SerializeChecked(msg Message) ([]byte, error) {
	buf := Serialize(msg)
	if uint64(len(buf)-4) > uint64(MaxMessageSize) {
		return nil, errorf(ErrProtocol, "message of %d bytes exceeds maximum size (%d)",
			len(buf)-4, MaxMessageSize)
	}
	return buf, nil
}

// Serialize encodes a Message to a length-prefixed byte buffer.
// Format: [4-byte LE length][1-byte tag][payload...]
// It does not check the size; SerializeChecked does.
func Serialize(msg Message) []byte {
	buf := make([]byte, 4, 64) // Reserve 4 bytes for length prefix.

	switch m := msg.(type) {
	case HelloMsg:
		buf = append(buf, byte(TagHello))
		buf = putU32(buf, m.ProtocolVersion)
		buf = putFingerprint(buf, m.SchemaVersion)
		tables := append([]string(nil), m.OwnedTables...)
		sort.Strings(tables)
		tables = compactTables(tables)
		buf = putU32(buf, uint32(len(tables)))
		for _, t := range tables {
			buf = putString(buf, t)
		}
		buf = putI64(buf, int64(m.LastSeq))

	case ChangesetMsg:
		buf = append(buf, byte(TagChangeset))
		buf = putI64(buf, int64(m.Seq))
		buf = putChangeset(buf, m.Data)
		// Each present only when it applies, so every other changeset
		// keeps its encoding. Parts come first, so a reader that predates
		// them refuses the message rather than apply one part as a whole.
		if m.Parts > 1 {
			buf = append(buf, changesetParts)
			buf = putU32(buf, m.Part)
			buf = putU32(buf, m.Parts)
		}
		if m.Scoped {
			buf = append(buf, changesetScoped)
			buf = putDeletes(buf, m.Deletes)
		}

	case AckMsg:
		buf = append(buf, byte(TagAck))
		buf = putI64(buf, int64(m.Seq))

	case ErrorMsg:
		buf = append(buf, byte(TagError))
		buf = putI32(buf, int32(m.Code))
		buf = putString(buf, m.Detail)
		buf = putFingerprint(buf, m.RemoteSchemaVersion)
		buf = putString(buf, m.RemoteSchemaSQL)
		buf = putRound(buf, m.Round)

	case BucketHashesMsg:
		buf = append(buf, byte(TagBucketHashes))
		buf = putI64(buf, int64(m.LastSeq))
		buf = putU32(buf, m.ProtocolVersion)
		buf = putFingerprint(buf, m.SchemaVersion)
		buf = putU32(buf, uint32(len(m.Buckets)))
		for _, b := range m.Buckets {
			buf = putString(buf, b.Table)
			buf = putI64(buf, b.BucketLo)
			buf = putI64(buf, b.BucketHi)
			buf = putU64(buf, b.Hash)
			buf = putI64(buf, b.RowCount)
		}
		// The round id is written even when zero if a scope follows it.
		if m.Round != 0 || m.Scope != nil {
			buf = putU64(buf, uint64(m.Round))
		}
		if m.Scope != nil {
			projected := m.Scope.projects()
			if projected {
				buf = append(buf, bucketHashesProjectedScope)
			} else {
				buf = append(buf, bucketHashesScope)
			}
			buf = putScope(buf, m.Scope, projected)
		}

	case NeedBucketsMsg:
		buf = append(buf, byte(TagNeedBuckets))
		buf = putU32(buf, uint32(len(m.Ranges)))
		for _, r := range m.Ranges {
			buf = putString(buf, r.Table)
			buf = putI64(buf, r.Lo)
			buf = putI64(buf, r.Hi)
		}
		buf = putRound(buf, m.Round)

	case RowHashesMsg:
		buf = append(buf, byte(TagRowHashes))
		buf = putU32(buf, uint32(len(m.Entries)))
		for _, e := range m.Entries {
			buf = putString(buf, e.Table)
			buf = putI64(buf, e.Lo)
			buf = putI64(buf, e.Hi)
			buf = putU32(buf, uint32(len(e.Runs)))
			for _, run := range e.Runs {
				buf = putI64(buf, run.StartRowid)
				buf = putI64(buf, run.Count)
				for _, h := range run.Hashes {
					buf = putU64(buf, h)
				}
			}
		}
		buf = putRound(buf, m.Round)

	case DiffReadyMsg:
		buf = append(buf, byte(TagDiffReady))
		buf = putI64(buf, int64(m.Seq))
		buf = putChangeset(buf, m.Patchset)
		buf = putDeletes(buf, m.Deletes)
		// A flags byte and the round id, present only when one of them is
		// set, so a protocol-7 diff keeps its encoding.
		if m.Partial || m.Scoped || m.Round != 0 || m.Withheld != 0 {
			var flags byte
			if m.Partial {
				flags |= diffReadyPartial
			}
			if m.Scoped {
				flags |= diffReadyScoped
			}
			if m.Withheld != 0 {
				flags |= diffReadyWithheld
			}
			buf = append(buf, flags)
			buf = putU64(buf, uint64(m.Round))
			if m.Withheld != 0 {
				buf = putU64(buf, m.Withheld)
			}
		}
	}

	// Patch the length prefix: total = tag + payload (excludes the 4 prefix bytes).
	binary.LittleEndian.PutUint32(buf[:4], uint32(len(buf)-4))
	return buf
}

// SerializePeer encodes a PeerMessage to a length-prefixed byte buffer.
// Format: [4B LE length][1B sender_role][1B tag][payload...]
func SerializePeer(msg PeerMessage) []byte {
	inner := Serialize(msg.Payload) // [4B len][tag][payload]
	innerLen := binary.LittleEndian.Uint32(inner[:4])

	total := innerLen + 1 // +1 for sender_role byte.
	buf := make([]byte, 0, 4+1+innerLen)

	var lenBuf [4]byte
	binary.LittleEndian.PutUint32(lenBuf[:], total)
	buf = append(buf, lenBuf[:]...)
	buf = append(buf, byte(msg.SenderRole))
	buf = append(buf, inner[4:]...) // tag + payload (skip inner's length prefix).
	return buf
}

// Little-endian encoding helpers.

func putU32(buf []byte, v uint32) []byte {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], v)
	return append(buf, b[:]...)
}

func putI32(buf []byte, v int32) []byte {
	return putU32(buf, uint32(v))
}

func putI64(buf []byte, v int64) []byte {
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], uint64(v))
	return append(buf, b[:]...)
}

func putU64(buf []byte, v uint64) []byte {
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], v)
	return append(buf, b[:]...)
}

func putString(buf []byte, s string) []byte {
	buf = putU32(buf, uint32(len(s)))
	return append(buf, s...)
}

// putFingerprint writes a schema fingerprint as length-prefixed opaque bytes.
func putFingerprint(buf []byte, fp SchemaVersion) []byte {
	buf = putU32(buf, uint32(len(fp)))
	return append(buf, fp...)
}

// Hello tables are a C++ set: ordering and duplicates have no wire meaning.
func compactTables(tables []string) []string {
	n := 0
	for _, table := range tables {
		if n == 0 || tables[n-1] != table {
			tables[n] = table
			n++
		}
	}
	return tables[:n]
}

// Bits of the optional flags byte after a DiffReady's deletes.
const (
	diffReadyPartial  byte = 1
	diffReadyScoped   byte = 2
	diffReadyWithheld byte = 4
)

// changesetScoped is the byte that follows a scoped Changeset's data, ahead
// of its deletes. changesetParts is the byte ahead of a part's number and
// count of parts, before any changesetScoped. bucketHashesScope is the byte
// ahead of a BucketHashes scope.
const (
	changesetScoped   byte = 1
	changesetParts    byte = 2
	bucketHashesScope byte = 1
	// bucketHashesProjectedScope is ahead of a scope that has a projection
	// (TableScope.Columns); a master that predates projections refuses it.
	bucketHashesProjectedScope byte = 2
)

// putDeletes appends per-table rowids to delete.
func putDeletes(buf []byte, deletes []TableDeletes) []byte {
	buf = putU32(buf, uint32(len(deletes)))
	for _, td := range deletes {
		buf = putString(buf, td.Table)
		buf = putU32(buf, uint32(len(td.Rowids)))
		for _, rid := range td.Rowids {
			buf = putI64(buf, rid)
		}
	}
	return buf
}

// putRound appends a round id when there is one. Messages without one keep
// their protocol-7 encoding.
func putRound(buf []byte, round RoundID) []byte {
	if round == 0 {
		return buf
	}
	return putU64(buf, uint64(round))
}
