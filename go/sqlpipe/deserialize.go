// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package sqlpipe

import (
	"encoding/binary"
	"sort"
)

// reader is a bounds-checked binary reader for deserialization.
type reader struct {
	data []byte
	pos  int
}

// check refuses n when fewer than n bytes are left. Written so that a
// negative n (a uint32 length past 2^31 on a 32-bit build) cannot pass.
func (r *reader) check(n int) error {
	if n < 0 || n > len(r.data)-r.pos {
		return errorf(ErrProtocol, "unexpected end of message")
	}
	return nil
}

func (r *reader) atEnd() bool { return r.pos >= len(r.data) }

// readRound reads the round id that ends a diff-round message, or 0 when
// the message ends without one.
func (r *reader) readRound() (RoundID, error) {
	if r.atEnd() {
		return 0, nil
	}
	id, err := r.readU64()
	return RoundID(id), err
}

func (r *reader) readU8() (byte, error) {
	if err := r.check(1); err != nil {
		return 0, err
	}
	v := r.data[r.pos]
	r.pos++
	return v, nil
}

func (r *reader) readU32() (uint32, error) {
	if err := r.check(4); err != nil {
		return 0, err
	}
	v := binary.LittleEndian.Uint32(r.data[r.pos:])
	r.pos += 4
	return v, nil
}

func (r *reader) readI32() (int32, error) {
	v, err := r.readU32()
	return int32(v), err
}

func (r *reader) readI64() (int64, error) {
	if err := r.check(8); err != nil {
		return 0, err
	}
	v := binary.LittleEndian.Uint64(r.data[r.pos:])
	r.pos += 8
	return int64(v), nil
}

func (r *reader) readU64() (uint64, error) {
	if err := r.check(8); err != nil {
		return 0, err
	}
	v := binary.LittleEndian.Uint64(r.data[r.pos:])
	r.pos += 8
	return v, nil
}

func (r *reader) readString() (string, error) {
	length, err := r.readU32()
	if err != nil {
		return "", err
	}
	if length > MaxMessageSize {
		return "", errorf(ErrProtocol, "string length exceeds limit")
	}
	if err := r.check(int(length)); err != nil {
		return "", err
	}
	s := string(r.data[r.pos : r.pos+int(length)])
	r.pos += int(length)
	return s, nil
}

// readFingerprint reads a length-prefixed schema fingerprint (opaque bytes).
func (r *reader) readFingerprint() (SchemaVersion, error) {
	length, err := r.readU32()
	if err != nil {
		return nil, err
	}
	if length > MaxMessageSize {
		return nil, errorf(ErrProtocol, "schema fingerprint length exceeds limit")
	}
	if err := r.check(int(length)); err != nil {
		return nil, err
	}
	fp := make(SchemaVersion, length)
	copy(fp, r.data[r.pos:r.pos+int(length)])
	r.pos += int(length)
	return fp, nil
}

// checkCount refuses a count of elements above MaxArrayCount, or more than
// the bytes left could hold at minBytes each, so that nothing is allocated
// for elements the message does not carry.
func (r *reader) checkCount(n uint32, minBytes int) error {
	if n > MaxArrayCount {
		return errorf(ErrProtocol, "array count exceeds limit (%d)", n)
	}
	if uint64(n) > uint64((len(r.data)-r.pos)/minBytes) {
		return errorf(ErrProtocol, "array count %d is more than the message holds", n)
	}
	return nil
}

// Deserialize decodes a length-prefixed byte buffer into a Message.
func Deserialize(buf []byte) (Message, error) {
	if len(buf) < 5 {
		return nil, errorf(ErrProtocol, "message too short")
	}
	if len(buf) > int(MaxMessageSize)+4 {
		return nil, errorf(ErrProtocol, "message exceeds maximum size (%d bytes)", len(buf))
	}

	r := &reader{data: buf}

	// Skip 4-byte length prefix (we already have the full buffer).
	length, err := r.readU32()
	if err != nil {
		return nil, err
	}
	if uint64(length)+4 != uint64(len(buf)) {
		return nil, errorf(ErrProtocol, "invalid message length")
	}

	tagByte, err := r.readU8()
	if err != nil {
		return nil, err
	}
	tag := MessageTag(tagByte)

	var msg Message
	switch tag {
	case TagHello:
		var m HelloMsg
		m, err = deserializeHello(r)
		msg = m
	case TagChangeset:
		var m ChangesetMsg
		m, err = deserializeChangeset(r)
		msg = m
	case TagAck:
		var m AckMsg
		m, err = deserializeAck(r)
		msg = m
	case TagError:
		var m ErrorMsg
		m, err = deserializeError(r)
		msg = m
	case TagBucketHashes:
		var m BucketHashesMsg
		m, err = deserializeBucketHashes(r)
		msg = m
	case TagNeedBuckets:
		var m NeedBucketsMsg
		m, err = deserializeNeedBuckets(r)
		msg = m
	case TagRowHashes:
		var m RowHashesMsg
		m, err = deserializeRowHashes(r)
		msg = m
	case TagDiffReady:
		var m DiffReadyMsg
		m, err = deserializeDiffReady(r)
		msg = m
	default:
		return nil, errorf(ErrProtocol, "unknown message tag: %d", tag)
	}
	if err != nil {
		return nil, err
	}
	if !r.atEnd() {
		return nil, errorf(ErrProtocol, "trailing bytes in message")
	}
	return msg, nil
}

// DeserializePeer decodes a length-prefixed byte buffer into a PeerMessage.
func DeserializePeer(buf []byte) (PeerMessage, error) {
	if len(buf) < 6 {
		return PeerMessage{}, errorf(ErrProtocol, "peer message too short")
	}

	total := binary.LittleEndian.Uint32(buf[:4])
	if total < 2 || uint64(total)+4 != uint64(len(buf)) || total > MaxMessageSize {
		return PeerMessage{}, errorf(ErrProtocol, "invalid peer message length")
	}
	role := SenderRole(buf[4])
	if role != RoleAsMaster && role != RoleAsReplica {
		return PeerMessage{}, errorf(ErrProtocol, "invalid sender role: %d", buf[4])
	}

	// Reconstruct inner Message buffer: [4B len][tag+payload].
	msgLen := total - 1
	msgBuf := make([]byte, 4+msgLen)
	binary.LittleEndian.PutUint32(msgBuf[:4], msgLen)
	copy(msgBuf[4:], buf[5:])

	payload, err := Deserialize(msgBuf)
	if err != nil {
		return PeerMessage{}, err
	}
	return PeerMessage{SenderRole: role, Payload: payload}, nil
}

func deserializeHello(r *reader) (HelloMsg, error) {
	pv, err := r.readU32()
	if err != nil {
		return HelloMsg{}, err
	}
	sv, err := r.readFingerprint()
	if err != nil {
		return HelloMsg{}, err
	}
	m := HelloMsg{ProtocolVersion: pv, SchemaVersion: sv, LastSeq: -1}
	count, err := r.readU32()
	if err != nil {
		return HelloMsg{}, err
	}
	if err := r.checkCount(count, 4); err != nil {
		return HelloMsg{}, err
	}
	m.OwnedTables = make([]string, count)
	for i := uint32(0); i < count; i++ {
		s, err := r.readString()
		if err != nil {
			return HelloMsg{}, err
		}
		m.OwnedTables[i] = s
	}
	sort.Strings(m.OwnedTables)
	m.OwnedTables = compactTables(m.OwnedTables)
	lastSeq, err := r.readI64()
	if err != nil {
		return HelloMsg{}, err
	}
	m.LastSeq = Seq(lastSeq)
	return m, nil
}

func deserializeChangeset(r *reader) (ChangesetMsg, error) {
	seq, err := r.readI64()
	if err != nil {
		return ChangesetMsg{}, err
	}
	data, err := r.readChangeset()
	if err != nil {
		return ChangesetMsg{}, err
	}
	msg := ChangesetMsg{Seq: Seq(seq), Data: data}
	if !r.atEnd() && r.data[r.pos] == changesetParts {
		r.pos++
		if msg.Part, err = r.readU32(); err != nil {
			return ChangesetMsg{}, err
		}
		if msg.Parts, err = r.readU32(); err != nil {
			return ChangesetMsg{}, err
		}
		if msg.Parts < 2 || msg.Part >= msg.Parts || msg.Parts > MaxChangesetParts {
			return ChangesetMsg{}, errorf(ErrProtocol, "invalid Changeset part")
		}
	}
	if !r.atEnd() {
		flag, err := r.readU8()
		if err != nil {
			return ChangesetMsg{}, err
		}
		if flag != changesetScoped {
			return ChangesetMsg{}, errorf(ErrProtocol, "unknown Changeset flags")
		}
		msg.Scoped = true
		if msg.Deletes, err = r.readDeletes(); err != nil {
			return ChangesetMsg{}, err
		}
	}
	return msg, nil
}

// readDeletes reads per-table rowids to delete.
func (r *reader) readDeletes() ([]TableDeletes, error) {
	delCount, err := r.readU32()
	if err != nil {
		return nil, err
	}
	// A table's name length and count of row ids.
	if err := r.checkCount(delCount, 4+4); err != nil {
		return nil, err
	}
	deletes := make([]TableDeletes, delCount)
	for i := uint32(0); i < delCount; i++ {
		table, err := r.readString()
		if err != nil {
			return nil, err
		}
		ridCount, err := r.readU32()
		if err != nil {
			return nil, err
		}
		if err := r.checkCount(ridCount, 8); err != nil {
			return nil, err
		}
		rowids := make([]int64, ridCount)
		for j := uint32(0); j < ridCount; j++ {
			rid, err := r.readI64()
			if err != nil {
				return nil, err
			}
			rowids[j] = rid
		}
		deletes[i] = TableDeletes{Table: table, Rowids: rowids}
	}
	return deletes, nil
}

func deserializeAck(r *reader) (AckMsg, error) {
	seq, err := r.readI64()
	if err != nil {
		return AckMsg{}, err
	}
	return AckMsg{Seq: Seq(seq)}, nil
}

func deserializeError(r *reader) (ErrorMsg, error) {
	code, err := r.readI32()
	if err != nil {
		return ErrorMsg{}, err
	}
	detail, err := r.readString()
	if err != nil {
		return ErrorMsg{}, err
	}
	rsv, err := r.readFingerprint()
	if err != nil {
		return ErrorMsg{}, err
	}
	rsql, err := r.readString()
	if err != nil {
		return ErrorMsg{}, err
	}
	round, err := r.readRound()
	if err != nil {
		return ErrorMsg{}, err
	}
	return ErrorMsg{
		Code:                ErrorCode(code),
		Detail:              detail,
		RemoteSchemaVersion: rsv,
		RemoteSchemaSQL:     rsql,
		Round:               round,
	}, nil
}

func deserializeBucketHashes(r *reader) (BucketHashesMsg, error) {
	lastSeq, err := r.readI64()
	if err != nil {
		return BucketHashesMsg{}, err
	}
	protoVer, err := r.readU32()
	if err != nil {
		return BucketHashesMsg{}, err
	}
	schemaVer, err := r.readFingerprint()
	if err != nil {
		return BucketHashesMsg{}, err
	}
	count, err := r.readU32()
	if err != nil {
		return BucketHashesMsg{}, err
	}
	// A name's length, lo, hi, hash and row count.
	if err := r.checkCount(count, 4+8+8+8+8); err != nil {
		return BucketHashesMsg{}, err
	}
	buckets := make([]BucketHashEntry, count)
	for i := uint32(0); i < count; i++ {
		table, err := r.readString()
		if err != nil {
			return BucketHashesMsg{}, err
		}
		lo, err := r.readI64()
		if err != nil {
			return BucketHashesMsg{}, err
		}
		hi, err := r.readI64()
		if err != nil {
			return BucketHashesMsg{}, err
		}
		hash, err := r.readU64()
		if err != nil {
			return BucketHashesMsg{}, err
		}
		rc, err := r.readI64()
		if err != nil {
			return BucketHashesMsg{}, err
		}
		buckets[i] = BucketHashEntry{
			Table: table, BucketLo: lo, BucketHi: hi, Hash: hash, RowCount: rc,
		}
	}
	round, err := r.readRound()
	if err != nil {
		return BucketHashesMsg{}, err
	}
	var scope *Scope
	if !r.atEnd() {
		flag, err := r.readU8()
		if err != nil {
			return BucketHashesMsg{}, err
		}
		if flag != bucketHashesScope && flag != bucketHashesProjectedScope {
			return BucketHashesMsg{}, errorf(ErrProtocol, "unknown BucketHashes extension")
		}
		if scope, err = r.readScope(flag == bucketHashesProjectedScope); err != nil {
			return BucketHashesMsg{}, err
		}
	}
	return BucketHashesMsg{
		Buckets:         buckets,
		LastSeq:         Seq(lastSeq),
		ProtocolVersion: protoVer,
		SchemaVersion:   schemaVer,
		Round:           round,
		Scope:           scope,
	}, nil
}

func deserializeNeedBuckets(r *reader) (NeedBucketsMsg, error) {
	count, err := r.readU32()
	if err != nil {
		return NeedBucketsMsg{}, err
	}
	// A name's length, lo and hi.
	if err := r.checkCount(count, 4+8+8); err != nil {
		return NeedBucketsMsg{}, err
	}
	ranges := make([]NeedBucketRange, count)
	for i := uint32(0); i < count; i++ {
		table, err := r.readString()
		if err != nil {
			return NeedBucketsMsg{}, err
		}
		lo, err := r.readI64()
		if err != nil {
			return NeedBucketsMsg{}, err
		}
		hi, err := r.readI64()
		if err != nil {
			return NeedBucketsMsg{}, err
		}
		ranges[i] = NeedBucketRange{Table: table, Lo: lo, Hi: hi}
	}
	round, err := r.readRound()
	if err != nil {
		return NeedBucketsMsg{}, err
	}
	return NeedBucketsMsg{Ranges: ranges, Round: round}, nil
}

func deserializeRowHashes(r *reader) (RowHashesMsg, error) {
	entryCount, err := r.readU32()
	if err != nil {
		return RowHashesMsg{}, err
	}
	// A name's length, lo, hi and a count of runs.
	if err := r.checkCount(entryCount, 4+8+8+4); err != nil {
		return RowHashesMsg{}, err
	}
	entries := make([]RowHashesEntry, entryCount)
	for i := uint32(0); i < entryCount; i++ {
		table, err := r.readString()
		if err != nil {
			return RowHashesMsg{}, err
		}
		lo, err := r.readI64()
		if err != nil {
			return RowHashesMsg{}, err
		}
		hi, err := r.readI64()
		if err != nil {
			return RowHashesMsg{}, err
		}
		runCount, err := r.readU32()
		if err != nil {
			return RowHashesMsg{}, err
		}
		// A start row id and a count of hashes.
		if err := r.checkCount(runCount, 8+8); err != nil {
			return RowHashesMsg{}, err
		}
		runs := make([]RowHashRun, runCount)
		for j := uint32(0); j < runCount; j++ {
			startRowid, err := r.readI64()
			if err != nil {
				return RowHashesMsg{}, err
			}
			count, err := r.readI64()
			if err != nil {
				return RowHashesMsg{}, err
			}
			// Validate the wire-supplied i64 count before allocating so a
			// negative or huge value surfaces as a ProtocolError instead of
			// panicking make() ("makeslice: len out of range") (F5).
			if count < 0 || uint64(count) > uint64(MaxArrayCount) {
				return RowHashesMsg{}, errorf(ErrProtocol,
					"row hash run count out of range")
			}
			// Eight bytes a hash, all of them in this message.
			if uint64(count) > uint64((len(r.data)-r.pos)/8) {
				return RowHashesMsg{}, errorf(ErrProtocol,
					"row hash run count is more than the message holds")
			}
			hashes := make([]uint64, count)
			for k := int64(0); k < count; k++ {
				h, err := r.readU64()
				if err != nil {
					return RowHashesMsg{}, err
				}
				hashes[k] = h
			}
			runs[j] = RowHashRun{StartRowid: startRowid, Count: count, Hashes: hashes}
		}
		entries[i] = RowHashesEntry{Table: table, Lo: lo, Hi: hi, Runs: runs}
	}
	round, err := r.readRound()
	if err != nil {
		return RowHashesMsg{}, err
	}
	return RowHashesMsg{Entries: entries, Round: round}, nil
}

func deserializeDiffReady(r *reader) (DiffReadyMsg, error) {
	seq, err := r.readI64()
	if err != nil {
		return DiffReadyMsg{}, err
	}
	patchset, err := r.readChangeset()
	if err != nil {
		return DiffReadyMsg{}, err
	}
	deletes, err := r.readDeletes()
	if err != nil {
		return DiffReadyMsg{}, err
	}
	var partial, scoped bool
	var round RoundID
	var withheld uint64
	if !r.atEnd() {
		flags, err := r.readU8()
		if err != nil {
			return DiffReadyMsg{}, err
		}
		if flags&^(diffReadyPartial|diffReadyScoped|diffReadyWithheld) != 0 {
			return DiffReadyMsg{}, errorf(ErrProtocol, "unknown DiffReady flags")
		}
		partial = flags&diffReadyPartial != 0
		scoped = flags&diffReadyScoped != 0
		id, err := r.readU64()
		if err != nil {
			return DiffReadyMsg{}, err
		}
		round = RoundID(id)
		if flags&diffReadyWithheld != 0 {
			if withheld, err = r.readU64(); err != nil {
				return DiffReadyMsg{}, err
			}
			if withheld == 0 {
				return DiffReadyMsg{}, errorf(ErrProtocol, "DiffReady withholds no rows under its flag")
			}
		}
	}
	return DiffReadyMsg{Seq: Seq(seq), Patchset: patchset, Deletes: deletes, Partial: partial, Scoped: scoped, Round: round, Withheld: withheld}, nil
}
