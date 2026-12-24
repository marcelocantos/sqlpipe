// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package sqlpipe

import (
	"bytes"
	"strings"
	"testing"
)

func TestHelloMsgRoundTrip(t *testing.T) {
	orig := HelloMsg{ProtocolVersion: ProtocolVersion, SchemaVersion: SchemaVersion{0x01, 0x03}}
	buf := Serialize(orig)
	msg, err := Deserialize(buf)
	if err != nil {
		t.Fatal(err)
	}
	m, ok := msg.(HelloMsg)
	if !ok {
		t.Fatalf("expected HelloMsg, got %T", msg)
	}
	if m.ProtocolVersion != ProtocolVersion {
		t.Errorf("protocol_version: got %d, want %d", m.ProtocolVersion, ProtocolVersion)
	}
	if !bytes.Equal(m.SchemaVersion, SchemaVersion{0x01, 0x03}) {
		t.Errorf("schema_version: got %d, want 3", m.SchemaVersion)
	}
	if len(m.OwnedTables) != 0 {
		t.Errorf("owned_tables: got %v, want empty", m.OwnedTables)
	}
}

func TestChangesetMsgRoundTrip(t *testing.T) {
	data := Changeset{0x01, 0x02, 0x03, 0xFF}
	orig := ChangesetMsg{Seq: 7, Data: data}
	buf := Serialize(orig)
	msg, err := Deserialize(buf)
	if err != nil {
		t.Fatal(err)
	}
	m := msg.(ChangesetMsg)
	if m.Seq != 7 {
		t.Errorf("seq: got %d, want 7", m.Seq)
	}
	if !bytesEqual(m.Data, data) {
		t.Errorf("data mismatch")
	}
}

func TestChangesetMsgRoundTripLZ4(t *testing.T) {
	data := make(Changeset, 256)
	for i := range data {
		data[i] = byte(i % 7)
	}
	orig := ChangesetMsg{Seq: 99, Data: data}
	buf := Serialize(orig)
	msg, err := Deserialize(buf)
	if err != nil {
		t.Fatal(err)
	}
	m := msg.(ChangesetMsg)
	if m.Seq != 99 {
		t.Errorf("seq: got %d, want 99", m.Seq)
	}
	if !bytesEqual(m.Data, data) {
		t.Errorf("data mismatch")
	}
	// Serialized form should be smaller than uncompressed.
	if len(buf) >= 274 {
		t.Errorf("expected LZ4 compression, buf size = %d", len(buf))
	}
}

func TestAckMsgRoundTrip(t *testing.T) {
	orig := AckMsg{Seq: 55}
	buf := Serialize(orig)
	msg, err := Deserialize(buf)
	if err != nil {
		t.Fatal(err)
	}
	m := msg.(AckMsg)
	if m.Seq != 55 {
		t.Errorf("seq: got %d, want 55", m.Seq)
	}
}

func TestErrorMsgRoundTrip(t *testing.T) {
	orig := ErrorMsg{
		Code:                ErrSchemaMismatch,
		Detail:              "schema differs",
		RemoteSchemaVersion: SchemaVersion{0x01, 0x2a},
		RemoteSchemaSQL:     "CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT);",
	}
	buf := Serialize(orig)
	msg, err := Deserialize(buf)
	if err != nil {
		t.Fatal(err)
	}
	m := msg.(ErrorMsg)
	if m.Code != ErrSchemaMismatch {
		t.Errorf("code: got %d, want %d", m.Code, ErrSchemaMismatch)
	}
	if m.Detail != "schema differs" {
		t.Errorf("detail: got %q", m.Detail)
	}
	if !bytes.Equal(m.RemoteSchemaVersion, SchemaVersion{0x01, 0x2a}) {
		t.Errorf("remote_schema_version: got %d, want 42", m.RemoteSchemaVersion)
	}
	if m.RemoteSchemaSQL != "CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT);" {
		t.Errorf("remote_schema_sql: got %q", m.RemoteSchemaSQL)
	}
}

func TestErrorMsgRoundTripDefaults(t *testing.T) {
	orig := ErrorMsg{Code: ErrProtocol, Detail: "bad version"}
	buf := Serialize(orig)
	msg, err := Deserialize(buf)
	if err != nil {
		t.Fatal(err)
	}
	m := msg.(ErrorMsg)
	if m.Code != ErrProtocol {
		t.Errorf("code: got %d", m.Code)
	}
	if len(m.RemoteSchemaVersion) != 0 {
		t.Errorf("remote_schema_version: got %d, want 0", m.RemoteSchemaVersion)
	}
	if m.RemoteSchemaSQL != "" {
		t.Errorf("remote_schema_sql: got %q, want empty", m.RemoteSchemaSQL)
	}
}

func TestBucketHashesMsgRoundTrip(t *testing.T) {
	orig := BucketHashesMsg{Buckets: []BucketHashEntry{
		{Table: "t1", BucketLo: 0, BucketHi: 1023, Hash: 0xABCDEF0123456789, RowCount: 100},
		{Table: "t1", BucketLo: 1024, BucketHi: 2047, Hash: 0x1122334455667788, RowCount: 50},
	}}
	buf := Serialize(orig)
	msg, err := Deserialize(buf)
	if err != nil {
		t.Fatal(err)
	}
	m := msg.(BucketHashesMsg)
	if len(m.Buckets) != 2 {
		t.Fatalf("buckets: got %d, want 2", len(m.Buckets))
	}
	b := m.Buckets[0]
	if b.Table != "t1" || b.BucketLo != 0 || b.BucketHi != 1023 || b.Hash != 0xABCDEF0123456789 || b.RowCount != 100 {
		t.Errorf("bucket[0] mismatch: %+v", b)
	}
	if m.Buckets[1].BucketLo != 1024 {
		t.Errorf("bucket[1].lo: got %d", m.Buckets[1].BucketLo)
	}
}

func TestNeedBucketsMsgRoundTrip(t *testing.T) {
	orig := NeedBucketsMsg{Ranges: []NeedBucketRange{
		{Table: "users", Lo: 0, Hi: 1023},
		{Table: "orders", Lo: 1024, Hi: 2047},
	}}
	buf := Serialize(orig)
	msg, err := Deserialize(buf)
	if err != nil {
		t.Fatal(err)
	}
	m := msg.(NeedBucketsMsg)
	if len(m.Ranges) != 2 {
		t.Fatalf("ranges: got %d, want 2", len(m.Ranges))
	}
	if m.Ranges[0].Table != "users" || m.Ranges[0].Lo != 0 || m.Ranges[0].Hi != 1023 {
		t.Errorf("range[0] mismatch: %+v", m.Ranges[0])
	}
	if m.Ranges[1].Table != "orders" {
		t.Errorf("range[1].table: got %q", m.Ranges[1].Table)
	}
}

func TestRowHashesMsgRoundTrip(t *testing.T) {
	orig := RowHashesMsg{Entries: []RowHashesEntry{{
		Table: "t1", Lo: 0, Hi: 1023,
		Runs: []RowHashRun{
			{StartRowid: 1, Count: 3, Hashes: []uint64{0xAA, 0xBB, 0xCC}},
			{StartRowid: 10, Count: 2, Hashes: []uint64{0xDD, 0xEE}},
		},
	}}}
	buf := Serialize(orig)
	msg, err := Deserialize(buf)
	if err != nil {
		t.Fatal(err)
	}
	m := msg.(RowHashesMsg)
	if len(m.Entries) != 1 {
		t.Fatalf("entries: got %d, want 1", len(m.Entries))
	}
	e := m.Entries[0]
	if e.Table != "t1" || e.Lo != 0 || e.Hi != 1023 {
		t.Errorf("entry mismatch: %+v", e)
	}
	if len(e.Runs) != 2 {
		t.Fatalf("runs: got %d, want 2", len(e.Runs))
	}
	if e.Runs[0].StartRowid != 1 || e.Runs[0].Count != 3 || len(e.Runs[0].Hashes) != 3 {
		t.Errorf("run[0] mismatch: %+v", e.Runs[0])
	}
	if e.Runs[0].Hashes[0] != 0xAA {
		t.Errorf("run[0].hashes[0]: got %x, want 0xAA", e.Runs[0].Hashes[0])
	}
	if e.Runs[1].StartRowid != 10 || e.Runs[1].Count != 2 {
		t.Errorf("run[1] mismatch: %+v", e.Runs[1])
	}
}

func TestDiffReadyMsgRoundTrip(t *testing.T) {
	orig := DiffReadyMsg{
		Seq:      42,
		Patchset: Changeset{0x01, 0x02, 0x03},
		Deletes: []TableDeletes{
			{Table: "t1", Rowids: []int64{1, 2, 3}},
			{Table: "t2", Rowids: []int64{10, 20}},
		},
	}
	buf := Serialize(orig)
	msg, err := Deserialize(buf)
	if err != nil {
		t.Fatal(err)
	}
	m := msg.(DiffReadyMsg)
	if m.Seq != 42 {
		t.Errorf("seq: got %d, want 42", m.Seq)
	}
	if !bytesEqual(m.Patchset, Changeset{0x01, 0x02, 0x03}) {
		t.Errorf("patchset mismatch")
	}
	if len(m.Deletes) != 2 {
		t.Fatalf("deletes: got %d, want 2", len(m.Deletes))
	}
	if m.Deletes[0].Table != "t1" || !int64sEqual(m.Deletes[0].Rowids, []int64{1, 2, 3}) {
		t.Errorf("deletes[0] mismatch: %+v", m.Deletes[0])
	}
	if m.Deletes[1].Table != "t2" || !int64sEqual(m.Deletes[1].Rowids, []int64{10, 20}) {
		t.Errorf("deletes[1] mismatch: %+v", m.Deletes[1])
	}
}

func TestDiffReadyMsgEmptyRoundTrip(t *testing.T) {
	orig := DiffReadyMsg{Seq: 5}
	buf := Serialize(orig)
	msg, err := Deserialize(buf)
	if err != nil {
		t.Fatal(err)
	}
	m := msg.(DiffReadyMsg)
	if m.Seq != 5 {
		t.Errorf("seq: got %d, want 5", m.Seq)
	}
	if len(m.Patchset) != 0 {
		t.Errorf("patchset: got %v, want empty", m.Patchset)
	}
	if len(m.Deletes) != 0 {
		t.Errorf("deletes: got %v, want empty", m.Deletes)
	}
}

func TestDeserializeRejectsTruncated(t *testing.T) {
	buf := []byte{0x00, 0x00}
	_, err := Deserialize(buf)
	if err == nil {
		t.Fatal("expected error for truncated buffer")
	}
}

func TestHelloMsgWithOwnedTables(t *testing.T) {
	orig := HelloMsg{
		ProtocolVersion: ProtocolVersion,
		SchemaVersion:   SchemaVersion{0x01, 0x2a},
		OwnedTables:     []string{"drafts", "local_prefs", "settings"},
	}
	buf := Serialize(orig)
	msg, err := Deserialize(buf)
	if err != nil {
		t.Fatal(err)
	}
	m := msg.(HelloMsg)
	if m.ProtocolVersion != ProtocolVersion {
		t.Errorf("protocol_version: got %d", m.ProtocolVersion)
	}
	if !bytes.Equal(m.SchemaVersion, SchemaVersion{0x01, 0x2a}) {
		t.Errorf("schema_version: got %d", m.SchemaVersion)
	}
	if len(m.OwnedTables) != 3 {
		t.Fatalf("owned_tables: got %d, want 3", len(m.OwnedTables))
	}
	want := []string{"drafts", "local_prefs", "settings"}
	for i, w := range want {
		if m.OwnedTables[i] != w {
			t.Errorf("owned_tables[%d]: got %q, want %q", i, m.OwnedTables[i], w)
		}
	}
}

func TestHelloMsgWithoutOwnedTables(t *testing.T) {
	orig := HelloMsg{ProtocolVersion: ProtocolVersion, SchemaVersion: SchemaVersion{0x01, 0x07}}
	buf := Serialize(orig)
	msg, err := Deserialize(buf)
	if err != nil {
		t.Fatal(err)
	}
	m := msg.(HelloMsg)
	if len(m.OwnedTables) != 0 {
		t.Errorf("owned_tables: got %v, want empty", m.OwnedTables)
	}
}

func TestPeerMessageRoundTripAsMaster(t *testing.T) {
	orig := PeerMessage{
		SenderRole: RoleAsMaster,
		Payload:    ChangesetMsg{Seq: 42, Data: Changeset{0x01, 0x02, 0x03}},
	}
	buf := SerializePeer(orig)
	decoded, err := DeserializePeer(buf)
	if err != nil {
		t.Fatal(err)
	}
	if decoded.SenderRole != RoleAsMaster {
		t.Errorf("sender_role: got %d, want AsMaster", decoded.SenderRole)
	}
	cs := decoded.Payload.(ChangesetMsg)
	if cs.Seq != 42 {
		t.Errorf("seq: got %d, want 42", cs.Seq)
	}
	if !bytesEqual(cs.Data, Changeset{0x01, 0x02, 0x03}) {
		t.Errorf("data mismatch")
	}
}

func TestPeerMessageRoundTripAsReplica(t *testing.T) {
	orig := PeerMessage{
		SenderRole: RoleAsReplica,
		Payload:    AckMsg{Seq: 99},
	}
	buf := SerializePeer(orig)
	decoded, err := DeserializePeer(buf)
	if err != nil {
		t.Fatal(err)
	}
	if decoded.SenderRole != RoleAsReplica {
		t.Errorf("sender_role: got %d, want AsReplica", decoded.SenderRole)
	}
	ack := decoded.Payload.(AckMsg)
	if ack.Seq != 99 {
		t.Errorf("seq: got %d, want 99", ack.Seq)
	}
}

func TestDeserializeRejectsOversized(t *testing.T) {
	buf := make([]byte, int(MaxMessageSize)+5+1)
	length := MaxMessageSize + 1
	buf[0] = byte(length)
	buf[1] = byte(length >> 8)
	buf[2] = byte(length >> 16)
	buf[3] = byte(length >> 24)
	buf[4] = byte(TagHello)
	_, err := Deserialize(buf)
	if err == nil {
		t.Fatal("expected error for oversized message")
	}
}

func TestDeserializeRejectsAbsurdArrayCount(t *testing.T) {
	buf := make([]byte, 4)
	buf = append(buf, byte(TagBucketHashes))
	buf = append(buf, 0xFF, 0xFF, 0xFF, 0xFF) // count = 0xFFFFFFFF
	total := uint32(len(buf) - 4)
	buf[0] = byte(total)
	buf[1] = byte(total >> 8)
	buf[2] = byte(total >> 16)
	buf[3] = byte(total >> 24)
	_, err := Deserialize(buf)
	if err == nil {
		t.Fatal("expected error for absurd array count")
	}
}

// T18/F4: the Go decoder must validate the wire-supplied decompressed length
// before make() so an oversized value returns a ProtocolError instead of
// panicking ("makeslice: len out of range").
func TestDeserializeRejectsOversizedChangesetLength(t *testing.T) {
	var b []byte
	putU32 := func(v uint32) { b = append(b, byte(v), byte(v>>8), byte(v>>16), byte(v>>24)) }
	putI64 := func(v int64) {
		u := uint64(v)
		for i := 0; i < 8; i++ {
			b = append(b, byte(u>>(i*8)))
		}
	}
	b = make([]byte, 4) // length placeholder
	b = append(b, byte(TagChangeset))
	putI64(1) // seq
	// Changeset frame: [u32 frame_len][u8 type=0x01][u32 origLen][data]
	compressed := []byte{0, 0, 0, 0, 0}
	putU32(uint32(1 + 4 + len(compressed))) // frame_len
	b = append(b, 0x01)                     // LZ4
	putU32(MaxMessageSize + 1)              // origLen > limit
	b = append(b, compressed...)
	total := uint32(len(b) - 4)
	b[0], b[1], b[2], b[3] = byte(total), byte(total>>8), byte(total>>16), byte(total>>24)

	_, err := Deserialize(b)
	if err == nil {
		t.Fatal("expected error for oversized decompressed changeset length")
	}
	if !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("expected 'exceeds limit' error, got: %v", err)
	}
}

// An LZ4 changeset may not claim more than LZ4 makes of its bytes (255 of
// each): five bytes asking for 60 MiB are refused before anything is made.
func TestDeserializeRejectsLZ4LengthPastRatio(t *testing.T) {
	var b []byte
	putU32 := func(v uint32) { b = append(b, byte(v), byte(v>>8), byte(v>>16), byte(v>>24)) }
	b = make([]byte, 4) // length placeholder
	b = append(b, byte(TagChangeset))
	b = append(b, 1, 0, 0, 0, 0, 0, 0, 0) // seq
	compressed := []byte{0, 0, 0, 0, 0}
	putU32(uint32(1 + 4 + len(compressed)))
	b = append(b, 0x01) // LZ4
	putU32(60 << 20)
	b = append(b, compressed...)
	total := uint32(len(b) - 4)
	b[0], b[1], b[2], b[3] = byte(total), byte(total>>8), byte(total>>16), byte(total>>24)

	_, err := Deserialize(b)
	if err == nil || !strings.Contains(err.Error(), "more than LZ4") {
		t.Fatalf("expected the LZ4 ratio refusal, got: %v", err)
	}
}

// T19/F5: the Go decoder must validate RowHashRun.count before make() so a
// negative value returns a ProtocolError instead of panicking.
func TestDeserializeRejectsNegativeRowHashCount(t *testing.T) {
	var b []byte
	putU32 := func(v uint32) { b = append(b, byte(v), byte(v>>8), byte(v>>16), byte(v>>24)) }
	putI64 := func(v int64) {
		u := uint64(v)
		for i := 0; i < 8; i++ {
			b = append(b, byte(u>>(i*8)))
		}
	}
	b = make([]byte, 4) // length placeholder
	b = append(b, byte(TagRowHashes))
	putU32(1)  // entry_count
	putU32(0)  // entry.table: empty string
	putI64(0)  // entry.lo
	putI64(0)  // entry.hi
	putU32(1)  // run_count
	putI64(0)  // run.start_rowid
	putI64(-1) // run.count = -1 → make([]uint64, -1) panics before the fix
	total := uint32(len(b) - 4)
	b[0], b[1], b[2], b[3] = byte(total), byte(total>>8), byte(total>>16), byte(total>>24)

	_, err := Deserialize(b)
	if err == nil {
		t.Fatal("expected error for negative row hash run count")
	}
	if !strings.Contains(err.Error(), "count") {
		t.Fatalf("expected 'count out of range' error, got: %v", err)
	}
}

func duplicateHello() []byte {
	buf := make([]byte, 4)
	buf = append(buf, byte(TagHello))
	buf = putU32(buf, ProtocolVersion)
	buf = putFingerprint(buf, SchemaVersion{0x01})
	buf = putU32(buf, 2)
	buf = putString(buf, "t")
	buf = putString(buf, "t")
	buf = putI64(buf, -1)
	total := uint32(len(buf) - 4)
	buf[0] = byte(total)
	buf[1] = byte(total >> 8)
	buf[2] = byte(total >> 16)
	buf[3] = byte(total >> 24)
	return buf
}

func TestDeserializeHelloCollapsesDuplicateTables(t *testing.T) {
	msg, err := Deserialize(duplicateHello())
	if err != nil {
		t.Fatal(err)
	}
	hello, ok := msg.(HelloMsg)
	if !ok {
		t.Fatalf("got %T", msg)
	}
	if len(hello.OwnedTables) != 1 || hello.OwnedTables[0] != "t" {
		t.Fatalf("owned tables = %#v", hello.OwnedTables)
	}
}

func TestDeserializeRejectsTrailingBytes(t *testing.T) {
	buf := duplicateHello()
	buf = append(buf, 0xAB)
	total := uint32(len(buf) - 4)
	buf[0] = byte(total)
	buf[1] = byte(total >> 8)
	buf[2] = byte(total >> 16)
	buf[3] = byte(total >> 24)
	_, err := Deserialize(buf)
	if err == nil {
		t.Fatal("trailing byte accepted")
	}
}

func TestSplitFramedRejectsShortLength(t *testing.T) {
	if _, _, _, err := splitFramed([]byte{100, 0, 0, 0}); err == nil {
		t.Fatal("short frame accepted")
	}
}

func TestDecodeHandleResultShortLength(t *testing.T) {
	buf := []byte{
		1, 0, 0, 0,
		100, 0, 0, 0,
	}
	_, err := decodeHandleResultBytes(buf)
	if err == nil {
		t.Fatal("short handle result accepted")
	}
}

// Helpers.

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func int64sEqual(a, b []int64) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// A frame with enough bytes for a header and a delivery byte, whose
// length still points past the buffer. The four-byte inputs above stop at
// the minimum-size check; this one reaches the length check itself.
func TestSplitFramedRejectsLengthPastBuffer(t *testing.T) {
	for _, data := range [][]byte{
		{100, 0, 0, 0, 1, 2, 3, 4, 5},
		{5, 0, 0, 0, 1, 2, 3, 4, 5}, // payload fills the buffer: no delivery byte
		{0xff, 0xff, 0xff, 0xff, 1, 2, 3, 4, 5},
	} {
		if _, _, _, err := splitFramed(data); err == nil {
			t.Fatalf("frame %v accepted", data)
		}
	}
	frame, delivery, rest, err := splitFramed([]byte{4, 0, 0, 0, 1, 2, 3, 4, 9, 7})
	if err != nil || len(frame) != 8 || delivery != 9 || len(rest) != 1 {
		t.Fatalf("well-formed frame: frame=%v delivery=%d rest=%v err=%v", frame, delivery, rest, err)
	}
}

func TestDecodeHandleResultLengthPastBuffer(t *testing.T) {
	buf := []byte{
		1, 0, 0, 0,
		100, 0, 0, 0,
		1, 2, 3, 4, 5,
	}
	if _, err := decodeHandleResultBytes(buf); err == nil {
		t.Fatal("handle result with a length past the buffer accepted")
	}
}
