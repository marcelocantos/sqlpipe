// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0
package sqlpipe

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

func TestWireCorpus(t *testing.T) {
	large := make(Changeset, 256)
	for i := range large {
		large[i] = byte(i % 7)
	}
	const round RoundID = 0x1122334455667788
	scope := &Scope{}
	scope.Where("customers", []ScopeTerm{
		{"region", ScopeEq, []Value{"EU"}},
		{"id", ScopeIn, []Value{int64(-7), 2.5, []byte{0, 255}}},
		{"name", ScopeIsNotNull, nil},
	}, nil)
	scope.Where("customers", []ScopeTerm{{"id", ScopeGe, []Value{int64(9007199254740993)}}}, nil)
	scope.Where("orders", nil, []ScopeFollow{{"customer_id", "customers"}})
	scope.Whole("notes")
	projected := &Scope{}
	projected.Where("customers", []ScopeTerm{{"region", ScopeEq, []Value{"EU"}}}, nil)
	projected.Project("customers", "name", "region")
	projected.Whole("orders").Project("orders")
	projected.Whole("notes")
	keysOnly := (&Scope{}).Whole("notes").Project("notes")
	cases := []Message{
		HelloMsg{ProtocolVersion, SchemaVersion{1, 3}, []string{"z", "a", "z"}, -1},
		ChangesetMsg{Seq: 7, Data: Changeset{1, 2, 255}}, ChangesetMsg{Seq: 99, Data: large}, AckMsg{55},
		ErrorMsg{ErrSchemaMismatch, "schema differs", SchemaVersion{1, 42}, "CREATE TABLE t(id INTEGER PRIMARY KEY)", 0},
		BucketHashesMsg{[]BucketHashEntry{{"t", -2, 1023, 0xabcdef0123456789, 100}}, 42, ProtocolVersion, SchemaVersion{1, 3}, 0, nil},
		NeedBucketsMsg{[]NeedBucketRange{{"t", -2, 1023}}, 0},
		RowHashesMsg{[]RowHashesEntry{{"t", -2, 1023, []RowHashRun{{-2, 2, []uint64{0xaa, 0xffffffffffffffff}}}}}, 0},
		DiffReadyMsg{99, large, []TableDeletes{{"t", []int64{-2, 4}}}, false, 0, false, 0},
		DiffReadyMsg{99, Changeset{1, 2, 255}, []TableDeletes{{"t", []int64{-2, 4}}}, true, 0, false, 0},
		// Protocol 9: the same messages carrying a round id.
		BucketHashesMsg{[]BucketHashEntry{{"t", -2, 1023, 0xabcdef0123456789, 100}}, 42, ProtocolVersion, SchemaVersion{1, 3}, round, nil},
		NeedBucketsMsg{[]NeedBucketRange{{"t", -2, 1023}}, round},
		RowHashesMsg{[]RowHashesEntry{{"t", -2, 1023, []RowHashRun{{-2, 2, []uint64{0xaa, 0xffffffffffffffff}}}}}, round},
		DiffReadyMsg{99, Changeset{1, 2, 255}, []TableDeletes{{"t", []int64{-2, 4}}}, false, round, false, 0},
		DiffReadyMsg{99, Changeset{1, 2, 255}, []TableDeletes{{"t", []int64{-2, 4}}}, true, round, false, 0},
		ErrorMsg{ErrInvalidState, "round", nil, "", round},
		// Scoped replication: a scope with every kind of value, a scoped
		// changeset, and a scoped diff.
		BucketHashesMsg{[]BucketHashEntry{{"t", -2, 1023, 0xabcdef0123456789, 100}}, 42, ProtocolVersion, SchemaVersion{1, 3}, round, scope},
		BucketHashesMsg{nil, -1, ProtocolVersion, SchemaVersion{1, 3}, 0, &Scope{}},
		ChangesetMsg{Seq: 7, Data: Changeset{1, 2, 255}, Scoped: true, Deletes: []TableDeletes{{"t", []int64{-2, 4}}, {"u", nil}}},
		DiffReadyMsg{99, Changeset{1, 2, 255}, []TableDeletes{{"t", []int64{-2, 4}}}, true, round, true, 0},
		// Parts of one changeset, whole and scoped.
		ChangesetMsg{Seq: 7, Data: Changeset{1, 2, 255}, Part: 1, Parts: 3},
		ChangesetMsg{Seq: 7, Data: Changeset{1, 2, 255}, Scoped: true, Deletes: []TableDeletes{{"t", []int64{-2, 4}}, {"u", nil}}, Part: 0, Parts: 2},
		// A complete diff that left rows out.
		DiffReadyMsg{99, Changeset{1, 2, 255}, []TableDeletes{{"t", []int64{-2, 4}}}, false, round, false, 3},
		// A scope that projects columns.
		BucketHashesMsg{[]BucketHashEntry{{"t", -2, 1023, 0xabcdef0123456789, 100}}, 42, ProtocolVersion, SchemaVersion{1, 3}, round, projected},
		BucketHashesMsg{nil, -1, ProtocolVersion, SchemaVersion{1, 3}, 0, keysOnly},
	}
	raw, err := os.ReadFile("testdata/wire.json")
	if err != nil {
		t.Fatal(err)
	}
	var corpus []string
	if err = json.Unmarshal(raw, &corpus); err != nil {
		t.Fatal(err)
	}
	if len(cases) != len(corpus) {
		t.Fatal("corpus coverage changed")
	}
	for i, m := range cases {
		expected, err := hex.DecodeString(corpus[i])
		if err != nil {
			t.Fatal(err)
		}
		if got := Serialize(m); !bytes.Equal(got, expected) {
			t.Errorf("tag %x differs from C++: %x != %x", m.messageTag(), got, expected)
		}
		decoded, err := Deserialize(expected)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(Serialize(decoded), expected) {
			t.Errorf("tag %x decode/reencode differs", m.messageTag())
		}
	}
}

// The JSON a Go scope marshals to is the JSON the native side writes for
// the same scope, and reads back to the same wire bytes.
func TestScopeJSONMatchesNative(t *testing.T) {
	scope := &Scope{}
	scope.Where("customers", []ScopeTerm{
		{"region", ScopeEq, []Value{"EU"}},
		{"id", ScopeIn, []Value{int64(-7), 2.5, 3.0, []byte{0, 255}, 4}},
		{"name", ScopeIsNotNull, nil},
	}, nil)
	scope.Where("customers", []ScopeTerm{{"id", ScopeGe, []Value{int64(9007199254740993)}}}, nil)
	scope.Where("orders", nil, []ScopeFollow{{"customer_id", "customers"}})
	scope.Whole("notes")
	text, err := json.Marshal(scope)
	if err != nil {
		t.Fatal(err)
	}
	var back Scope
	if err := json.Unmarshal(text, &back); err != nil {
		t.Fatal(err)
	}
	want := Serialize(BucketHashesMsg{Scope: scope})
	if got := Serialize(BucketHashesMsg{Scope: &back}); !bytes.Equal(got, want) {
		t.Errorf("scope changed through JSON:\n%s", text)
	}
	for _, bad := range []string{`[]`, `{"tables":[{"table":"t","any_of":[{"terms":[{"column":"c","op":"like","values":[]}]}]}]}`,
		`{"tables":[{"table":"t","any_of":[{"terms":[{"column":"c","op":"=","values":[null]}]}]}]}`} {
		if err := json.Unmarshal([]byte(bad), &back); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	if _, err := json.Marshal(Scope{Tables: []TableScope{{Table: "t", AnyOf: []ScopeClause{{Terms: []ScopeTerm{{"c", ScopeEq, []Value{nil}}}}}}}}); err == nil {
		t.Error("marshalled a nil scope value")
	}
}

func TestPeerFrameBounds(t *testing.T) {
	for _, n := range []uint32{0, 1, MaxMessageSize + 1, 0xffffffff} {
		b := make([]byte, 6)
		binary.LittleEndian.PutUint32(b, n)
		if _, err := DeserializePeer(b); err == nil {
			t.Errorf("accepted length %d", n)
		}
	}
}

func TestHandleResultCorpus(t *testing.T) {
	raw, err := os.ReadFile("testdata/handle-result.json")
	if err != nil {
		t.Fatal(err)
	}
	var values []int
	if err = json.Unmarshal(raw, &values); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, len(values))
	for i, v := range values {
		b[i] = byte(v)
	}
	hr, err := decodeHandleResultBytes(b)
	if err != nil {
		t.Fatal(err)
	}
	if len(hr.Messages) != 2 || hr.Messages[0].Delivery != DeliveryReliable || hr.Messages[1].Delivery != DeliveryBestEffort {
		t.Fatalf("messages: %+v", hr.Messages)
	}
	if hr.Messages[1].Msg.(AckMsg).Seq != 56 || len(hr.Changes) != 0 {
		t.Fatal(hr)
	}
}

// A table whose shape changed is a change event of op OpSchema with no
// values: what a replica that adopted a schema reports.
func TestHandleResultSchemaCorpus(t *testing.T) {
	raw, err := os.ReadFile("testdata/handle-result-schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var values []int
	if err = json.Unmarshal(raw, &values); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, len(values))
	for i, v := range values {
		b[i] = byte(v)
	}
	hr, err := decodeHandleResultBytes(b)
	if err != nil {
		t.Fatal(err)
	}
	if len(hr.Changes) != 1 {
		t.Fatalf("changes: %+v", hr.Changes)
	}
	ev := hr.Changes[0]
	if ev.Table != "t" || ev.Op != OpSchema || len(ev.PKFlags) != 0 || len(ev.OldValues) != 0 || len(ev.NewValues) != 0 {
		t.Fatalf("change: %+v", ev)
	}
	// A byte this decoder does not know is an error, not an event to pass on.
	for _, op := range []byte{0, 5, 255} {
		bad := append([]byte(nil), b...)
		// [u32 msgs][ack frame: 4+9... ][u32 changes][u32 len][t][op]
		i := len(bad) - 1 - 12 // the op byte: before three empty u32 counts
		if bad[i] != byte(OpSchema) {
			t.Fatalf("op byte not where expected: %v", bad)
		}
		bad[i] = op
		if _, err := decodeHandleResultBytes(bad); err == nil {
			t.Fatalf("change op %d accepted", op)
		}
	}
}
