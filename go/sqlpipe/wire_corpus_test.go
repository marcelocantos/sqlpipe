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
	cases := []Message{
		HelloMsg{ProtocolVersion, SchemaVersion{1, 3}, []string{"z", "a", "z"}, -1},
		ChangesetMsg{7, Changeset{1, 2, 255}}, ChangesetMsg{99, large}, AckMsg{55},
		ErrorMsg{ErrSchemaMismatch, "schema differs", SchemaVersion{1, 42}, "CREATE TABLE t(id INTEGER PRIMARY KEY)", 0},
		BucketHashesMsg{[]BucketHashEntry{{"t", -2, 1023, 0xabcdef0123456789, 100}}, 42, ProtocolVersion, SchemaVersion{1, 3}, 0},
		NeedBucketsMsg{[]NeedBucketRange{{"t", -2, 1023}}, 0},
		RowHashesMsg{[]RowHashesEntry{{"t", -2, 1023, []RowHashRun{{-2, 2, []uint64{0xaa, 0xffffffffffffffff}}}}}, 0},
		DiffReadyMsg{99, large, []TableDeletes{{"t", []int64{-2, 4}}}, false, 0},
		DiffReadyMsg{99, Changeset{1, 2, 255}, []TableDeletes{{"t", []int64{-2, 4}}}, true, 0},
		// Protocol 9: the same messages carrying a round id.
		BucketHashesMsg{[]BucketHashEntry{{"t", -2, 1023, 0xabcdef0123456789, 100}}, 42, ProtocolVersion, SchemaVersion{1, 3}, round},
		NeedBucketsMsg{[]NeedBucketRange{{"t", -2, 1023}}, round},
		RowHashesMsg{[]RowHashesEntry{{"t", -2, 1023, []RowHashRun{{-2, 2, []uint64{0xaa, 0xffffffffffffffff}}}}}, round},
		DiffReadyMsg{99, Changeset{1, 2, 255}, []TableDeletes{{"t", []int64{-2, 4}}}, false, round},
		DiffReadyMsg{99, Changeset{1, 2, 255}, []TableDeletes{{"t", []int64{-2, 4}}}, true, round},
		ErrorMsg{ErrInvalidState, "round", nil, "", round},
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
	if hr.Messages[1].Msg.(AckMsg).Seq != 56 || hr.Subscriptions[0].ID != 42 {
		t.Fatal(hr)
	}
}
