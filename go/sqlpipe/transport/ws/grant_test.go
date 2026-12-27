// Copyright 2026 The sqlpipe Authors
// SPDX-License-Identifier: Apache-2.0

package ws_test

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	sqlpipe "github.com/marcelocantos/sqlpipe/go/sqlpipe"
	"github.com/marcelocantos/sqlpipe/go/sqlpipe/transport/ws"
)

// rawReplica is a connection that speaks the protocol by hand.
type rawReplica struct {
	t    *testing.T
	conn *ws.Conn
}

func dialRaw(t *testing.T, url string) *rawReplica {
	t.Helper()
	raw, _, err := websocket.Dial(context.Background(), url, nil)
	if err != nil {
		t.Fatal(err)
	}
	conn := ws.NewConn(raw)
	t.Cleanup(func() { conn.Close() })
	return &rawReplica{t: t, conn: conn}
}

func (r *rawReplica) send(wire []byte) {
	r.t.Helper()
	if err := r.conn.Send(context.Background(), wire); err != nil {
		r.t.Fatal(err)
	}
}

// next is the next message the server sent this connection.
func (r *rawReplica) next() sqlpipe.Message {
	r.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	data, err := r.conn.Recv(ctx)
	if err != nil {
		r.t.Fatal(err)
	}
	msg, err := sqlpipe.Deserialize(data)
	if err != nil {
		r.t.Fatal(err)
	}
	return msg
}

// A connection served through a view is in the server's broadcast from
// the moment it is accepted, before it has asked for anything. It is sent
// no rows until the view has taken a round from it, and a round the view
// refuses grants nothing: before, the flushes in between reached it by
// the limit alone, or whole (Astra review, 2026-12-27).
func TestAViewedConnectionIsSentNoRowsBeforeItsFirstRound(t *testing.T) {
	f := newFixture(t, nil)
	f.server.View = func(*http.Request) (*sqlpipe.MasterViewConfig, error) {
		limit := (&sqlpipe.Scope{}).Where("t",
			[]sqlpipe.ScopeTerm{{Column: "v", Op: sqlpipe.ScopeEq, Values: []sqlpipe.Value{"a"}}}, nil)
		return &sqlpipe.MasterViewConfig{Limit: limit}, nil
	}
	r := dialRaw(t, f.url)
	eventually(t, "the connection", func() bool { return f.server.Replicas() == 1 })
	sv, err := f.server.Master.SchemaVersion()
	if err != nil {
		t.Fatal(err)
	}
	ask := func(round sqlpipe.RoundID, scope *sqlpipe.Scope) {
		r.send(sqlpipe.Serialize(sqlpipe.BucketHashesMsg{
			LastSeq: -1, ProtocolVersion: sqlpipe.ProtocolVersion, SchemaVersion: sv,
			Round: round, Scope: scope,
		}))
	}

	// Flushes before it has said anything, inside the limit and outside.
	f.write(1, "a")
	f.write(2, "b")
	// A request the view refuses. Messages arrive in the order they were
	// sent, so the refusal being the first says nothing came before it.
	ask(1, (&sqlpipe.Scope{}).Whole("no_such_table"))
	if refusal, ok := r.next().(sqlpipe.ErrorMsg); !ok || refusal.Round != 1 {
		t.Fatalf("the first message is not the refusal of round 1: %+v", refusal)
	}
	f.write(3, "a")
	f.write(4, "b")
	// A request it takes: the answer is the next message, with no
	// changeset between.
	ask(2, (&sqlpipe.Scope{}).Whole("t"))
	if need, ok := r.next().(sqlpipe.NeedBucketsMsg); !ok || need.Round != 2 {
		t.Fatalf("the message after the refusal is not the answer to round 2: %+v", need)
	}
	// Granted: from here each flush reaches it, as its share.
	f.write(5, "a")
	if share, ok := r.next().(sqlpipe.ChangesetMsg); !ok || !share.Scoped {
		t.Fatalf("the flush after the grant: %+v", share)
	}
}

// A message the server cannot read (one from a later protocol, a scope in
// a form it does not know) is answered before the connection ends. It
// used to end with no word, which a client cannot tell from a network
// fault.
func TestAnUnreadableMessageIsAnsweredBeforeTheConnectionEnds(t *testing.T) {
	f := newFixture(t, nil)
	var served error
	gone := make(chan struct{})
	f.server.OnError = func(err error) { served = err; close(gone) }
	r := dialRaw(t, f.url)
	r.send([]byte{0xEE, 1, 2, 3})
	refusal, ok := r.next().(sqlpipe.ErrorMsg)
	if !ok || refusal.Code != sqlpipe.ErrProtocol ||
		!strings.Contains(refusal.Detail, "the server could not read a message") {
		t.Fatalf("answer to an unreadable message: %+v", refusal)
	}
	select {
	case <-gone:
	case <-time.After(10 * time.Second):
		t.Fatal("the connection was kept")
	}
	if served == nil {
		t.Error("the server reported no error")
	}
}
