// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

//go:build postgres

package sqlpipe

import (
	"fmt"
	"os"
	"testing"
	"time"
)

// The owner gate supplies a disposable server; never mutate a developer's
// default libpq database merely because the postgres build tag was selected.
func TestPostgresBindingLive(t *testing.T) {
	if os.Getenv("SQLPIPE_TEST_POSTGRES") != "1" {
		t.Skip("run make gate for the disposable live Postgres server")
	}
	admin, err := OpenPostgres("")
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	// Origins are SQLite only: asked for, they are an error, not ignored.
	if _, err := NewMasterPG(admin, MasterConfig{Origin: OriginFixed("a")}); err == nil {
		t.Fatal("NewMasterPG took an origin")
	}
	if _, err := NewReplicaPG(admin, ReplicaConfig{Origin: OriginLearn()}); err == nil {
		t.Fatal("NewReplicaPG took an origin")
	}
	setup, err := NewMasterPG(admin, MasterConfig{TableFilter: &TableFilter{}})
	if err != nil {
		t.Fatal(err)
	}
	defer setup.Close()

	var connections []*PGConn
	for _, role := range []string{"master", "replica"} {
		name := fmt.Sprintf("sqlpipe_go_%s_%d", role, time.Now().UnixNano())
		if err := setup.Exec("CREATE DATABASE " + name); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := setup.Exec("DROP DATABASE " + name + " WITH (FORCE)"); err != nil {
				t.Error(err)
			}
		}()
		conn, err := OpenPostgres("dbname=" + name)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		bootstrap, err := NewMasterPG(conn, MasterConfig{TableFilter: &TableFilter{}})
		if err != nil {
			t.Fatal(err)
		}
		err = bootstrap.Exec("CREATE TABLE items (id BIGINT PRIMARY KEY, value TEXT)")
		bootstrap.Close()
		if err != nil {
			t.Fatal(err)
		}
		connections = append(connections, conn)
	}

	var flushed []OutMessage
	masterLogs, replicaLogs := 0, 0
	m, err := NewMasterPG(connections[0], MasterConfig{
		OnLog:   func(LogLevel, string) { masterLogs++ },
		OnFlush: func(msgs []OutMessage) { flushed = append(flushed, msgs...) },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	r, err := NewReplicaPG(connections[1], ReplicaConfig{
		OnLog:                func(LogLevel, string) { replicaLogs++ },
		QueueWhilePredicting: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if masterLogs == 0 || replicaLogs == 0 || !r.QueuesWhilePredicting() {
		t.Fatalf("configuration lost: master logs=%d replica logs=%d queue=%v", masterLogs, replicaLogs, r.QueuesWhilePredicting())
	}
	if err := SyncHandshake(m, r); err != nil {
		t.Fatal(err)
	}
	if err := m.Exec("INSERT INTO items VALUES (1, 'live')"); err != nil {
		t.Fatal(err)
	}
	if len(flushed) != 1 {
		t.Fatalf("OnFlush delivered %d messages, want 1", len(flushed))
	}
	hr, err := r.HandleMessage(flushed[0].Msg)
	if err != nil {
		t.Fatal(err)
	}
	if len(hr.Changes) != 1 || hr.Changes[0].Table != "items" || len(hr.Changes[0].NewValues) != 2 ||
		hr.Changes[0].NewValues[1] != "live" {
		t.Fatalf("replicated changes = %#v", hr.Changes)
	}
}

// NewPeerPG forwards ApproveAnyOwnership, as NewPeer does: a claim a peer
// has no ApproveOwnership for is refused unless the flag is set. Before, the
// Postgres constructor dropped the flag and the same claim was refused.
func TestPostgresPeerForwardsApproveAnyOwnership(t *testing.T) {
	if os.Getenv("SQLPIPE_TEST_POSTGRES") != "1" {
		t.Skip("run make gate for the disposable live Postgres server")
	}
	admin, err := OpenPostgres("")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(admin.Close)
	setup, err := NewMasterPG(admin, MasterConfig{TableFilter: &TableFilter{}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { setup.Close() })

	newConn := func(role string) *PGConn {
		name := fmt.Sprintf("sqlpipe_go_peer_%s_%d", role, time.Now().UnixNano())
		if err := setup.Exec("CREATE DATABASE " + name); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := setup.Exec("DROP DATABASE " + name + " WITH (FORCE)"); err != nil {
				t.Error(err)
			}
		})
		conn, err := OpenPostgres("dbname=" + name)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(conn.Close)
		bootstrap, err := NewMasterPG(conn, MasterConfig{TableFilter: &TableFilter{}})
		if err != nil {
			t.Fatal(err)
		}
		defer bootstrap.Close()
		if err := bootstrap.Exec("CREATE TABLE items (id BIGINT PRIMARY KEY, value TEXT)"); err != nil {
			t.Fatal(err)
		}
		return conn
	}

	// claims runs a handshake in which a client claims "items" and returns
	// whether the server ended up with it as the client's table.
	claims := func(t *testing.T, approveAny bool) (accepted bool, serverErr error) {
		client, err := NewPeerPG(newConn("client"), PeerConfig{OwnedTables: map[string]bool{"items": true}})
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		server, err := NewPeerPG(newConn("server"), PeerConfig{ApproveAnyOwnership: approveAny})
		if err != nil {
			t.Fatal(err)
		}
		defer server.Close()
		out, err := client.Start()
		if err != nil {
			t.Fatal(err)
		}
		toServer, toClient := out, []PeerOutMessage(nil)
		for i := 0; i < 50 && (len(toServer) > 0 || len(toClient) > 0); i++ {
			var nextServer, nextClient []PeerOutMessage
			for _, m := range toServer {
				hr, err := server.HandleMessage(m.Msg)
				if err != nil {
					return server.RemoteTables()["items"], err
				}
				nextClient = append(nextClient, hr.Messages...)
			}
			for _, m := range toClient {
				hr, err := client.HandleMessage(m.Msg)
				if err != nil {
					t.Fatal(err)
				}
				nextServer = append(nextServer, hr.Messages...)
			}
			toServer, toClient = nextServer, nextClient
		}
		return server.RemoteTables()["items"], nil
	}

	if ok, err := claims(t, true); err != nil || !ok {
		t.Fatalf("ApproveAnyOwnership: accepted=%v err=%v, want the claim accepted", ok, err)
	}
	if ok, _ := claims(t, false); ok {
		t.Fatal("without ApproveAnyOwnership or ApproveOwnership the claim was accepted")
	}
}
