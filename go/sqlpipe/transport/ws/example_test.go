// Copyright 2026 The sqlpipe Authors
// SPDX-License-Identifier: Apache-2.0

package ws_test

import (
	"context"
	"fmt"
	"net/http/httptest"
	"strings"
	"sync"

	sqlpipe "github.com/marcelocantos/sqlpipe/go/sqlpipe"
	"github.com/marcelocantos/sqlpipe/go/sqlpipe/transport/ws"
)

func check(err error) {
	if err != nil {
		panic(err)
	}
}

// The README's Go quick start is the body of this example between the
// markers; scripts/check-docs.py fails if the two differ.
func Example() {
	// quickstart:begin
	schema := "CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)"

	// The master: a database, and a WebSocket endpoint that serves it to
	// any number of replicas.
	masterDB, err := sqlpipe.OpenDatabase(":memory:", schema)
	check(err)
	master, err := sqlpipe.NewMaster(masterDB, sqlpipe.MasterConfig{})
	check(err)
	server := &ws.Server{Master: master}
	httpServer := httptest.NewServer(server) // or http.Handle("/sync", server)

	// The replica. Run keeps it connected: it dials again when the link
	// drops, and converges on every connect, so nothing is missed.
	replicaDB, err := sqlpipe.OpenDatabase(":memory:", schema)
	check(err)
	replica, err := sqlpipe.NewReplica(replicaDB, sqlpipe.ReplicaConfig{})
	check(err)
	var mu sync.Mutex // held by the client around every use of the replica
	changed := make(chan struct{}, 16)
	client := &ws.Client{
		URL:     "ws" + strings.TrimPrefix(httpServer.URL, "http"),
		Replica: replica,
		Lock:    &mu,
		Handler: func(sqlpipe.HandleResult) error {
			changed <- struct{}{}
			return nil
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan error, 1)
	go func() { stopped <- client.Run(ctx) }()

	// Write on the master, then flush to send the change to the replicas.
	check(masterDB.Exec("INSERT INTO notes VALUES (1, 'hello')"))
	check(server.Flush(ctx))

	<-changed
	mu.Lock()
	rows, err := replicaDB.Query("SELECT body FROM notes")
	mu.Unlock()
	check(err)
	fmt.Println(rows.Rows[0][0])

	// Stop the client and the server before closing what they use.
	cancel()
	<-stopped
	server.Close()
	httpServer.Close()
	// quickstart:end
	replica.Close()
	master.Close()
	replicaDB.Close()
	masterDB.Close()
	// Output: hello
}
