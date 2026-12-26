// Copyright 2026 The sqlpipe Authors
// SPDX-License-Identifier: Apache-2.0

package ws

import (
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	sqlpipe "github.com/marcelocantos/sqlpipe/go/sqlpipe"
)

// A round that takes longer to arrive than ReConvergeInterval is on its way,
// not lost. Converging again would have the master drop it and send it
// afresh, and on a link that slow the value would never arrive. Here a round
// is 1 MiB, about 500 ms at 2 MB/s, and the interval 100 ms: the same ratio
// as 200 KB/s with the default interval.
func TestARoundSlowerThanTheReConvergeIntervalArrives(t *testing.T) {
	t.Parallel()
	schema := blobAndNotesSchema(t)
	open := func() *sqlpipe.Database {
		db, err := sqlpipe.OpenDatabase(":memory:", schema)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { db.Close() })
		return db
	}
	mDB, rDB := open(), open()
	const size = 3 << 20
	sha, err := mDB.PutBlob(newDetStream(size, 0x564))
	if err != nil {
		t.Fatal(err)
	}
	master, err := sqlpipe.NewMaster(mDB, sqlpipe.BlobMasterConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer master.Close()
	srv := &Server{Master: master}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	httpSrv := &http.Server{Handler: srv}
	go httpSrv.Serve(ln)
	defer func() { httpSrv.Close(); srv.Close() }()
	proxy := startProxy(t, ln.Addr().String(), 0, 2_000_000)

	replica, err := sqlpipe.NewReplica(rDB, sqlpipe.BlobReplicaConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer replica.Close()
	var mu sync.Mutex
	w := startWorkers()
	defer w.stop()
	w.client(&Client{
		URL: "ws://" + proxy.ln.Addr().String() + "/", Replica: replica, Lock: &mu,
		ReConvergeInterval: 100 * time.Millisecond,
	})
	waitBlobComplete(t, rDB, &mu, sha, 20*time.Second)
	// A round may be started again before its first byte is in, but each time
	// the wait doubles: after four (100 to 800 ms) it outlasts a round.
	if down := proxy.down.Load(); down > size+5<<20 {
		t.Fatalf("sent %d bytes for a value of %d", down, size)
	}
}
