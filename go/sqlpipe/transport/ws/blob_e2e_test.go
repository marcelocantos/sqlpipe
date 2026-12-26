// Copyright 2026 The sqlpipe Authors
// SPDX-License-Identifier: Apache-2.0

package ws

// End-to-end assertions for the docs/design/large-values.md blobbench cases
// (T164): 64 MiB blob on its own channel without stalling small rows, link cut
// and replica restart resume, 2 MB/s throttled link without head-of-line stall,
// and scope opt-out (Android replica pulls only Android blob, 0 iOS bytes).

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	sqlpipe "github.com/marcelocantos/sqlpipe/go/sqlpipe"
)

// detStream yields deterministic incompressible pseudo-random bytes of exact
// length without holding the whole value in memory.
type detStream struct {
	rem int64
	s   uint64
}

func newDetStream(size int64, seed uint64) *detStream {
	if seed == 0 {
		seed = 1
	}
	return &detStream{rem: size, s: seed}
}

func (d *detStream) Read(p []byte) (int, error) {
	if d.rem <= 0 {
		return 0, io.EOF
	}
	n := int64(len(p))
	if n > d.rem {
		n = d.rem
	}
	x := d.s
	for i := int64(0); i < n; i++ {
		x ^= x << 13
		x ^= x >> 7
		x ^= x << 17
		p[i] = byte(x)
	}
	d.s = x
	d.rem -= n
	if d.rem == 0 {
		return int(n), io.EOF
	}
	return int(n), nil
}

// tcpProxy counts downstream bytes, optionally cuts once after cutAt bytes,
// and optionally throttles downstream to rate bytes/sec.
type tcpProxy struct {
	target string
	down   atomic.Int64
	cutAt  int64
	cut    atomic.Bool
	cutCh  chan struct{}
	rate   int64
	ln     net.Listener
	mu     sync.Mutex
	conns  []net.Conn
}

func startProxy(t *testing.T, target string, cutAt, rate int64) *tcpProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &tcpProxy{
		target: target,
		cutAt:  cutAt,
		cutCh:  make(chan struct{}),
		rate:   rate,
		ln:     ln,
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go p.handle(c)
		}
	}()
	t.Cleanup(func() {
		ln.Close()
		p.mu.Lock()
		for _, c := range p.conns {
			c.Close()
		}
		p.mu.Unlock()
	})
	return p
}

func (p *tcpProxy) track(c net.Conn) {
	p.mu.Lock()
	p.conns = append(p.conns, c)
	p.mu.Unlock()
}

func (p *tcpProxy) handle(c net.Conn) {
	u, err := net.Dial("tcp", p.target)
	if err != nil {
		c.Close()
		return
	}
	p.track(c)
	p.track(u)
	go func() {
		io.Copy(u, c)
		u.Close()
	}()
	buf := make([]byte, 32<<10)
	due := time.Now()
	for {
		n, err := u.Read(buf)
		if n > 0 {
			if p.rate > 0 {
				if now := time.Now(); due.Before(now) {
					due = now
				}
				due = due.Add(time.Duration(float64(n) / float64(p.rate) * float64(time.Second)))
				time.Sleep(time.Until(due))
			}
			if _, werr := c.Write(buf[:n]); werr != nil {
				break
			}
			total := p.down.Add(int64(n))
			if p.cutAt > 0 && total >= p.cutAt && p.cut.CompareAndSwap(false, true) {
				close(p.cutCh)
				break
			}
		}
		if err != nil {
			break
		}
	}
	c.Close()
	u.Close()
}

func verifyStream(t *testing.T, db *sqlpipe.Database, sha string, wantSize int64) {
	t.Helper()
	r, err := db.OpenBlob(sha)
	if err != nil {
		t.Fatalf("OpenBlob(%s): %v", sha, err)
	}
	defer r.Close()
	if r.Size() != wantSize {
		t.Fatalf("OpenBlob size = %d, want %d", r.Size(), wantSize)
	}
	h := sha256.New()
	n, err := io.Copy(h, r)
	if err != nil {
		t.Fatalf("stream copy/verify failed: %v", err)
	}
	if n != wantSize {
		t.Fatalf("streamed %d bytes, want %d", n, wantSize)
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != sha {
		t.Fatalf("re-hashed sha = %s, want %s", got, sha)
	}
}

func waitBlobComplete(t *testing.T, db *sqlpipe.Database, mu *sync.Mutex, sha string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		mu.Lock()
		info, err := db.BlobState(sha)
		mu.Unlock()
		if err == nil && info.Status == sqlpipe.BlobComplete {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	mu.Lock()
	info, _ := db.BlobState(sha)
	mu.Unlock()
	t.Fatalf("blob %s did not complete within %v (last state: %+v)", sha, timeout, info)
}

// workers runs Clients and other goroutines until stop, which returns once
// every one has: a Replica or Database must not be closed under a goroutine
// still in it. Defer stop after the Close of what they use.
type workers struct {
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

func startWorkers() *workers {
	w := &workers{}
	w.ctx, w.cancel = context.WithCancel(context.Background())
	return w
}

func (w *workers) client(c *Client) { w.wg.Go(func() { _ = c.Run(w.ctx) }) }

func (w *workers) stop() {
	w.cancel()
	w.wg.Wait()
}

// stallLimit is the longest gap between small rows that is not a stall. A row
// held behind the blob waits for the whole transfer; half of it tells the two
// apart however loaded the machine is, which a fixed time would not.
func stallLimit(transfer time.Duration) time.Duration {
	return max(transfer/2, time.Second)
}

func blobAndNotesSchema(t *testing.T) string {
	t.Helper()
	ddl, err := sqlpipe.BlobTablesSQL()
	if err != nil {
		t.Fatal(err)
	}
	return ddl + `
CREATE TABLE notes (id INTEGER PRIMARY KEY, ts INTEGER NOT NULL);
CREATE TABLE published_build (
    id INTEGER PRIMARY KEY,
    platform TEXT NOT NULL UNIQUE,
    sha256 TEXT NOT NULL
);`
}

// Case 1: 64 MiB blob on its own channel while small notes flow every 50 ms
// on the app channel; plus idempotent re-PutBlob, reconnect cost, and GC.
func TestBlobBench64MBSeparateChannel(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	schema := blobAndNotesSchema(t)

	mDB, err := sqlpipe.OpenDatabase(filepath.Join(dir, "master.db"), schema)
	if err != nil {
		t.Fatal(err)
	}
	defer mDB.Close()
	if err := mDB.Exec("PRAGMA foreign_keys = ON"); err != nil {
		t.Fatal(err)
	}

	rDB, err := sqlpipe.OpenDatabase(filepath.Join(dir, "replica.db"), schema)
	if err != nil {
		t.Fatal(err)
	}
	defer rDB.Close()
	if err := rDB.Exec("PRAGMA foreign_keys = ON"); err != nil {
		t.Fatal(err)
	}

	appTables := &sqlpipe.TableFilter{Tables: map[string]bool{
		"notes": true, "published_build": true,
	}}

	mBlob, err := sqlpipe.NewMaster(mDB, sqlpipe.BlobMasterConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer mBlob.Close()
	mApp, err := sqlpipe.NewMaster(mDB, sqlpipe.MasterConfig{
		SeqKey: "app", TableFilter: appTables,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer mApp.Close()

	blobSrv := &Server{Master: mBlob}
	appSrv := &Server{Master: mApp}
	mux := http.NewServeMux()
	mux.Handle("/blobs", blobSrv)
	mux.Handle("/app", appSrv)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	httpSrv := &http.Server{Handler: mux}
	go httpSrv.Serve(ln)
	defer func() {
		httpSrv.Close()
		blobSrv.Close()
		appSrv.Close()
	}()

	blobProxy := startProxy(t, ln.Addr().String(), 0, 0)

	rBlob, err := sqlpipe.NewReplica(rDB, sqlpipe.BlobReplicaConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer rBlob.Close()
	rApp, err := sqlpipe.NewReplica(rDB, sqlpipe.ReplicaConfig{SeqKey: "app", TableFilter: appTables})
	if err != nil {
		t.Fatal(err)
	}
	defer rApp.Close()

	var rMu sync.Mutex
	// How much of the blob went by between two small rows: a row held behind
	// it lets the whole of it past. Bytes, not seconds, which a slow disk or a
	// loaded machine stretches (the put's own hold on the connection is
	// tests/test_blob_store.cpp's to check).
	var maxBlobBetween atomic.Int64
	var lastDown atomic.Int64
	var noteCount atomic.Int64

	w := startWorkers()
	defer w.stop()

	w.client(&Client{
		URL: "ws://" + blobProxy.ln.Addr().String() + "/blobs", Replica: rBlob, Lock: &rMu,
		MinBackoff: 50 * time.Millisecond, MaxBackoff: 200 * time.Millisecond,
	})
	w.client(&Client{
		URL: "ws://" + ln.Addr().String() + "/app", Replica: rApp, Lock: &rMu,
		MinBackoff: 50 * time.Millisecond, MaxBackoff: 200 * time.Millisecond,
		Handler: func(res sqlpipe.HandleResult) error {
			for _, ch := range res.Changes {
				if ch.Table == "notes" && ch.Op == sqlpipe.OpInsert {
					// Only this handler writes the two.
					down := blobProxy.down.Load()
					maxBlobBetween.Store(max(maxBlobBetween.Load(), down-lastDown.Swap(down)))
					noteCount.Add(1)
				}
			}
			return nil
		},
	})

	// Background small rows every 50 ms on the app channel.
	stopNotes := make(chan struct{})
	notesDone := make(chan struct{})
	w.wg.Go(func() {
		defer close(notesDone)
		tkr := time.NewTicker(50 * time.Millisecond)
		defer tkr.Stop()
		id := 0
		for {
			select {
			case <-stopNotes:
				return
			case <-w.ctx.Done():
				return
			case <-tkr.C:
				id++
				if err := mDB.Exec("INSERT INTO notes VALUES (?, ?)", id, time.Now().UnixNano()); err == nil {
					_ = appSrv.Flush(w.ctx)
				}
			}
		}
	})

	// Wait for at least 3 baseline notes.
	for deadline := time.Now().Add(10 * time.Second); noteCount.Load() < 3 && time.Now().Before(deadline); {
		time.Sleep(20 * time.Millisecond)
	}
	if noteCount.Load() < 3 {
		t.Fatal("baseline notes never arrived")
	}

	// Stream a 64 MiB incompressible blob via PutBlob, then flush on blob channel.
	const blobSize = 64 << 20
	sha, err := mDB.PutBlob(newDetStream(blobSize, 0x164))
	if err != nil {
		t.Fatalf("PutBlob(64 MiB): %v", err)
	}
	if err := blobSrv.Flush(w.ctx); err != nil {
		t.Fatalf("blobSrv.Flush: %v", err)
	}
	if err := mDB.Exec("INSERT INTO published_build VALUES (1, 'android', ?)", sha); err != nil {
		t.Fatal(err)
	}
	if err := appSrv.Flush(w.ctx); err != nil {
		t.Fatal(err)
	}

	waitBlobComplete(t, rDB, &rMu, sha, 60*time.Second)
	close(stopNotes)
	<-notesDone

	rMu.Lock()
	verifyStream(t, rDB, sha, blobSize)
	rMu.Unlock()

	most := max(maxBlobBetween.Load(), blobProxy.down.Load()-lastDown.Load())
	if most > blobSize/2 {
		t.Fatalf("small rows stalled behind the blob: %d of its %d bytes went by between two of them", most, blobSize)
	}

	// Idempotent re-PutBlob writes nothing and sends nothing.
	before := blobProxy.down.Load()
	sha2, err := mDB.PutBlob(newDetStream(blobSize, 0x164))
	if err != nil || sha2 != sha {
		t.Fatalf("second PutBlob: sha=%s err=%v", sha2, err)
	}
	if err := blobSrv.Flush(w.ctx); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	if delta := blobProxy.down.Load() - before; delta > 1024 {
		t.Fatalf("idempotent PutBlob sent %d bytes, want ~0", delta)
	}

	// GarbageCollect deletes the 64 MiB blob and replicates deletion cleanly.
	deleted, err := mDB.GarbageCollect(nil)
	if err != nil || deleted != 1 {
		t.Fatalf("GarbageCollect = %d, err=%v", deleted, err)
	}
	if err := blobSrv.Flush(w.ctx); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		rMu.Lock()
		info, _ := rDB.BlobState(sha)
		rMu.Unlock()
		if info.Status == sqlpipe.BlobAbsent {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	rMu.Lock()
	afterGC, _ := rDB.BlobState(sha)
	rMu.Unlock()
	if afterGC.Status != sqlpipe.BlobAbsent {
		t.Fatalf("replica still has blob after GC: %+v", afterGC)
	}
}

// Case 2: 64 MiB blob with link cut at 20 MiB + replica process restart on the
// same SQLite file: verifies Partial state across restart and resume without
// re-sending already received chunks.
func TestBlobBench64MBCutAndRestartResume(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	schema := blobAndNotesSchema(t)

	mDB, err := sqlpipe.OpenDatabase(filepath.Join(dir, "master.db"), schema)
	if err != nil {
		t.Fatal(err)
	}
	defer mDB.Close()

	const blobSize = 64 << 20
	sha, err := mDB.PutBlob(newDetStream(blobSize, 0x264))
	if err != nil {
		t.Fatalf("PutBlob: %v", err)
	}

	mBlob, err := sqlpipe.NewMaster(mDB, sqlpipe.BlobMasterConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer mBlob.Close()
	srv := &Server{Master: mBlob}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	httpSrv := &http.Server{Handler: srv}
	go httpSrv.Serve(ln)
	defer func() { httpSrv.Close(); srv.Close() }()

	// Cut the link once at 20 MiB downstream.
	proxy := startProxy(t, ln.Addr().String(), 20<<20, 0)
	repPath := filepath.Join(dir, "replica.db")

	// Session 1: pull until the proxy cuts the link, then close the DB (pad restart).
	{
		rDB, err := sqlpipe.OpenDatabase(repPath, schema)
		if err != nil {
			t.Fatal(err)
		}
		if err := rDB.Exec("PRAGMA foreign_keys = ON"); err != nil {
			t.Fatal(err)
		}
		rBlob, err := sqlpipe.NewReplica(rDB, sqlpipe.BlobReplicaConfig())
		if err != nil {
			t.Fatal(err)
		}
		var mu sync.Mutex
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			(&Client{
				URL: "ws://" + proxy.ln.Addr().String() + "/", Replica: rBlob, Lock: &mu,
				MinBackoff: 5 * time.Second, MaxBackoff: 5 * time.Second,
			}).Run(ctx)
		}()
		select {
		case <-proxy.cutCh:
		case <-time.After(30 * time.Second):
			t.Fatal("proxy did not reach 20 MiB cut point")
		}
		cancel()
		<-done
		rBlob.Close()
		rDB.Close()
	}

	// Session 2: reopen replica DB after "restart"; verify Partial state and resume.
	{
		rDB, err := sqlpipe.OpenDatabase(repPath, schema)
		if err != nil {
			t.Fatal(err)
		}
		defer rDB.Close()
		if err := rDB.Exec("PRAGMA foreign_keys = ON"); err != nil {
			t.Fatal(err)
		}

		mid, err := rDB.BlobState(sha)
		if err != nil {
			t.Fatal(err)
		}
		if mid.Status != sqlpipe.BlobPartial || mid.ChunksHave == 0 || mid.ChunksHave >= mid.ChunksTotal {
			t.Fatalf("after cut+restart: BlobState = %+v, want Partial with 0 < have < total", mid)
		}
		if r, err := rDB.OpenBlob(sha); err == nil {
			r.Close()
			t.Fatal("OpenBlob must refuse a Partial blob after restart")
		}

		rBlob, err := sqlpipe.NewReplica(rDB, sqlpipe.BlobReplicaConfig())
		if err != nil {
			t.Fatal(err)
		}
		defer rBlob.Close()
		beforeResume := proxy.down.Load()
		var mu sync.Mutex
		w := startWorkers()
		defer w.stop()
		w.client(&Client{
			URL: "ws://" + proxy.ln.Addr().String() + "/", Replica: rBlob, Lock: &mu,
			MinBackoff: 50 * time.Millisecond, MaxBackoff: 200 * time.Millisecond,
			// What is measured is what resuming sends, not the rounds a loaded
			// machine is slow enough to have started again.
			ReConvergeInterval: time.Minute,
		})

		waitBlobComplete(t, rDB, &mu, sha, 60*time.Second)
		mu.Lock()
		verifyStream(t, rDB, sha, blobSize)
		mu.Unlock()

		// Only the chunks it lacked were sent, with 2 MiB for a round
		// caught in flight, hashes and framing. (A total under 2× the blob would prove nothing: the cut
		// came at 20 MiB, so starting again would send 84.)
		resumed := proxy.down.Load() - beforeResume
		lacked := (mid.ChunksTotal - mid.ChunksHave) * (64 << 10)
		if resumed > lacked+2<<20 {
			t.Fatalf("resume sent %d bytes for %d missing", resumed, lacked)
		}
	}
}

// Case 3: Throttled 2 MB/s link on the blob channel while small rows flow every
// 50 ms on the separate app channel (proving zero head-of-line stall).
func TestBlobBenchThrottled2MBsNoStall(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	schema := blobAndNotesSchema(t)

	mDB, err := sqlpipe.OpenDatabase(filepath.Join(dir, "master.db"), schema)
	if err != nil {
		t.Fatal(err)
	}
	defer mDB.Close()
	rDB, err := sqlpipe.OpenDatabase(filepath.Join(dir, "replica.db"), schema)
	if err != nil {
		t.Fatal(err)
	}
	defer rDB.Close()

	appTables := &sqlpipe.TableFilter{Tables: map[string]bool{
		"notes": true, "published_build": true,
	}}

	// 6 MiB at 2 MB/s (~3.1 s): > 6 diff rounds, fast enough for CI/gate.
	const blobSize = 6 << 20
	sha, err := mDB.PutBlob(newDetStream(blobSize, 0x364))
	if err != nil {
		t.Fatal(err)
	}

	mBlob, err := sqlpipe.NewMaster(mDB, sqlpipe.BlobMasterConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer mBlob.Close()
	mApp, err := sqlpipe.NewMaster(mDB, sqlpipe.MasterConfig{
		SeqKey: "app", TableFilter: appTables,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer mApp.Close()

	blobSrv := &Server{Master: mBlob}
	appSrv := &Server{Master: mApp}
	mux := http.NewServeMux()
	mux.Handle("/blobs", blobSrv)
	mux.Handle("/app", appSrv)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	httpSrv := &http.Server{Handler: mux}
	go httpSrv.Serve(ln)
	defer func() { httpSrv.Close(); blobSrv.Close(); appSrv.Close() }()

	throttledProxy := startProxy(t, ln.Addr().String(), 0, 2_000_000)

	rBlob, err := sqlpipe.NewReplica(rDB, sqlpipe.BlobReplicaConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer rBlob.Close()
	rApp, err := sqlpipe.NewReplica(rDB, sqlpipe.ReplicaConfig{SeqKey: "app", TableFilter: appTables})
	if err != nil {
		t.Fatal(err)
	}
	defer rApp.Close()

	var rMu sync.Mutex
	var maxNoteGap atomic.Int64
	var lastNote atomic.Int64
	var notesDuringBlob atomic.Int64
	w := startWorkers()
	defer w.stop()

	// Start app channel first and pump notes every 50 ms.
	w.client(&Client{
		URL: "ws://" + ln.Addr().String() + "/app", Replica: rApp, Lock: &rMu,
		MinBackoff: 50 * time.Millisecond, MaxBackoff: 200 * time.Millisecond,
		Handler: func(res sqlpipe.HandleResult) error {
			for _, ch := range res.Changes {
				if ch.Table == "notes" && ch.Op == sqlpipe.OpInsert {
					now := time.Now().UnixNano()
					if prev := lastNote.Swap(now); prev > 0 {
						gap := now - prev
						for {
							cur := maxNoteGap.Load()
							if gap <= cur || maxNoteGap.CompareAndSwap(cur, gap) {
								break
							}
						}
					}
					notesDuringBlob.Add(1)
				}
			}
			return nil
		},
	})

	stopNotes := make(chan struct{})
	notesDone := make(chan struct{})
	w.wg.Go(func() {
		defer close(notesDone)
		tkr := time.NewTicker(50 * time.Millisecond)
		defer tkr.Stop()
		id := 0
		for {
			select {
			case <-stopNotes:
				return
			case <-w.ctx.Done():
				return
			case <-tkr.C:
				id++
				if err := mDB.Exec("INSERT INTO notes VALUES (?, ?)", id, time.Now().UnixNano()); err == nil {
					_ = appSrv.Flush(w.ctx)
				}
			}
		}
	})

	for deadline := time.Now().Add(10 * time.Second); notesDuringBlob.Load() < 3 && time.Now().Before(deadline); {
		time.Sleep(20 * time.Millisecond)
	}
	maxNoteGap.Store(0)
	notesDuringBlob.Store(0)

	// Start the throttled blob channel now.
	t0 := time.Now()
	w.client(&Client{
		URL: "ws://" + throttledProxy.ln.Addr().String() + "/blobs", Replica: rBlob, Lock: &rMu,
		MinBackoff: 50 * time.Millisecond, MaxBackoff: 200 * time.Millisecond,
	})

	waitBlobComplete(t, rDB, &rMu, sha, 30*time.Second)
	elapsed := time.Since(t0)
	close(stopNotes)
	<-notesDone

	rMu.Lock()
	verifyStream(t, rDB, sha, blobSize)
	rMu.Unlock()

	if elapsed < 2*time.Second {
		t.Fatalf("throttled transfer finished too fast (%v); proxy throttle inactive", elapsed)
	}
	if notesDuringBlob.Load() < 20 {
		t.Fatalf("expected >= 20 small rows during throttled blob transfer, got %d", notesDuringBlob.Load())
	}
	if gap := time.Duration(maxNoteGap.Load()); gap > stallLimit(elapsed) {
		t.Fatalf("small rows stalled during 2 MB/s blob transfer: max gap = %v", gap)
	}
}

// Case 4: Scope opt-out over WebSocket: master holds an Android blob and an iOS
// blob; the Android replica scopes sqlpipe_blob to its hash and sqlpipe_blob_chunk
// follows sqlpipe_blob. Verifies Android gets 100% of Android and 0 bytes of iOS.
func TestBlobBenchScopeOptOut(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	schema := blobAndNotesSchema(t)

	mDB, err := sqlpipe.OpenDatabase(filepath.Join(dir, "master.db"), schema)
	if err != nil {
		t.Fatal(err)
	}
	defer mDB.Close()
	rDB, err := sqlpipe.OpenDatabase(filepath.Join(dir, "android.db"), schema)
	if err != nil {
		t.Fatal(err)
	}
	defer rDB.Close()

	androidBytes := bytes.Repeat([]byte("ANDROID-APK-DATA"), 16384) // 256 KiB
	// Random, so that LZ4 cannot hide it on the wire.
	iosBytes, err := io.ReadAll(newDetStream(1<<20, 0x464))
	if err != nil {
		t.Fatal(err)
	}
	androidSha, err := mDB.PutBlobBytes(androidBytes)
	if err != nil {
		t.Fatal(err)
	}
	iosSha, err := mDB.PutBlobBytes(iosBytes)
	if err != nil {
		t.Fatal(err)
	}

	mBlob, err := sqlpipe.NewMaster(mDB, sqlpipe.BlobMasterConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer mBlob.Close()

	srv := &Server{
		Master: mBlob,
		View: func(*http.Request) (*sqlpipe.MasterViewConfig, error) {
			return &sqlpipe.MasterViewConfig{}, nil
		},
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	httpSrv := &http.Server{Handler: srv}
	go httpSrv.Serve(ln)
	defer func() { httpSrv.Close(); srv.Close() }()

	proxy := startProxy(t, ln.Addr().String(), 0, 0)

	rBlob, err := sqlpipe.NewReplica(rDB, sqlpipe.BlobReplicaConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer rBlob.Close()

	scope := sqlpipe.Scope{
		Tables: []sqlpipe.TableScope{
			{
				Table: "sqlpipe_blob",
				AnyOf: []sqlpipe.ScopeClause{{
					Terms: []sqlpipe.ScopeTerm{{Column: "sha256", Op: sqlpipe.ScopeEq, Values: []sqlpipe.Value{androidSha}}},
				}},
			},
			{
				Table: "sqlpipe_blob_chunk",
				AnyOf: []sqlpipe.ScopeClause{{
					Follows: []sqlpipe.ScopeFollow{{Column: "blob", Parent: "sqlpipe_blob"}},
				}},
			},
		},
	}
	if err := rBlob.SetScope(&scope); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	w := startWorkers()
	defer w.stop()
	w.client(&Client{
		URL: "ws://" + proxy.ln.Addr().String() + "/", Replica: rBlob, Lock: &mu,
		MinBackoff: 50 * time.Millisecond, MaxBackoff: 200 * time.Millisecond,
	})

	waitBlobComplete(t, rDB, &mu, androidSha, 15*time.Second)

	mu.Lock()
	verifyStream(t, rDB, androidSha, int64(len(androidBytes)))
	iosInfo, err := rDB.BlobState(iosSha)
	mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if iosInfo.Status != sqlpipe.BlobAbsent {
		t.Fatalf("iOS blob leaked to Android replica: %+v", iosInfo)
	}
	if down := proxy.down.Load(); down >= int64(len(iosBytes)) {
		t.Fatalf("wire transferred %d bytes; expected well under iOS blob size (%d)", down, len(iosBytes))
	}
}
