// Copyright 2026 The sqlpipe Authors
// SPDX-License-Identifier: Apache-2.0

package ws_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	sqlpipe "github.com/marcelocantos/sqlpipe/go/sqlpipe"
	"github.com/marcelocantos/sqlpipe/go/sqlpipe/transport/ws"
)

const schema = "CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)"

type fixture struct {
	t        *testing.T
	masterDB *sqlpipe.Database
	server   *ws.Server
	http     *httptest.Server
	links    *droppableListener
	url      string
}

// droppableListener remembers the connections it accepts so a test can cut
// them. httptest's CloseClientConnections does not reach a connection once
// the WebSocket upgrade has hijacked it.
type droppableListener struct {
	net.Listener
	mu    sync.Mutex
	conns []net.Conn
}

func (l *droppableListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		l.mu.Lock()
		l.conns = append(l.conns, c)
		l.mu.Unlock()
	}
	return c, err
}

// drop cuts every connection accepted so far, as a failed network would.
func (l *droppableListener) drop() {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, c := range l.conns {
		c.Close()
	}
	l.conns = nil
}

func openDB(t *testing.T) *sqlpipe.Database {
	t.Helper()
	db, err := sqlpipe.OpenDatabase(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.Exec(schema); err != nil {
		t.Fatal(err)
	}
	return db
}

// newFixture serves a master over a real socket. gate, if set, runs
// before each upgrade and may refuse it.
func newFixture(t *testing.T, gate func(http.ResponseWriter) bool) *fixture {
	t.Helper()
	f := &fixture{t: t, masterDB: openDB(t)}
	master, err := sqlpipe.NewMaster(f.masterDB, sqlpipe.MasterConfig{})
	if err != nil {
		t.Fatal(err)
	}
	f.server = &ws.Server{Master: master}
	t.Cleanup(func() {
		f.server.Close()
		master.Close()
	})
	f.http = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if gate != nil && !gate(w) {
			return
		}
		f.server.ServeHTTP(w, r)
	}))
	f.links = &droppableListener{Listener: f.http.Listener}
	f.http.Listener = f.links
	f.http.Start()
	t.Cleanup(f.http.Close)
	f.url = "ws" + strings.TrimPrefix(f.http.URL, "http")
	return f
}

// write commits one row on the master and flushes it to whoever is there.
func (f *fixture) write(id int, v string) {
	f.t.Helper()
	if err := f.masterDB.Exec("INSERT INTO t VALUES (?, ?)", id, v); err != nil {
		f.t.Fatal(err)
	}
	if err := f.server.Flush(context.Background()); err != nil {
		f.t.Fatal(err)
	}
}

type replicaSide struct {
	t       *testing.T
	db      *sqlpipe.Database
	replica *sqlpipe.Replica
	mu      sync.Mutex // the Client's Lock
	client  *ws.Client
	done    chan error

	connects    atomic.Int32
	disconnects atomic.Int32
}

func startReplica(t *testing.T, url string) *replicaSide {
	t.Helper()
	r := &replicaSide{t: t, db: openDB(t), done: make(chan error, 1)}
	var err error
	r.replica, err = sqlpipe.NewReplica(r.db, sqlpipe.ReplicaConfig{})
	if err != nil {
		t.Fatal(err)
	}
	r.client = &ws.Client{
		URL:                url,
		Replica:            r.replica,
		Lock:               &r.mu,
		MinBackoff:         5 * time.Millisecond,
		MaxBackoff:         50 * time.Millisecond,
		ReConvergeInterval: 100 * time.Millisecond,
		OnConnect:          func() { r.connects.Add(1) },
		OnDisconnect:       func(error) { r.disconnects.Add(1) },
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { r.done <- r.client.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-r.done:
			if !errors.Is(err, context.Canceled) {
				t.Errorf("Run returned %v, want context.Canceled", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("Run did not return after cancel")
		}
		r.replica.Close()
	})
	return r
}

func (r *replicaSide) rows() int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	res, err := r.db.Query("SELECT count(*) FROM t")
	if err != nil {
		r.t.Fatal(err)
	}
	return res.Rows[0][0].(int64)
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestInitialSyncAndLiveChanges(t *testing.T) {
	f := newFixture(t, nil)
	f.write(1, "before")
	r := startReplica(t, f.url)
	eventually(t, "the row written before connecting", func() bool { return r.rows() == 1 })

	f.write(2, "live")
	eventually(t, "the live row", func() bool { return r.rows() == 2 })
}

func TestTwoReplicasBothFollow(t *testing.T) {
	f := newFixture(t, nil)
	a := startReplica(t, f.url)
	b := startReplica(t, f.url)
	eventually(t, "both connected", func() bool { return f.server.Replicas() == 2 })
	for i := 1; i <= 5; i++ {
		f.write(i, fmt.Sprint("row", i))
	}
	eventually(t, "replica a", func() bool { return a.rows() == 5 })
	eventually(t, "replica b", func() bool { return b.rows() == 5 })
}

func TestReconnectConverges(t *testing.T) {
	var down atomic.Bool
	f := newFixture(t, func(w http.ResponseWriter) bool {
		if down.Load() {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return false
		}
		return true
	})
	r := startReplica(t, f.url)
	f.write(1, "first")
	eventually(t, "the first row", func() bool { return r.rows() == 1 })
	if got := r.connects.Load(); got != 1 {
		t.Fatalf("connects = %d, want 1", got)
	}

	// The link drops and the server stays unreachable for a while. More
	// than the changeset queue can replay is written meanwhile, so only a
	// diff can bring the replica back.
	down.Store(true)
	f.links.drop()
	eventually(t, "the server to see the replica leave", func() bool { return f.server.Replicas() == 0 })
	for i := 2; i <= 200; i++ {
		f.write(i, "while away")
	}
	if got := r.rows(); got != 1 {
		t.Fatalf("rows while disconnected = %d, want 1", got)
	}
	down.Store(false)

	eventually(t, "the rows written while disconnected", func() bool { return r.rows() == 200 })
	if got := r.connects.Load(); got < 2 {
		t.Errorf("connects = %d, want at least 2", got)
	}
	if got := r.disconnects.Load(); got < 1 {
		t.Errorf("disconnects = %d, want at least 1", got)
	}

	// And it is following again.
	f.write(201, "after")
	eventually(t, "a live row after reconnecting", func() bool { return r.rows() == 201 })
}

func TestBacksOffUntilTheServerAccepts(t *testing.T) {
	var refused atomic.Int32
	f := newFixture(t, func(w http.ResponseWriter) bool {
		if refused.Load() < 4 {
			refused.Add(1)
			http.Error(w, "not yet", http.StatusServiceUnavailable)
			return false
		}
		return true
	})
	f.write(1, "waiting")
	r := startReplica(t, f.url)
	eventually(t, "the row once the server accepts", func() bool { return r.rows() == 1 })
	if got := refused.Load(); got != 4 {
		t.Errorf("refused dials = %d, want 4", got)
	}
	if got := r.disconnects.Load(); got < 4 {
		t.Errorf("disconnects = %d, want at least 4", got)
	}
}

func TestHandlerErrorEndsRun(t *testing.T) {
	f := newFixture(t, nil)
	db := openDB(t)
	replica, err := sqlpipe.NewReplica(db, sqlpipe.ReplicaConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer replica.Close()
	stop := errors.New("stop")
	client := &ws.Client{
		URL:     f.url,
		Replica: replica,
		Handler: func(sqlpipe.HandleResult) error { return stop },
	}
	done := make(chan error, 1)
	go func() { done <- client.Run(context.Background()) }()
	eventually(t, "the replica to connect", func() bool { return f.server.Replicas() == 1 })
	f.write(1, "x")
	select {
	case err := <-done:
		if !errors.Is(err, stop) {
			t.Fatalf("Run returned %v, want the handler's error", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return")
	}
}

// Each connection is served through the view Server.View gives it: here a
// tenant named in the URL sees its own rows, live and after a reconnect,
// and an unknown tenant is refused.
func TestViewScopesEachConnection(t *testing.T) {
	f := newFixture(t, nil)
	f.server.View = func(r *http.Request) (*sqlpipe.MasterViewConfig, error) {
		tenant := r.URL.Query().Get("tenant")
		switch tenant {
		case "all":
			return nil, nil
		case "a", "b":
			fixed := &sqlpipe.Scope{}
			fixed.Where("t", []sqlpipe.ScopeTerm{{Column: "v", Op: sqlpipe.ScopeEq, Values: []sqlpipe.Value{tenant}}}, nil)
			return &sqlpipe.MasterViewConfig{Fixed: fixed}, nil
		}
		return nil, errors.New("unknown tenant")
	}
	f.write(1, "a")
	f.write(2, "b")
	f.write(3, "a")

	a := startReplica(t, f.url+"?tenant=a")
	b := startReplica(t, f.url+"?tenant=b")
	all := startReplica(t, f.url+"?tenant=all")
	nobody := startReplica(t, f.url+"?tenant=x")
	holds := func(r *replicaSide, want string) func() bool {
		return func() bool {
			r.mu.Lock()
			defer r.mu.Unlock()
			res, err := r.db.Query("SELECT group_concat(id || v, ' ') FROM (SELECT * FROM t ORDER BY id)")
			if err != nil {
				t.Fatal(err)
			}
			got, _ := res.Rows[0][0].(string)
			return got == want
		}
	}
	eventually(t, "tenant a's rows", holds(a, "1a 3a"))
	eventually(t, "tenant b's rows", holds(b, "2b"))
	eventually(t, "every row", holds(all, "1a 2b 3a"))

	// Live: each change reaches the tenants that may see it.
	f.write(4, "b")
	f.write(5, "a")
	if err := f.masterDB.Exec("UPDATE t SET v = 'b' WHERE id = 1"); err != nil {
		t.Fatal(err)
	}
	if err := f.server.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	eventually(t, "tenant a after the changes", holds(a, "3a 5a"))
	eventually(t, "tenant b after the changes", holds(b, "1b 2b 4b"))
	eventually(t, "every row after the changes", holds(all, "1b 2b 3a 4b 5a"))

	// A dropped link: the new connection gets a new view and converges.
	f.links.drop()
	f.write(6, "a")
	eventually(t, "tenant a after reconnecting", holds(a, "3a 5a 6a"))
	eventually(t, "tenant b after reconnecting", holds(b, "1b 2b 4b"))

	eventually(t, "the unknown tenant to be refused", func() bool { return nobody.disconnects.Load() >= 2 })
	if nobody.connects.Load() != 0 {
		t.Error("an unknown tenant connected")
	}
	if n := nobody.rows(); n != 0 {
		t.Errorf("an unknown tenant holds %d rows", n)
	}
}

// throttledConn paces what is read from it to rate bytes a second, as a
// slow downstream link would. Once stopped it reads nothing at all.
type throttledConn struct {
	net.Conn
	rate    int
	stopped *atomic.Bool
}

func (c *throttledConn) Read(p []byte) (int, error) {
	if c.stopped.Load() {
		select {} // a peer that has stopped reading
	}
	if len(p) > 16<<10 {
		p = p[:16<<10]
	}
	n, err := c.Conn.Read(p)
	time.Sleep(time.Duration(float64(n) / float64(c.rate) * float64(time.Second)))
	return n, err
}

// sendOverLink serves one connection that sends msg, and dials it through
// a throttledConn. It returns the server side's Send error and, unless the
// reader stops, the message as the client received it.
func sendOverLink(t *testing.T, msg []byte, rate int, stop bool) (error, []byte) {
	t.Helper()
	sent := make(chan error, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			sent <- err
			return
		}
		conn := ws.NewConn(c)
		defer conn.Close()
		sent <- conn.Send(r.Context(), msg)
		// Hold the connection until the client has read.
		conn.Recv(r.Context())
	}))
	defer srv.Close()
	dialer := &net.Dialer{}
	stopped := &atomic.Bool{}
	client := &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			c, err := dialer.DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			if tc, ok := c.(*net.TCPConn); ok {
				tc.SetReadBuffer(64 << 10) // keep the kernel from soaking it all up
			}
			return &throttledConn{Conn: c, rate: rate, stopped: stopped}, nil
		},
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	c, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(srv.URL, "http"),
		&websocket.DialOptions{HTTPClient: client})
	if err != nil {
		t.Fatal(err)
	}
	conn := ws.NewConn(c)
	defer conn.Close()
	if stop {
		stopped.Store(true)
		select {
		case err := <-sent:
			return err, nil
		case <-ctx.Done():
			t.Fatal("Send to a peer that stopped reading never gave up")
		}
	}
	got, err := conn.Recv(ctx)
	if err != nil {
		t.Fatalf("receiving: %v", err)
	}
	return <-sent, got
}

// A message that takes far longer than the stall timeout to cross a slow
// link still arrives, because it keeps moving. Before, the transport gave
// every message 10 s whatever its size, so a 32 MB changeset at 2 MB/s
// was cut off and sent again for ever.
func TestSlowLinkCarriesALargeMessage(t *testing.T) {
	defer ws.SetStallTimeout(time.Second)()
	msg := make([]byte, 6<<20)
	for i := range msg {
		msg[i] = byte(i * 7)
	}
	start := time.Now()
	// 3 s at 2 MiB/s; a frame takes 32 ms, far inside the stall timeout.
	err, got := sendOverLink(t, msg, 2<<20, false)
	if err != nil {
		t.Fatalf("Send: %v", err)
	}
	if string(got) != string(msg) {
		t.Fatalf("received %d bytes, want the %d sent", len(got), len(msg))
	}
	if took := time.Since(start); took < 2*time.Second {
		t.Fatalf("took %v: the link was not slow, so this proves nothing", took)
	}
}

// A peer that stops reading is given up on once nothing has moved for the
// stall timeout, so it cannot hold a Server's lock for good.
func TestStoppedReaderIsDropped(t *testing.T) {
	defer ws.SetStallTimeout(time.Second)()
	start := time.Now()
	err, _ := sendOverLink(t, make([]byte, 48<<20), 1<<20, true)
	if err == nil {
		t.Fatal("Send to a peer that stopped reading succeeded")
	}
	if !strings.Contains(err.Error(), "no progress") {
		t.Fatalf("error %q does not say why", err)
	}
	if took := time.Since(start); took > 10*time.Second {
		t.Fatalf("gave up after %v", took)
	}
}

// A replica at protocol version 9 dials beside one at 10, and the master
// commits more than one message carries. The server gives each connection
// the share for its version (sqlpipe.ShareForVersion): the replica at 10
// takes the parts and applies them as one; the one at 9, which predates
// parts, is never sent one, and is asked to converge instead.
func TestEachConnectionGetsTheShareForItsVersion(t *testing.T) {
	f := newFixture(t, nil)
	newer := startReplica(t, f.url)
	eventually(t, "the replica at 10", func() bool { return f.server.Replicas() == 1 })

	ctx := context.Background()
	raw, _, err := websocket.Dial(ctx, f.url, nil)
	if err != nil {
		t.Fatal(err)
	}
	older := ws.NewConn(raw)
	defer older.Close()
	sv, err := f.server.Master.SchemaVersion()
	if err != nil {
		t.Fatal(err)
	}
	if err := older.Send(ctx, sqlpipe.Serialize(sqlpipe.HelloMsg{
		ProtocolVersion: sqlpipe.PartialDiffProtocolVersion, SchemaVersion: sv, LastSeq: -1,
	})); err != nil {
		t.Fatal(err)
	}
	data, err := older.Recv(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if msg, err := sqlpipe.Deserialize(data); err != nil {
		t.Fatal(err)
	} else if _, ok := msg.(sqlpipe.HelloMsg); !ok {
		t.Fatalf("answer to hello: %+v", msg)
	}
	eventually(t, "both connected", func() bool { return f.server.Replicas() == 2 })

	if err := f.masterDB.Exec("BEGIN"); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 4; i++ {
		if err := f.masterDB.Exec("INSERT INTO t VALUES (?, hex(randomblob(?)))", i, 10<<20); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.masterDB.Exec("COMMIT"); err != nil {
		t.Fatal(err)
	}
	if err := f.server.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	asked := false
	for !asked {
		rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		data, err := older.Recv(rctx)
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		msg, err := sqlpipe.Deserialize(data)
		if err != nil {
			t.Fatal(err)
		}
		switch m := msg.(type) {
		case sqlpipe.ChangesetMsg:
			if m.Parts > 1 {
				t.Fatalf("the replica at 9 was sent part %d of %d", m.Part, m.Parts)
			}
		case sqlpipe.ErrorMsg:
			asked = m.Code == sqlpipe.ErrResyncNeeded
		}
	}
	eventually(t, "the replica at 10", func() bool { return newer.rows() == 4 })
}
