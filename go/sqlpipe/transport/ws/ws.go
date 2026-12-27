// Copyright 2026 The sqlpipe Authors
// SPDX-License-Identifier: Apache-2.0

// Package ws carries sqlpipe replication over WebSocket.
//
// A Server serves one Master to any number of replicas. A Client keeps
// one Replica connected to a Server: when the connection drops it waits,
// dials again and converges, so whatever the master wrote in between
// arrives without the application doing anything.
//
//	// Master side.
//	srv := &ws.Server{Master: master}
//	http.Handle("/sync", srv)
//	// after each write to the master's database:
//	srv.Flush(ctx)
//
//	// Replica side. Run returns when ctx ends.
//	client := &ws.Client{URL: "ws://host/sync", Replica: replica}
//	err := client.Run(ctx)
//
// Each WebSocket binary message is one serialized sqlpipe message. A
// WebSocket has no datagram path, so messages marked best-effort travel
// on the same ordered connection as the rest.
package ws

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	sqlpipe "github.com/marcelocantos/sqlpipe/go/sqlpipe"
	"github.com/marcelocantos/sqlpipe/go/sqlpipe/internal/reprobe"
)

const (
	// DefaultMinBackoff is the wait before the first redial.
	DefaultMinBackoff = 100 * time.Millisecond
	// DefaultMaxBackoff is the longest wait between redials.
	DefaultMaxBackoff = 30 * time.Second
	// DefaultReConvergeInterval is how long a Client waits, when a round
	// gets no further, before it first starts another.
	DefaultReConvergeInterval = 2 * time.Second

	// frameBytes is the most of a message one WebSocket frame carries. A
	// message goes as frames of this size, and each one sent is progress:
	// with the stall timeout, a link slower than about 6.5 KB/s is dropped.
	frameBytes = 64 << 10

	// One frame is one sqlpipe message plus its length prefix.
	readLimit = int64(sqlpipe.MaxMessageSize) + 16
)

// stallTimeout is how long a write may go without sending a frame before
// it is abandoned and its connection closed, so a peer that has stopped
// reading cannot hold a Server's lock for good. It bounds progress, not
// the whole message: a large message on a slow link goes on for as long as
// it moves. A variable so tests can shorten it.
var stallTimeout = 10 * time.Second

// Conn adapts a WebSocket to transport.Transport, for use with
// transport.Link (RunPeer, for instance). Everything travels on the one
// ordered connection: SendDatagram sends an ordinary message, and
// RecvDatagram never yields one.
type Conn struct {
	c *websocket.Conn
	// Bytes received so far of the message Recv is reading; 0 between
	// messages.
	partial atomic.Int64
}

// NewConn wraps an established WebSocket and raises its read limit to
// sqlpipe's largest message.
func NewConn(c *websocket.Conn) *Conn {
	c.SetReadLimit(readLimit)
	return &Conn{c: c}
}

// Send writes one message, as frames of at most frameBytes. It stops, and
// closes the connection, when ctx ends or when no frame has gone out for
// stallTimeout (10 s unless a test shortens it): a message of any size
// travels on a slow link, and a peer that has stopped reading is dropped.
func (c *Conn) Send(ctx context.Context, data []byte) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	limit := stallTimeout
	var stalled atomic.Bool
	watchdog := time.AfterFunc(limit, func() {
		stalled.Store(true)
		cancel()
	})
	defer watchdog.Stop()
	err := func() error {
		w, err := c.c.Writer(ctx, websocket.MessageBinary)
		if err != nil {
			return err
		}
		for len(data) > 0 {
			n := min(len(data), frameBytes)
			if _, err := w.Write(data[:n]); err != nil {
				return err
			}
			data = data[n:]
			// Reset on a timer that has already fired would run it again;
			// a fired watchdog has cancelled ctx, so the send ends here.
			if !watchdog.Reset(limit) {
				watchdog.Stop()
				return ctx.Err()
			}
		}
		return w.Close()
	}()
	if err != nil && stalled.Load() {
		return fmt.Errorf("ws: no progress sending a message for %v: %w", limit, err)
	}
	return err
}

// Recv reads the next binary message, skipping text messages.
func (c *Conn) Recv(ctx context.Context) ([]byte, error) {
	for {
		typ, r, err := c.c.Reader(ctx)
		if err != nil {
			return nil, err
		}
		data, err := io.ReadAll(countingReader{r, &c.partial})
		c.partial.Store(0)
		if err != nil {
			return nil, err
		}
		if typ == websocket.MessageBinary {
			return data, nil
		}
	}
}

type countingReader struct {
	r io.Reader
	n *atomic.Int64
}

func (r countingReader) Read(p []byte) (int, error) {
	n, err := r.r.Read(p)
	r.n.Add(int64(n))
	return n, err
}

// SendDatagram writes one message on the ordered connection.
func (c *Conn) SendDatagram(data []byte) error {
	return c.Send(context.Background(), data)
}

// RecvDatagram blocks until ctx ends: nothing arrives as a datagram.
func (c *Conn) RecvDatagram(ctx context.Context) ([]byte, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

// Close closes the connection without waiting for the peer.
func (c *Conn) Close() error {
	return c.c.CloseNow()
}

// Server serves one Master to any number of replicas. It is an
// http.Handler: mount it on the path replicas dial.
//
// The Server makes every call into Master, under its own lock. Do not
// call Master.Flush or Master.HandleMessage yourself while it is serving;
// call Server.Flush. Call Close before closing the Master.
type Server struct {
	// Master is the master to serve. Required.
	Master *sqlpipe.Master

	// AcceptOptions is passed to websocket.Accept. nil accepts
	// same-origin requests only, the library's default.
	AcceptOptions *websocket.AcceptOptions

	// OnError, if set, is told why a connection ended, other than by the
	// replica closing it.
	OnError func(error)

	// View, if set, decides what each replica may hold (scoped
	// replication). It is called with the upgrade request, before the
	// connection is accepted. The connection is then served through a
	// MasterView built from the config it returns: its Limit bounds
	// whatever scope the replica asks for, and its Fixed scope replaces
	// it. Such a connection is sent no rows until the view has taken a
	// round from it, and none wider than that round's scope after: a
	// flush that comes before its first round reaches it as nothing, and
	// a round the view refuses leaves it with what the last one granted.
	// A nil config serves the replica everything; an error refuses the
	// connection with 403. With View unset, a scope a replica asks for is
	// ignored and it is sent everything.
	View func(r *http.Request) (*sqlpipe.MasterViewConfig, error)

	mu sync.Mutex
	// Each connection, with its view if it is served through one.
	conns   map[*Conn]*session
	closed  bool
	serving sync.WaitGroup
}

// ServeHTTP upgrades the request and serves the replica until it leaves.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var viewConfig *sqlpipe.MasterViewConfig
	if s.View != nil {
		var err error
		if viewConfig, err = s.View(r); err != nil {
			http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
			return
		}
	}
	raw, err := websocket.Accept(w, r, s.AcceptOptions)
	if err != nil {
		return // Accept has written the HTTP error.
	}
	conn := NewConn(raw)
	defer conn.Close()

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	var view *sqlpipe.MasterView
	if viewConfig != nil {
		// A view calls into the master, so it is made, used and closed
		// under the lock.
		if view, err = sqlpipe.NewMasterView(s.Master, *viewConfig); err != nil {
			s.mu.Unlock()
			if s.OnError != nil {
				s.OnError(err)
			}
			return
		}
	}
	if s.conns == nil {
		s.conns = map[*Conn]*session{}
	}
	sess := &session{view: view}
	s.conns[conn] = sess
	s.serving.Add(1)
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.conns, conn)
		if view != nil {
			view.Close()
		}
		s.mu.Unlock()
		s.serving.Done()
	}()

	err = s.serve(r.Context(), conn, sess)
	if s.OnError != nil && err != nil && websocket.CloseStatus(err) == -1 &&
		!errors.Is(err, context.Canceled) {
		s.OnError(err)
	}
}

// session is what the server keeps of one connected replica: its view, if
// it has one, and the protocol version it runs at, which decides its share
// of each flush (sqlpipe.ShareForVersion).
type session struct {
	view    *sqlpipe.MasterView
	version uint32
}

func (s *Server) serve(ctx context.Context, conn *Conn, sess *session) error {
	view := sess.view
	for {
		data, err := conn.Recv(ctx)
		if err != nil {
			return err
		}
		msg, err := sqlpipe.Deserialize(data)
		if err != nil {
			// A message this server cannot read: one from a later
			// protocol, say, or a scope in a form it does not know. The
			// replica is told why before the connection ends; a silent
			// close looked to it like a network fault, and it dialled
			// again with the same message.
			s.mu.Lock()
			_ = sendAll(ctx, conn, []sqlpipe.OutMessage{{Msg: sqlpipe.ErrorMsg{
				Code:   sqlpipe.ErrProtocol,
				Detail: "the server could not read a message: " + err.Error(),
			}}})
			s.mu.Unlock()
			return err
		}
		// The answer is written under the lock, so it cannot be overtaken
		// by a changeset that Flush broadcasts.
		s.mu.Lock()
		sess.version = sqlpipe.SessionVersion(msg, sess.version)
		var replies []sqlpipe.OutMessage
		if view != nil {
			replies, err = view.HandleMessage(msg)
		} else {
			replies, err = s.Master.HandleMessage(msg)
		}
		if err == nil {
			err = sendAll(ctx, conn, replies)
		}
		s.mu.Unlock()
		if err != nil {
			return err
		}
	}
}

// Flush sends what the master has recorded since the last flush to every
// connected replica. Call it after writing to the master's database; the
// database may be written from other goroutines while it runs (see
// sqlpipe.Master.Flush). A replica that cannot be written to, or that has
// taken nothing for the stall timeout, is disconnected; it converges when
// it dials again.
func (s *Server) Flush(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	msgs, err := s.Master.Flush()
	if err != nil {
		return err
	}
	for conn, sess := range s.conns {
		// Each replica's share: a view's, or the one for its version.
		// A view must see every flush, so one that fails here is of no
		// further use: its replica converges when it dials again.
		var share []sqlpipe.OutMessage
		if sess.view != nil {
			share, err = sess.view.Filter(msgs)
		} else {
			share, err = sqlpipe.ShareForVersion(msgs, sess.version)
		}
		if err != nil {
			if s.OnError != nil {
				s.OnError(err)
			}
			conn.Close()
			continue
		}
		if err := sendAll(ctx, conn, share); err != nil {
			conn.Close() // its ServeHTTP removes it
		}
	}
	return nil
}

// Close disconnects every replica, refuses new ones, and returns once no
// call into Master is running or will be made. Flush is still safe to
// call afterwards; it reaches nobody.
func (s *Server) Close() {
	s.mu.Lock()
	s.closed = true
	for conn := range s.conns {
		conn.Close()
	}
	s.mu.Unlock()
	s.serving.Wait()
}

// Replicas reports how many replicas are connected.
func (s *Server) Replicas() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.conns)
}

func sendAll(ctx context.Context, conn *Conn, msgs []sqlpipe.OutMessage) error {
	for _, om := range msgs {
		wire, err := sqlpipe.SerializeChecked(om.Msg)
		if err != nil {
			return err
		}
		if err := conn.Send(ctx, wire); err != nil {
			return err
		}
	}
	return nil
}

// Client keeps one Replica in sync with a Server. Set the fields, then
// call Run.
type Client struct {
	// URL is the server's WebSocket URL (ws:// or wss://). Required.
	URL string

	// Replica is the replica to keep in sync. Required. While Run is
	// running, the Client makes every call into it; to use the replica or
	// its database from another goroutine, set Lock and hold it there.
	Replica *sqlpipe.Replica

	// Handler, if set, receives each result that carries changes. An
	// error from it ends Run.
	Handler func(sqlpipe.HandleResult) error

	// Lock, if set, is held around every call into Replica.
	Lock sync.Locker

	// MinBackoff and MaxBackoff bound the wait between dials. The wait
	// doubles after each connection that did not reach Live and returns to
	// MinBackoff after one that did; half of it is random. Zero means
	// DefaultMinBackoff and DefaultMaxBackoff.
	MinBackoff, MaxBackoff time.Duration

	// ReConvergeInterval is how long the replica, connected but not Live,
	// waits for a round to get further before another is started. A message
	// part way in counts, so a slow link is left to deliver it, and the wait
	// doubles with each new round, up to 30 s. Zero means
	// DefaultReConvergeInterval.
	ReConvergeInterval time.Duration

	// DialOptions is passed to websocket.Dial.
	DialOptions *websocket.DialOptions

	// OnConnect, if set, is called after each successful dial.
	OnConnect func()

	// OnDisconnect, if set, is called with the reason each connection, or
	// attempt to connect, ended.
	OnDisconnect func(error)
}

// errHandler marks an error returned by Handler, which ends Run.
type errHandler struct{ err error }

func (e errHandler) Error() string { return e.err.Error() }
func (e errHandler) Unwrap() error { return e.err }

// Run connects, converges and follows the master until ctx ends, dialling
// again whenever the connection is lost. It returns ctx's error, or the
// error Handler returned.
func (c *Client) Run(ctx context.Context) error {
	min, max := c.MinBackoff, c.MaxBackoff
	if min <= 0 {
		min = DefaultMinBackoff
	}
	if max < min {
		max = DefaultMaxBackoff
	}
	if max < min {
		max = min
	}
	wait := min
	for {
		reachedLive, err := c.session(ctx)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var he errHandler
		if errors.As(err, &he) {
			return he.err
		}
		if c.OnDisconnect != nil {
			c.OnDisconnect(err)
		}
		if reachedLive {
			wait = min
		}
		// Half fixed, half random, so replicas dropped together do not
		// all come back together.
		delay := wait/2 + rand.N(wait/2+1)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(delay):
		}
		if wait *= 2; wait > max {
			wait = max
		}
	}
}

func (c *Client) locked(fn func() error) error {
	if c.Lock != nil {
		c.Lock.Lock()
		defer c.Lock.Unlock()
	}
	return fn()
}

// session runs one connection to its end. reachedLive reports whether the
// replica got to Live on it.
func (c *Client) session(parent context.Context) (reachedLive bool, err error) {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()

	raw, _, err := websocket.Dial(ctx, c.URL, c.DialOptions)
	if err != nil {
		return false, err
	}
	conn := NewConn(raw)
	defer conn.Close()
	if c.OnConnect != nil {
		c.OnConnect()
	}

	// A new connection knows nothing of the old one's rounds. Converging
	// brings over whatever was missed while there was none.
	converge := func() error {
		var probe sqlpipe.OutMessage
		if err := c.locked(func() (err error) {
			probe, err = c.Replica.Converge()
			return err
		}); err != nil {
			return err
		}
		return sendAll(ctx, conn, []sqlpipe.OutMessage{probe})
	}
	if err := c.locked(func() error { return c.Replica.Reset() }); err != nil {
		return false, err
	}
	if err := converge(); err != nil {
		return false, err
	}

	type frame struct {
		data []byte
		err  error
	}
	frames := make(chan frame)
	go func() {
		for {
			data, err := conn.Recv(ctx)
			select {
			case frames <- frame{data, err}:
			case <-ctx.Done():
				return
			}
			if err != nil {
				return
			}
		}
	}()

	interval := c.ReConvergeInterval
	if interval <= 0 {
		interval = DefaultReConvergeInterval
	}
	timer := reprobe.New(interval)
	defer timer.Stop()
	var partial int64 // conn.partial when the timer last fired

	for {
		select {
		case <-ctx.Done():
			return reachedLive, ctx.Err()
		case <-timer.C():
			was := partial
			if partial = conn.partial.Load(); partial > 0 && partial != was {
				timer.Heard() // a message is still coming in
				continue
			}
			var live bool
			c.locked(func() error {
				live = c.Replica.State() == sqlpipe.ReplicaLive
				return nil
			})
			if live {
				timer.Settled() // and look again: Live can be lost
				continue
			}
			if err := converge(); err != nil {
				return reachedLive, err
			}
			timer.Probed()
		case f := <-frames:
			if f.err != nil {
				return reachedLive, f.err
			}
			msg, err := sqlpipe.Deserialize(f.data)
			if err != nil {
				return reachedLive, err
			}
			var hr sqlpipe.HandleResult
			var live bool
			if err := c.locked(func() (err error) {
				hr, err = c.Replica.HandleMessage(msg)
				live = c.Replica.State() == sqlpipe.ReplicaLive
				return err
			}); err != nil {
				return reachedLive, err
			}
			reachedLive = reachedLive || live
			if !live && (len(hr.Messages) > 0 || len(hr.Changes) > 0) {
				timer.Heard()
			}
			if err := sendAll(ctx, conn, hr.Messages); err != nil {
				return reachedLive, err
			}
			if c.Handler != nil && len(hr.Changes) > 0 {
				if err := c.Handler(hr); err != nil {
					return reachedLive, errHandler{err}
				}
			}
		}
	}
}
