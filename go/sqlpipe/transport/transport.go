// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

// Package transport provides a dual-channel transport adapter for sqlpipe
// replication over network connections that support both reliable streams
// and unreliable datagrams (e.g. QUIC).
//
// The adapter routes outgoing messages based on their Delivery hint:
// Reliable messages go to the stream channel, BestEffort messages go
// to the datagram channel. Incoming messages from both channels are
// merged and delivered to the sqlpipe message handler.
//
// BestEffort traffic is always routed to the datagram channel. The
// convergence loop is regenerable: if a BestEffort probe is lost, the
// replica re-converges until it reaches Live (or the context ends).
//
// Usage:
//
//	link := transport.NewLink(conn) // any Transport implementation
//	link.RunMaster(ctx, master, flushCh)
//	// or link.RunReplica(ctx, replica, handler)
package transport

import (
	"context"
	"sync"
	"time"

	sqlpipe "github.com/marcelocantos/sqlpipe/go/sqlpipe"
	"github.com/marcelocantos/sqlpipe/go/sqlpipe/internal/reprobe"
)

// DefaultReConvergeInterval is how long RunReplica waits, when a round gets no
// further, before it first re-issues Converge. Zero on Link means use this
// default.
const DefaultReConvergeInterval = 50 * time.Millisecond

// Transport is the interface for a dual-channel connection.
// Any stack with ordered reliable send/recv plus a datagram path
// (QUIC, a test mock, etc.) can implement this.
type Transport interface {
	// Send writes data on the reliable ordered channel. It must honor ctx
	// cancellation or otherwise return within a transport-defined bound.
	Send(ctx context.Context, data []byte) error

	// Recv reads the next message from the reliable channel. It must return
	// promptly when ctx is cancelled so runners can join their receivers.
	Recv(ctx context.Context) ([]byte, error)

	// SendDatagram writes data on the unreliable channel. Sends must be bounded
	// by the transport; this interface cannot interrupt an unbounded send.
	SendDatagram(data []byte) error

	// RecvDatagram reads the next datagram and must return promptly on ctx cancellation.
	RecvDatagram(ctx context.Context) ([]byte, error)
}

// Link connects a sqlpipe instance to a Transport, routing messages
// by delivery hint and merging incoming messages from both channels.
type Link struct {
	t Transport

	// OwnerLock optionally serializes the runner's native calls with
	// application DB access and QueryWatch registration. Every runner
	// (RunMaster, RunReplica, RunPeer) holds it around each call into its
	// Master, Replica or Peer. Configure it before running, and use the same
	// lock for every access to that object and its database. Handlers run
	// outside this lock; native config callbacks execute inside the native
	// call and its lock.
	OwnerLock sync.Locker

	// OnPeerInitialized optionally runs once per RunPeer invocation, after the
	// replica is initialized and before that step's messages are sent. It runs
	// outside OwnerLock, so it may acquire that lock to subscribe a QueryWatch
	// and query a local snapshot. That snapshot is not convergence evidence;
	// QueryWatch.Notify after the handler's changes keeps it current.
	// Errors terminate the runner. The hook must not wait for link progress.
	OnPeerInitialized func() error

	// OnPeerUpdate runs under OwnerLock after each successful received message.
	// It is told the peer's state, not what the message changed. To notify
	// a QueryWatch, use the handler given to RunReplica or RunPeer: it runs
	// whenever the result's Changes is not empty (rows applied, or a
	// table's shape changed), which is the whole rule for QueryWatch.Notify;
	// take OwnerLock around the call. Errors terminate the link even for
	// best-effort messages.
	OnPeerUpdate func(sqlpipe.PeerState) error

	// ReConvergeInterval is how long the replica, while not Live, waits for
	// a round to get further before it probes again. The wait doubles with
	// each probe, up to 30 s, so a round slower than it is still finished.
	// Zero means DefaultReConvergeInterval.
	ReConvergeInterval time.Duration
}

// NewLink creates a Link over the given Transport.
func NewLink(t Transport) *Link {
	return &Link{t: t}
}

func (l *Link) reConvergeInterval() time.Duration {
	if l.ReConvergeInterval > 0 {
		return l.ReConvergeInterval
	}
	return DefaultReConvergeInterval
}

// send routes an OutMessage to the appropriate channel by delivery hint.
func (l *Link) send(ctx context.Context, om sqlpipe.OutMessage) error {
	wire, err := sqlpipe.SerializeChecked(om.Msg)
	if err != nil {
		return err
	}
	if om.Delivery == sqlpipe.DeliveryBestEffort {
		return l.t.SendDatagram(wire)
	}
	return l.t.Send(ctx, wire)
}

// sendPeer routes a PeerOutMessage to the appropriate channel.
func (l *Link) sendPeer(ctx context.Context, pom sqlpipe.PeerOutMessage) error {
	wire := sqlpipe.SerializePeer(pom.Msg)
	if pom.Delivery == sqlpipe.DeliveryBestEffort {
		return l.t.SendDatagram(wire)
	}
	return l.t.Send(ctx, wire)
}

// received is one read from either channel of the transport.
type received struct {
	data       []byte
	bestEffort bool
	err        error
}

// receive starts one goroutine per channel that reads until ctx ends or a
// read fails, and hands each read to the returned channel. The runners make
// no native call from these goroutines: every call into a Master, Replica or
// Peer is made from the runner's own loop, under the owner lock. join waits
// for both goroutines; cancel ctx first.
func (l *Link) receive(ctx context.Context) (incoming <-chan received, join func()) {
	ch := make(chan received)
	var receivers sync.WaitGroup
	read := func(bestEffort bool) {
		defer receivers.Done()
		for {
			var data []byte
			var err error
			if bestEffort {
				data, err = l.t.RecvDatagram(ctx)
			} else {
				data, err = l.t.Recv(ctx)
			}
			select {
			case ch <- received{data, bestEffort, err}:
			case <-ctx.Done():
				return
			}
			if err != nil {
				return
			}
		}
	}
	receivers.Add(2)
	go read(false)
	go read(true)
	return ch, receivers.Wait
}

func (l *Link) ownerLock() sync.Locker {
	if l.OwnerLock != nil {
		return l.OwnerLock
	}
	return &sync.Mutex{}
}

// ReplicaHandler is called when the replica processes incoming messages.
type ReplicaHandler func(hr sqlpipe.HandleResult) error

// RunMaster runs the master side of the replication protocol over the
// transport. It receives messages from the remote replica, passes them
// to the Master, and sends responses back. It also sends flushed
// changesets from the master.
//
// Every call into the Master is made from this function's loop, under
// OwnerLock, so stream and datagram traffic never reach it at once. A
// receive error on either channel ends the link; a malformed or refused
// datagram is dropped.
//
// flushCh should emit whenever the master has new data to flush.
// Cancel ctx to stop the link. Both receivers are joined before return.
func (l *Link) RunMaster(ctx context.Context, m *sqlpipe.Master, flushCh <-chan struct{}) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	lock := l.ownerLock()
	incoming, join := l.receive(ctx)
	defer func() { cancel(); join() }()

	send := func(messages []sqlpipe.OutMessage) error {
		for _, om := range messages {
			if err := l.send(ctx, om); err != nil {
				return err
			}
		}
		return nil
	}
	// The version the replica runs at, which decides its share of each
	// flush (sqlpipe.ShareForVersion).
	var version uint32
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case _, ok := <-flushCh:
			if !ok {
				// A closed channel is a final flush request, not a
				// permanently ready select case.
				flushCh = nil
			}
			lock.Lock()
			messages, err := m.Flush()
			lock.Unlock()
			if err == nil {
				messages, err = sqlpipe.ShareForVersion(messages, version)
			}
			if err != nil {
				return err
			}
			if err := send(messages); err != nil {
				return err
			}
		case event := <-incoming:
			if event.err != nil {
				return event.err
			}
			msg, err := sqlpipe.Deserialize(event.data)
			if err != nil {
				if event.bestEffort {
					continue
				}
				return err
			}
			lock.Lock()
			version = sqlpipe.SessionVersion(msg, version)
			resp, err := m.HandleMessage(msg)
			lock.Unlock()
			if err != nil {
				if event.bestEffort {
					continue
				}
				return err
			}
			if err := send(resp); err != nil {
				return err
			}
		}
	}
}

// RunReplica runs the replica side of the replication protocol over the
// transport. It initiates convergence, re-probes while not Live (so
// BestEffort loss is recoverable), receives messages from the remote
// master, and sends responses back.
//
// Every call into the Replica is made from this function's loop, under
// OwnerLock. A receive error on either channel ends the link; a malformed
// or refused datagram is dropped.
//
// handler is called, outside OwnerLock, for each HandleResult that
// contains changes. Cancel ctx to stop the link.
// Both receivers are joined before return.
func (l *Link) RunReplica(ctx context.Context, r *sqlpipe.Replica, handler ReplicaHandler) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	lock := l.ownerLock()

	converge := func() error {
		lock.Lock()
		probe, err := r.Converge()
		lock.Unlock()
		if err != nil {
			return err
		}
		return l.send(ctx, probe)
	}
	// Initial converge probe (BestEffort → datagram).
	if err := converge(); err != nil {
		return err
	}

	incoming, join := l.receive(ctx)
	defer func() { cancel(); join() }()

	// Re-converge while not Live so lost BestEffort probes recover.
	timer := reprobe.New(l.reConvergeInterval())
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C():
			lock.Lock()
			live := r.State() == sqlpipe.ReplicaLive
			lock.Unlock()
			if live {
				continue // and the timer stays spent
			}
			if err := converge(); err != nil {
				return err
			}
			timer.Probed()
		case event := <-incoming:
			if event.err != nil {
				return event.err
			}
			msg, err := sqlpipe.Deserialize(event.data)
			if err != nil {
				if event.bestEffort {
					continue
				}
				return err
			}
			lock.Lock()
			hr, err := r.HandleMessage(msg)
			live := r.State() == sqlpipe.ReplicaLive
			lock.Unlock()
			if !live && (len(hr.Messages) > 0 || len(hr.Changes) > 0) {
				timer.Heard()
			}
			if err != nil {
				if event.bestEffort {
					continue
				}
				return err
			}
			for _, om := range hr.Messages {
				if err := l.send(ctx, om); err != nil {
					return err
				}
			}
			if handler != nil && len(hr.Changes) > 0 {
				if err := handler(hr); err != nil {
					return err
				}
			}
		}
	}
}

// PeerHandler is called when the peer processes incoming messages.
type PeerHandler func(hr sqlpipe.PeerHandleResult) error

// RunPeer runs a bidirectional peer replication protocol over the
// transport. Pass a fresh or Reset peer; only Reset after the previous runner
// has returned. Each new run invokes OnPeerInitialized again, allowing fresh
// watches after Reset. For client peers, it initiates the handshake. For server
// peers, it waits for the client's hello.
//
// flushCh should emit whenever the peer has new local data to flush.
// handler is called for each PeerHandleResult with changes.
// Receive-channel errors terminate the link; malformed BestEffort payloads
// are dropped. Handlers may acquire OwnerLock but must not wait for later
// link progress.
// Cancel ctx to stop the link. All receivers are joined before return, so
// callers can then close the peer/database (under their owner lock).
func (l *Link) RunPeer(ctx context.Context, p *sqlpipe.Peer, isClient bool, flushCh <-chan struct{}, handler PeerHandler) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	lock := l.ownerLock()

	// Only receivers run concurrently. Native peer access and outgoing message
	// ordering belong to this loop; local database users share OwnerLock.
	incoming, join := l.receive(ctx)
	defer func() { cancel(); join() }()

	send := func(messages []sqlpipe.PeerOutMessage) error {
		for _, message := range messages {
			if err := l.sendPeer(ctx, message); err != nil {
				return err
			}
		}
		return nil
	}
	if isClient {
		lock.Lock()
		messages, err := p.Start()
		lock.Unlock()
		if err != nil {
			return err
		}
		if l.OnPeerInitialized != nil {
			if err := l.OnPeerInitialized(); err != nil {
				return err
			}
		}
		if err := send(messages); err != nil {
			return err
		}
	}
	initialized := isClient
	// A buffered flush may precede the handshake. Keep it until Live instead
	// of consuming a wake whose Flush would return no changes yet.
	pending := false
	flush := func() error {
		lock.Lock()
		if !pending || p.State() != sqlpipe.PeerLive {
			lock.Unlock()
			return nil
		}
		messages, err := p.Flush()
		pending = false
		lock.Unlock()
		if err != nil {
			return err
		}
		return send(messages)
	}
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case _, ok := <-flushCh:
			// A closed channel is a final flush request, not a permanently ready
			// select case. Disable it after preserving that request.
			pending = true
			if !ok {
				flushCh = nil
			}
		case event := <-incoming:
			if event.err != nil {
				return event.err
			}
			message, err := sqlpipe.DeserializePeer(event.data)
			if err != nil {
				if event.bestEffort {
					continue
				}
				return err
			}
			lock.Lock()
			result, err := p.HandleMessage(message)
			state := p.State()
			var updateErr error
			if err == nil && l.OnPeerUpdate != nil {
				updateErr = l.OnPeerUpdate(state)
			}
			lock.Unlock()
			// An application/database failure is never a droppable datagram.
			if updateErr != nil {
				return updateErr
			}
			if err != nil {
				if event.bestEffort {
					continue
				}
				return err
			}
			// An accepted server Hello creates the replica before Diffing/Live.
			// A rejected Hello can return nil error with PeerError: never hook it.
			if !initialized && (state == sqlpipe.PeerDiffing || state == sqlpipe.PeerLive) {
				initialized = true
				if l.OnPeerInitialized != nil {
					if err := l.OnPeerInitialized(); err != nil {
						return err
					}
				}
			}
			if err := send(result.Messages); err != nil {
				return err
			}
			if handler != nil && len(result.Changes) > 0 {
				if err := handler(result); err != nil {
					return err
				}
			}
		}
		if err := flush(); err != nil {
			return err
		}
	}
}
