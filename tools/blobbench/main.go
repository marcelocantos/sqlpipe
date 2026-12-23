// Copyright 2026 The sqlpipe Authors
// SPDX-License-Identifier: Apache-2.0

// blobbench measures how sqlpipe replicates one large BLOB field between a
// master and a replica in separate processes over the WebSocket transport.
//
//	go build -o blobbench . && ./blobbench run -size 16 [-chunk 64] [-diffchunk 1024] [-cut 8000000] [-rate 2000000]
//
// -chunk N stores the value as rows of N KiB (one commit each) instead of
// one field; -diffchunk sets MasterConfig.DiffChunkBytes. Results and their
// reading: docs/design/large-values.md (design principles: docs/principles.md).
//
// The replica dials through a proxy in its own process that counts the
// bytes the master sends, can cut the connection once after N bytes, and can
// throttle the downstream to a byte rate (a phone link). While the blob
// travels, the master writes a small note row every 50 ms; the replica
// reports each note's age on arrival, which shows head-of-line blocking.
package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	sqlpipe "github.com/marcelocantos/sqlpipe/go/sqlpipe"
	"github.com/marcelocantos/sqlpipe/go/sqlpipe/transport/ws"
)

const schema = `CREATE TABLE params (id INTEGER PRIMARY KEY, rev INTEGER NOT NULL, n INTEGER NOT NULL DEFAULT 0, value BLOB);
CREATE TABLE chunks (id INTEGER PRIMARY KEY, blob INTEGER NOT NULL, idx INTEGER NOT NULL, data BLOB NOT NULL);
CREATE TABLE notes (id INTEGER PRIMARY KEY, ts INTEGER NOT NULL);`

func emit(kv map[string]any) {
	b, _ := json.Marshal(kv)
	fmt.Println(string(b))
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "fatal:", err)
		os.Exit(2)
	}
}

func main() {
	switch os.Args[1] {
	case "master":
		master(os.Args[2:])
	case "replica":
		replica(os.Args[2:])
	case "run":
		run(os.Args[2:])
	}
}

// ── master ─────────────────────────────────────────────────────────

func master(args []string) {
	fs := flag.NewFlagSet("master", flag.ExitOnError)
	dir := fs.String("dir", "", "")
	size := fs.Int("size", 16, "blob MB")
	chunkKB := fs.Int("chunk", 0, "chunk KB; 0 = one field")
	diffKB := fs.Int("diffchunk", 0, "MasterConfig.DiffChunkBytes in KB; 0 = default")
	fs.Parse(args)

	db, err := sqlpipe.OpenDatabase(filepath.Join(*dir, "master.db"), schema)
	must(err)
	m, err := sqlpipe.NewMaster(db, sqlpipe.MasterConfig{DiffChunkBytes: uint64(*diffKB) << 10})
	must(err)
	var serverErrs atomic.Int64
	server := &ws.Server{Master: m, OnError: func(error) { serverErrs.Add(1) }}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	must(err)
	go http.Serve(ln, server)
	emit(map[string]any{"ev": "ready", "addr": ln.Addr().String()})

	// Exec and Flush run on two goroutines with no lock of the
	// application's: the master holds the connection's mutex while it
	// flushes, so no commit is lost between them.
	var writeErr atomic.Value
	write := func(sql string, a ...any) time.Duration {
		t := time.Now()
		if err := db.Exec(sql, a...); err != nil {
			writeErr.CompareAndSwap(nil, err.Error())
		}
		return time.Since(t)
	}
	flush := func() (time.Duration, error) {
		t := time.Now()
		err := server.Flush(context.Background())
		return time.Since(t), err
	}

	// Notes: one small row every 50 ms, each flushed on its own.
	go func() {
		id := 0
		for range time.Tick(50 * time.Millisecond) {
			id++
			write("INSERT INTO notes VALUES (?, ?)", id, time.Now().UnixNano())
			flush()
		}
	}()

	in := bufio.NewScanner(os.Stdin)
	for in.Scan() {
		switch in.Text() {
		case "blob":
			if *chunkKB > 0 {
				// One row per chunk, one commit and flush per chunk; the
				// whole value is never in memory. The reference row last.
				h := sha256.New()
				n := (*size << 20) / (*chunkKB << 10)
				var commit, fl time.Duration
				var ferr error
				chunk := make([]byte, *chunkKB<<10)
				for i := 0; i < n; i++ {
					rand.Read(chunk)
					h.Write(chunk)
					commit += write("INSERT INTO chunks VALUES (?, 1, ?, ?)", i+1, i, chunk)
					d, err := flush()
					fl += d
					if err != nil && ferr == nil {
						ferr = err
					}
				}
				sum := hex.EncodeToString(h.Sum(nil))
				commit += write("INSERT INTO params VALUES (1, 1, ?, ?)", n, sum)
				d, _ := flush()
				fl += d
				emit(map[string]any{"ev": "blob", "sha": sum, "commit_ms": commit.Milliseconds(), "flush_ms": fl.Milliseconds(), "flush_err": fmt.Sprint(ferr)})
				continue
			}
			blob := make([]byte, *size<<20)
			rand.Read(blob) // incompressible, like an APK
			sum := sha256.Sum256(blob)
			commit := write("INSERT INTO params VALUES (1, 1, 0, ?) ON CONFLICT(id) DO UPDATE SET rev=excluded.rev, value=excluded.value", blob)
			blob = nil
			fl, err := flush()
			emit(map[string]any{"ev": "blob", "sha": hex.EncodeToString(sum[:]), "commit_ms": commit.Milliseconds(), "flush_ms": fl.Milliseconds(), "flush_err": fmt.Sprint(err), "write_err": writeErr.Load()})
		case "touch":
			commit := write("UPDATE params SET rev = rev + 1 WHERE id = 1")
			fl, err := flush()
			emit(map[string]any{"ev": "touch", "commit_ms": commit.Milliseconds(), "flush_ms": fl.Milliseconds(), "flush_err": fmt.Sprint(err)})
		case "quit":
			emit(map[string]any{"ev": "bye", "server_errs": serverErrs.Load()})
			return
		}
	}
}

// ── replica ────────────────────────────────────────────────────────

// proxy forwards one TCP connection at a time to target, counting bytes
// sent downstream (master to replica).
type proxy struct {
	target string
	down   atomic.Int64
	cutAt  int64 // cut once when down passes this; 0 = never
	cut    atomic.Bool
	rate   int64 // bytes/s downstream; 0 = unthrottled
}

func (p *proxy) serve(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go p.handle(c)
	}
}

func (p *proxy) handle(c net.Conn) {
	u, err := net.Dial("tcp", p.target)
	if err != nil {
		c.Close()
		return
	}
	go func() { io.Copy(u, c); u.Close() }()
	buf := make([]byte, 32<<10)
	due := time.Now()
	for {
		n, err := u.Read(buf)
		if n > 0 {
			if p.rate > 0 {
				// No credit for idle time: a steady link of this rate.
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
				emit(map[string]any{"ev": "cut", "down": total})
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

func replica(args []string) {
	fs := flag.NewFlagSet("replica", flag.ExitOnError)
	dir := fs.String("dir", "", "")
	target := fs.String("target", "", "")
	cut := fs.Int64("cut", 0, "")
	rate := fs.Int64("rate", 0, "")
	fs.Parse(args)

	p := &proxy{target: *target, cutAt: *cut, rate: *rate}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	must(err)
	go p.serve(ln)

	db, err := sqlpipe.OpenDatabase(filepath.Join(*dir, "replica.db"), schema)
	must(err)
	r, err := sqlpipe.NewReplica(db, sqlpipe.ReplicaConfig{})
	must(err)
	start := time.Now()
	lock := &sync.Mutex{}
	have := map[int64]bool{}
	want, verified := int64(-1), false
	// verify is the readiness rule as state: every chunk the reference
	// names is present and the bytes hash to it. Checked off the receive
	// path, so it never delays the link.
	verify := func(n int64, sum string, t int64, down int64) {
		lock.Lock()
		h := sha256.New()
		total := 0
		for row := range db.Rows("SELECT data FROM chunks WHERE blob = 1 ORDER BY idx") {
			b := row.Blob(0)
			h.Write(b)
			total += len(b)
		}
		lock.Unlock()
		emit(map[string]any{"ev": "param", "t": t, "down": down, "sha": hex.EncodeToString(h.Sum(nil)), "len": total, "want": sum})
	}
	var wantSum string
	ms := func() int64 { return time.Since(start).Milliseconds() }
	client := &ws.Client{
		URL:        "ws://" + ln.Addr().String() + "/",
		Replica:    r,
		Lock:       lock,
		MinBackoff: 100 * time.Millisecond,
		MaxBackoff: 2 * time.Second,
		OnConnect:  func() { emit(map[string]any{"ev": "connect", "t": ms(), "down": p.down.Load()}) },
		OnDisconnect: func(err error) {
			emit(map[string]any{"ev": "disconnect", "t": ms(), "down": p.down.Load(), "err": fmt.Sprint(err)})
		},
		Handler: func(res sqlpipe.HandleResult) error {
			for _, ch := range res.Changes {
				switch ch.Table {
				case "notes":
					if ch.Op == sqlpipe.OpInsert {
						ts := ch.NewValues[1].(int64)
						emit(map[string]any{"ev": "note", "t": ms(), "age_ms": time.Since(time.Unix(0, ts)).Milliseconds(), "down": p.down.Load()})
					}
				case "chunks":
					if ch.Op == sqlpipe.OpInsert {
						have[ch.NewValues[2].(int64)] = true
					}
				case "params":
					if len(ch.NewValues) > 3 {
						if n, ok := ch.NewValues[2].(int64); ok && n > 0 {
							want = n
							wantSum, _ = ch.NewValues[3].(string)
						}
					}
					ev := map[string]any{"ev": "param", "t": ms(), "down": p.down.Load(), "op": int(ch.Op)}
					if len(ch.NewValues) > 3 {
						if b, ok := ch.NewValues[3].([]byte); ok {
							s := sha256.Sum256(b)
							ev["sha"] = hex.EncodeToString(s[:])
							ev["len"] = len(b)
						}
					}
					emit(ev)
				}
			}
			if want > 0 && !verified && int64(len(have)) >= want {
				verified = true
				go verify(want, wantSum, ms(), p.down.Load())
			}
			return nil
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	go client.Run(ctx)
	in := bufio.NewScanner(os.Stdin)
	for in.Scan() {
		if in.Text() == "quit" {
			break
		}
	}
	cancel()
	lock.Lock()
	var rows, distinct int64
	for row := range db.Rows("SELECT count(*), count(DISTINCT idx) FROM chunks") {
		rows, distinct = row.Int64(0), row.Int64(1)
	}
	lock.Unlock()
	fmt.Fprintf(os.Stderr, "replica bye: chunk events %d, chunk rows %d (distinct idx %d), want %d\n", len(have), rows, distinct, want)
	emit(map[string]any{"ev": "bye", "down": p.down.Load()})
}

// ── driver ─────────────────────────────────────────────────────────

type proc struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	events chan map[string]any
}

func spawn(role string, args ...string) *proc {
	cmd := exec.Command(os.Args[0], append([]string{role}, args...)...)
	cmd.Stderr = os.Stderr
	stdin, _ := cmd.StdinPipe()
	stdout, _ := cmd.StdoutPipe()
	must(cmd.Start())
	p := &proc{cmd: cmd, stdin: stdin, events: make(chan map[string]any, 100000)}
	go func() {
		sc := bufio.NewScanner(stdout)
		sc.Buffer(make([]byte, 1<<20), 1<<20)
		for sc.Scan() {
			var m map[string]any
			if json.Unmarshal(sc.Bytes(), &m) == nil {
				p.events <- m
			}
		}
		close(p.events)
	}()
	return p
}

func (p *proc) send(s string) { fmt.Fprintln(p.stdin, s) }

// await returns the first event satisfying ok, handing every event seen to
// also; nil on timeout or exit.
func (p *proc) await(timeout time.Duration, ok func(map[string]any) bool, also func(map[string]any)) map[string]any {
	deadline := time.After(timeout)
	for {
		select {
		case m, open := <-p.events:
			if !open {
				return nil
			}
			if also != nil {
				also(m)
			}
			if ok(m) {
				return m
			}
		case <-deadline:
			return nil
		}
	}
}

func (p *proc) finish() (maxrssMB float64) {
	p.send("quit")
	p.stdin.Close()
	done := make(chan struct{})
	go func() { p.cmd.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		p.cmd.Process.Kill()
		<-done
	}
	ru := p.cmd.ProcessState.SysUsage().(*syscall.Rusage)
	return float64(ru.Maxrss) / (1 << 20) // macOS: bytes
}

func fileMB(path string) float64 {
	st, err := os.Stat(path)
	if err != nil {
		return 0
	}
	return float64(st.Size()) / (1 << 20)
}

func is(ev string) func(map[string]any) bool {
	return func(m map[string]any) bool { return m["ev"] == ev }
}

func run(args []string) {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	size := fs.Int("size", 16, "blob MB")
	cut := fs.Int64("cut", 0, "cut the replica's link once after N downstream bytes")
	rate := fs.Int64("rate", 0, "downstream bytes/s")
	timeout := fs.Duration("timeout", 120*time.Second, "")
	chunk := fs.Int("chunk", 0, "chunk KB; 0 = one field")
	diff := fs.Int("diffchunk", 0, "")
	fs.Parse(args)

	dir, _ := os.MkdirTemp("", "blobbench")
	defer os.RemoveAll(dir)
	out := map[string]any{"size_mb": *size, "cut": *cut, "rate": *rate, "chunk_kb": *chunk, "diffchunk_kb": *diff}
	defer func() {
		b, _ := json.MarshalIndent(out, "", "  ")
		fmt.Println(string(b))
	}()

	m := spawn("master", "-dir", dir, "-size", fmt.Sprint(*size), "-chunk", fmt.Sprint(*chunk), "-diffchunk", fmt.Sprint(*diff))
	ready := m.await(30*time.Second, is("ready"), nil)
	rargs := []string{"-dir", dir, "-target", ready["addr"].(string), "-cut", fmt.Sprint(*cut), "-rate", fmt.Sprint(*rate)}
	r := spawn("replica", rargs...)
	var ages []float64
	if r.await(30*time.Second, is("note"), nil) == nil {
		out["error"] = "replica never received a note"
		return
	}
	// Baseline second.
	r.await(time.Second, func(map[string]any) bool { return false }, func(e map[string]any) {
		if e["ev"] == "note" {
			ages = append(ages, e["age_ms"].(float64))
		}
	})
	out["note_age_baseline_p50_ms"] = pct(ages, 50)
	downBefore := 0.0

	// The blob.
	var blobAges []float64
	lastNote, gapMax := -1.0, 0.0
	reconnects := 0
	t0 := time.Now()
	m.send("blob")
	sent := m.await(*timeout, is("blob"), nil)
	out["master_blob"] = sent
	if we, _ := sent["write_err"].(string); we != "" {
		// Refused at the write: the link must carry on as if it never was.
		notes := 0
		r.await(3*time.Second, func(map[string]any) bool { return false }, func(e map[string]any) {
			switch e["ev"] {
			case "note":
				notes++
				blobAges = append(blobAges, e["age_ms"].(float64))
			case "connect":
				reconnects++
			}
		})
		out["error"] = "write refused: " + we
		out["notes_in_3s_after"] = notes
		out["note_age_max_after_ms"] = pct(blobAges, 100)
		out["reconnects_after"] = reconnects
		out["master_maxrss_mb"] = m.finish()
		out["replica_maxrss_mb"] = r.finish()
		return
	}
	got := r.await(*timeout, func(e map[string]any) bool {
		return e["ev"] == "param" && e["sha"] == sent["sha"]
	}, func(e map[string]any) {
		switch e["ev"] {
		case "note":
			if lastNote >= 0 {
				gapMax = max(gapMax, e["t"].(float64)-lastNote)
			}
			lastNote = e["t"].(float64)
			blobAges = append(blobAges, e["age_ms"].(float64))
			downBefore = e["down"].(float64)
		case "connect":
			reconnects++
		case "disconnect", "cut", "param":
			fmt.Fprintln(os.Stderr, "replica:", e)
		}
	})
	if got == nil {
		out["error"] = fmt.Sprintf("blob not replicated within %v", *timeout)
		out["reconnects_during_blob"] = reconnects
		out["note_age_max_during_blob_ms"] = pct(blobAges, 100)
		out["master_maxrss_mb"] = m.finish()
		out["replica_maxrss_mb"] = r.finish()
		return
	}
	out["blob_seconds"] = time.Since(t0).Seconds()
	out["blob_down_mb"] = got["down"].(float64) / (1 << 20)
	out["reconnects_during_blob"] = reconnects
	out["note_age_max_during_blob_ms"] = pct(blobAges, 100)
	_ = downBefore

	// Let notes settle, then touch another column of the blob's row.
	var after []float64
	last := got["down"].(float64)
	r.await(time.Second, func(map[string]any) bool { return false }, func(e map[string]any) {
		if e["ev"] == "note" {
			if lastNote >= 0 {
				gapMax = max(gapMax, e["t"].(float64)-lastNote)
			}
			lastNote = e["t"].(float64)
			after = append(after, e["age_ms"].(float64))
			last = e["down"].(float64)
		}
	})
	out["note_age_after_blob_p50_ms"] = pct(after, 50)
	out["note_gap_max_ms"] = gapMax
	m.send("touch")
	m.await(10*time.Second, is("touch"), nil)
	touched := r.await(10*time.Second, func(e map[string]any) bool { return e["ev"] == "param" }, nil)
	if touched != nil {
		out["touch_down_kb"] = (touched["down"].(float64) - last) / 1024
		out["touch_carried_blob"] = touched["len"] != nil
	}

	out["replica_maxrss_mb"] = r.finish()

	// Restart the replica on its database: what does converging cost now?
	r2 := spawn("replica", rargs[:4]...)
	if r2.await(30*time.Second, is("note"), nil) != nil {
		var down float64
		r2.await(1500*time.Millisecond, func(map[string]any) bool { return false }, func(e map[string]any) {
			if d, ok := e["down"].(float64); ok {
				down = d
			}
		})
		out["reconnect_converge_down_kb"] = down / 1024
	}
	r2.finish()
	out["master_maxrss_mb"] = m.finish()

	for _, f := range []string{"master.db", "master.db-wal", "replica.db", "replica.db-wal"} {
		out[strings.ReplaceAll(f, ".", "_")+"_mb"] = fileMB(filepath.Join(dir, f))
	}
}

func pct(xs []float64, p int) float64 {
	if len(xs) == 0 {
		return -1
	}
	s := append([]float64(nil), xs...)
	sort.Float64s(s)
	i := (len(s) - 1) * p / 100
	return s[i]
}
