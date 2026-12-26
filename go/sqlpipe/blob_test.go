// Copyright 2026 The sqlpipe Authors
// SPDX-License-Identifier: Apache-2.0

package sqlpipe

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
)

type blobScenario struct {
	Payloads map[string]struct {
		Kind string `json:"kind"`
		Text string `json:"text"`
		Len  int    `json:"len"`
		Mul  uint64 `json:"mul"`
		Add  uint64 `json:"add"`
	} `json:"payloads"`
	Steps []struct {
		Do            string   `json:"do"`
		Payload       string   `json:"payload"`
		Sha           string   `json:"sha"`
		Status        string   `json:"status"`
		Size          int64    `json:"size"`
		ChunksHave    int64    `json:"chunks_have"`
		ChunksTotal   int64    `json:"chunks_total"`
		BytesHave     int64    `json:"bytes_have"`
		Step          int      `json:"step"`
		SQL           string   `json:"sql"`
		Keep          []string `json:"keep"`
		Deleted       uint64   `json:"deleted"`
		FirstBytes    int      `json:"first_bytes"`
		ErrorContains string   `json:"error_contains"`
	} `json:"steps"`
}

// steppedReader yields at most step bytes per Read and returns (n, io.EOF) on
// the final chunk to exercise Go's io.Reader EOF-with-bytes contract.
type steppedReader struct {
	data []byte
	pos  int
	step int
}

func (r *steppedReader) Read(p []byte) (int, error) {
	if r.pos >= len(r.data) {
		return 0, io.EOF
	}
	n := len(p)
	if r.step > 0 && n > r.step {
		n = r.step
	}
	if rem := len(r.data) - r.pos; n > rem {
		n = rem
	}
	copy(p[:n], r.data[r.pos:r.pos+n])
	r.pos += n
	if r.pos >= len(r.data) {
		return n, io.EOF
	}
	return n, nil
}

func TestBlobStoreScenario(t *testing.T) {
	raw, err := os.ReadFile("testdata/blob-store.json")
	if err != nil {
		t.Fatal(err)
	}
	var sc blobScenario
	if err := json.Unmarshal(raw, &sc); err != nil {
		t.Fatal(err)
	}
	payloads := make(map[string][]byte, len(sc.Payloads))
	for name, spec := range sc.Payloads {
		if spec.Kind == "text" {
			payloads[name] = []byte(spec.Text)
		} else {
			b := make([]byte, spec.Len)
			for i := range b {
				b[i] = byte((uint64(i)*spec.Mul + spec.Add) & 0xff)
			}
			payloads[name] = b
		}
	}

	db := openMemory(t)
	ddl, err := BlobTablesSQL()
	if err != nil {
		t.Fatal(err)
	}

	for i, s := range sc.Steps {
		switch s.Do {
		case "init":
			mustExec(t, db, ddl)
			mustExec(t, db, "PRAGMA foreign_keys = ON")
		case "state":
			info, err := db.BlobState(s.Sha)
			if err != nil {
				t.Fatalf("step %d state: %v", i, err)
			}
			if info.Status.String() != s.Status || info.Size != s.Size ||
				info.ChunksHave != s.ChunksHave || info.ChunksTotal != s.ChunksTotal ||
				info.BytesHave != s.BytesHave {
				t.Fatalf("step %d state = %+v, want status=%s size=%d have=%d/%d bytes=%d",
					i, info, s.Status, s.Size, s.ChunksHave, s.ChunksTotal, s.BytesHave)
			}
		case "open_refused":
			r, err := db.OpenBlob(s.Sha)
			if err == nil {
				r.Close()
				t.Fatalf("step %d: expected open_refused error", i)
			}
			if !strings.Contains(err.Error(), s.ErrorContains) {
				t.Fatalf("step %d: err %q does not contain %q", i, err, s.ErrorContains)
			}
		case "put":
			sha, err := db.PutBlobBytes(payloads[s.Payload])
			if err != nil {
				t.Fatalf("step %d put: %v", i, err)
			}
			if sha != s.Sha {
				t.Fatalf("step %d put sha = %s, want %s", i, sha, s.Sha)
			}
		case "put_stream":
			sha, err := db.PutBlob(&steppedReader{data: payloads[s.Payload], step: s.Step})
			if err != nil {
				t.Fatalf("step %d put_stream: %v", i, err)
			}
			if sha != s.Sha {
				t.Fatalf("step %d put_stream sha = %s, want %s", i, sha, s.Sha)
			}
		case "read_verify":
			r, err := db.OpenBlob(s.Sha)
			if err != nil {
				t.Fatalf("step %d open: %v", i, err)
			}
			want := payloads[s.Payload]
			if r.Size() != int64(len(want)) || r.SHA256() != s.Sha {
				t.Fatalf("step %d meta size=%d sha=%s", i, r.Size(), r.SHA256())
			}
			var got bytes.Buffer
			buf := make([]byte, s.Step)
			for {
				n, err := r.Read(buf)
				if n > 0 {
					got.Write(buf[:n])
				}
				if err == io.EOF {
					break
				}
				if err != nil {
					t.Fatalf("step %d read: %v", i, err)
				}
			}
			if !bytes.Equal(got.Bytes(), want) {
				t.Fatalf("step %d read bytes mismatch: got %d want %d", i, got.Len(), len(want))
			}
			if err := r.Close(); err != nil {
				t.Fatalf("step %d close: %v", i, err)
			}
			if err := r.Close(); err != nil {
				t.Fatalf("step %d double close: %v", i, err)
			}
		case "exec":
			mustExec(t, db, s.SQL)
		case "read_fails":
			r, err := db.OpenBlob(s.Sha)
			if err != nil {
				t.Fatalf("step %d open: %v", i, err)
			}
			buf := make([]byte, s.Step)
			var readErr error
			for {
				_, err := r.Read(buf)
				if err == io.EOF {
					break
				}
				if err != nil {
					readErr = err
					break
				}
			}
			r.Close()
			if readErr == nil || !strings.Contains(readErr.Error(), s.ErrorContains) {
				t.Fatalf("step %d: readErr=%v, want containing %q", i, readErr, s.ErrorContains)
			}
		case "open_read_delete_read_fails":
			r, err := db.OpenBlob(s.Sha)
			if err != nil {
				t.Fatalf("step %d open: %v", i, err)
			}
			first := make([]byte, s.FirstBytes)
			if _, err := io.ReadFull(r, first); err != nil {
				t.Fatalf("step %d first read: %v", i, err)
			}
			mustExec(t, db, s.SQL)
			_, err = io.ReadAll(r)
			r.Close()
			if err == nil || !strings.Contains(err.Error(), s.ErrorContains) {
				t.Fatalf("step %d: err=%v, want containing %q", i, err, s.ErrorContains)
			}
		case "gc":
			deleted, err := db.GarbageCollect(s.Keep)
			if err != nil {
				t.Fatalf("step %d gc: %v", i, err)
			}
			if deleted != s.Deleted {
				t.Fatalf("step %d gc deleted=%d, want %d", i, deleted, s.Deleted)
			}
		case "close_stream_mid_read":
			r, err := db.OpenBlob(s.Sha)
			if err != nil {
				t.Fatalf("step %d open: %v", i, err)
			}
			first := make([]byte, s.FirstBytes)
			if _, err := io.ReadFull(r, first); err != nil {
				t.Fatalf("step %d first read: %v", i, err)
			}
			if err := r.Close(); err != nil {
				t.Fatalf("step %d close: %v", i, err)
			}
			if err := r.Close(); err != nil {
				t.Fatalf("step %d double close: %v", i, err)
			}
			_, err = r.Read(first)
			if err == nil || !strings.Contains(err.Error(), s.ErrorContains) {
				t.Fatalf("step %d: read after close err=%v, want %q", i, err, s.ErrorContains)
			}
		case "close_db_before_read":
			tmp, err := OpenDatabase(":memory:")
			if err != nil {
				t.Fatal(err)
			}
			mustExec(t, tmp, ddl)
			sha, err := tmp.PutBlobBytes(payloads[s.Payload])
			if err != nil {
				t.Fatal(err)
			}
			r, err := tmp.OpenBlob(sha)
			if err != nil {
				t.Fatal(err)
			}
			if err := tmp.Close(); err != nil {
				t.Fatalf("step %d db.Close with open BlobReader: %v", i, err)
			}
			_, err = r.Read(make([]byte, 64))
			if err == nil || !strings.Contains(err.Error(), s.ErrorContains) {
				t.Fatalf("step %d: read after db.Close err=%v, want %q", i, err, s.ErrorContains)
			}
			if err := r.Close(); err != nil {
				t.Fatalf("step %d r.Close after db.Close: %v", i, err)
			}
		case "close_db_mid_read":
			tmp, err := OpenDatabase(":memory:")
			if err != nil {
				t.Fatal(err)
			}
			mustExec(t, tmp, ddl)
			sha, err := tmp.PutBlobBytes(payloads[s.Payload])
			if err != nil {
				t.Fatal(err)
			}
			r, err := tmp.OpenBlob(sha)
			if err != nil {
				t.Fatal(err)
			}
			first := make([]byte, s.FirstBytes)
			if _, err := io.ReadFull(r, first); err != nil {
				t.Fatal(err)
			}
			if err := tmp.Close(); err != nil {
				t.Fatalf("step %d db.Close mid-read: %v", i, err)
			}
			_, err = r.Read(make([]byte, 4096))
			if err == nil || !strings.Contains(err.Error(), s.ErrorContains) {
				t.Fatalf("step %d: read after db.Close mid-read err=%v, want %q", i, err, s.ErrorContains)
			}
			if err := r.Close(); err != nil {
				t.Fatalf("step %d r.Close after db.Close: %v", i, err)
			}
		default:
			t.Fatalf("step %d: unhandled op %q", i, s.Do)
		}
	}
}

var errSimulated = errors.New("simulated read error")

type failingReader struct {
	sent  int
	limit int
}

func (f *failingReader) Read(p []byte) (int, error) {
	if f.sent >= f.limit {
		return 0, errSimulated
	}
	n := len(p)
	if rem := f.limit - f.sent; n > rem {
		n = rem
	}
	for i := 0; i < n; i++ {
		p[i] = 0x5A
	}
	f.sent += n
	return n, nil
}

// onceFailingReader reports errSimulated together with its last bytes, once,
// and io.EOF after that, as the io.Reader contract allows.
type onceFailingReader struct{ calls int }

func (f *onceFailingReader) Read(p []byte) (int, error) {
	f.calls++
	if f.calls == 1 {
		return copy(p, "only a prefix"), errSimulated
	}
	return 0, io.EOF
}

func TestBlobPutReaderErrorWithBytesIsNotOvertakenByEOF(t *testing.T) {
	db := openMemory(t)
	ddl, err := BlobTablesSQL()
	if err != nil {
		t.Fatal(err)
	}
	mustExec(t, db, ddl)

	r := &onceFailingReader{}
	sha, err := db.PutBlob(r)
	if !errors.Is(err, errSimulated) {
		t.Errorf("PutBlob = %q, %v; want errSimulated wrapped", sha, err)
	}
	if r.calls != 1 {
		t.Errorf("Read called %d times, want 1: nothing is read after an error", r.calls)
	}
	if n := count(t, db, "SELECT count(*) FROM sqlpipe_blob"); n != 0 {
		t.Errorf("sqlpipe_blob has %d rows after a failed PutBlob, want 0", n)
	}
}

func TestBlobPutReaderErrorAndReadFullVerification(t *testing.T) {
	db := openMemory(t)
	ddl, err := BlobTablesSQL()
	if err != nil {
		t.Fatal(err)
	}
	mustExec(t, db, ddl)

	// Reader error after >1 MiB leaves no rows.
	_, err = db.PutBlob(&failingReader{limit: 1_500_000})
	if !errors.Is(err, errSimulated) {
		t.Fatalf("expected reader error, got %v", err)
	}
	if n := count(t, db, "SELECT count(*) FROM sqlpipe_blob"); n != 0 {
		t.Fatalf("expected 0 rows after failed PutBlob, got %d", n)
	}

	// io.ReadFull reading exact Size() must still catch SHA-256 corruption.
	data := bytes.Repeat([]byte("abcdefgh"), 10000) // 80 KB (2 chunks)
	sha, err := db.PutBlob(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	mustExec(t, db, "UPDATE sqlpipe_blob_chunk SET data = zeroblob(length(data)) WHERE idx = 1")
	r, err := db.OpenBlob(sha)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	buf := make([]byte, r.Size())
	if _, err := io.ReadFull(r, buf); err == nil || !strings.Contains(err.Error(), "hash mismatch") {
		t.Fatalf("io.ReadFull on corrupt blob: got %v, want hash mismatch", err)
	}
}
