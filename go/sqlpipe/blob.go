// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package sqlpipe

/*
#include <stdlib.h>
#include <stdint.h>
#include "sqlpipe_capi.h"

extern int cBlobReadTrampoline(void* ctx, uint8_t* dst, size_t max_len, size_t* out_n, char* err_buf, size_t err_buf_len);
*/
import "C"

import (
	"fmt"
	"io"
	"runtime/cgo"
	"sync"
	"unsafe"
)

// BlobStatus reports whether a content-addressed blob is present in a database.
type BlobStatus uint8

const (
	BlobAbsent   BlobStatus = C.SQLPIPE_BLOB_ABSENT
	BlobPartial  BlobStatus = C.SQLPIPE_BLOB_PARTIAL
	BlobComplete BlobStatus = C.SQLPIPE_BLOB_COMPLETE
)

func (s BlobStatus) String() string {
	switch s {
	case BlobAbsent:
		return "absent"
	case BlobPartial:
		return "partial"
	case BlobComplete:
		return "complete"
	default:
		return "unknown"
	}
}

// BlobInfo is the completeness and transfer progress of a blob, judged from
// sqlpipe_blob and sqlpipe_blob_chunk alone.
type BlobInfo struct {
	Status      BlobStatus
	Size        int64
	ChunksHave  int64
	ChunksTotal int64
	BytesHave   int64
}

// BlobTablesSQL returns the CREATE TABLE statements (IF NOT EXISTS) for
// sqlpipe_blob and sqlpipe_blob_chunk. Add them to the schema every side
// shares and replicate them on their own channel (BlobMasterConfig,
// BlobReplicaConfig). A table is written by one side, so values that travel
// both ways need a database for each direction.
func BlobTablesSQL() (string, error) {
	var buf C.sqlpipe_buf
	if err := convertError(C.sqlpipe_blob_tables_sql(&buf)); err != nil {
		return "", err
	}
	defer C.sqlpipe_free_buf(buf)
	return string(C.GoBytes(unsafe.Pointer(buf.data), C.int(buf.len))), nil
}

// BlobMasterConfig is a Master for the blob store's tables and nothing else:
// a channel of its own, rounds of about 1 MiB, buckets of the same amount
// (the default 1024 rows would be 64 MB, read again for each round that
// writes in it) and next to no changeset queue, which would keep chunks in
// memory to replay what a diff finds by hash. A Flush of more than two
// rounds goes by diff too, so a value put whole and then flushed arrives in
// rounds: its progress shows, and a cut keeps what came. Give it its own transport
// lane, so that a large value never holds up small rows.
func BlobMasterConfig() MasterConfig {
	return MasterConfig{
		SeqKey:             blobSeqKey,
		TableFilter:        blobTables(),
		BucketSize:         blobBucketSize,
		DiffChunkBytes:     blobRoundBytes,
		MaxFlushBytes:      2 * blobRoundBytes,
		ChangesetQueueSize: 1, // 0 is the default, 64
	}
}

// BlobReplicaConfig is the other end of BlobMasterConfig.
func BlobReplicaConfig() ReplicaConfig {
	return ReplicaConfig{
		SeqKey:      blobSeqKey,
		TableFilter: blobTables(),
		BucketSize:  blobBucketSize,
	}
}

// As blob_master_config in dist/sqlpipe.cpp.
const (
	blobSeqKey     = "sqlpipe_blob"
	blobRoundBytes = 1 << 20
	blobBucketSize = blobRoundBytes / (64 << 10)
)

func blobTables() *TableFilter {
	return &TableFilter{Tables: map[string]bool{
		"sqlpipe_blob": true, "sqlpipe_blob_chunk": true,
	}}
}

// PutBlobBytes stores data in sqlpipe_blob / sqlpipe_blob_chunk in bounded
// ~1 MiB transactions and returns its lowercase 64-hex SHA-256. Rows already
// there are kept where they match data and corrected where they do not.
func (d *Database) PutBlobBytes(data []byte) (string, error) {
	if d == nil || d.db == nil {
		return "", &Error{Code: ErrInvalidState, Msg: "database is closed"}
	}
	var ptr *C.uint8_t
	if len(data) > 0 {
		ptr = (*C.uint8_t)(unsafe.Pointer(&data[0]))
	}
	var out C.sqlpipe_buf
	if err := convertError(C.sqlpipe_put_blob(d.db, ptr, C.size_t(len(data)), &out)); err != nil {
		return "", err
	}
	defer C.sqlpipe_free_buf(out)
	return string(C.GoBytes(unsafe.Pointer(out.data), C.int(out.len))), nil
}

// PutBlob streams bytes from r into sqlpipe_blob / sqlpipe_blob_chunk without
// holding the whole value in memory, returning its lowercase 64-hex SHA-256.
// Rows already there are kept where they match r and corrected where they do
// not, so when it returns the value is whole. An error from r comes back
// wrapped, and nothing has then been written. Past 1 MiB it stages the bytes
// in a SQLite temporary file.
func (d *Database) PutBlob(r io.Reader) (string, error) {
	if d == nil || d.db == nil {
		return "", &Error{Code: ErrInvalidState, Msg: "database is closed"}
	}
	if r == nil {
		return "", &Error{Code: ErrInvalidState, Msg: "blob reader is nil"}
	}
	state := &goBlobStreamState{r: r}
	handle := cgo.NewHandle(state)
	defer handle.Delete()
	box := C.malloc(C.size_t(unsafe.Sizeof(C.uintptr_t(0))))
	if box == nil {
		panic("sqlpipe: malloc cgo handle box")
	}
	defer C.free(box)
	*(*C.uintptr_t)(box) = C.uintptr_t(handle)

	var out C.sqlpipe_buf
	err := convertError(C.sqlpipe_put_blob_stream(
		d.db,
		(C.sqlpipe_blob_read_fn)(C.cBlobReadTrampoline),
		box,
		&out,
	))
	if state.err != nil {
		return "", fmt.Errorf("sqlpipe: PutBlob: %w", state.err)
	}
	if err != nil {
		return "", err
	}
	defer C.sqlpipe_free_buf(out)
	return string(C.GoBytes(unsafe.Pointer(out.data), C.int(out.len))), nil
}

// BlobState reports whether sha256 is absent, partial, or complete from the
// rows alone (it does not hash chunk payloads; use OpenBlob to verify bytes).
func (d *Database) BlobState(sha256 string) (BlobInfo, error) {
	if d == nil || d.db == nil {
		return BlobInfo{}, &Error{Code: ErrInvalidState, Msg: "database is closed"}
	}
	csha := C.CString(sha256)
	defer C.free(unsafe.Pointer(csha))
	var raw C.sqlpipe_blob_info
	if err := convertError(C.sqlpipe_blob_state(d.db, csha, &raw)); err != nil {
		return BlobInfo{}, err
	}
	return BlobInfo{
		Status:      BlobStatus(raw.status),
		Size:        int64(raw.size),
		ChunksHave:  int64(raw.chunks_have),
		ChunksTotal: int64(raw.chunks_total),
		BytesHave:   int64(raw.bytes_have),
	}, nil
}

// BlobReader streams verified bytes of a stored blob. It implements
// io.ReadCloser. Reading verifies the running SHA-256 before delivering the
// final chunk's bytes. Safe if the underlying Database is closed mid-read:
// subsequent Read calls return an error and Close succeeds cleanly.
type BlobReader struct {
	mu     sync.Mutex
	r      *C.sqlpipe_blob_reader
	size   int64
	sha256 string
}

// OpenBlob opens a complete blob for verified streaming reads. Returns an
// error if the blob is absent or incomplete.
func (d *Database) OpenBlob(sha256 string) (*BlobReader, error) {
	if d == nil || d.db == nil {
		return nil, &Error{Code: ErrInvalidState, Msg: "database is closed"}
	}
	csha := C.CString(sha256)
	defer C.free(unsafe.Pointer(csha))
	var r *C.sqlpipe_blob_reader
	if err := convertError(C.sqlpipe_open_blob(d.db, csha, &r)); err != nil {
		return nil, err
	}
	return &BlobReader{
		r:      r,
		size:   int64(C.sqlpipe_blob_reader_size(r)),
		sha256: sha256,
	}, nil
}

// Size returns the declared total size of the blob in bytes.
func (b *BlobReader) Size() int64 { return b.size }

// SHA256 returns the expected lowercase 64-hex SHA-256 digest of the blob.
func (b *BlobReader) SHA256() string { return b.sha256 }

// Read reads up to len(p) verified bytes into p. Returns (0, io.EOF) once all
// bytes have been read and verified against SHA256.
func (b *BlobReader) Read(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.r == nil {
		return 0, &Error{Code: ErrInvalidState, Msg: "blob reader is closed"}
	}
	var dst *C.uint8_t
	if len(p) > 0 {
		dst = (*C.uint8_t)(unsafe.Pointer(&p[0]))
	}
	var n C.size_t
	if err := convertError(C.sqlpipe_blob_reader_read(b.r, dst, C.size_t(len(p)), &n)); err != nil {
		return 0, err
	}
	if n == 0 && len(p) > 0 {
		return 0, io.EOF
	}
	return int(n), nil
}

// Close releases the native blob reader. Idempotent and safe after db.Close().
func (b *BlobReader) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.r != nil {
		C.sqlpipe_blob_reader_close(b.r)
		C.sqlpipe_blob_reader_free(b.r)
		b.r = nil
	}
	return nil
}

// GarbageCollect deletes every blob whose sha256 is not in keep, removing
// chunks in bounded batches before their parent sqlpipe_blob row so foreign
// keys hold and replication changesets stay small. Returns blobs deleted. An
// entry of keep that is not 64 lowercase hex digits is an error, and then
// nothing is deleted.
func (d *Database) GarbageCollect(keep []string) (uint64, error) {
	if d == nil || d.db == nil {
		return 0, &Error{Code: ErrInvalidState, Msg: "database is closed"}
	}
	var cKeep **C.char
	var cStrings []*C.char
	if len(keep) > 0 {
		cStrings = make([]*C.char, len(keep))
		for i, s := range keep {
			cStrings[i] = C.CString(s)
		}
		defer func() {
			for _, cs := range cStrings {
				C.free(unsafe.Pointer(cs))
			}
		}()
		cKeep = &cStrings[0]
	}
	var deleted C.uint64_t
	if err := convertError(C.sqlpipe_garbage_collect(d.db, cKeep, C.size_t(len(keep)), &deleted)); err != nil {
		return 0, err
	}
	return uint64(deleted), nil
}
