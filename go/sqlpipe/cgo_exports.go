// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

// This file contains //export functions for CGo callback trampolines.
package sqlpipe

/*
#include <stdint.h>
#include <stddef.h>
*/
import "C"

import (
	"io"
	"runtime/cgo"
	"unsafe"
)

//export goProgressTrampoline
func goProgressTrampoline(handle C.uintptr_t, phase C.uint8_t, table *C.char, done C.int64_t, total C.int64_t) {
	h := cgo.Handle(handle)
	fn := h.Value().(ProgressCallback)
	fn(DiffProgress{
		Phase:      DiffPhase(phase),
		Table:      C.GoString(table),
		ItemsDone:  int64(done),
		ItemsTotal: int64(total),
	})
}

//export goSchemaMismatchTrampoline
func goSchemaMismatchTrampoline(handle C.uintptr_t, remoteSV *C.uint8_t, remoteSVLen C.size_t, localSV *C.uint8_t, localSVLen C.size_t, remoteSQL *C.char) C.int {
	h := cgo.Handle(handle)
	fn := h.Value().(SchemaMismatchCallback)
	remote := SchemaVersion(C.GoBytes(unsafe.Pointer(remoteSV), C.int(remoteSVLen)))
	local := SchemaVersion(C.GoBytes(unsafe.Pointer(localSV), C.int(localSVLen)))
	if fn(remote, local, C.GoString(remoteSQL)) {
		return 1
	}
	return 0
}

//export goConflictTrampoline
func goConflictTrampoline(handle C.uintptr_t, conflictType C.uint8_t, eventData *C.uint8_t, eventLen C.size_t) C.uint8_t {
	h := cgo.Handle(handle)
	fn := h.Value().(ConflictCallback)
	data := C.GoBytes(unsafe.Pointer(eventData), C.int(eventLen))
	event := decodeChangeEvent(data)
	action := fn(ConflictType(conflictType), event)
	return C.uint8_t(action)
}

//export goLogTrampoline
func goLogTrampoline(handle C.uintptr_t, level C.uint8_t, message *C.char) {
	h := cgo.Handle(handle)
	fn := h.Value().(LogCallback)
	fn(LogLevel(level), C.GoString(message))
}

//export goFlushTrampoline
func goFlushTrampoline(handle C.uintptr_t, data *C.uint8_t, dataLen C.size_t) {
	h := cgo.Handle(handle)
	fn := h.Value().(FlushCallback)
	buf := C.GoBytes(unsafe.Pointer(data), C.int(dataLen))
	outMsgs, err := decodeMessagesFromBytes(buf)
	if err != nil {
		return // Best-effort: silently drop on decode error.
	}
	fn(outMsgs)
}

//export goApproveOwnershipTrampoline
func goApproveOwnershipTrampoline(handle C.uintptr_t, tables **C.char, count C.size_t) C.int {
	h := cgo.Handle(handle)
	fn := h.Value().(ApproveOwnershipCallback)
	n := int(count)
	goTables := make(map[string]bool, n)
	ptrs := unsafe.Slice(tables, n)
	for _, p := range ptrs {
		goTables[C.GoString(p)] = true
	}
	if fn(goTables) {
		return 1
	}
	return 0
}

type goBlobStreamState struct {
	r   io.Reader
	eof bool
	err error // what r failed with, for PutBlob to return as it was
}

//export goBlobReadTrampoline
func goBlobReadTrampoline(handle C.uintptr_t, dst *C.uint8_t, maxLen C.size_t, outN *C.size_t, errBuf *C.char, errBufLen C.size_t) C.int {
	st := cgo.Handle(handle).Value().(*goBlobStreamState)
	if st.eof {
		*outN = 0
		return 0
	}
	buf := unsafe.Slice((*byte)(unsafe.Pointer(dst)), int(maxLen))
	for {
		n, err := st.r.Read(buf)
		// An error first, whatever n is: the bytes beside it are of a value
		// that will not be stored, and the next Read may say io.EOF, which
		// would file the prefix as the whole.
		if err != nil && err != io.EOF {
			st.err = err
			*outN = 0
			if errBuf != nil && errBufLen > 0 {
				msg := err.Error()
				limit := int(errBufLen) - 1
				if len(msg) > limit {
					msg = msg[:limit]
				}
				out := unsafe.Slice((*byte)(unsafe.Pointer(errBuf)), int(errBufLen))
				copy(out, msg)
				out[len(msg)] = 0
			}
			return 1
		}
		if err == io.EOF {
			st.eof = true
		}
		if n > 0 || err == io.EOF {
			*outN = C.size_t(n)
			return 0
		}
		// io.Reader returned (0, nil): try again per io.Reader convention.
	}
}
