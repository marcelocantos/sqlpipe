// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0
package sqlpipe

/*
#include "internal/c/lz4.h"
*/
import "C"
import "unsafe"

func compressNative(data []byte) []byte {
	const threshold = 64
	if len(data) < threshold || len(data) > int(C.LZ4_MAX_INPUT_SIZE) {
		return nil
	}
	dst := make([]byte, int(C.LZ4_compressBound(C.int(len(data)))))
	n := int(C.LZ4_compress_default((*C.char)(unsafe.Pointer(&data[0])),
		(*C.char)(unsafe.Pointer(&dst[0])), C.int(len(data)), C.int(len(dst))))
	if n <= 0 || n >= len(data) {
		return nil
	}
	return dst[:n]
}
