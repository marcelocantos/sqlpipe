// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package sqlpipe

import "github.com/pierrec/lz4/v4"

// lz4MaxRatio is the most bytes LZ4's block format makes of one it reads:
// a match's length grows by 255 for each byte that extends it.
const lz4MaxRatio = 255

// The shipped C++ encoder and Go use the same vendored LZ4 implementation.
// Independent LZ4 encoders can produce different valid blocks.
func putChangeset(buf []byte, cs Changeset) []byte {
	compressed := compressNative(cs)
	if compressed != nil {
		buf = putU32(buf, uint32(5+len(compressed)))
		buf = append(buf, 0x01)
		buf = putU32(buf, uint32(len(cs)))
		return append(buf, compressed...)
	}
	buf = putU32(buf, uint32(len(cs)+1))
	buf = append(buf, 0x00)
	return append(buf, cs...)
}

// readChangeset reads a compressed or uncompressed changeset from r.
func (r *reader) readChangeset() (Changeset, error) {
	length, err := r.readU32()
	if err != nil {
		return nil, err
	}
	if length == 0 {
		return nil, nil
	}
	if length > MaxMessageSize {
		return nil, errorf(ErrProtocol, "changeset length exceeds limit")
	}
	typ, err := r.readU8()
	if err != nil {
		return nil, err
	}
	payloadLen := length - 1

	switch typ {
	case 0x00: // Uncompressed.
		data, err := r.readBytes(payloadLen)
		if err != nil {
			return nil, err
		}
		return Changeset(data), nil

	case 0x01: // LZ4: the decompressed length, then the compressed bytes.
		if payloadLen < 4 {
			return nil, errorf(ErrProtocol, "LZ4 changeset has no length")
		}
		origLen, err := r.readU32()
		if err != nil {
			return nil, err
		}
		// Validate the wire-supplied decompressed length before allocating: an
		// unbounded origLen is a memory-amplification DoS and makes make() panic
		// rather than returning a clean ProtocolError (F4).
		if origLen > MaxMessageSize {
			return nil, errorf(ErrProtocol,
				"decompressed changeset length exceeds limit")
		}
		compressedLen := payloadLen - 4
		// Nor more than LZ4 makes of the bytes that follow: at most
		// lz4MaxRatio of each, so a few bytes cannot ask for 64 MiB.
		if uint64(origLen) > lz4MaxRatio*uint64(compressedLen) {
			return nil, errorf(ErrProtocol,
				"decompressed changeset length is more than LZ4 makes of %d bytes", compressedLen)
		}
		compressed, err := r.readBytes(compressedLen)
		if err != nil {
			return nil, err
		}
		cs := make([]byte, origLen)
		n, err := lz4.UncompressBlock(compressed, cs)
		if err != nil {
			return nil, errorf(ErrProtocol, "LZ4 decompression failed: %v", err)
		}
		if uint32(n) != origLen {
			return nil, errorf(ErrProtocol,
				"decompressed changeset length mismatch")
		}
		return Changeset(cs), nil

	default:
		return nil, errorf(ErrProtocol, "unknown changeset compression type: 0x%02x", typ)
	}
}

// reader helpers that compress.go needs from deserialize.go.
// readBytes reads exactly n bytes from the reader.
func (r *reader) readBytes(n uint32) ([]byte, error) {
	if uint64(n) > uint64(len(r.data)-r.pos) {
		return nil, errorf(ErrProtocol, "unexpected end of message")
	}
	data := make([]byte, n)
	copy(data, r.data[r.pos:r.pos+int(n)])
	r.pos += int(n)
	return data, nil
}

// readU8 is defined in deserialize.go but referenced here for the import.
// We use a forward reference pattern: the reader type is defined in deserialize.go
// and both files contribute methods to it.
