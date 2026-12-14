// Copyright 2026 The sqlpipe Authors
// SPDX-License-Identifier: Apache-2.0
//
// Design principles: docs/principles.md (https://github.com/marcelocantos/sqlpipe/blob/master/docs/principles.md)
#pragma once
#include "sqlpipe.h"
#include <cstring>
// Internal binding format, shared by native and Wasm shims.
// Messages: [u32 count] [[length-prefixed wire message][u8 delivery]]...
namespace sqlpipe::ffi {
using Buf = std::vector<uint8_t>;

inline void put_u8(Buf& b, uint8_t v) { b.push_back(v); }

inline void put_u32(Buf& b, uint32_t v) {
    b.push_back(v & 0xFF);
    b.push_back((v >> 8) & 0xFF);
    b.push_back((v >> 16) & 0xFF);
    b.push_back((v >> 24) & 0xFF);
}

inline void put_i32(Buf& b, int32_t v) { put_u32(b, static_cast<uint32_t>(v)); }

inline void put_u64(Buf& b, uint64_t v) {
    for (int i = 0; i < 8; ++i)
        b.push_back((v >> (i * 8)) & 0xFF);
}

inline void put_i64(Buf& b, int64_t v) { put_u64(b, static_cast<uint64_t>(v)); }

inline void put_string(Buf& b, const std::string& s) {
    put_u32(b, static_cast<uint32_t>(s.size()));
    b.insert(b.end(), s.begin(), s.end());
}

inline void put_bytes(Buf& b, const uint8_t* data, size_t len) {
    b.insert(b.end(), data, data + len);
}

// Encode a sqlpipe::Value.
inline void encode_value(Buf& b, const sqlpipe::Value& v) {
    if (std::holds_alternative<std::monostate>(v)) {
        put_u8(b, 0x00);
    } else if (auto* p = std::get_if<int64_t>(&v)) {
        put_u8(b, 0x01);
        put_i64(b, *p);
    } else if (auto* p = std::get_if<double>(&v)) {
        put_u8(b, 0x02);
        uint64_t bits;
        std::memcpy(&bits, p, 8);
        put_u64(b, bits);
    } else if (auto* p = std::get_if<std::string>(&v)) {
        put_u8(b, 0x03);
        put_string(b, *p);
    } else if (auto* p = std::get_if<std::vector<uint8_t>>(&v)) {
        put_u8(b, 0x04);
        put_u32(b, static_cast<uint32_t>(p->size()));
        put_bytes(b, p->data(), p->size());
    }
}

// Encode a ChangeEvent.
inline void encode_change_event(Buf& b, const sqlpipe::ChangeEvent& e) {
    put_string(b, e.table);
    put_u8(b, static_cast<uint8_t>(e.op));
    put_u32(b, static_cast<uint32_t>(e.pk_flags.size()));
    for (bool f : e.pk_flags) put_u8(b, f ? 1 : 0);
    put_u32(b, static_cast<uint32_t>(e.old_values.size()));
    for (auto& v : e.old_values) encode_value(b, v);
    put_u32(b, static_cast<uint32_t>(e.new_values.size()));
    for (auto& v : e.new_values) encode_value(b, v);
}

// Encode a QueryResult.
inline void encode_query_result(Buf& b, const sqlpipe::QueryResult& qr) {
    put_u64(b, qr.id);
    put_u32(b, static_cast<uint32_t>(qr.columns.size()));
    for (auto& col : qr.columns) put_string(b, col);
    put_u32(b, static_cast<uint32_t>(qr.rows.size()));
    for (auto& row : qr.rows) {
        for (auto& v : row) encode_value(b, v);
    }
}

// Encode vector<OutMessage> as [u32 count][[serialized msg][u8 delivery]]...
inline Buf encode_messages(const std::vector<sqlpipe::OutMessage>& msgs) {
    Buf b;
    put_u32(b, static_cast<uint32_t>(msgs.size()));
    for (auto& om : msgs) {
        auto wire = sqlpipe::serialize(om.msg);
        put_bytes(b, wire.data(), wire.size());
        put_u8(b, static_cast<uint8_t>(om.delivery));
    }
    return b;
}

// Encode vector<PeerOutMessage> as [u32 count][[serialized pmsg][u8 delivery]]...
inline Buf encode_peer_messages(const std::vector<sqlpipe::PeerOutMessage>& msgs) {
    Buf b;
    put_u32(b, static_cast<uint32_t>(msgs.size()));
    for (auto& om : msgs) {
        auto wire = sqlpipe::serialize(om.msg);
        put_bytes(b, wire.data(), wire.size());
        put_u8(b, static_cast<uint8_t>(om.delivery));
    }
    return b;
}

// Optional trailer in local binding results. Old buffers end after the rows.
inline void encode_query_failures(Buf& b, std::span<const sqlpipe::QueryFailure> failures) {
    if (failures.empty()) return;
    put_u32(b, static_cast<uint32_t>(failures.size()));
    for (const auto& failure : failures) {
        put_u64(b, failure.id);
        put_string(b, failure.message);
    }
}

// Encode HandleResult.
inline Buf encode_handle_result(const sqlpipe::HandleResult& hr) {
    Buf b;
    put_u32(b, static_cast<uint32_t>(hr.messages.size()));
    for (auto& om : hr.messages) {
        auto wire = sqlpipe::serialize(om.msg);
        put_bytes(b, wire.data(), wire.size());
        put_u8(b, static_cast<uint8_t>(om.delivery));
    }
    put_u32(b, static_cast<uint32_t>(hr.changes.size()));
    for (auto& ce : hr.changes) encode_change_event(b, ce);
    put_u32(b, static_cast<uint32_t>(hr.subscriptions.size()));
    for (auto& qr : hr.subscriptions) encode_query_result(b, qr);
    encode_query_failures(b, hr.subscription_failures);
    return b;
}

// Encode PeerHandleResult.
inline Buf encode_peer_handle_result(const sqlpipe::PeerHandleResult& phr) {
    Buf b;
    put_u32(b, static_cast<uint32_t>(phr.messages.size()));
    for (auto& om : phr.messages) {
        auto wire = sqlpipe::serialize(om.msg);
        put_bytes(b, wire.data(), wire.size());
        put_u8(b, static_cast<uint8_t>(om.delivery));
    }
    put_u32(b, static_cast<uint32_t>(phr.changes.size()));
    for (auto& ce : phr.changes) encode_change_event(b, ce);
    put_u32(b, static_cast<uint32_t>(phr.subscriptions.size()));
    for (auto& qr : phr.subscriptions) encode_query_result(b, qr);
    encode_query_failures(b, phr.subscription_failures);
    return b;
}

}
