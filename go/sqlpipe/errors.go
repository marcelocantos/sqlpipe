// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package sqlpipe

import "fmt"

// ErrorCode identifies the category of a sqlpipe error.
type ErrorCode int

const (
	ErrOk               ErrorCode = 0
	ErrSqlite           ErrorCode = 1
	ErrProtocol         ErrorCode = 2
	ErrSchemaMismatch   ErrorCode = 3
	ErrInvalidState     ErrorCode = 4
	ErrOwnershipReject  ErrorCode = 5
	ErrWithoutRowidTbl  ErrorCode = 6
	ErrPostgres         ErrorCode = 7
	ErrUnsupportedTable ErrorCode = 8
	ErrQueryFailed      ErrorCode = 9
	ErrResyncNeeded     ErrorCode = 10
	// ErrScopeRefused: a query is not of a shape a scope can be made from
	// (QueryScope). The message names the construct and the rule it breaks.
	ErrScopeRefused ErrorCode = 11
)

// Error is the error type returned by sqlpipe operations.
type Error struct {
	Code ErrorCode
	Msg  string
}

func (e *Error) Error() string { return e.Msg }

func errorf(code ErrorCode, format string, args ...any) *Error {
	return &Error{Code: code, Msg: fmt.Sprintf(format, args...)}
}
