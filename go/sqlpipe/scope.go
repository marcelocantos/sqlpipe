// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package sqlpipe

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"strconv"
)

// ScopeOp is the comparison in a ScopeTerm.
type ScopeOp uint8

const (
	ScopeEq ScopeOp = iota
	ScopeNe
	ScopeLt
	ScopeLe
	ScopeGt
	ScopeGe
	ScopeIsNull    // Takes no value.
	ScopeIsNotNull // Takes no value.
	ScopeIn        // Takes one or more values.
)

// scopeOpNames is the JSON spelling of each ScopeOp, by value.
var scopeOpNames = [...]string{"=", "<>", "<", "<=", ">", ">=", "is null", "is not null", "in"}

// ScopeTerm is `column <op> literal`. Values holds int64, float64, string
// or []byte (int is accepted and sent as int64); never nil, use ScopeIsNull.
type ScopeTerm struct {
	Column string
	Op     ScopeOp
	Values []Value
}

// ScopeFollow admits a row only if the row of Parent it refers to is in
// scope: Column holds that parent row's rowid.
type ScopeFollow struct {
	Column string
	Parent string
}

// ScopeClause holds when every term and every follow does. An empty clause
// admits every row.
type ScopeClause struct {
	Terms   []ScopeTerm
	Follows []ScopeFollow
}

// TableScope admits a row of Table when any clause holds.
//
// Columns is the projection: the columns the replica holds of those rows.
// nil is every column; a list that is not nil, even an empty one, is those
// columns and the table's key, which is always held. A column left out
// never crosses the wire: on the replica it holds NULL, or its DEFAULT
// where it is NOT NULL.
type TableScope struct {
	Table   string
	AnyOf   []ScopeClause
	Columns []string
}

// Scope says which rows a replica holds (docs/scoped-replication.md). A
// table it does not list has no rows in scope. Set one with
// Replica.SetScope and serve the replica through a MasterView.
//
// The builders name a table as SQLite does: "T" and "t" are one table.
type Scope struct {
	Tables []TableScope

	// err is the first mistake a builder met (Project on a table the
	// scope does not list). A scope that has one is refused wherever it
	// is used, with that error; Err reports it.
	err error
}

// Err reports the first mistake made while building the scope, or nil.
// SetScope and NewMasterView refuse a scope that has one.
func (s *Scope) Err() error {
	return s.err
}

// sameName reports whether two spellings name one table or one column to
// SQLite: equal but for the case of the letters A to Z.
func sameName(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	fold := func(c byte) byte {
		if 'A' <= c && c <= 'Z' {
			return c + ('a' - 'A')
		}
		return c
	}
	for i := 0; i < len(a); i++ {
		if fold(a[i]) != fold(b[i]) {
			return false
		}
	}
	return true
}

// Whole adds every row of table.
func (s *Scope) Whole(table string) *Scope {
	return s.Where(table, nil, nil)
}

// Where adds the rows of table for which every term and follow holds. A
// second call for the same table adds an alternative.
func (s *Scope) Where(table string, terms []ScopeTerm, follows []ScopeFollow) *Scope {
	clause := ScopeClause{Terms: terms, Follows: follows}
	for i := range s.Tables {
		if sameName(s.Tables[i].Table, table) {
			s.Tables[i].AnyOf = append(s.Tables[i].AnyOf, clause)
			return s
		}
	}
	s.Tables = append(s.Tables, TableScope{Table: table, AnyOf: []ScopeClause{clause}})
	return s
}

// Project holds only columns (and the key) of the rows of table this scope
// admits. The table must already be listed (Whole or Where). A projection
// of a table the scope does not list is a mistake, not a projection of
// nothing: dropping it would leave the table with every column, so the
// scope keeps the error and is refused where it is used (Err).
func (s *Scope) Project(table string, columns ...string) *Scope {
	if columns == nil {
		columns = []string{}
	}
	listed := false
	for i := range s.Tables {
		if sameName(s.Tables[i].Table, table) {
			s.Tables[i].Columns = columns
			listed = true
		}
	}
	if !listed && s.err == nil {
		s.err = errorf(ErrInvalidState,
			"Scope.Project: the scope does not list the table %s; list it with Whole or Where first", table)
	}
	return s
}

// ── JSON: the form a scope crosses the C boundary in ────────────

// maxSafeJSONInt is the largest magnitude a JSON number holds exactly in
// every reader (2^53); integers beyond it are written as {"int": "…"}.
const maxSafeJSONInt = 1 << 53

type scopeJSON struct {
	Tables []tableScopeJSON `json:"tables"`
}

type tableScopeJSON struct {
	Table   string            `json:"table"`
	AnyOf   []scopeClauseJSON `json:"any_of"`
	Columns *[]string         `json:"columns,omitempty"`
}

type scopeClauseJSON struct {
	Terms   []scopeTermJSON   `json:"terms"`
	Follows []scopeFollowJSON `json:"follows"`
}

type scopeTermJSON struct {
	Column string            `json:"column"`
	Op     string            `json:"op"`
	Values []json.RawMessage `json:"values"`
}

type scopeFollowJSON struct {
	Column string `json:"column"`
	Parent string `json:"parent"`
}

// scopeInt normalises the integer types a caller may put in Values.
func scopeInt(v Value) (int64, bool) {
	switch n := v.(type) {
	case int64:
		return n, true
	case int:
		return int64(n), true
	case int32:
		return int64(n), true
	}
	return 0, false
}

func scopeValueJSON(v Value) (json.RawMessage, error) {
	if n, ok := scopeInt(v); ok {
		if n > -maxSafeJSONInt && n < maxSafeJSONInt {
			return json.Marshal(n)
		}
		return json.Marshal(map[string]string{"int": strconv.FormatInt(n, 10)})
	}
	switch x := v.(type) {
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) {
			return nil, errorf(ErrProtocol, "scope value is not a finite number")
		}
		return json.Marshal(map[string]float64{"real": x})
	case string:
		return json.Marshal(x)
	case []byte:
		return json.Marshal(map[string]string{"blob": hex.EncodeToString(x)})
	}
	return nil, errorf(ErrProtocol, "scope value of type %T; use int64, float64, string or []byte", v)
}

// MarshalJSON writes the form sqlpipe::scope_from_json reads.
func (s Scope) MarshalJSON() ([]byte, error) {
	if s.err != nil {
		return nil, s.err
	}
	out := scopeJSON{Tables: []tableScopeJSON{}}
	for _, t := range s.Tables {
		jt := tableScopeJSON{Table: t.Table, AnyOf: []scopeClauseJSON{}}
		for _, c := range t.AnyOf {
			jc := scopeClauseJSON{Terms: []scopeTermJSON{}, Follows: []scopeFollowJSON{}}
			for _, term := range c.Terms {
				if int(term.Op) >= len(scopeOpNames) {
					return nil, errorf(ErrProtocol, "unknown scope operator %d", term.Op)
				}
				jterm := scopeTermJSON{Column: term.Column, Op: scopeOpNames[term.Op], Values: []json.RawMessage{}}
				for _, v := range term.Values {
					raw, err := scopeValueJSON(v)
					if err != nil {
						return nil, err
					}
					jterm.Values = append(jterm.Values, raw)
				}
				jc.Terms = append(jc.Terms, jterm)
			}
			for _, f := range c.Follows {
				jc.Follows = append(jc.Follows, scopeFollowJSON(f))
			}
			jt.AnyOf = append(jt.AnyOf, jc)
		}
		if t.Columns != nil {
			columns := t.Columns
			jt.Columns = &columns
		}
		out.Tables = append(out.Tables, jt)
	}
	return json.Marshal(out)
}

func scopeValueFromJSON(raw json.RawMessage) (Value, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, errorf(ErrProtocol, "scope JSON: %v", err)
	}
	switch x := v.(type) {
	case string:
		return x, nil
	case json.Number:
		if n, err := strconv.ParseInt(x.String(), 10, 64); err == nil {
			return n, nil
		}
		f, err := x.Float64()
		if err != nil {
			return nil, errorf(ErrProtocol, "scope JSON: number %s", x)
		}
		return f, nil
	case map[string]any:
		if len(x) == 1 {
			if text, ok := x["int"].(string); ok {
				n, err := strconv.ParseInt(text, 10, 64)
				if err != nil {
					return nil, errorf(ErrProtocol, `scope JSON: "int" is not a 64-bit integer`)
				}
				return n, nil
			}
			if num, ok := x["real"].(json.Number); ok {
				f, err := num.Float64()
				if err != nil {
					return nil, errorf(ErrProtocol, "scope JSON: number %s", num)
				}
				return f, nil
			}
			if text, ok := x["blob"].(string); ok {
				b, err := hex.DecodeString(text)
				if err != nil {
					return nil, errorf(ErrProtocol, `scope JSON: "blob" is not hex`)
				}
				return b, nil
			}
		}
	}
	return nil, errorf(ErrProtocol, "scope JSON: unsupported value %s", raw)
}

// UnmarshalJSON reads the form sqlpipe::scope_to_json writes.
func (s *Scope) UnmarshalJSON(data []byte) error {
	var in scopeJSON
	if err := json.Unmarshal(data, &in); err != nil {
		return errorf(ErrProtocol, "scope JSON: %v", err)
	}
	out := Scope{}
	for _, jt := range in.Tables {
		t := TableScope{Table: jt.Table}
		for _, jc := range jt.AnyOf {
			var c ScopeClause
			for _, jterm := range jc.Terms {
				term := ScopeTerm{Column: jterm.Column}
				known := false
				for op, name := range scopeOpNames {
					if name == jterm.Op {
						term.Op, known = ScopeOp(op), true
					}
				}
				if !known {
					return errorf(ErrProtocol, "scope JSON: unknown operator %q", jterm.Op)
				}
				for _, raw := range jterm.Values {
					v, err := scopeValueFromJSON(raw)
					if err != nil {
						return err
					}
					term.Values = append(term.Values, v)
				}
				c.Terms = append(c.Terms, term)
			}
			for _, jf := range jc.Follows {
				c.Follows = append(c.Follows, ScopeFollow(jf))
			}
			t.AnyOf = append(t.AnyOf, c)
		}
		if jt.Columns != nil {
			t.Columns = append([]string{}, *jt.Columns...)
		}
		out.Tables = append(out.Tables, t)
	}
	*s = out
	return nil
}

// ── Wire: BucketHashesMsg.Scope ─────────────────────────────────

// Sizes a decoded scope may reach; the native decoder enforces the same.
const (
	maxScopeTables  = 1024
	maxScopeClauses = 256
	maxScopeTerms   = 256
	maxScopeValues  = 65536
	maxScopeColumns = 32767
)

// projects reports whether any table has a projection, which only the
// projected form of a scope on the wire can say.
func (s *Scope) projects() bool {
	for _, t := range s.Tables {
		if t.Columns != nil {
			return true
		}
	}
	return false
}

// A scope literal on the wire: [u8 type] then i64, f64 bits, or
// length-prefixed bytes.
const (
	scopeValueInteger byte = 1
	scopeValueReal    byte = 2
	scopeValueText    byte = 3
	scopeValueBlob    byte = 4
)

// putScope appends a scope. A value of a type the wire cannot carry panics:
// Serialize has no error return, and such a scope is a programming error.
// projected: each table ends with its projection, [u8 0] for every column
// or [u8 1][u32 n] and n names (bucketHashesProjectedScope).
func putScope(buf []byte, s *Scope, projected bool) []byte {
	buf = putU32(buf, uint32(len(s.Tables)))
	for _, t := range s.Tables {
		buf = putString(buf, t.Table)
		buf = putU32(buf, uint32(len(t.AnyOf)))
		for _, c := range t.AnyOf {
			buf = putU32(buf, uint32(len(c.Terms)))
			for _, term := range c.Terms {
				buf = putString(buf, term.Column)
				buf = append(buf, byte(term.Op))
				buf = putU32(buf, uint32(len(term.Values)))
				for _, v := range term.Values {
					if n, ok := scopeInt(v); ok {
						buf = putI64(append(buf, scopeValueInteger), n)
						continue
					}
					switch x := v.(type) {
					case float64:
						buf = putU64(append(buf, scopeValueReal), math.Float64bits(x))
					case string:
						buf = putString(append(buf, scopeValueText), x)
					case []byte:
						buf = putU32(append(buf, scopeValueBlob), uint32(len(x)))
						buf = append(buf, x...)
					default:
						panic(fmt.Sprintf("sqlpipe: scope value of type %T; use int64, float64, string or []byte", v))
					}
				}
			}
			buf = putU32(buf, uint32(len(c.Follows)))
			for _, f := range c.Follows {
				buf = putString(buf, f.Column)
				buf = putString(buf, f.Parent)
			}
		}
		if !projected {
			continue
		}
		if t.Columns == nil {
			buf = append(buf, 0)
			continue
		}
		buf = putU32(append(buf, 1), uint32(len(t.Columns)))
		for _, column := range t.Columns {
			buf = putString(buf, column)
		}
	}
	return buf
}

// readBounded reads a count of scope elements, each at least minBytes on
// the wire: above limit, or more than the bytes left hold, it is refused.
func (r *reader) readBounded(limit uint32, minBytes int, what string) (uint32, error) {
	n, err := r.readU32()
	if err != nil {
		return 0, err
	}
	if n > limit {
		return 0, errorf(ErrProtocol, "scope has too many %s", what)
	}
	if uint64(n) > uint64((len(r.data)-r.pos)/minBytes) {
		return 0, errorf(ErrProtocol, "scope %s count is more than the message holds", what)
	}
	return n, nil
}

func (r *reader) readScope(projected bool) (*Scope, error) {
	s := &Scope{}
	tables, err := r.readBounded(maxScopeTables, 4+4, "tables")
	if err != nil {
		return nil, err
	}
	s.Tables = make([]TableScope, tables)
	for ti := range s.Tables {
		t := &s.Tables[ti]
		if t.Table, err = r.readString(); err != nil {
			return nil, err
		}
		clauses, err := r.readBounded(maxScopeClauses, 4+4, "clauses")
		if err != nil {
			return nil, err
		}
		t.AnyOf = make([]ScopeClause, clauses)
		for ci := range t.AnyOf {
			c := &t.AnyOf[ci]
			terms, err := r.readBounded(maxScopeTerms, 4+1+4, "terms")
			if err != nil {
				return nil, err
			}
			for range terms {
				var term ScopeTerm
				if term.Column, err = r.readString(); err != nil {
					return nil, err
				}
				op, err := r.readU8()
				if err != nil {
					return nil, err
				}
				if ScopeOp(op) > ScopeIn {
					return nil, errorf(ErrProtocol, "unknown scope operator")
				}
				term.Op = ScopeOp(op)
				values, err := r.readBounded(maxScopeValues, 1+4, "values")
				if err != nil {
					return nil, err
				}
				for range values {
					v, err := r.readScopeValue()
					if err != nil {
						return nil, err
					}
					term.Values = append(term.Values, v)
				}
				c.Terms = append(c.Terms, term)
			}
			follows, err := r.readBounded(maxScopeTerms, 4+4, "follows")
			if err != nil {
				return nil, err
			}
			for range follows {
				var f ScopeFollow
				if f.Column, err = r.readString(); err != nil {
					return nil, err
				}
				if f.Parent, err = r.readString(); err != nil {
					return nil, err
				}
				c.Follows = append(c.Follows, f)
			}
		}
		if !projected {
			continue
		}
		has, err := r.readU8()
		if err != nil {
			return nil, err
		}
		if has > 1 {
			return nil, errorf(ErrProtocol, "unknown scope projection flag")
		}
		if has == 1 {
			columns, err := r.readBounded(maxScopeColumns, 4, "columns")
			if err != nil {
				return nil, err
			}
			t.Columns = make([]string, columns)
			for i := range t.Columns {
				if t.Columns[i], err = r.readString(); err != nil {
					return nil, err
				}
			}
		}
	}
	return s, nil
}

func (r *reader) readScopeValue() (Value, error) {
	tag, err := r.readU8()
	if err != nil {
		return nil, err
	}
	switch tag {
	case scopeValueInteger:
		return r.readI64()
	case scopeValueReal:
		bits, err := r.readU64()
		if err != nil {
			return nil, err
		}
		return math.Float64frombits(bits), nil
	case scopeValueText:
		return r.readString()
	case scopeValueBlob:
		fp, err := r.readFingerprint() // length-prefixed bytes
		if err != nil {
			return nil, err
		}
		return []byte(fp), nil
	}
	return nil, errorf(ErrProtocol, "unknown scope value type")
}
