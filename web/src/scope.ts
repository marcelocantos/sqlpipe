// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0
//
// A scope and its JSON form, which is what crosses into the Wasm module
// (sqlpipe::scope_from_json).

import type { Scope, ScopeClause, ScopeTerm, ScopeValue } from './types.js';

const hex = (bytes: Uint8Array): string =>
  Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');

function valueToJSON(v: ScopeValue): unknown {
  if (typeof v === 'string') return v;
  if (typeof v === 'bigint') {
    // A JSON number is exact only up to 2^53.
    return v > -(2n ** 53n) && v < 2n ** 53n ? Number(v) : { int: v.toString() };
  }
  if (typeof v === 'number') {
    if (!Number.isFinite(v)) throw new Error('a scope value must be a finite number');
    // An integral number is an INTEGER; write {real: n} for a REAL.
    return Number.isInteger(v) ? v : { real: v };
  }
  if (v instanceof Uint8Array) return { blob: hex(v) };
  if (v !== null && typeof v === 'object' && typeof v.real === 'number') {
    if (!Number.isFinite(v.real)) throw new Error('a scope value must be a finite number');
    return { real: v.real };
  }
  throw new Error('a scope value is a number, bigint, string, Uint8Array or {real: n}; use "is null" for NULL');
}

function valueFromJSON(j: unknown): ScopeValue {
  if (typeof j === 'string') return j;
  if (typeof j === 'number') return j;
  if (j !== null && typeof j === 'object') {
    const o = j as Record<string, unknown>;
    if (typeof o.int === 'string') return BigInt(o.int);
    // Kept as {real: n} when integral, so it is still a REAL going back.
    if (typeof o.real === 'number') return Number.isInteger(o.real) ? { real: o.real } : o.real;
    if (typeof o.blob === 'string') {
      const pairs = o.blob.match(/../g) ?? [];
      return Uint8Array.from(pairs, (p) => parseInt(p, 16));
    }
  }
  throw new Error(`unsupported scope value: ${JSON.stringify(j)}`);
}

/** The JSON the native library reads for `scope`. */
export function scopeToJSON(scope: Scope): string {
  return JSON.stringify({
    tables: scope.tables.map((t) => ({
      table: t.table,
      any_of: t.anyOf.map((c) => ({
        terms: (c.terms ?? []).map((term) => ({
          column: term.column,
          op: term.op,
          values: (term.values ?? []).map(valueToJSON),
        })),
        follows: (c.follows ?? []).map((f) => ({ column: f.column, parent: f.parent })),
      })),
    })),
  });
}

/** Reads the JSON the native library writes for a scope. */
export function scopeFromJSON(json: string): Scope {
  const root = JSON.parse(json) as { tables?: any[] };
  return {
    tables: (root.tables ?? []).map((t) => ({
      table: t.table as string,
      anyOf: ((t.any_of ?? []) as any[]).map((c): ScopeClause => ({
        terms: ((c.terms ?? []) as any[]).map((term): ScopeTerm => ({
          column: term.column,
          op: term.op,
          values: ((term.values ?? []) as unknown[]).map(valueFromJSON),
        })),
        follows: ((c.follows ?? []) as any[]).map((f) => ({ column: f.column, parent: f.parent })),
      })),
    })),
  };
}
