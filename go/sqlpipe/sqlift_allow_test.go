// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package sqlpipe

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"unicode"
)

// TestSQLIFTAllowAllMatchesBundledHeader compares the mask cgo compiled
// (the preamble's view of SQLIFT_ALLOW_ALL) with the macros in the bundled
// sqlpipe.h copy. Those two used to be maintained by hand and could drift.
func TestSQLIFTAllowAllMatchesBundledHeader(t *testing.T) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	dir := filepath.Join(filepath.Dir(file), "internal", "c")
	bundled := filepath.Join(dir, "sqlpipe.h")
	generated := filepath.Join(dir, "sqlift_capi.h")
	want, err := sqliftAllowAllFromHeader(bundled)
	if err != nil {
		t.Fatal(err)
	}
	fromCapi, err := sqliftAllowAllFromHeader(generated)
	if err != nil {
		t.Fatal(err)
	}
	if fromCapi != want {
		t.Fatalf("%s SQLIFT_ALLOW_ALL=%#x, %s SQLIFT_ALLOW_ALL=%#x", generated, fromCapi, bundled, want)
	}
	got := sqliftAllowAllCompiled()
	if got != want {
		t.Fatalf("cgo SQLIFT_ALLOW_ALL=%#x, %s SQLIFT_ALLOW_ALL=%#x", got, bundled, want)
	}
}

// sqliftAllowAllFromHeader evaluates SQLIFT_ALLOW_* in a bundled header.
// It understands the forms bundle-deps emits: 0u, (1u << n), and
// (NAME | NAME | ...).
func sqliftAllowAllFromHeader(path string) (uint32, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	text := strings.ReplaceAll(string(raw), "\\\n", " ")
	defs := map[string]string{}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "#define SQLIFT_ALLOW_") {
			continue
		}
		rest := strings.TrimPrefix(line, "#define ")
		name, body, ok := strings.Cut(rest, " ")
		if !ok {
			return 0, fmt.Errorf("%s: malformed %s", path, line)
		}
		defs[name] = strings.TrimSpace(body)
	}
	body, ok := defs["SQLIFT_ALLOW_ALL"]
	if !ok {
		return 0, fmt.Errorf("%s: SQLIFT_ALLOW_ALL not defined", path)
	}
	return evalAllowExpr(body, defs)
}

func evalAllowExpr(expr string, defs map[string]string) (uint32, error) {
	p := &allowParser{s: expr, defs: defs}
	v, err := p.parseOr()
	if err != nil {
		return 0, err
	}
	p.skip()
	if p.i != len(p.s) {
		return 0, fmt.Errorf("trailing %q in %q", p.s[p.i:], expr)
	}
	return v, nil
}

type allowParser struct {
	s    string
	i    int
	defs map[string]string
	seen map[string]bool
}

func (p *allowParser) skip() {
	for p.i < len(p.s) && unicode.IsSpace(rune(p.s[p.i])) {
		p.i++
	}
}

func (p *allowParser) parseOr() (uint32, error) {
	left, err := p.parseShift()
	if err != nil {
		return 0, err
	}
	for {
		p.skip()
		if p.i >= len(p.s) || p.s[p.i] != '|' {
			return left, nil
		}
		p.i++
		right, err := p.parseShift()
		if err != nil {
			return 0, err
		}
		left |= right
	}
}

func (p *allowParser) parseShift() (uint32, error) {
	left, err := p.parsePrimary()
	if err != nil {
		return 0, err
	}
	p.skip()
	if p.i+1 < len(p.s) && p.s[p.i] == '<' && p.s[p.i+1] == '<' {
		p.i += 2
		right, err := p.parsePrimary()
		if err != nil {
			return 0, err
		}
		if right >= 32 {
			return 0, fmt.Errorf("shift %d out of range", right)
		}
		return left << right, nil
	}
	return left, nil
}

func (p *allowParser) parsePrimary() (uint32, error) {
	p.skip()
	if p.i >= len(p.s) {
		return 0, fmt.Errorf("unexpected end")
	}
	if p.s[p.i] == '(' {
		p.i++
		v, err := p.parseOr()
		if err != nil {
			return 0, err
		}
		p.skip()
		if p.i >= len(p.s) || p.s[p.i] != ')' {
			return 0, fmt.Errorf("missing )")
		}
		p.i++
		return v, nil
	}
	start := p.i
	if p.s[p.i] >= '0' && p.s[p.i] <= '9' {
		for p.i < len(p.s) && p.s[p.i] >= '0' && p.s[p.i] <= '9' {
			p.i++
		}
		if p.i < len(p.s) && (p.s[p.i] == 'u' || p.s[p.i] == 'U') {
			p.i++
		}
		n, err := strconv.ParseUint(strings.TrimRight(p.s[start:p.i], "uU"), 10, 32)
		if err != nil {
			return 0, err
		}
		return uint32(n), nil
	}
	for p.i < len(p.s) && (unicode.IsLetter(rune(p.s[p.i])) || unicode.IsDigit(rune(p.s[p.i])) || p.s[p.i] == '_') {
		p.i++
	}
	name := p.s[start:p.i]
	if name == "" {
		return 0, fmt.Errorf("expected value at %q", p.s[start:])
	}
	body, ok := p.defs[name]
	if !ok {
		return 0, fmt.Errorf("unknown macro %s", name)
	}
	if p.seen == nil {
		p.seen = map[string]bool{}
	}
	if p.seen[name] {
		return 0, fmt.Errorf("recursive macro %s", name)
	}
	p.seen[name] = true
	nested := &allowParser{s: body, defs: p.defs, seen: p.seen}
	return nested.parseOr()
}
