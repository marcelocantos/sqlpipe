// Copyright 2026 The sqlpipe Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"strings"
)

// The TLA+ output mirrors the C++ output: one pure operator
//
//	<Name>Step(state, v, event, msg, fx)
//
// that returns where the machine goes and which commands it emits. The
// hand-written model (formal/Sync.tla) plays the executor's part: it
// builds `msg`, chooses effect outcomes through `fx`, and gives the
// commands and effects their meaning over row sets. Because both step
// functions come from the same definition, a transition cannot fire in
// the model under a condition the shipped code would refuse, or the
// reverse.

// tlaScope prints expressions for the generated operator, where the
// machine's variables are fields of `v`, the event's facts are fields of
// `msg`, and effect outcomes and externs are fields of `fx`.
type tlaScope struct {
	m *Machine
}

func (s tlaScope) Name(ident string) (string, error) {
	switch {
	case ident == "state":
		return "state", nil
	case s.m.Vars.Has(ident):
		return "v." + ident, nil
	case s.m.hasState(ident):
		return fmt.Sprintf("%q", ident), nil
	case s.m.Constants.Has(ident):
		return s.m.Constants.Values[ident].TLA, nil
	}
	return "", fmt.Errorf("unknown name %q", ident)
}

func (s tlaScope) Call(ident string) (string, error) {
	if op, ok := s.m.Operators.Values[ident]; ok {
		e, err := parseExpr(op.Expr)
		if err != nil {
			return "", err
		}
		text, err := printExpr(e, s)
		if err != nil {
			return "", fmt.Errorf("operator %s: %w", ident, err)
		}
		return "(" + text + ")", nil
	}
	if s.m.Externs.Has(ident) {
		return "fx." + ident, nil
	}
	return "", fmt.Errorf("unknown operator or extern %q", ident)
}

func (s tlaScope) Msg(field string) (string, error) {
	if !s.m.Input.Has(field) {
		return "", fmt.Errorf("unknown input field msg.%s", field)
	}
	return "msg." + field, nil
}

func (tlaScope) Not(x string) string { return "~(" + x + ")" }

func (tlaScope) Binary(op, l, r string) string {
	tla := map[string]string{"==": "=", "!=": "/=", "&&": "/\\", "||": "\\/"}
	if t, ok := tla[op]; ok {
		op = t
	}
	return "(" + l + " " + op + " " + r + ")"
}

func (tlaScope) Ternary(c, t, e string) string {
	return "(IF " + c + " THEN " + t + " ELSE " + e + ")"
}

func (tlaScope) Bool(v bool) string {
	if v {
		return "TRUE"
	}
	return "FALSE"
}

func (s tlaScope) print(src string) (string, error) {
	e, err := parseExpr(src)
	if err != nil {
		return "", err
	}
	return printExpr(e, s)
}

func tlaZero(typ string) string {
	if typ == "bool" {
		return "FALSE"
	}
	return "0"
}

func tlaSet(items []string) string {
	quoted := make([]string, len(items))
	for i, s := range items {
		quoted[i] = fmt.Sprintf("%q", s)
	}
	return "{" + strings.Join(quoted, ", ") + "}"
}

// emitTLA returns the model files generated for one machine, keyed by path.
func emitTLA(m *Machine) (map[string]string, error) {
	var b strings.Builder
	scope := tlaScope{m}
	n := m.Name
	module := n + "Machine"

	fmt.Fprintf(&b, "---- MODULE %s ----\n", module)
	fmt.Fprintf(&b, "\\* The %s session machine as a pure step operator.\n", n)
	fmt.Fprintf(&b, "\\* Generated from machines/%s.yaml by tools/machgen. Do not edit:\n", strings.ToLower(n))
	b.WriteString("\\* change the definition and regenerate. The shipped C++ step function\n")
	b.WriteString("\\* is generated from the same definition.\n\n")
	b.WriteString("EXTENDS Integers, Sequences\n\n")

	fmt.Fprintf(&b, "%sStates == %s\n", n, tlaSet(m.States))
	fmt.Fprintf(&b, "%sInitialState == %q\n\n", n, m.Initial)

	var fields []string
	for _, name := range m.Vars.Keys {
		init, err := scope.print(m.Vars.Values[name].Initial)
		if err != nil {
			return nil, fmt.Errorf("var %s initial: %w", name, err)
		}
		fields = append(fields, fmt.Sprintf("%s |-> %s", name, init))
	}
	fmt.Fprintf(&b, "%sInitialVars == [%s]\n\n", n, strings.Join(fields, ", "))

	fields = nil
	for _, name := range m.Input.Keys {
		fields = append(fields, fmt.Sprintf("%s |-> %s", name, tlaZero(m.Input.Values[name].Type)))
	}
	fmt.Fprintf(&b, "\\* Every input field at its zero value. The model fills in the ones an\n\\* event defines with EXCEPT.\n")
	fmt.Fprintf(&b, "%sNoInput == [%s]\n\n", n, strings.Join(fields, ", "))

	for _, name := range m.Derived.Keys {
		text, err := scope.print(m.Derived.Values[name].Expr)
		if err != nil {
			return nil, fmt.Errorf("derived %s: %w", name, err)
		}
		fmt.Fprintf(&b, "%s%s(v) == %s\n\n", n, camel(name), text)
	}

	fmt.Fprintf(&b, "%sEvents == %s\n\n", n, tlaSet(m.Events.Keys))
	var names []string
	for _, t := range m.Transitions {
		names = append(names, t.Name)
	}
	fmt.Fprintf(&b, "%sTransitions == %s\n\n", n, tlaSet(names))
	for _, name := range m.Effects.Keys {
		fmt.Fprintf(&b, "%s%sOutcomes == %s\n", n, camel(name), tlaSet(m.Effects.Values[name].Outcomes))
	}
	b.WriteString("\n")

	// leaf writes the record a finished step returns. `ran` lists the
	// effects consulted on the way, in order, so the model can give each
	// its meaning.
	leaf := func(t Transition, br Branch, ran []string) (string, error) {
		next := "state"
		if br.To != "same" {
			next = fmt.Sprintf("%q", br.To)
		}
		vars := "v"
		if len(br.Updates.Keys) > 0 {
			var excepts []string
			for _, name := range br.Updates.Keys {
				text, err := scope.print(br.Updates.Values[name])
				if err != nil {
					return "", fmt.Errorf("transition %s update %s: %w", t.Name, name, err)
				}
				excepts = append(excepts, fmt.Sprintf("!.%s = %s", name, text))
			}
			vars = "[v EXCEPT " + strings.Join(excepts, ", ") + "]"
		}
		var cmds []string
		for _, e := range br.Emits {
			cmds = append(cmds, fmt.Sprintf("%q", e.Command))
		}
		var effects []string
		for _, e := range ran {
			effects = append(effects, fmt.Sprintf("%q", e))
		}
		return fmt.Sprintf("[next |-> %s, vars |-> %s, cmds |-> <<%s>>, transition |-> %q, ran |-> <<%s>>]",
			next, vars, strings.Join(cmds, ", "), t.Name, strings.Join(effects, ", ")), nil
	}

	// node writes one node of a decision tree as an expression.
	var node func(t Transition, br Branch, ran []string, indent string) (string, error)
	node = func(t Transition, br Branch, ran []string, indent string) (string, error) {
		if br.Effect == "" {
			return leaf(t, br, ran)
		}
		ran = append(append([]string(nil), ran...), br.Effect)
		var out strings.Builder
		out.WriteString("CASE ")
		for i, key := range br.Outcomes.Keys {
			if i > 0 {
				out.WriteString("\n" + indent + "  [] ")
			}
			fmt.Fprintf(&out, "fx.%s = %q ->", br.Effect, key)
			branches := br.Outcomes.Values[key]
			in := indent + "       "
			for j, sub := range branches {
				text, err := node(t, sub, ran, in+"  ")
				if err != nil {
					return "", err
				}
				if sub.Guard == "" {
					out.WriteString("\n" + in + text)
					break
				}
				guard, err := scope.print(sub.Guard)
				if err != nil {
					return "", fmt.Errorf("transition %s guard: %w", t.Name, err)
				}
				fmt.Fprintf(&out, "\n%sIF %s THEN\n%s  %s\n%sELSE", in, guard, in, text, in)
				_ = j
			}
		}
		return "(" + out.String() + ")", nil
	}

	b.WriteString("\\* One step. `fx` gives each effect's outcome and each extern's value.\n")
	b.WriteString("\\* The result says where the machine goes (next, vars), which commands it\n")
	b.WriteString("\\* emits in order (cmds), which transition was taken, and which effects\n")
	b.WriteString("\\* were consulted (ran).\n")
	fmt.Fprintf(&b, "%sStep(state, v, event, msg, fx) ==\n", n)
	dropped := "[next |-> state, vars |-> v, cmds |-> <<>>, transition |-> \"none\", ran |-> <<>>]"
	for i, event := range m.Events.Keys {
		lead := "  CASE "
		if i > 0 {
			lead = "    [] "
		}
		fmt.Fprintf(&b, "%sevent = %q ->\n", lead, event)
		indent := "        "
		closers := 0
		for _, t := range m.Transitions {
			if t.On != event {
				continue
			}
			var conds []string
			if !t.From.Any {
				conds = append(conds, "state \\in "+tlaSet(t.From.States))
			}
			if t.Guard != "" {
				text, err := scope.print(t.Guard)
				if err != nil {
					return nil, fmt.Errorf("transition %s guard: %w", t.Name, err)
				}
				conds = append(conds, text)
			}
			text, err := node(t, t.Branch, nil, indent+"  ")
			if err != nil {
				return nil, err
			}
			if len(conds) == 0 {
				// Unconditional: nothing after it for this event can fire.
				fmt.Fprintf(&b, "%s%s\n", indent, text)
				closers = -1
				break
			}
			fmt.Fprintf(&b, "%sIF %s THEN\n%s  %s\n%sELSE\n", indent, strings.Join(conds, " /\\ "), indent, text, indent)
			closers++
		}
		if closers >= 0 {
			fmt.Fprintf(&b, "%s%s\n", indent, dropped)
		}
	}
	b.WriteString("\n====\n")

	return map[string]string{"formal/" + module + ".tla": b.String()}, nil
}

// emitStepTrace returns formal/StepTrace.tla: the check that every step
// recorded from the C++ suite (the module StepRecords, written by
// tests/doctest_main.cpp) is what the TLA+ operator returns for the same
// state, event, facts, outcomes and extern values, and that the suite took
// every transition of every machine apart from those StepUncovered.tla
// names. Both step functions are printed from one definition by two
// printers; this is what holds the printers to each other.
func emitStepTrace(machines []*Machine) string {
	var b strings.Builder
	var modules []string
	for _, m := range machines {
		modules = append(modules, m.Name+"Machine")
	}
	b.WriteString("---- MODULE StepTrace ----\n")
	b.WriteString("\\* Generated by tools/machgen. Do not edit.\n")
	b.WriteString("\\* Each step the C++ suite recorded (StepRecords) against the generated\n")
	b.WriteString("\\* operator, and the transitions the suite never took. Run by\n")
	b.WriteString("\\* scripts/check-traces.sh.\n\n")
	fmt.Fprintf(&b, "EXTENDS %s, StepRecords, StepUncovered, TLC\n\n", strings.Join(modules, ", "))
	b.WriteString("VARIABLE done\n\n")
	b.WriteString("Agrees(got, r) ==\n    /\\ got.next = r.next\n    /\\ got.vars = r.vars\n    /\\ got.cmds = r.cmds\n    /\\ got.transition = r.transition\n\n")
	b.WriteString("Check(machine, got, r) ==\n    Agrees(got, r)\n        \\/ (PrintT(<<\"step disagrees\", machine, \"recorded\", r, \"TLA+ gives\", got>>) /\\ FALSE)\n\n")
	b.WriteString("Covered(machine, all, records, excused) ==\n    LET missed == all \\ ({records[i].transition : i \\in DOMAIN records} \\cup excused)\n        stale == excused \\cap {records[i].transition : i \\in DOMAIN records}\n    IN /\\ missed = {} \\/ (PrintT(<<\"never taken by the suite\", machine, missed>>) /\\ FALSE)\n       /\\ stale = {} \\/ (PrintT(<<\"excused in StepUncovered.tla but taken\", machine, stale>>) /\\ FALSE)\n\n")
	for _, m := range machines {
		n := m.Name
		fmt.Fprintf(&b, "ASSUME \\A i \\in DOMAIN %sRecords :\n    LET r == %sRecords[i]\n    IN Check(%q, %sStep(r.state, r.v, r.event, r.msg, r.fx), r)\n", n, n, n, n)
		fmt.Fprintf(&b, "ASSUME Covered(%q, %sTransitions, %sRecords, %sUncovered)\n\n", n, n, n, n)
	}
	b.WriteString("Init == done = TRUE\nNext == UNCHANGED done\n\n====\n")
	return b.String()
}
