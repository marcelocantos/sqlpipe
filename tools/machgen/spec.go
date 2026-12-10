// Copyright 2026 The sqlpipe Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"os"
	"sort"

	"gopkg.in/yaml.v3"
)

// Ordered is a YAML mapping that keeps the order its keys were written in,
// so generated code follows the definition file.
type Ordered[T any] struct {
	Keys   []string
	Values map[string]T
}

func (o *Ordered[T]) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.MappingNode {
		return fmt.Errorf("line %d: expected a mapping", node.Line)
	}
	o.Values = map[string]T{}
	for i := 0; i+1 < len(node.Content); i += 2 {
		key := node.Content[i].Value
		var value T
		if err := node.Content[i+1].Decode(&value); err != nil {
			return fmt.Errorf("%s: %w", key, err)
		}
		if _, dup := o.Values[key]; dup {
			return fmt.Errorf("line %d: %q defined twice", node.Content[i].Line, key)
		}
		o.Keys = append(o.Keys, key)
		o.Values[key] = value
	}
	return nil
}

func (o Ordered[T]) Has(key string) bool {
	_, ok := o.Values[key]
	return ok
}

// Machine is one session machine as written in machines/<name>.yaml.
type Machine struct {
	Name        string             `yaml:"name"`
	StateType   string             `yaml:"state_type"`
	States      []string           `yaml:"states"`
	Initial     string             `yaml:"initial"`
	Constants   Ordered[Constant]  `yaml:"constants"`
	Vars        Ordered[Var]       `yaml:"vars"`
	Input       Ordered[Field]     `yaml:"input"`
	Operators   Ordered[Operator]  `yaml:"operators"`
	Externs     Ordered[Field]     `yaml:"externs"`
	Effects     Ordered[Effect]    `yaml:"effects"`
	Commands    Ordered[Command]   `yaml:"commands"`
	Events      Ordered[Described] `yaml:"events"`
	Transitions []Transition       `yaml:"transitions"`
}

type Described struct {
	Desc string `yaml:"desc"`
}

type Constant struct {
	Cpp  string `yaml:"cpp"`
	TLA  string `yaml:"tla"`
	Desc string `yaml:"desc"`
}

type Var struct {
	Type    string `yaml:"type"`
	Initial string `yaml:"initial"`
	Desc    string `yaml:"desc"`
}

type Field struct {
	Type string `yaml:"type"`
	Desc string `yaml:"desc"`
}

type Operator struct {
	Expr string `yaml:"expr"`
	Desc string `yaml:"desc"`
}

type Effect struct {
	Outcomes []string `yaml:"outcomes"`
	Desc     string   `yaml:"desc"`
}

type Command struct {
	Args []string `yaml:"args"`
	Desc string   `yaml:"desc"`
}

// Emit is one entry of an `emits` list: a command name, or a command name
// with arguments.
type Emit struct {
	Command string
	Args    map[string]string
}

func (e *Emit) UnmarshalYAML(node *yaml.Node) error {
	switch node.Kind {
	case yaml.ScalarNode:
		e.Command = node.Value
		return nil
	case yaml.MappingNode:
		if len(node.Content) != 2 {
			return fmt.Errorf("line %d: an emit with arguments has exactly one key", node.Line)
		}
		e.Command = node.Content[0].Value
		return node.Content[1].Decode(&e.Args)
	}
	return fmt.Errorf("line %d: an emit is a command name or {name: {args}}", node.Line)
}

type Log struct {
	Level string `yaml:"level"`
	Text  string `yaml:"text"`
}

// Branch is where a transition, or one outcome of its effect, ends up.
type Branch struct {
	To      string          `yaml:"to"`
	Updates Ordered[string] `yaml:"updates"`
	Emits   []Emit          `yaml:"emits"`
	Log     *Log            `yaml:"log"`
}

// From is a transition's source states: a list, or '*' for every state.
type From struct {
	Any    bool
	States []string
}

func (f *From) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind == yaml.ScalarNode {
		if node.Value != "*" {
			return fmt.Errorf("line %d: from is a list of states or '*'", node.Line)
		}
		f.Any = true
		return nil
	}
	return node.Decode(&f.States)
}

func (f From) Matches(state string) bool {
	if f.Any {
		return true
	}
	for _, s := range f.States {
		if s == state {
			return true
		}
	}
	return false
}

type Transition struct {
	Name     string          `yaml:"name"`
	On       string          `yaml:"on"`
	From     From            `yaml:"from"`
	Guard    string          `yaml:"guard"`
	Effect   string          `yaml:"effect"`
	Outcomes Ordered[Branch] `yaml:"outcomes"`
	Desc     string          `yaml:"desc"`
	Branch   `yaml:",inline"`
}

// Branches returns the transition's branches with the outcome that selects
// each ("" for a transition without an effect).
func (t Transition) Branches() []struct {
	Outcome string
	Branch  Branch
} {
	type pair = struct {
		Outcome string
		Branch  Branch
	}
	if t.Effect == "" {
		return []pair{{"", t.Branch}}
	}
	var out []pair
	for _, k := range t.Outcomes.Keys {
		out = append(out, pair{k, t.Outcomes.Values[k]})
	}
	return out
}

func loadMachine(path string) (*Machine, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var m Machine
	if err := yaml.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if err := m.validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &m, nil
}

var varTypes = map[string]string{
	"seq":   "Seq",
	"round": "RoundId",
	"bool":  "bool",
	"u32":   "std::uint32_t",
	"int":   "int",
}

func (m *Machine) hasState(s string) bool {
	for _, x := range m.States {
		if x == s {
			return true
		}
	}
	return false
}

// validate checks every name the definition uses and that the machine is
// total: for each event, every state reaches a transition with no guard.
// Without that, some (state, event) would depend on a guard being true to
// have any defined behaviour.
func (m *Machine) validate() error {
	if m.Name == "" || m.StateType == "" {
		return fmt.Errorf("name and state_type are required")
	}
	if !m.hasState(m.Initial) {
		return fmt.Errorf("initial state %q is not a state", m.Initial)
	}
	for _, name := range m.Vars.Keys {
		if _, ok := varTypes[m.Vars.Values[name].Type]; !ok {
			return fmt.Errorf("var %s: unknown type %q", name, m.Vars.Values[name].Type)
		}
	}
	for _, name := range m.Input.Keys {
		if _, ok := varTypes[m.Input.Values[name].Type]; !ok {
			return fmt.Errorf("input %s: unknown type %q", name, m.Input.Values[name].Type)
		}
	}
	for _, name := range m.Externs.Keys {
		if _, ok := varTypes[m.Externs.Values[name].Type]; !ok {
			return fmt.Errorf("extern %s: unknown type %q", name, m.Externs.Values[name].Type)
		}
	}

	seen := map[string]bool{}
	for _, t := range m.Transitions {
		where := "transition " + t.Name
		if t.Name == "" {
			return fmt.Errorf("a transition on %q has no name", t.On)
		}
		if seen[t.Name] {
			return fmt.Errorf("%s: name used twice", where)
		}
		seen[t.Name] = true
		if !m.Events.Has(t.On) {
			return fmt.Errorf("%s: unknown event %q", where, t.On)
		}
		for _, s := range t.From.States {
			if !m.hasState(s) {
				return fmt.Errorf("%s: unknown state %q in from", where, s)
			}
		}
		if !t.From.Any && len(t.From.States) == 0 {
			return fmt.Errorf("%s: from is required", where)
		}
		if t.Guard != "" {
			if _, err := parseExpr(t.Guard); err != nil {
				return fmt.Errorf("%s: guard: %w", where, err)
			}
		}
		if t.Effect == "" {
			if len(t.Outcomes.Keys) > 0 {
				return fmt.Errorf("%s: outcomes without an effect", where)
			}
		} else {
			effect, ok := m.Effects.Values[t.Effect]
			if !ok {
				return fmt.Errorf("%s: unknown effect %q", where, t.Effect)
			}
			if t.To != "" || len(t.Emits) > 0 || len(t.Updates.Keys) > 0 {
				return fmt.Errorf("%s: a transition with an effect puts to/updates/emits under outcomes", where)
			}
			want := append([]string(nil), effect.Outcomes...)
			got := append([]string(nil), t.Outcomes.Keys...)
			sort.Strings(want)
			sort.Strings(got)
			if fmt.Sprint(want) != fmt.Sprint(got) {
				return fmt.Errorf("%s: outcomes %v do not match effect %s outcomes %v", where, got, t.Effect, want)
			}
		}
		for _, b := range t.Branches() {
			at := where
			if b.Outcome != "" {
				at += " outcome " + b.Outcome
			}
			if b.Branch.To != "same" && !m.hasState(b.Branch.To) {
				return fmt.Errorf("%s: unknown target state %q", at, b.Branch.To)
			}
			for _, v := range b.Branch.Updates.Keys {
				if !m.Vars.Has(v) {
					return fmt.Errorf("%s: update of unknown var %q", at, v)
				}
				if _, err := parseExpr(b.Branch.Updates.Values[v]); err != nil {
					return fmt.Errorf("%s: update %s: %w", at, v, err)
				}
			}
			for _, e := range b.Branch.Emits {
				cmd, ok := m.Commands.Values[e.Command]
				if !ok {
					return fmt.Errorf("%s: unknown command %q", at, e.Command)
				}
				if len(cmd.Args) != len(e.Args) {
					return fmt.Errorf("%s: command %s takes arguments %v", at, e.Command, cmd.Args)
				}
				for _, a := range cmd.Args {
					if _, ok := e.Args[a]; !ok {
						return fmt.Errorf("%s: command %s is missing argument %q", at, e.Command, a)
					}
				}
			}
		}
	}
	for _, name := range m.Operators.Keys {
		if _, err := parseExpr(m.Operators.Values[name].Expr); err != nil {
			return fmt.Errorf("operator %s: %w", name, err)
		}
	}

	for _, event := range m.Events.Keys {
		for _, state := range m.States {
			total := false
			for _, t := range m.Transitions {
				if t.On == event && t.From.Matches(state) && t.Guard == "" {
					total = true
					break
				}
			}
			if !total {
				return fmt.Errorf("event %s in state %s can fall through every transition: add one with no guard", event, state)
			}
		}
	}
	return nil
}
