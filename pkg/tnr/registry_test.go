package tnr

import (
	"errors"
	"testing"

	"github.com/NurdauletDoszhanov/vtcp/pkg/ooc"
)

func comp(name string, maps ...ooc.ParamMapping) ooc.ToolReversibility {
	return ooc.ToolReversibility{ToolName: name, Version: "v1.0.0", ReversibilityClass: ooc.ReversibilityCompensable,
		RiskTier: ooc.RiskLow, InverseTool: "inv", ParamMapping: maps}
}

func TestRegisterRejectsUnsafeCompensationSpecs(t *testing.T) {
	pm := func(target, src string) ooc.ParamMapping {
		return ooc.ParamMapping{TargetPath: target, SourceJSONPath: src}
	}
	bad := map[string]ooc.ToolReversibility{
		"wildcard":              comp("a", pm("x", "$.pre_state.items[*].n")),
		"descendant":            comp("a", pm("x", "$.pre_state..n")),
		"filter":                comp("a", pm("x", "$.pre_state.items[?@.n>1].n")),
		"slice":                 comp("a", pm("x", "$.pre_state.items[0:2]")),
		"foreign root":          comp("a", pm("x", "$.env.secret")),
		"root only":             comp("a", pm("x", "$.pre_state_extra.x")),
		"not json path":         comp("a", pm("x", "pre_state.x")),
		"no mapping":            comp("a"),
		"target with index":     comp("a", pm("x[0]", "$.pre_state.x")),
		"duplicate target":      comp("a", pm("x", "$.pre_state.x"), pm("x", "$.pre_state.y")),
		"prefix target":         comp("a", pm("x", "$.pre_state.x"), pm("x.y", "$.pre_state.y")),
		"irreversible, no appr": {ToolName: "a", Version: "v1.0.0", ReversibilityClass: ooc.ReversibilityIrreversible, RiskTier: ooc.RiskHigh},
		"readonly w/ inverse": {ToolName: "a", Version: "v1.0.0", ReversibilityClass: ooc.ReversibilityReadonly, RiskTier: ooc.RiskLow,
			InverseTool: "b"},
		"bad version": {ToolName: "a", Version: "latest", ReversibilityClass: ooc.ReversibilityReadonly, RiskTier: ooc.RiskLow},
	}
	for name, tr := range bad {
		t.Run(name, func(t *testing.T) {
			r, _ := NewRegistry()
			if err := r.Register(tr); err == nil {
				t.Fatalf("%+v must be rejected", tr)
			}
		})
	}
	r, _ := NewRegistry()
	good := comp("ok", pm("spec.replicas", "$.pre_state.spec.replicas"), pm("rv", "$.pre_state['meta']['rv']"), pm("n", "$.input.items[0].n"))
	if err := r.Register(good); err != nil {
		t.Fatalf("singular paths (dotted, bracket, index) must be accepted: %v", err)
	}
	if err := r.Register(good); err == nil {
		t.Fatal("duplicate registration must fail")
	}
	if r.Class("ok") != ooc.ReversibilityCompensable || r.Class("nope") != ooc.ReversibilityUnknown {
		t.Fatal("class lookup / unknown default broken")
	}
}

func TestCompensationArgsStaticLookup(t *testing.T) {
	env := map[string]any{
		"pre_state": map[string]any{"spec": map[string]any{"replicas": 3.0}, "labels": map[string]any{"a": nil}, "list": []any{"x", "y"}},
		"input":     map[string]any{"name": "web"},
		"output":    map[string]any{},
	}
	got, err := CompensationArgs([]ooc.ParamMapping{
		{TargetPath: "replicas", SourceJSONPath: "$.pre_state.spec.replicas"},
		{TargetPath: "ref.name", SourceJSONPath: "$.input.name"},
		{TargetPath: "$.second", SourceJSONPath: "$.pre_state.list[1]"},
		{TargetPath: "nullable", SourceJSONPath: "$.pre_state.labels.a"},
	}, env)
	if err != nil {
		t.Fatal(err)
	}
	if got["replicas"] != 3.0 || got["second"] != "y" || got["ref"].(map[string]any)["name"] != "web" {
		t.Fatalf("args %v", got)
	}
	if v, ok := got["nullable"]; !ok || v != nil {
		t.Fatalf("explicit null must be carried: %v", got)
	}
	for name, src := range map[string]string{
		"missing":     "$.pre_state.nope",
		"wildcard":    "$.pre_state.list[*]",
		"no root":     "$.other",
		"missing idx": "$.pre_state.list[9]",
	} {
		_, err := CompensationArgs([]ooc.ParamMapping{{TargetPath: "x", SourceJSONPath: src}}, env)
		if !errors.Is(err, ErrCompensationParameters) {
			t.Fatalf("%s: want ErrCompensationParameters, got %v", name, err)
		}
	}
}
