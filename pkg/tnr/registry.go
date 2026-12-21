package tnr

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"

	"github.com/theory/jsonpath"
	"github.com/NurdauletDoszhanov/vtcp/pkg/ooc"
)

var sourcePathRoot = regexp.MustCompile(`^\$\.(pre_state|input|output)([.\[]|$)`)

// Registry is the ChronoMCP reversibility registry. Tools that are not
// registered are "unknown" and fail closed.
type Registry struct {
	mu    sync.RWMutex
	tools map[string]ooc.ToolReversibility
	v     *ooc.Validator
}

// NewRegistry returns an empty registry.
func NewRegistry() (*Registry, error) {
	v, err := ooc.NewValidator()
	if err != nil {
		return nil, err
	}
	return &Registry{tools: map[string]ooc.ToolReversibility{}, v: v}, nil
}

// ParseSourcePath compiles a compensation source path. It must be a singular
// RFC 9535 query (no wildcards, slices, filters or descendants) rooted at
// $.pre_state, $.input or $.output of the step envelope.
func ParseSourcePath(src string) (*jsonpath.Path, error) {
	if !sourcePathRoot.MatchString(src) {
		return nil, fmt.Errorf("source_jsonpath %q must start with $.pre_state, $.input or $.output", src)
	}
	p, err := jsonpath.Parse(src)
	if err != nil {
		return nil, fmt.Errorf("source_jsonpath %q: %w", src, err)
	}
	if p.Query().Singular() == nil {
		return nil, fmt.Errorf("source_jsonpath %q is not a singular query", src)
	}
	return p, nil
}

// splitTarget turns a param target_path ("replicas", "spec.size" or "$.spec.size")
// into object keys. Array indexes are not supported in compensation targets.
func splitTarget(t string) ([]string, error) {
	t = strings.TrimPrefix(t, "$.")
	if t == "" || strings.ContainsAny(t, "[]$'\"") {
		return nil, fmt.Errorf("target_path %q: only dotted object keys are supported", t)
	}
	segs := strings.Split(t, ".")
	for _, s := range segs {
		if s == "" {
			return nil, fmt.Errorf("target_path %q has an empty segment", t)
		}
	}
	return segs, nil
}

// Register validates and stores a declaration. Rules beyond the OOC schema:
// compensable needs an inverse tool and >=1 mapping whose source paths and
// targets all compile and whose targets are unique; irreversible must set
// requires_approval; other classes must not declare compensation.
func (r *Registry) Register(tr ooc.ToolReversibility) error {
	if err := r.v.ValidateToolReversibility(tr); err != nil {
		return fmt.Errorf("tnr: register %q: %w", tr.ToolName, err)
	}
	switch tr.ReversibilityClass {
	case ooc.ReversibilityCompensable:
		if tr.InverseTool == "" || len(tr.ParamMapping) == 0 {
			return fmt.Errorf("tnr: register %q: compensable needs inverse_tool and param_mapping", tr.ToolName)
		}
		var targets []string
		for _, m := range tr.ParamMapping {
			if _, err := ParseSourcePath(m.SourceJSONPath); err != nil {
				return fmt.Errorf("tnr: register %q: %w", tr.ToolName, err)
			}
			segs, err := splitTarget(m.TargetPath)
			if err != nil {
				return fmt.Errorf("tnr: register %q: %w", tr.ToolName, err)
			}
			k := strings.Join(segs, ".")
			for _, o := range targets {
				if o == k || strings.HasPrefix(o, k+".") || strings.HasPrefix(k, o+".") {
					return fmt.Errorf("tnr: register %q: target_path %q conflicts with %q", tr.ToolName, k, o)
				}
			}
			targets = append(targets, k)
		}
	case ooc.ReversibilityIrreversible:
		if !tr.RequiresApproval {
			return fmt.Errorf("tnr: register %q: irreversible tools must set requires_approval", tr.ToolName)
		}
		fallthrough
	default:
		if tr.InverseTool != "" || len(tr.ParamMapping) > 0 {
			return fmt.Errorf("tnr: register %q: class %s must not declare compensation", tr.ToolName, tr.ReversibilityClass)
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, dup := r.tools[tr.ToolName]; dup {
		return fmt.Errorf("tnr: register %q: already registered", tr.ToolName)
	}
	r.tools[tr.ToolName] = tr
	return nil
}

// Lookup returns the declaration of name.
func (r *Registry) Lookup(name string) (ooc.ToolReversibility, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	t, ok := r.tools[name]
	return t, ok
}

// Class returns the reversibility of name; unregistered tools are unknown.
func (r *Registry) Class(name string) ooc.ReversibilityClass {
	if t, ok := r.Lookup(name); ok {
		return t.ReversibilityClass
	}
	return ooc.ReversibilityUnknown
}

// Validate checks cross references: every inverse tool must be registered and
// must itself be a known tool. Call it after all registrations (NewEngine does).
func (r *Registry) Validate() error {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var errs []error
	for _, t := range r.tools {
		if t.ReversibilityClass != ooc.ReversibilityCompensable {
			continue
		}
		inv, ok := r.tools[t.InverseTool]
		if !ok || inv.ReversibilityClass == ooc.ReversibilityUnknown {
			errs = append(errs, fmt.Errorf("tnr: %q inverse tool %q is not a registered known tool", t.ToolName, t.InverseTool))
		}
	}
	return errors.Join(errs...)
}

// CompensationArgs resolves the inverse-call arguments from the step envelope
// (as JSON-decoded `any`) using only static JSONPath lookups. Every path must
// select exactly one node; anything else is an error (no defaults, no LLM).
func CompensationArgs(mappings []ooc.ParamMapping, envelope any) (map[string]any, error) {
	out := map[string]any{}
	for _, m := range mappings {
		p, err := ParseSourcePath(m.SourceJSONPath)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrCompensationParameters, err)
		}
		nodes := p.Select(envelope)
		if len(nodes) != 1 {
			return nil, fmt.Errorf("%w: %s selected %d nodes, want exactly 1", ErrCompensationParameters, m.SourceJSONPath, len(nodes))
		}
		segs, err := splitTarget(m.TargetPath)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrCompensationParameters, err)
		}
		cur := out
		for _, s := range segs[:len(segs)-1] {
			next, ok := cur[s].(map[string]any)
			if !ok {
				next = map[string]any{}
				cur[s] = next
			}
			cur = next
		}
		cur[segs[len(segs)-1]] = nodes[0]
	}
	return out, nil
}
