package ooc

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"strings"

	"github.com/santhosh-tekuri/jsonschema/v6"
	oocv1alpha1 "github.com/NurdauletDoszhanov/vtcp/spec/ooc/v1alpha1"
)

const (
	// SchemaBaseURI is the canonical $id prefix for OOC v1alpha1 JSON Schemas.
	SchemaBaseURI = "https://vtcp.io/schemas/ooc/v1alpha1/"

	SchemaToolReversibility = "tool-reversibility.json"
	SchemaPlatformContract  = "platform-contract.json"
	SchemaDiagnosisEnvelope = "diagnosis-envelope.json"
	SchemaAuditRecord       = "audit-record.json"
)

// GenesisPrevHash is the 64-hex-zero prev_hash used for sequence 0 audit records.
var GenesisPrevHash = strings.Repeat("0", 64)

// Validator compiles and holds all embedded OOC v1alpha1 Draft 2020-12 JSON Schemas.
// Once constructed via NewValidator, Validator is safe for concurrent validation calls.
type Validator struct {
	schemas map[string]*jsonschema.Schema
}

// NewValidator loads and compiles all embedded OOC v1alpha1 JSON Schemas with
// Draft 2020-12 semantics and strict format assertions enabled.
func NewValidator() (*Validator, error) {
	compiler := jsonschema.NewCompiler()
	compiler.DefaultDraft(jsonschema.Draft2020)
	compiler.AssertFormat()

	entries, err := fs.ReadDir(oocv1alpha1.Schemas, ".")
	if err != nil {
		return nil, fmt.Errorf("read embedded OOC schemas: %w", err)
	}

	var names []string
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		raw, err := fs.ReadFile(oocv1alpha1.Schemas, entry.Name())
		if err != nil {
			return nil, fmt.Errorf("read schema %s: %w", entry.Name(), err)
		}
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
		if err != nil {
			return nil, fmt.Errorf("parse schema %s: %w", entry.Name(), err)
		}
		uri := SchemaBaseURI + entry.Name()
		if err := compiler.AddResource(uri, doc); err != nil {
			return nil, fmt.Errorf("register schema %s: %w", entry.Name(), err)
		}
		names = append(names, entry.Name())
	}

	if len(names) == 0 {
		return nil, errors.New("no embedded OOC JSON schemas found")
	}

	compiled := make(map[string]*jsonschema.Schema, len(names))
	for _, name := range names {
		sch, err := compiler.Compile(SchemaBaseURI + name)
		if err != nil {
			return nil, fmt.Errorf("compile schema %s: %w", name, err)
		}
		compiled[name] = sch
	}

	return &Validator{schemas: compiled}, nil
}

// ValidateBytes validates raw JSON bytes against the named OOC v1alpha1 schema.
func (v *Validator) ValidateBytes(schemaName string, raw []byte) error {
	if v == nil {
		return errors.New("ooc validator is nil")
	}
	sch, ok := v.schemas[schemaName]
	if !ok {
		return fmt.Errorf("unknown OOC schema %q", schemaName)
	}
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		return fmt.Errorf("unmarshal JSON instance for %s: %w", schemaName, err)
	}
	if err := sch.Validate(inst); err != nil {
		return fmt.Errorf("schema %s validation failed: %w", schemaName, err)
	}
	return nil
}

func (v *Validator) validateStruct(schemaName string, val any) error {
	raw, err := json.Marshal(val)
	if err != nil {
		return fmt.Errorf("marshal %s: %w", schemaName, err)
	}
	return v.ValidateBytes(schemaName, raw)
}

// ValidateToolReversibility validates a ToolReversibility contract.
func (v *Validator) ValidateToolReversibility(tr ToolReversibility) error {
	return v.validateStruct(SchemaToolReversibility, tr)
}

// ValidatePlatformContract validates a PlatformContract resource.
func (v *Validator) ValidatePlatformContract(pc PlatformContract) error {
	return v.validateStruct(SchemaPlatformContract, pc)
}

// ValidateDiagnosisEnvelope validates a DiagnosisEnvelope payload.
func (v *Validator) ValidateDiagnosisEnvelope(de DiagnosisEnvelope) error {
	return v.validateStruct(SchemaDiagnosisEnvelope, de)
}

// ValidateAuditRecord validates an AuditRecord entry.
func (v *Validator) ValidateAuditRecord(rec AuditRecord) error {
	return v.validateStruct(SchemaAuditRecord, rec)
}

// auditHashPayload mirrors AuditRecord in fixed field order excluding Hash so
// ComputeAuditHash produces a deterministic SHA-256 digest over all fields.
type auditHashPayload struct {
	Seq                int                `json:"seq"`
	Timestamp          string             `json:"timestamp"`
	PrevHash           string             `json:"prev_hash"`
	TxID               string             `json:"tx_id"`
	StepK              int                `json:"step_k"`
	SpiffeID           string             `json:"spiffe_id"`
	ActorChain         []string           `json:"actor_chain"`
	Audience           string             `json:"audience"`
	ToolName           string             `json:"tool_name"`
	ReversibilityClass ReversibilityClass `json:"reversibility_class"`
	PreMu              float64            `json:"pre_mu"`
	PostMu             float64            `json:"post_mu"`
	ApprovalRef        string             `json:"approval_ref"`
	Outcome            AuditOutcome       `json:"outcome"`
}

// ComputeAuditHash computes the canonical SHA-256 hex digest for rec:
// SHA256(rec.PrevHash + "|" + canonicalJSON(rec without Hash)).
func ComputeAuditHash(rec AuditRecord) (string, error) {
	payload := auditHashPayload{
		Seq:                rec.Seq,
		Timestamp:          rec.Timestamp,
		PrevHash:           rec.PrevHash,
		TxID:               rec.TxID,
		StepK:              rec.StepK,
		SpiffeID:           rec.SpiffeID,
		ActorChain:         rec.ActorChain,
		Audience:           rec.Audience,
		ToolName:           rec.ToolName,
		ReversibilityClass: rec.ReversibilityClass,
		PreMu:              rec.PreMu,
		PostMu:             rec.PostMu,
		ApprovalRef:        rec.ApprovalRef,
		Outcome:            rec.Outcome,
	}
	canonical, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("marshal canonical audit payload: %w", err)
	}
	h := sha256.New()
	h.Write([]byte(rec.PrevHash))
	h.Write([]byte("|"))
	h.Write(canonical)
	return hex.EncodeToString(h.Sum(nil)), nil
}

// VerifyAuditChain validates a complete audit chain starting from genesis
// (seq == 0 and prev_hash == GenesisPrevHash), enforces contiguous sequence
// numbers, verifies prev_hash continuity, and recomputes every SHA-256 digest.
func (v *Validator) VerifyAuditChain(records []AuditRecord) error {
	return v.verifyAuditChain(records, 0, GenesisPrevHash)
}

// VerifyAuditChainFrom validates a contiguous audit chain slice anchored at
// expectedStartSeq and expectedPrevHash, enforcing schema validity, sequence
// contiguity, prev_hash continuity, and recomputed SHA-256 digests.
func (v *Validator) VerifyAuditChainFrom(records []AuditRecord, expectedStartSeq uint64, expectedPrevHash string) error {
	return v.verifyAuditChain(records, expectedStartSeq, expectedPrevHash)
}

func (v *Validator) verifyAuditChain(records []AuditRecord, expectedStartSeq uint64, expectedPrevHash string) error {
	if v == nil {
		return errors.New("ooc validator is nil")
	}
	if len(records) == 0 {
		return errors.New("audit chain is empty")
	}
	for i, rec := range records {
		if err := v.ValidateAuditRecord(rec); err != nil {
			return fmt.Errorf("record[%d] schema invalid: %w", i, err)
		}
		if i == 0 {
			if rec.Seq < 0 || uint64(rec.Seq) != expectedStartSeq {
				return fmt.Errorf("record[0] start seq mismatch: got %d, want %d", rec.Seq, expectedStartSeq)
			}
			if rec.PrevHash != expectedPrevHash {
				return fmt.Errorf("record[0] prev_hash anchor mismatch: got %q, want %q", rec.PrevHash, expectedPrevHash)
			}
		} else {
			prev := records[i-1]
			if rec.Seq != prev.Seq+1 {
				return fmt.Errorf("record[%d] non-contiguous seq: got %d, want %d", i, rec.Seq, prev.Seq+1)
			}
			if rec.PrevHash != prev.Hash {
				return fmt.Errorf("record[%d] prev_hash link broken: got %q, want %q", i, rec.PrevHash, prev.Hash)
			}
		}
		expectedHash, err := ComputeAuditHash(rec)
		if err != nil {
			return fmt.Errorf("record[%d] compute hash: %w", i, err)
		}
		if rec.Hash != expectedHash {
			return fmt.Errorf("record[%d] hash tampering detected: got %q, want %q", i, rec.Hash, expectedHash)
		}
	}
	return nil
}
