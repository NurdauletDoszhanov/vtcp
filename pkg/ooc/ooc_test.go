package ooc_test

import (
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/NurdauletDoszhanov/vtcp/pkg/ooc"
)

func floatPtr(v float64) *float64 {
	return &v
}

func TestValidatorCompilesAllEmbeddedSchemas(t *testing.T) {
	v, err := ooc.NewValidator()
	if err != nil {
		t.Fatalf("NewValidator() unexpected error: %v", err)
	}
	for _, name := range []string{
		ooc.SchemaToolReversibility,
		ooc.SchemaPlatformContract,
		ooc.SchemaDiagnosisEnvelope,
		ooc.SchemaAuditRecord,
	} {
		// Ensure every expected schema name is registered (invalid empty object fails with schema error, not unknown schema).
		err := v.ValidateBytes(name, []byte(`{}`))
		if err == nil {
			t.Fatalf("expected empty object to fail schema %s", name)
		}
		if strings.Contains(err.Error(), "unknown OOC schema") {
			t.Fatalf("schema %s was not compiled: %v", name, err)
		}
	}
}

func TestToolReversibilityValidation(t *testing.T) {
	v, err := ooc.NewValidator()
	if err != nil {
		t.Fatalf("NewValidator() failed: %v", err)
	}

	tests := []struct {
		name    string
		input   ooc.ToolReversibility
		wantErr bool
	}{
		{
			name: "case1_readonly_valid",
			input: ooc.ToolReversibility{
				ToolName:           "k8s_get_pods",
				Version:            "1.0.0",
				ReversibilityClass: ooc.ReversibilityReadonly,
				RequiresApproval:   false,
				RiskTier:           ooc.RiskLow,
			},
			wantErr: false,
		},
		{
			name: "case2_compensable_valid",
			input: ooc.ToolReversibility{
				ToolName:           "k8s_scale_deployment",
				Version:            "v1.2.0",
				ReversibilityClass: ooc.ReversibilityCompensable,
				InverseTool:        "k8s_scale_deployment",
				ParamMapping: []ooc.ParamMapping{
					{TargetPath: "spec.replicas", SourceJSONPath: "$.checkpoint.spec.replicas"},
				},
				CheckpointFields: []string{"spec.replicas"},
				RequiresApproval: false,
				RiskTier:         ooc.RiskMedium,
			},
			wantErr: false,
		},
		{
			name: "case3_compensable_missing_inverse_tool",
			input: ooc.ToolReversibility{
				ToolName:           "k8s_scale_deployment",
				Version:            "1.0.0",
				ReversibilityClass: ooc.ReversibilityCompensable,
				ParamMapping: []ooc.ParamMapping{
					{TargetPath: "spec.replicas", SourceJSONPath: "$.checkpoint.spec.replicas"},
				},
				RequiresApproval: false,
				RiskTier:         ooc.RiskMedium,
			},
			wantErr: true,
		},
		{
			name: "case4_compensable_empty_param_mapping",
			input: ooc.ToolReversibility{
				ToolName:           "k8s_apply_manifest",
				Version:            "1.0.0",
				ReversibilityClass: ooc.ReversibilityCompensable,
				InverseTool:        "k8s_delete_manifest",
				ParamMapping:       []ooc.ParamMapping{},
				RequiresApproval:   false,
				RiskTier:           ooc.RiskMedium,
			},
			wantErr: true,
		},
		{
			name: "case5a_jsonpath_filter_rejected",
			input: ooc.ToolReversibility{
				ToolName:           "k8s_patch_svc",
				Version:            "1.0.0",
				ReversibilityClass: ooc.ReversibilityCompensable,
				InverseTool:        "k8s_patch_svc",
				ParamMapping: []ooc.ParamMapping{
					{TargetPath: "spec.ports", SourceJSONPath: "$.items[?(@.name=='db')]"},
				},
				RequiresApproval: false,
				RiskTier:         ooc.RiskLow,
			},
			wantErr: true,
		},
		{
			name: "case5b_jsonpath_recursive_descent_rejected",
			input: ooc.ToolReversibility{
				ToolName:           "k8s_patch_svc",
				Version:            "1.0.0",
				ReversibilityClass: ooc.ReversibilityCompensable,
				InverseTool:        "k8s_patch_svc",
				ParamMapping: []ooc.ParamMapping{
					{TargetPath: "spec.secret", SourceJSONPath: "$..secret"},
				},
				RequiresApproval: false,
				RiskTier:         ooc.RiskLow,
			},
			wantErr: true,
		},
		{
			name: "case5c_shell_injection_rejected",
			input: ooc.ToolReversibility{
				ToolName:           "k8s_patch_svc",
				Version:            "1.0.0",
				ReversibilityClass: ooc.ReversibilityCompensable,
				InverseTool:        "k8s_patch_svc",
				ParamMapping: []ooc.ParamMapping{
					{TargetPath: "spec.cmd", SourceJSONPath: "$(rm -rf /)"},
				},
				RequiresApproval: false,
				RiskTier:         ooc.RiskLow,
			},
			wantErr: true,
		},
		{
			name: "case5d_missing_dollar_root_rejected",
			input: ooc.ToolReversibility{
				ToolName:           "k8s_patch_svc",
				Version:            "1.0.0",
				ReversibilityClass: ooc.ReversibilityCompensable,
				InverseTool:        "k8s_patch_svc",
				ParamMapping: []ooc.ParamMapping{
					{TargetPath: "spec.replicas", SourceJSONPath: "spec.replicas"},
				},
				RequiresApproval: false,
				RiskTier:         ooc.RiskLow,
			},
			wantErr: true,
		},
		{
			name: "case6_bracket_quoted_k8s_label_valid",
			input: ooc.ToolReversibility{
				ToolName:           "k8s_label_pod",
				Version:            "1.0.0",
				ReversibilityClass: ooc.ReversibilityCompensable,
				InverseTool:        "k8s_label_pod",
				ParamMapping: []ooc.ParamMapping{
					{TargetPath: "$.metadata.labels['vtcp.io/contract']", SourceJSONPath: "$.metadata.labels['vtcp.io/contract']"},
				},
				RequiresApproval: false,
				RiskTier:         ooc.RiskLow,
			},
			wantErr: false,
		},
		{
			name: "case7a_unknown_without_approval_fail_closed",
			input: ooc.ToolReversibility{
				ToolName:           "custom_tool",
				Version:            "1.0.0",
				ReversibilityClass: ooc.ReversibilityUnknown,
				RequiresApproval:   false,
				RiskTier:           ooc.RiskLow,
			},
			wantErr: true,
		},
		{
			name: "case7b_irreversible_without_approval_fail_closed",
			input: ooc.ToolReversibility{
				ToolName:           "k8s_delete_pvc",
				Version:            "1.0.0",
				ReversibilityClass: ooc.ReversibilityIrreversible,
				RequiresApproval:   false,
				RiskTier:           ooc.RiskLow,
			},
			wantErr: true,
		},
		{
			name: "case8_critical_tier_without_approval_rejected",
			input: ooc.ToolReversibility{
				ToolName:           "k8s_scale_deployment",
				Version:            "1.0.0",
				ReversibilityClass: ooc.ReversibilityCompensable,
				InverseTool:        "k8s_scale_deployment",
				ParamMapping: []ooc.ParamMapping{
					{TargetPath: "spec.replicas", SourceJSONPath: "$.checkpoint.spec.replicas"},
				},
				RequiresApproval: false,
				RiskTier:         ooc.RiskCritical,
			},
			wantErr: true,
		},
		{
			name: "case8b_irreversible_with_approval_valid",
			input: ooc.ToolReversibility{
				ToolName:           "k8s_delete_pvc",
				Version:            "1.0.0",
				ReversibilityClass: ooc.ReversibilityIrreversible,
				RequiresApproval:   true,
				RiskTier:           ooc.RiskCritical,
			},
			wantErr: false,
		},
		{
			name: "case8c_readonly_shell_inverse_tool_rejected",
			input: ooc.ToolReversibility{
				ToolName:           "k8s_get_pods",
				Version:            "1.0.0",
				ReversibilityClass: ooc.ReversibilityReadonly,
				InverseTool:        "$(rm -rf /)",
				RequiresApproval:   false,
				RiskTier:           ooc.RiskLow,
			},
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := v.ValidateToolReversibility(tc.input)
			if (err != nil) != tc.wantErr {
				t.Fatalf("ValidateToolReversibility() err = %v, wantErr = %v", err, tc.wantErr)
			}
		})
	}

	t.Run("case8d_readonly_empty_inverse_tool_raw_rejected", func(t *testing.T) {
		raw := []byte(`{"tool_name":"k8s_get_pods","version":"1.0.0","reversibility_class":"readonly","inverse_tool":"","requires_approval":false,"risk_tier":"low"}`)
		if err := v.ValidateBytes(ooc.SchemaToolReversibility, raw); err == nil {
			t.Fatal("expected empty inverse_tool on readonly tool to be rejected")
		}
	})

	t.Run("case8e_trailing_newline_vectors_rejected", func(t *testing.T) {
		vectors := []struct {
			name string
			tr   ooc.ToolReversibility
		}{
			{
				name: "tool_name_newline",
				tr: ooc.ToolReversibility{
					ToolName:           "k8s_get_pods\n",
					Version:            "1.0.0",
					ReversibilityClass: ooc.ReversibilityReadonly,
					RequiresApproval:   false,
					RiskTier:           ooc.RiskLow,
				},
			},
			{
				name: "version_newline",
				tr: ooc.ToolReversibility{
					ToolName:           "k8s_get_pods",
					Version:            "1.0.0\n",
					ReversibilityClass: ooc.ReversibilityReadonly,
					RequiresApproval:   false,
					RiskTier:           ooc.RiskLow,
				},
			},
			{
				name: "source_jsonpath_newline",
				tr: ooc.ToolReversibility{
					ToolName:           "k8s_scale_deployment",
					Version:            "1.0.0",
					ReversibilityClass: ooc.ReversibilityCompensable,
					InverseTool:        "k8s_scale_deployment",
					ParamMapping: []ooc.ParamMapping{
						{TargetPath: "spec.replicas", SourceJSONPath: "$.checkpoint.spec.replicas\n"},
					},
					RequiresApproval: false,
					RiskTier:         ooc.RiskMedium,
				},
			},
			{
				name: "target_path_newline",
				tr: ooc.ToolReversibility{
					ToolName:           "k8s_scale_deployment",
					Version:            "1.0.0",
					ReversibilityClass: ooc.ReversibilityCompensable,
					InverseTool:        "k8s_scale_deployment",
					ParamMapping: []ooc.ParamMapping{
						{TargetPath: "spec.replicas\n", SourceJSONPath: "$.checkpoint.spec.replicas"},
					},
					RequiresApproval: false,
					RiskTier:         ooc.RiskMedium,
				},
			},
			{
				name: "inverse_tool_newline",
				tr: ooc.ToolReversibility{
					ToolName:           "k8s_scale_deployment",
					Version:            "1.0.0",
					ReversibilityClass: ooc.ReversibilityCompensable,
					InverseTool:        "k8s_scale_deployment\n",
					ParamMapping: []ooc.ParamMapping{
						{TargetPath: "spec.replicas", SourceJSONPath: "$.checkpoint.spec.replicas"},
					},
					RequiresApproval: false,
					RiskTier:         ooc.RiskMedium,
				},
			},
		}
		for _, vec := range vectors {
			t.Run(vec.name, func(t *testing.T) {
				if err := v.ValidateToolReversibility(vec.tr); err == nil {
					t.Fatalf("expected trailing-newline vector %s to fail", vec.name)
				}
			})
		}
	})
}

func basePlatformContract(workload ooc.WorkloadType) ooc.PlatformContract {
	slo := ooc.SLOSpec{
		Availability: 99.9,
		P99Ms:        floatPtr(150),
	}
	if workload == ooc.WorkloadAIInference {
		slo = ooc.SLOSpec{
			Availability: 99.5,
			TTFTMs:       floatPtr(250),
		}
	}
	return ooc.PlatformContract{
		APIVersion: "vtcp.io/v1alpha1",
		Kind:       "PlatformContract",
		Metadata: ooc.PlatformContractMetadata{
			Name:      "orders-api",
			Namespace: "payments",
			Labels: map[string]string{
				"vtcp.io/contract":      "orders-api",
				"vtcp.io/workload-type": string(workload),
				"vtcp.io/cost-center":   "cc-1042",
			},
		},
		Spec: ooc.PlatformContractSpec{
			WorkloadType: workload,
			SLO:          slo,
			Security: ooc.SecuritySpec{
				RuntimeClass:      "gvisor",
				ZeroStaticSecrets: true,
				EgressAllowlist:   []string{"10.96.0.0/12", "api.internal.svc:443"},
			},
			Budget: ooc.BudgetSpec{
				MonthlyCapUSD:     500,
				AlertThresholdPct: 80,
			},
		},
	}
}

func TestPlatformContractValidation(t *testing.T) {
	v, err := ooc.NewValidator()
	if err != nil {
		t.Fatalf("NewValidator() failed: %v", err)
	}

	t.Run("case9a_valid_microservice", func(t *testing.T) {
		if err := v.ValidatePlatformContract(basePlatformContract(ooc.WorkloadMicroservice)); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("case9b_valid_ai_inference", func(t *testing.T) {
		if err := v.ValidatePlatformContract(basePlatformContract(ooc.WorkloadAIInference)); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("case9c_valid_stateful_db", func(t *testing.T) {
		if err := v.ValidatePlatformContract(basePlatformContract(ooc.WorkloadStatefulDB)); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("case9d_valid_sandbox", func(t *testing.T) {
		if err := v.ValidatePlatformContract(basePlatformContract(ooc.WorkloadSandbox)); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("case10_ai_inference_missing_ttft_ms", func(t *testing.T) {
		pc := basePlatformContract(ooc.WorkloadAIInference)
		pc.Spec.SLO = ooc.SLOSpec{Availability: 99.9, P99Ms: floatPtr(200)}
		if err := v.ValidatePlatformContract(pc); err == nil {
			t.Fatal("expected ai-inference without ttft_ms to fail")
		}
	})

	t.Run("case11_label_spec_workload_mismatch", func(t *testing.T) {
		pc := basePlatformContract(ooc.WorkloadMicroservice)
		pc.Metadata.Labels["vtcp.io/workload-type"] = string(ooc.WorkloadSandbox)
		if err := v.ValidatePlatformContract(pc); err == nil {
			t.Fatal("expected workload label mismatch to fail")
		}
	})

	t.Run("case12_missing_cost_center_label", func(t *testing.T) {
		pc := basePlatformContract(ooc.WorkloadMicroservice)
		delete(pc.Metadata.Labels, "vtcp.io/cost-center")
		if err := v.ValidatePlatformContract(pc); err == nil {
			t.Fatal("expected missing vtcp.io/cost-center label to fail")
		}
	})

	t.Run("case13a_conditional_runtime_class", func(t *testing.T) {
		for _, wt := range []ooc.WorkloadType{
			ooc.WorkloadMicroservice,
			ooc.WorkloadStatefulDB,
			ooc.WorkloadAIInference,
		} {
			pc := basePlatformContract(wt)
			pc.Spec.Security.RuntimeClass = "runc"
			if err := v.ValidatePlatformContract(pc); err != nil {
				t.Fatalf("expected non-sandbox workload %s with runc to pass, got: %v", wt, err)
			}
		}

		sandboxRunc := basePlatformContract(ooc.WorkloadSandbox)
		sandboxRunc.Spec.Security.RuntimeClass = "runc"
		if err := v.ValidatePlatformContract(sandboxRunc); err == nil {
			t.Fatal("expected sandbox workload with runtime_class=runc to fail")
		}

		for _, wt := range []ooc.WorkloadType{ooc.WorkloadMicroservice, ooc.WorkloadSandbox} {
			for _, badRC := range []string{"", "kata"} {
				pc := basePlatformContract(wt)
				pc.Spec.Security.RuntimeClass = badRC
				if err := v.ValidatePlatformContract(pc); err == nil {
					t.Fatalf("expected workload %s with invalid runtime_class %q to fail", wt, badRC)
				}
			}
		}

		for _, partial := range []string{`{}`, `{"spec":{}}`} {
			err := v.ValidateBytes(ooc.SchemaPlatformContract, []byte(partial))
			if err == nil {
				t.Fatalf("expected partial payload %s to fail", partial)
			}
			if strings.Contains(err.Error(), "runtime_class") || strings.Contains(err.Error(), "gvisor") {
				t.Fatalf("partial payload %s triggered spurious sandbox runtime_class error: %v", partial, err)
			}
		}

		missingSecurity := []byte(`{"apiVersion":"vtcp.io/v1alpha1","kind":"PlatformContract","metadata":{"name":"sb","namespace":"ns","labels":{"vtcp.io/contract":"sb","vtcp.io/workload-type":"sandbox","vtcp.io/cost-center":"cc-1"}},"spec":{"workload_type":"sandbox","slo":{"availability":99.9,"p99_ms":100},"budget":{"monthly_cap_usd":100,"alert_threshold_pct":80}}}`)
		if err := v.ValidateBytes(ooc.SchemaPlatformContract, missingSecurity); err == nil {
			t.Fatal("expected sandbox missing spec.security to fail")
		}

		missingRC := []byte(`{"apiVersion":"vtcp.io/v1alpha1","kind":"PlatformContract","metadata":{"name":"sb","namespace":"ns","labels":{"vtcp.io/contract":"sb","vtcp.io/workload-type":"sandbox","vtcp.io/cost-center":"cc-1"}},"spec":{"workload_type":"sandbox","slo":{"availability":99.9,"p99_ms":100},"security":{"zero_static_secrets":true,"egress_allowlist":["10.96.0.0/12"]},"budget":{"monthly_cap_usd":100,"alert_threshold_pct":80}}}`)
		if err := v.ValidateBytes(ooc.SchemaPlatformContract, missingRC); err == nil {
			t.Fatal("expected sandbox missing spec.security.runtime_class to fail")
		}
	})

	t.Run("case13b_zero_static_secrets_false_rejected", func(t *testing.T) {
		pc := basePlatformContract(ooc.WorkloadMicroservice)
		pc.Spec.Security.ZeroStaticSecrets = false
		if err := v.ValidatePlatformContract(pc); err == nil {
			t.Fatal("expected zero_static_secrets=false to fail")
		}
	})

	t.Run("case13c_wildcard_egress_rejected", func(t *testing.T) {
		wildcards := []string{
			"0.0.0.0/0",
			"0.0.0.0/00",
			"::/0",
			"0:0:0:0:0:0:0:0/0",
			"0000:0000:0000:0000:0000:0000:0000:0000/0",
			"::ffff:0.0.0.0/0",
			"::ffff:0:0/0",
			"0::/0",
			"::0/0",
			"::ffff:0.0.0.0/96",
			"0:0:0:0:0:ffff::/96",
			"0000:0000:0000:0000:0000:ffff::/96",
			"0:0:0:0:0:ffff:0::/96",
			"0:0:0:0:0:ffff::/64",
			"0:0:0:0:0:ffff::/32",
			"0:0:0:0:0:ffff::/80",
			"0:0:0:0:0:ffff::",
			"::ffff:0.0.0.0/096",
			"::ffff:0:0/096",
			"0:0:0:0:0:0:0.0.0.0/96",
			"::0.0.0.0/96",
			"::0.0.0.0/096",
			"::0.0.0.0",
			"10.0.0.0/8\n",
		}
		for _, cidr := range wildcards {
			pc := basePlatformContract(ooc.WorkloadMicroservice)
			pc.Spec.Security.EgressAllowlist = []string{cidr}
			if err := v.ValidatePlatformContract(pc); err == nil {
				t.Fatalf("expected wildcard/newline egress %q to fail", cidr)
			}
		}

		// Valid CIDRs and host:port entries must still pass.
		pcValid := basePlatformContract(ooc.WorkloadMicroservice)
		pcValid.Spec.Security.EgressAllowlist = []string{
			"0:0:0:0:0:ffff::1/128",
			"::ffff:10.0.0.0/104",
			"64:ff9b::/96",
			"::1/128",
			"2001:db8::/32",
			"10.0.0.0/8",
			"192.168.1.0/24",
			"api.github.com:443",
			"otel-collector.vtcp.svc:4317",
		}
		if err := v.ValidatePlatformContract(pcValid); err != nil {
			t.Fatalf("expected valid egress allowlist to pass, got: %v", err)
		}
	})

	t.Run("case14_budget_bounds_rejected", func(t *testing.T) {
		pcZero := basePlatformContract(ooc.WorkloadMicroservice)
		pcZero.Spec.Budget.MonthlyCapUSD = 0
		if err := v.ValidatePlatformContract(pcZero); err == nil {
			t.Fatal("expected monthly_cap_usd=0 to fail")
		}

		pcPct := basePlatformContract(ooc.WorkloadMicroservice)
		pcPct.Spec.Budget.AlertThresholdPct = 105
		if err := v.ValidatePlatformContract(pcPct); err == nil {
			t.Fatal("expected alert_threshold_pct=105 to fail")
		}
	})
}

func validDiagnosisEnvelope() ooc.DiagnosisEnvelope {
	return ooc.DiagnosisEnvelope{
		IncidentID:     "inc-20261217-001",
		Timestamp:      "2026-12-17T17:00:00Z",
		SubgraphTokens: 1999,
		CausalPath: []ooc.CausalEdge{
			{
				NodeID:      "pod/payments-7d9c",
				Kind:        "Pod",
				EdgeType:    "CAUSES_LATENCY",
				EvidenceRef: "ch://otel_traces/trace-abc123",
			},
		},
		EpistemicStatus:    ooc.EpistemicVerified,
		Summary:            "CPU throttling on payments pod correlates with downstream p99 spike.",
		RejectedHypotheses: []string{"DNS NXDOMAIN surge rejected: 0 NXDOMAIN spans"},
		Recommendations:    []string{"Inspect container CPU limit and PSI cpu.some avg10"},
		EvidenceRefs:       []string{"ch://otel_traces/trace-abc123"},
	}
}

func TestDiagnosisEnvelopeValidation(t *testing.T) {
	v, err := ooc.NewValidator()
	if err != nil {
		t.Fatalf("NewValidator() failed: %v", err)
	}

	t.Run("case15_boundary_subgraph_tokens", func(t *testing.T) {
		okEnv := validDiagnosisEnvelope()
		okEnv.SubgraphTokens = 1999
		if err := v.ValidateDiagnosisEnvelope(okEnv); err != nil {
			t.Fatalf("expected 1999 tokens to be valid, got: %v", err)
		}

		tooLarge := validDiagnosisEnvelope()
		tooLarge.SubgraphTokens = 2000
		if err := v.ValidateDiagnosisEnvelope(tooLarge); err == nil {
			t.Fatal("expected subgraph_tokens=2000 to fail exclusiveMaximum")
		}

		neg := validDiagnosisEnvelope()
		neg.SubgraphTokens = -1
		if err := v.ValidateDiagnosisEnvelope(neg); err == nil {
			t.Fatal("expected subgraph_tokens=-1 to fail minimum")
		}
	})

	t.Run("case16_verified_empty_path_or_refs_rejected", func(t *testing.T) {
		noPath := validDiagnosisEnvelope()
		noPath.CausalPath = []ooc.CausalEdge{}
		if err := v.ValidateDiagnosisEnvelope(noPath); err == nil {
			t.Fatal("expected Verified with empty causal_path to fail")
		}

		noRefs := validDiagnosisEnvelope()
		noRefs.EvidenceRefs = []string{}
		if err := v.ValidateDiagnosisEnvelope(noRefs); err == nil {
			t.Fatal("expected Verified with empty evidence_refs to fail")
		}
	})

	t.Run("case17_inconclusive_empty_path_valid", func(t *testing.T) {
		inc := ooc.DiagnosisEnvelope{
			IncidentID:         "inc-20261217-002",
			Timestamp:          "2026-12-17T17:05:00Z",
			SubgraphTokens:     120,
			CausalPath:         []ooc.CausalEdge{},
			EpistemicStatus:    ooc.EpistemicInconclusive,
			Summary:            "Insufficient span coverage",
			RejectedHypotheses: []string{},
			Recommendations:    []string{"Enable namespace opt-in OBI label"},
			EvidenceRefs:       []string{},
		}
		if err := v.ValidateDiagnosisEnvelope(inc); err != nil {
			t.Fatalf("expected Inconclusive with empty causal_path to be valid, got: %v", err)
		}
	})

	t.Run("case18_bad_timestamp_rejected_by_assert_format", func(t *testing.T) {
		for _, ts := range []string{
			"2026-12-17 17:00:00",
			"2026-12-17T17:00:00Z\n",
			"2026-12-17T23:59:60Z",
			"2026-12-17t23:59:60Z",
			"0000-01-01T00:00:00Z",
		} {
			badTS := validDiagnosisEnvelope()
			badTS.Timestamp = ts
			if err := v.ValidateDiagnosisEnvelope(badTS); err == nil {
				t.Fatalf("expected invalid timestamp %q to fail", ts)
			}
		}
	})
}

func makeSignedAuditRecord(t *testing.T, seq int, prevHash string, rev ooc.ReversibilityClass, outcome ooc.AuditOutcome, approvalRef string) ooc.AuditRecord {
	t.Helper()
	rec := ooc.AuditRecord{
		Seq:                seq,
		Timestamp:          fmt.Sprintf("2026-12-17T17:10:%02dZ", seq),
		PrevHash:           prevHash,
		TxID:               "tx-20261217-001",
		StepK:              seq + 1,
		SpiffeID:           "spiffe://vtcp.local/ns/vtcp/sa/agent",
		ActorChain:         []string{"user:alice", "spiffe://vtcp.local/ns/vtcp/sa/agent"},
		Audience:           "https://vtcp-mcp-k8s.vtcp.svc",
		ToolName:           "k8s_scale_deployment",
		ReversibilityClass: rev,
		PreMu:              0.82,
		PostMu:             0.21,
		ApprovalRef:        approvalRef,
		Outcome:            outcome,
	}
	h, err := ooc.ComputeAuditHash(rec)
	if err != nil {
		t.Fatalf("ComputeAuditHash() failed: %v", err)
	}
	rec.Hash = h
	return rec
}

func TestAuditRecordValidationAndHashChain(t *testing.T) {
	v, err := ooc.NewValidator()
	if err != nil {
		t.Fatalf("NewValidator() failed: %v", err)
	}

	t.Run("case19_genesis_valid_and_chain_verification", func(t *testing.T) {
		r0 := makeSignedAuditRecord(t, 0, ooc.GenesisPrevHash, ooc.ReversibilityCompensable, ooc.OutcomeCommitted, "")
		r1 := makeSignedAuditRecord(t, 1, r0.Hash, ooc.ReversibilityReadonly, ooc.OutcomeCommitted, "")
		r2 := makeSignedAuditRecord(t, 2, r1.Hash, ooc.ReversibilityIrreversible, ooc.OutcomeCommitted, "ciba://req-9981")

		if err := v.VerifyAuditChain([]ooc.AuditRecord{r0, r1, r2}); err != nil {
			t.Fatalf("VerifyAuditChain() unexpected error: %v", err)
		}

		// Tamper with payload in r1 -> must fail hash check
		tamperedPayload := []ooc.AuditRecord{r0, r1, r2}
		tamperedPayload[1].PostMu = 0.99
		if err := v.VerifyAuditChain(tamperedPayload); err == nil {
			t.Fatal("expected VerifyAuditChain to detect payload tampering")
		}

		// Break prev_hash link -> must fail link check
		brokenLink := []ooc.AuditRecord{r0, r1, r2}
		brokenLink[2].PrevHash = strings.Repeat("b", 64)
		if err := v.VerifyAuditChain(brokenLink); err == nil {
			t.Fatal("expected VerifyAuditChain to detect broken prev_hash link")
		}

		// Gap in seq -> must fail seq check
		seqGap := []ooc.AuditRecord{r0, r1, r2}
		seqGap[2].Seq = 5
		if err := v.VerifyAuditChain(seqGap); err == nil {
			t.Fatal("expected VerifyAuditChain to detect seq gap")
		}

		// Empty chain -> must fail-closed
		if err := v.VerifyAuditChain(nil); err == nil {
			t.Fatal("expected empty chain to fail-closed")
		}

		// Truncated-head slice [r1, r2] or [r1] -> must fail VerifyAuditChain (must start at seq 0)
		if err := v.VerifyAuditChain([]ooc.AuditRecord{r1, r2}); err == nil {
			t.Fatal("expected VerifyAuditChain to reject truncated head [r1, r2]")
		}
		if err := v.VerifyAuditChain([]ooc.AuditRecord{r1}); err == nil {
			t.Fatal("expected VerifyAuditChain to reject truncated head [r1]")
		}

		// Forged non-genesis single record at seq=1 -> must fail VerifyAuditChain
		r1Bogus := makeSignedAuditRecord(t, 1, strings.Repeat("f", 64), ooc.ReversibilityReadonly, ooc.OutcomeCommitted, "")
		if err := v.VerifyAuditChain([]ooc.AuditRecord{r1Bogus}); err == nil {
			t.Fatal("expected VerifyAuditChain to reject non-genesis [r1Bogus]")
		}

		// VerifyAuditChainFrom succeeds with exact anchor (seq=1, prevHash=r0.Hash)
		if err := v.VerifyAuditChainFrom([]ooc.AuditRecord{r1, r2}, 1, r0.Hash); err != nil {
			t.Fatalf("VerifyAuditChainFrom() unexpected error with valid anchor: %v", err)
		}
		// VerifyAuditChainFrom fails with wrong start seq or wrong anchor prev_hash
		if err := v.VerifyAuditChainFrom([]ooc.AuditRecord{r1, r2}, 0, r0.Hash); err == nil {
			t.Fatal("expected VerifyAuditChainFrom to reject mismatched start seq")
		}
		if err := v.VerifyAuditChainFrom([]ooc.AuditRecord{r1, r2}, 1, strings.Repeat("f", 64)); err == nil {
			t.Fatal("expected VerifyAuditChainFrom to reject mismatched anchor prev_hash")
		}
	})

	t.Run("case20_invalid_spiffe_ids_rejected", func(t *testing.T) {
		badIDs := []string{
			"spiffe://vtcp.local",
			"spiffe://VTCP.LOCAL/a",
			"spiffe://vtcp.local/ns/../sa",
			"spiffe://vtcp.local/a?q=1",
			"https://vtcp.local/a",
		}
		for _, id := range badIDs {
			rec := makeSignedAuditRecord(t, 0, ooc.GenesisPrevHash, ooc.ReversibilityReadonly, ooc.OutcomeCommitted, "")
			rec.SpiffeID = id
			if err := v.ValidateAuditRecord(rec); err == nil {
				t.Fatalf("expected invalid SPIFFE ID %q to be rejected", id)
			}
		}
	})

	t.Run("case21_unknown_committed_and_irreversible_unapproved_rejected", func(t *testing.T) {
		unk := makeSignedAuditRecord(t, 0, ooc.GenesisPrevHash, ooc.ReversibilityUnknown, ooc.OutcomeCommitted, "")
		if err := v.ValidateAuditRecord(unk); err == nil {
			t.Fatal("expected unknown tool with outcome=committed to be rejected")
		}

		irr := makeSignedAuditRecord(t, 0, ooc.GenesisPrevHash, ooc.ReversibilityIrreversible, ooc.OutcomeCommitted, "")
		if err := v.ValidateAuditRecord(irr); err == nil {
			t.Fatal("expected irreversible committed without approval_ref to be rejected")
		}

		for _, ws := range []string{
			"",
			" ",
			"\t",
			" \n ",
			"\f",
			"\v",
			"\u00a0",
			"\u0085",
			"\u001c",
			"\u001d",
			"\u001e",
			"\u001f",
			"\u2028",
			"\u2029",
			"\ufeff",
			"ciba-req-42\n",
			"ciba-req-42\r",
		} {
			irrWS := makeSignedAuditRecord(t, 0, ooc.GenesisPrevHash, ooc.ReversibilityIrreversible, ooc.OutcomeCommitted, ws)
			if err := v.ValidateAuditRecord(irrWS); err == nil {
				t.Fatalf("expected irreversible committed with invalid approval_ref %q to be rejected", ws)
			}
		}

		for _, okRef := range []string{"ciba-req-42", "cli:alice#1", "ciba://req-9981"} {
			irrOK := makeSignedAuditRecord(t, 0, ooc.GenesisPrevHash, ooc.ReversibilityIrreversible, ooc.OutcomeCommitted, okRef)
			if err := v.ValidateAuditRecord(irrOK); err != nil {
				t.Fatalf("expected irreversible committed with valid approval_ref %q to pass, got: %v", okRef, err)
			}
		}
	})

	t.Run("case22_empty_actor_chain_and_invalid_hashes_rejected", func(t *testing.T) {
		emptyActors := makeSignedAuditRecord(t, 0, ooc.GenesisPrevHash, ooc.ReversibilityReadonly, ooc.OutcomeCommitted, "")
		emptyActors.ActorChain = []string{}
		if err := v.ValidateAuditRecord(emptyActors); err == nil {
			t.Fatal("expected empty actor_chain to be rejected")
		}

		upperHash := makeSignedAuditRecord(t, 0, ooc.GenesisPrevHash, ooc.ReversibilityReadonly, ooc.OutcomeCommitted, "")
		upperHash.Hash = strings.Repeat("A", 64)
		if err := v.ValidateAuditRecord(upperHash); err == nil {
			t.Fatal("expected uppercase hash to be rejected")
		}

		shortHash := makeSignedAuditRecord(t, 0, ooc.GenesisPrevHash, ooc.ReversibilityReadonly, ooc.OutcomeCommitted, "")
		shortHash.Hash = strings.Repeat("a", 63)
		if err := v.ValidateAuditRecord(shortHash); err == nil {
			t.Fatal("expected 63-char hash to be rejected")
		}
	})

	t.Run("case22b_newline_format_and_leap_second_parity_rejected", func(t *testing.T) {
		cases := []struct {
			name   string
			mutate func(*ooc.AuditRecord)
		}{
			{"spiffe_id_newline", func(r *ooc.AuditRecord) { r.SpiffeID = "spiffe://vtcp.local/a\n" }},
			{"audience_newline", func(r *ooc.AuditRecord) { r.Audience = "https://vtcp.local/a\n" }},
			{"audience_cr", func(r *ooc.AuditRecord) { r.Audience = "https://vtcp.local/a\r" }},
			{"audience_space", func(r *ooc.AuditRecord) { r.Audience = "https://vtcp.local/a b" }},
			{"audience_lt", func(r *ooc.AuditRecord) { r.Audience = "https://vtcp.local/a<b" }},
			{"audience_gt", func(r *ooc.AuditRecord) { r.Audience = "https://vtcp.local/a>b" }},
			{"audience_quote", func(r *ooc.AuditRecord) { r.Audience = "https://vtcp.local/\"b" }},
			{"audience_brace", func(r *ooc.AuditRecord) { r.Audience = "https://vtcp.local/{b}" }},
			{"audience_pipe", func(r *ooc.AuditRecord) { r.Audience = "https://vtcp.local/|b" }},
			{"audience_backslash", func(r *ooc.AuditRecord) { r.Audience = "https://vtcp.local/\\b" }},
			{"audience_caret", func(r *ooc.AuditRecord) { r.Audience = "https://vtcp.local/^b" }},
			{"audience_backtick", func(r *ooc.AuditRecord) { r.Audience = "https://vtcp.local/`b" }},
			{"audience_non_ascii", func(r *ooc.AuditRecord) { r.Audience = "https://vtcp.local/é" }},
			{"hash_newline", func(r *ooc.AuditRecord) { r.Hash = strings.Repeat("a", 64) + "\n" }},
			{"prev_hash_newline", func(r *ooc.AuditRecord) { r.PrevHash = strings.Repeat("a", 64) + "\n" }},
			{"timestamp_newline", func(r *ooc.AuditRecord) { r.Timestamp = "2026-12-17T17:10:00Z\n" }},
			{"timestamp_leap_second", func(r *ooc.AuditRecord) { r.Timestamp = "2026-12-17T23:59:60Z" }},
			{"timestamp_year_0000", func(r *ooc.AuditRecord) { r.Timestamp = "0000-01-01T00:00:00Z" }},
			{"tool_name_newline", func(r *ooc.AuditRecord) { r.ToolName = "k8s_scale_deployment\n" }},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				rec := makeSignedAuditRecord(t, 0, ooc.GenesisPrevHash, ooc.ReversibilityReadonly, ooc.OutcomeCommitted, "")
				tc.mutate(&rec)
				if err := v.ValidateAuditRecord(rec); err == nil {
					t.Fatalf("expected %s to fail ValidateAuditRecord", tc.name)
				}
			})
		}

		for _, okAud := range []string{"https://vtcp-mcp-k8s.vtcp.svc", "https://vtcp.local/a", "urn:vtcp:mcp"} {
			rec := makeSignedAuditRecord(t, 0, ooc.GenesisPrevHash, ooc.ReversibilityReadonly, ooc.OutcomeCommitted, "")
			rec.Audience = okAud
			if err := v.ValidateAuditRecord(rec); err != nil {
				t.Fatalf("expected valid audience %q to pass, got: %v", okAud, err)
			}
		}
	})
}

func TestValidatorConcurrencyCase23(t *testing.T) {
	v, err := ooc.NewValidator()
	if err != nil {
		t.Fatalf("NewValidator() failed: %v", err)
	}

	env := validDiagnosisEnvelope()
	const workers = 16
	var wg sync.WaitGroup
	errs := make(chan error, workers)

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			local := env
			local.SubgraphTokens = 100 + idx
			if err := v.ValidateDiagnosisEnvelope(local); err != nil {
				errs <- err
			}
		}(i)
	}
	wg.Wait()
	close(errs)

	for err := range errs {
		t.Fatalf("concurrent ValidateDiagnosisEnvelope() failed: %v", err)
	}
}
