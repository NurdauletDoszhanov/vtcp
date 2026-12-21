package helm_test

import (
	"bytes"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"
)

const chartDir = "../../deploy/helm/vtcp"

func helmBin() string {
	if _, err := os.Stat("/usr/local/bin/helm"); err == nil {
		return "/usr/local/bin/helm"
	}
	return "helm"
}

func renderChart(t *testing.T, extra ...string) []map[string]any {
	t.Helper()
	args := append([]string{"template", "vtcp", chartDir, "-n", "vtcp-system"}, extra...)
	cmd := exec.Command(helmBin(), args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("helm %v failed: %v\n%s", args, err, stderr.String())
	}
	var out []map[string]any
	for _, doc := range strings.Split(stdout.String(), "\n---") {
		trimmed := strings.TrimSpace(doc)
		if trimmed == "" {
			continue
		}
		var obj map[string]any
		if err := yaml.Unmarshal([]byte(trimmed), &obj); err != nil {
			t.Fatalf("unmarshal YAML doc: %v\n%s", err, trimmed)
		}
		if len(obj) > 0 {
			out = append(out, obj)
		}
	}
	return out
}

func TestHelmLintAndExampleValues(t *testing.T) {
	cmd := exec.Command(helmBin(), "lint", chartDir)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("helm lint failed: %v\n%s", err, out)
	}
	objs := renderChart(t, "-f", "../../examples/values-prometheus.yaml")
	if len(objs) == 0 {
		t.Fatal("expected rendered manifests for examples/values-prometheus.yaml")
	}
}

func TestLeastPrivilegeRBACNoSecretsNoImpersonateAndSAR(t *testing.T) {
	objs := renderChart(t)
	hasTokenReview := false
	hasSAR := false
	for _, o := range objs {
		rules, _ := o["rules"].([]any)
		for _, r := range rules {
			rm, _ := r.(map[string]any)
			resources := asStrings(rm["resources"])
			verbs := asStrings(rm["verbs"])
			for _, res := range resources {
				if res == "secrets" || res == "*" {
					t.Fatalf("forbidden resource %q in %v", res, o["metadata"])
				}
				if res == "tokenreviews" && slices.Contains(verbs, "create") {
					hasTokenReview = true
				}
				if res == "subjectaccessreviews" && slices.Contains(verbs, "create") {
					hasSAR = true
				}
			}
			for _, verb := range verbs {
				if verb == "*" {
					t.Fatalf("forbidden wildcard verb in %v", o["metadata"])
				}
				if verb == "impersonate" {
					t.Fatalf("impersonate verb must not exist in chart RBAC: %v", o["metadata"])
				}
			}
		}
	}
	if !hasTokenReview || !hasSAR {
		t.Fatalf("expected both tokenreviews and subjectaccessreviews create rules (tr=%v sar=%v)", hasTokenReview, hasSAR)
	}
}

func TestDeploymentRecreateArgsSecurityContextAndNoLatest(t *testing.T) {
	objs := renderChart(t)
	deps := 0
	for _, o := range objs {
		if o["kind"] != "Deployment" {
			continue
		}
		deps++
		spec := o["spec"].(map[string]any)
		strat, _ := spec["strategy"].(map[string]any)
		if strat["type"] != "Recreate" {
			t.Fatalf("expected strategy.type=Recreate, got %v", strat)
		}
		tpl := spec["template"].(map[string]any)
		pod := tpl["spec"].(map[string]any)
		psc := pod["securityContext"].(map[string]any)
		if psc["runAsNonRoot"] != true {
			t.Fatalf("expected runAsNonRoot=true, got %v", psc["runAsNonRoot"])
		}
		if asFloat(psc["runAsUser"]) != 65532 || asFloat(psc["runAsGroup"]) != 65532 {
			t.Fatalf("expected 65532:65532, got %v:%v", psc["runAsUser"], psc["runAsGroup"])
		}
		c := pod["containers"].([]any)[0].(map[string]any)
		img := c["image"].(string)
		if strings.HasSuffix(img, ":latest") || !strings.Contains(img, ":") {
			t.Fatalf("image must be pinned and non-latest: %q", img)
		}
		args := asStrings(c["args"])
		for _, want := range []string{"--token-audience=vtcp", "--confirm-mode=confirm-required", "--leader-election=true"} {
			if !slices.Contains(args, want) {
				t.Fatalf("expected arg %q in %v", want, args)
			}
		}
		csc := c["securityContext"].(map[string]any)
		if csc["allowPrivilegeEscalation"] != false || csc["readOnlyRootFilesystem"] != true {
			t.Fatalf("unexpected container securityContext: %v", csc)
		}
		caps := asStrings(csc["capabilities"].(map[string]any)["drop"])
		if len(caps) != 1 || caps[0] != "ALL" {
			t.Fatalf("expected capabilities drop [ALL], got %v", caps)
		}
		probe := c["livenessProbe"].(map[string]any)["httpGet"].(map[string]any)
		if probe["path"] != "/healthz" {
			t.Fatalf("expected /healthz probe, got %v", probe["path"])
		}
	}
	if deps != 1 {
		t.Fatalf("expected 1 Deployment, got %d", deps)
	}
}

func TestNetworkPolicyToggle(t *testing.T) {
	countNP := func(objs []map[string]any) int {
		n := 0
		for _, o := range objs {
			if o["kind"] == "NetworkPolicy" {
				n++
			}
		}
		return n
	}
	if n := countNP(renderChart(t)); n != 1 {
		t.Fatalf("expected 1 NetworkPolicy by default, got %d", n)
	}
	if n := countNP(renderChart(t, "--set", "networkPolicy.enabled=false")); n != 0 {
		t.Fatalf("expected 0 NetworkPolicy when disabled, got %d", n)
	}
}

func TestSchemaRejectsInvalidValues(t *testing.T) {
	for _, flag := range []string{
		"image.tag=latest",
		"targetNamespaces[0]=*",
		"bogus=1",
		"auth.mode=none",
		"auth.mode=spiffe",
		"impersonate=true",
		"confirmMode=yolo",
	} {
		cmd := exec.Command(helmBin(), "template", "vtcp", chartDir, "--set", flag)
		if err := cmd.Run(); err == nil {
			t.Fatalf("expected helm template to fail for %s", flag)
		}
	}
}

func TestNoBackstageReferences(t *testing.T) {
	err := filepath.WalkDir(chartDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		raw, rerr := os.ReadFile(path)
		if rerr != nil {
			return rerr
		}
		if strings.Contains(strings.ToLower(string(raw)), "backstage") {
			t.Fatalf("unexpected backstage reference in %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func asStrings(v any) []string {
	slice, _ := v.([]any)
	out := make([]string, 0, len(slice))
	for _, item := range slice {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func asFloat(v any) float64 {
	switch n := v.(type) {
	case float64:
		return n
	case int:
		return float64(n)
	case int64:
		return float64(n)
	default:
		return 0
	}
}
