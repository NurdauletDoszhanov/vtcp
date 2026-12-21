package helm_test

import (
	"bytes"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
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

func TestLeastPrivilegeRBACNoSecrets(t *testing.T) {
	objs := renderChart(t)
	hasImpersonate := false
	for _, o := range objs {
		rules, _ := o["rules"].([]any)
		for _, r := range rules {
			rm, _ := r.(map[string]any)
			for _, res := range asStrings(rm["resources"]) {
				if res == "secrets" || res == "*" {
					t.Fatalf("forbidden resource %q in %v", res, o["metadata"])
				}
			}
			for _, verb := range asStrings(rm["verbs"]) {
				if verb == "*" {
					t.Fatalf("forbidden wildcard verb in %v", o["metadata"])
				}
				if verb == "impersonate" {
					hasImpersonate = true
				}
			}
		}
	}
	if hasImpersonate {
		t.Fatal("impersonation ClusterRole must be disabled by default")
	}
}

func TestImpersonateRoleEnabledExplicitly(t *testing.T) {
	objs := renderChart(t, "--set", "impersonate=true")
	found := 0
	for _, o := range objs {
		if o["kind"] != "ClusterRole" {
			continue
		}
		rules, _ := o["rules"].([]any)
		for _, r := range rules {
			rm, _ := r.(map[string]any)
			for _, verb := range asStrings(rm["verbs"]) {
				if verb == "impersonate" {
					found++
				}
			}
		}
	}
	if found != 1 {
		t.Fatalf("expected exactly 1 impersonation rule, got %d", found)
	}
}

func TestRestrictedSecurityContextAndNoLatest(t *testing.T) {
	objs := renderChart(t)
	deps := 0
	for _, o := range objs {
		if o["kind"] != "Deployment" {
			continue
		}
		deps++
		spec := o["spec"].(map[string]any)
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

func TestSchemaRejectsLatestAndWildcard(t *testing.T) {
	for _, flag := range []string{"image.tag=latest", "targetNamespaces[0]=*", "bogus=1", "auth.mode=none"} {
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
