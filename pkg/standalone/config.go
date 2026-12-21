package standalone

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

// Auth modes supported for HTTP and controller servers.
const (
	AuthBearer      = "bearer"
	AuthTokenReview = "k8s-tokenreview"
	AuthSPIFFE      = "spiffe"
)

// Server modes.
const (
	ModeStdio      = "stdio"
	ModeHTTP       = "http"
	ModeController = "controller"
)

// Principal represents an authenticated caller identity used for audit logs
// and optional Kubernetes Impersonation.
type Principal struct {
	User   string   `json:"user"`
	Groups []string `json:"groups,omitempty"`
}

// Config configures the standalone commit-confirmed server or stdio proxy.
type Config struct {
	Mode              string
	Listen            string
	Kubeconfig        string
	Context           string
	StateNamespace    string
	AllowedNamespaces []string
	Autonomy          string // "L0" | "L2" | "L3"
	FailClosedGitOps  bool

	AuthMode          string // "bearer" | "k8s-tokenreview" | "spiffe" (required for HTTP/controller)
	BearerTokenHashes map[string]Principal
	BearerTokensFile  string
	SPIFFEBundleFile  string
	SPIFFEAudience    string
	SPIFFEAllowed     []string
	Impersonate       bool

	PrometheusURL             string
	PrometheusPreset          string
	PrometheusBearerTokenFile string

	TTL              time.Duration
	Cooldown         time.Duration
	ScrapeInterval   time.Duration
	OverrideSettle   *time.Duration
	OverrideInterval *time.Duration
	OverrideSamples  *int
	MaxReplicas      int32
	PollInterval     time.Duration

	StateSQLitePath string
	WebhookURL      string
	WebhookToken    string

	ControllerURL   string
	ControllerToken string
}

// Validate checks fail-closed security invariants and populates defaults.
func (c *Config) Validate() error {
	if c.Mode == "" {
		c.Mode = ModeStdio
	}
	if c.Listen == "" {
		c.Listen = ":8080"
	}
	if c.Autonomy == "" {
		c.Autonomy = "L3"
	}
	switch strings.ToUpper(c.Autonomy) {
	case "L0", "L2", "L3":
		c.Autonomy = strings.ToUpper(c.Autonomy)
	default:
		return fmt.Errorf("standalone: invalid autonomy level %q (want L0, L2, or L3)", c.Autonomy)
	}
	if c.PrometheusPreset == "" {
		c.PrometheusPreset = "http"
	}
	if c.TTL <= 0 {
		c.TTL = 15 * time.Minute
	}
	if c.Cooldown <= 0 {
		c.Cooldown = 5 * time.Minute
	}
	if c.ScrapeInterval <= 0 {
		c.ScrapeInterval = 30 * time.Second
	}
	if c.MaxReplicas <= 0 {
		c.MaxReplicas = 50
	}
	if c.PollInterval <= 0 {
		c.PollInterval = 2 * time.Second
	}

	isRemoteStdio := c.Mode == ModeStdio && strings.TrimSpace(c.ControllerURL) != ""
	if !isRemoteStdio {
		if len(c.AllowedNamespaces) == 0 {
			return errors.New("standalone: at least one allowed namespace is required")
		}
		for _, ns := range c.AllowedNamespaces {
			if strings.TrimSpace(ns) == "" || strings.TrimSpace(ns) == "*" {
				return fmt.Errorf("standalone: invalid allowed namespace %q (wildcards are forbidden)", ns)
			}
		}
		if c.StateNamespace == "" {
			c.StateNamespace = c.AllowedNamespaces[0]
		}
	}

	switch c.Mode {
	case ModeStdio:
		return nil
	case ModeHTTP, ModeController:
		switch c.AuthMode {
		case AuthBearer:
			if len(c.BearerTokenHashes) == 0 && strings.TrimSpace(c.BearerTokensFile) == "" {
				return errors.New("standalone: auth mode \"bearer\" requires BearerTokenHashes or BearerTokensFile")
			}
		case AuthTokenReview:
			// Uses Kubernetes AuthenticationV1 TokenReviews API.
		case AuthSPIFFE:
			if strings.TrimSpace(c.SPIFFEBundleFile) == "" || strings.TrimSpace(c.SPIFFEAudience) == "" || len(c.SPIFFEAllowed) == 0 {
				return errors.New("standalone: auth mode \"spiffe\" requires SPIFFEBundleFile, SPIFFEAudience, and SPIFFEAllowed")
			}
		default:
			return fmt.Errorf("standalone: HTTP/controller mode fails closed without valid auth mode %q (want bearer, k8s-tokenreview, or spiffe)", c.AuthMode)
		}
		return nil
	default:
		return fmt.Errorf("standalone: invalid mode %q (want stdio, http, or controller)", c.Mode)
	}
}

// HashBearerToken returns the lowercase SHA-256 hex digest of raw.
func HashBearerToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// LoadBearerTokenHashes parses a JSON object {"<sha256>": {"user":"...", "groups":[...]}}
// or line-oriented "<sha256>:<user>[:g1,g2]" file.
func LoadBearerTokenHashes(path string) (map[string]Principal, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("standalone: read bearer tokens file: %w", err)
	}
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return nil, errors.New("standalone: bearer tokens file is empty")
	}
	if strings.HasPrefix(trimmed, "{") {
		var out map[string]Principal
		if err := json.Unmarshal([]byte(trimmed), &out); err != nil {
			return nil, fmt.Errorf("standalone: parse bearer tokens JSON: %w", err)
		}
		norm := make(map[string]Principal, len(out))
		for k, v := range out {
			norm[strings.ToLower(strings.TrimSpace(k))] = v
		}
		return norm, nil
	}
	out := make(map[string]Principal)
	sc := bufio.NewScanner(strings.NewReader(trimmed))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, ":")
		if len(parts) < 2 || len(parts[0]) != 64 || strings.TrimSpace(parts[1]) == "" {
			return nil, fmt.Errorf("standalone: invalid bearer token hash line %q", line)
		}
		var groups []string
		if len(parts) >= 3 && strings.TrimSpace(parts[2]) != "" {
			for _, g := range strings.Split(parts[2], ",") {
				if g = strings.TrimSpace(g); g != "" {
					groups = append(groups, g)
				}
			}
		}
		out[strings.ToLower(parts[0])] = Principal{User: strings.TrimSpace(parts[1]), Groups: groups}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, errors.New("standalone: no bearer token hashes loaded")
	}
	return out, nil
}
