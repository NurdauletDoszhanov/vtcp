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

	"github.com/NurdauletDoszhanov/vtcp/pkg/commitconfirmed"
)

// Auth modes supported for HTTP and controller servers.
const (
	AuthBearer      = "bearer"
	AuthTokenReview = "k8s-tokenreview"
)

// DefaultTokenAudience is the required projected ServiceAccount token audience
// for k8s-tokenreview authentication (prevents default SA token confused deputy).
const DefaultTokenAudience = "vtcp"

// Server modes.
const (
	ModeStdio      = "stdio"
	ModeHTTP       = "http"
	ModeController = "controller"
)

// Principal represents an authenticated caller identity used for SAR
// authorization, saga actor attribution, and Kubernetes Events.
type Principal struct {
	User   string              `json:"user"`
	Groups []string            `json:"groups,omitempty"`
	Extra  map[string][]string `json:"extra,omitempty"`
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
	ConfirmMode       string // "confirm-required" | "auto-rollback"
	FailClosedGitOps  bool
	LeaderElection    bool

	AuthMode          string // "bearer" | "k8s-tokenreview" (required for HTTP/controller)
	TokenAudience     string // required audience for k8s-tokenreview (default "vtcp")
	BearerTokenHashes map[string]Principal
	BearerTokensFile  string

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

	WebhookURL   string
	WebhookToken string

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
	if c.ConfirmMode == "" {
		c.ConfirmMode = commitconfirmed.ConfirmModeRequired
	}
	if c.ConfirmMode != commitconfirmed.ConfirmModeRequired && c.ConfirmMode != commitconfirmed.ConfirmModeAutoRollback {
		return fmt.Errorf("standalone: invalid confirm mode %q (want %s or %s)", c.ConfirmMode, commitconfirmed.ConfirmModeRequired, commitconfirmed.ConfirmModeAutoRollback)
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
			if strings.TrimSpace(c.TokenAudience) == "" {
				c.TokenAudience = DefaultTokenAudience
			}
		default:
			return fmt.Errorf("standalone: HTTP/controller mode fails closed without valid auth mode %q (want bearer or k8s-tokenreview)", c.AuthMode)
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
		return nil, errors.New("standalone: bearer tokens file contained no valid entries")
	}
	return out, nil
}
