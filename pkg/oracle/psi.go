package oracle

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// PSILine is one "some"/"full" line of a pressure file.
type PSILine struct {
	Avg10, Avg60, Avg300 float64 // percent, 0..100
	TotalMicros          uint64  // cumulative stall time in microseconds
}

// PSIScope marks how trustworthy a reading is as a per-workload signal.
type PSIScope string

const (
	ScopeHost   PSIScope = "host"   // /proc/pressure/*: host-wide, noisy
	ScopeCgroup PSIScope = "cgroup" // cgroup v2 *.pressure: per workload
)

// PSI is a parsed pressure file.
type PSI struct {
	Some, Full PSILine
	HasFull    bool // old kernels expose only "some" for cpu
	Scope      PSIScope
}

// Noisy reports whether the reading is host-wide and must not be attributed to one workload.
func (p PSI) Noisy() bool { return p.Scope == ScopeHost }

// ErrBadPSI wraps every parse failure.
var ErrBadPSI = errors.New("oracle: malformed PSI input")

const maxPSIBytes = 4096

func parsePSIFloat(s string) (float64, error) {
	v, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v < 0 || v > 100 {
		return 0, fmt.Errorf("%w: bad average %q", ErrBadPSI, s)
	}
	return v, nil
}

// ParsePSI parses the kernel text format:
//
//	some avg10=0.00 avg60=0.00 avg300=0.00 total=0
//	full avg10=0.00 avg60=0.00 avg300=0.00 total=0
//
// A "some" line is mandatory. Anything unexpected is an error (never a zero value).
func ParsePSI(text string) (PSI, error) {
	var out PSI
	if len(text) > maxPSIBytes {
		return out, fmt.Errorf("%w: input too large", ErrBadPSI)
	}
	var haveSome bool
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		f := strings.Fields(line)
		if len(f) != 5 {
			return PSI{}, fmt.Errorf("%w: line %q", ErrBadPSI, line)
		}
		var pl PSILine
		seen := map[string]bool{}
		for _, kv := range f[1:] {
			k, v, ok := strings.Cut(kv, "=")
			if !ok || seen[k] {
				return PSI{}, fmt.Errorf("%w: field %q", ErrBadPSI, kv)
			}
			seen[k] = true
			var err error
			switch k {
			case "avg10":
				pl.Avg10, err = parsePSIFloat(v)
			case "avg60":
				pl.Avg60, err = parsePSIFloat(v)
			case "avg300":
				pl.Avg300, err = parsePSIFloat(v)
			case "total":
				pl.TotalMicros, err = strconv.ParseUint(v, 10, 64)
				if err != nil {
					err = fmt.Errorf("%w: bad total %q", ErrBadPSI, v)
				}
			default:
				err = fmt.Errorf("%w: unknown field %q", ErrBadPSI, k)
			}
			if err != nil {
				return PSI{}, err
			}
		}
		switch f[0] {
		case "some":
			if haveSome {
				return PSI{}, fmt.Errorf("%w: duplicate some", ErrBadPSI)
			}
			haveSome, out.Some = true, pl
		case "full":
			if out.HasFull {
				return PSI{}, fmt.Errorf("%w: duplicate full", ErrBadPSI)
			}
			out.HasFull, out.Full = true, pl
		default:
			return PSI{}, fmt.Errorf("%w: unknown kind %q", ErrBadPSI, f[0])
		}
	}
	if !haveSome {
		return PSI{}, fmt.Errorf("%w: no some line", ErrBadPSI)
	}
	return out, nil
}

func readPSIFile(path string, scope PSIScope) (PSI, error) {
	f, err := os.Open(path)
	if err != nil {
		return PSI{}, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxPSIBytes+1))
	if err != nil {
		return PSI{}, err
	}
	p, err := ParsePSI(string(b))
	p.Scope = scope
	return p, err
}

// ReadHostPSI reads <procRoot>/pressure/<resource> ("cpu", "memory", "io").
// procRoot is normally "/proc". The result is marked host-wide (noisy).
func ReadHostPSI(procRoot, resource string) (PSI, error) {
	if !validResource(resource) {
		return PSI{}, fmt.Errorf("%w: resource %q", ErrBadPSI, resource)
	}
	return readPSIFile(filepath.Join(procRoot, "pressure", resource), ScopeHost)
}

// ReadCgroupPSI reads <cgroupDir>/<resource>.pressure (cgroup v2).
func ReadCgroupPSI(cgroupDir, resource string) (PSI, error) {
	if !validResource(resource) {
		return PSI{}, fmt.Errorf("%w: resource %q", ErrBadPSI, resource)
	}
	return readPSIFile(filepath.Join(cgroupDir, resource+".pressure"), ScopeCgroup)
}

func validResource(r string) bool { return r == "cpu" || r == "memory" || r == "io" }

// PSIRates are stall fractions (0..1) derived from deltas of cumulative totals.
type PSIRates struct {
	CPUSome, CPUFull float64
	MemSome, MemFull float64
	IOSome, IOFull   float64
}

// MaxFull is the largest "full" stall fraction; the hard cutoff signal psi.full.
func (r PSIRates) MaxFull() float64 { return max(r.CPUFull, r.MemFull, r.IOFull) }

// PSITarget selects what to read: the node, or one pod.
type PSITarget struct {
	Node         string // node whose kubelet is queried (required)
	PodNamespace string // optional: pod-level PSI instead of node-level
	PodName      string
}

// PSISource yields PSI stall rates for a target. Implementations must be
// concurrency-safe. The first reading for a target has no prior sample and
// returns ErrNoPriorSample; callers poll again.
type PSISource interface {
	Rates(ctx context.Context, t PSITarget) (PSIRates, error)
}

var (
	// ErrNoPriorSample means a rate cannot be computed yet.
	ErrNoPriorSample = errors.New("oracle: no prior PSI sample to compute a rate from")
	// ErrNonMonotonicPSI means a cumulative total went backwards (counter reset / bad data).
	ErrNonMonotonicPSI = errors.New("oracle: PSI cumulative total is not monotonic")
)
