package oracle

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const goodPSI = "some avg10=1.50 avg60=0.75 avg300=0.10 total=123456\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n"

func TestParsePSIGood(t *testing.T) {
	p, err := ParsePSI(goodPSI)
	if err != nil {
		t.Fatal(err)
	}
	if p.Some.Avg10 != 1.5 || p.Some.Avg60 != 0.75 || p.Some.Avg300 != 0.1 || p.Some.TotalMicros != 123456 || !p.HasFull || p.Full.TotalMicros != 0 {
		t.Fatalf("%+v", p)
	}
	// old kernel cpu file: some only, trailing blank lines/CRLF-free whitespace
	p, err = ParsePSI("  some avg10=0.00 avg60=0.00 avg300=0.00 total=7  \n\n")
	if err != nil || p.HasFull || p.Some.TotalMicros != 7 {
		t.Fatalf("%+v %v", p, err)
	}
	if _, err := ParsePSI("some avg10=0.00 avg60=0.00 avg300=0.00 total=18446744073709551615\n"); err != nil {
		t.Fatalf("max uint64: %v", err)
	}
}

func TestParsePSIMalformed(t *testing.T) {
	bad := map[string]string{
		"empty":          "",
		"whitespace":     " \n\n",
		"only full":      "full avg10=0.00 avg60=0.00 avg300=0.00 total=0\n",
		"truncated":      "some avg10=0.00 avg60=0.00",
		"missing equals": "some avg10 0.00 avg60=0.00 avg300=0.00 total=0",
		"nan":            "some avg10=nan avg60=0.00 avg300=0.00 total=0",
		"inf":            "some avg10=+Inf avg60=0.00 avg300=0.00 total=0",
		"negative":       "some avg10=-1.00 avg60=0.00 avg300=0.00 total=0",
		"over 100":       "some avg10=100.01 avg60=0.00 avg300=0.00 total=0",
		"neg total":      "some avg10=0 avg60=0 avg300=0 total=-1",
		"float total":    "some avg10=0 avg60=0 avg300=0 total=1.5",
		"overflow total": "some avg10=0 avg60=0 avg300=0 total=18446744073709551616",
		"dup key":        "some avg10=0 avg10=0 avg300=0 total=0",
		"unknown key":    "some avg10=0 avg60=0 avg300=0 foo=0",
		"unknown kind":   "partial avg10=0 avg60=0 avg300=0 total=0",
		"dup line":       goodPSI + "some avg10=0 avg60=0 avg300=0 total=0",
		"binary":         "\x00\x01\x02",
		"too large":      "some avg10=0 avg60=0 avg300=0 total=0\n" + strings.Repeat("x", maxPSIBytes),
		"extra field":    "some avg10=0 avg60=0 avg300=0 total=0 extra=1",
	}
	for name, in := range bad {
		if _, err := ParsePSI(in); !errors.Is(err, ErrBadPSI) {
			t.Errorf("%s: got %v", name, err)
		}
	}
}

func FuzzParsePSI(f *testing.F) {
	f.Add(goodPSI)
	f.Add("some avg10=nan")
	f.Fuzz(func(t *testing.T, s string) {
		p, err := ParsePSI(s)
		if err == nil && (!finite(p.Some.Avg10) || p.Some.Avg10 < 0) {
			t.Fatalf("accepted bad value from %q", s)
		}
	})
}

func TestReadPSIFiles(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "pressure"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "pressure", "memory"), []byte(goodPSI), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "io.pressure"), []byte(goodPSI), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "cpu.pressure"), []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	h, err := ReadHostPSI(root, "memory")
	if err != nil || !h.Noisy() || h.Scope != ScopeHost {
		t.Fatalf("%+v %v", h, err)
	}
	c, err := ReadCgroupPSI(root, "io")
	if err != nil || c.Noisy() || c.Scope != ScopeCgroup {
		t.Fatalf("%+v %v", c, err)
	}
	if _, err := ReadCgroupPSI(root, "cpu"); !errors.Is(err, ErrBadPSI) {
		t.Fatalf("garbage file: %v", err)
	}
	if _, err := ReadCgroupPSI(root, "../etc"); !errors.Is(err, ErrBadPSI) {
		t.Fatalf("traversal: %v", err)
	}
	if _, err := ReadHostPSI(root, "cpu"); err == nil {
		t.Fatal("missing file must error")
	}
}
