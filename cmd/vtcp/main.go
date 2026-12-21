// Command vtcp is the VTCP CLI and commit-confirmed Kubernetes controller/MCP server.
//
// Exit status: 0 ok, 1 verification/operation failed, 2 usage error.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
)

// Version is overridden at build time (-ldflags "-X main.Version=...").
var Version = "dev"

// Streams bundles the process environment so commands are testable.
type Streams struct {
	Out, Err io.Writer
	Getenv   func(string) string
}

func main() {
	os.Exit(run(os.Args[1:], Streams{Out: os.Stdout, Err: os.Stderr, Getenv: os.Getenv}))
}

const usage = `usage: vtcp <command>

  version
  init [--dir DIR]
  doctor [--kubeconfig FILE] [--context CTX] [--namespace NS] [--state-namespace NS] [--prometheus-url URL]
  serve --stdio|--http [flags]
  controller [flags]
  status SAGA_ID [--controller-url URL] [--token TOK] [--kubeconfig FILE] [--context CTX] [--state-namespace NS]
  sagas list [--limit N] [--controller-url URL] [--token TOK] [--kubeconfig FILE] [--context CTX] [--state-namespace NS]
  audit export --out FILE [--state sqlite://PATH] [--trust-bundle FILE]
  audit log [--state sqlite://PATH] [--limit N]
  audit verify FILE --trust-bundle FILE --expect-spiffe-id ID [--require-signed-tail]
  approvals list [--state sqlite://PATH]
  approve ID --operator NAME [--deny] [--state sqlite://PATH]
  deny ID --operator NAME [--state sqlite://PATH]
`

func run(args []string, s Streams) int {
	if len(args) == 0 {
		fmt.Fprint(s.Err, usage)
		return 2
	}
	var err error
	switch args[0] {
	case "version":
		fmt.Fprintf(s.Out, "vtcp %s\n", versionString())
		return 0
	case "init":
		err = cmdInit(args[1:], s)
	case "doctor":
		err = cmdDoctor(args[1:], s)
	case "serve":
		err = cmdServe(args[1:], s)
	case "controller":
		err = cmdController(args[1:], s)
	case "status":
		err = cmdStatus(args[1:], s)
	case "sagas":
		if len(args) < 2 || args[1] != "list" {
			fmt.Fprint(s.Err, usage)
			return 2
		}
		err = cmdSagasList(args[2:], s)
	case "audit":
		if len(args) < 2 {
			fmt.Fprint(s.Err, usage)
			return 2
		}
		switch args[1] {
		case "export":
			err = cmdExport(args[2:], s)
		case "log":
			err = cmdAuditLog(args[2:], s)
		case "verify":
			err = cmdVerify(args[2:], s)
		default:
			fmt.Fprintf(s.Err, "vtcp: unknown audit command %q\n%s", args[1], usage)
			return 2
		}
	case "approvals":
		if len(args) < 2 || args[1] != "list" {
			fmt.Fprint(s.Err, usage)
			return 2
		}
		err = cmdApprovalsList(args[2:], s)
	case "approve":
		err = cmdApprove(args[1:], s)
	case "deny":
		err = cmdDeny(args[1:], s)
	case "help", "-h", "--help":
		fmt.Fprint(s.Out, usage)
		return 0
	default:
		fmt.Fprintf(s.Err, "vtcp: unknown command %q\n%s", args[0], usage)
		return 2
	}
	return exitCode(err, s)
}

func versionString() string {
	if bi, ok := debug.ReadBuildInfo(); ok && Version == "dev" && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return Version
}

// usageError marks a mistake in the command line (exit status 2).
type usageError struct{ msg string }

func (e usageError) Error() string { return e.msg }

func exitCode(err error, s Streams) int {
	if err == nil {
		return 0
	}
	if ue, ok := err.(usageError); ok {
		fmt.Fprintf(s.Err, "vtcp: %s\n", ue.msg)
		return 2
	}
	fmt.Fprintf(s.Err, "FAIL: %v\n", err)
	return 1
}

// parseInterspersed parses flags that may appear before or after positional arguments.
func parseInterspersed(fs *flag.FlagSet, args []string) ([]string, error) {
	fs.SetOutput(io.Discard)
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, usageError{err.Error()}
		}
		args = fs.Args()
		if len(args) == 0 {
			return pos, nil
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}

func envOr(s Streams, k, def string) string {
	if v := s.Getenv(k); v != "" {
		return v
	}
	return def
}

func defaultStateURI() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return "sqlite://" + filepath.Join(home, ".vtcp", "state.db")
}
