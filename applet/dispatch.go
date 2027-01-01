package applet

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sort"
	"strings"
)

// Version is the semantic version of zteplus-runtime.
const Version = "1.1.0"

// applyEmbeddedDefaults caps Go heap & OS threads on router cgroup targets
// unless the caller explicitly set GOMEMLIMIT / GOMAXPROCS.
func applyEmbeddedDefaults() {
	if strings.TrimSpace(os.Getenv("GOMEMLIMIT")) == "" {
		debug.SetMemoryLimit(22 << 20)
	}
	if strings.TrimSpace(os.Getenv("GOMAXPROCS")) == "" {
		runtime.GOMAXPROCS(1)
	}
}

type subcmdFunc func(args []string) int

var subcommands = map[string]subcmdFunc{
	"lua":    runLuaCLI,
	"httpd":  runHttpdCLI,
	"fetch":  runFetchCLI,
	"json":   runJSONCLI,
	"kv":     runKVCLI,
	"notify": runNotifyCLI,
	"proxy":  runProxyCLI,
	"qr":     runQRCLI,
}

// CommandNames returns the sorted list of universal runtime subcommands.
func CommandNames() []string {
	names := make([]string, 0, len(subcommands))
	for k := range subcommands {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}

// Register mounts all universal runtime commands into a multi-call binary's
// applet registry (such as zteplus-box), so both zteplus-runtime and
// zteplus-box expose the exact same community command interface.
func Register(applets map[string]func()) {
	for name, fn := range subcommands {
		cmdName := name
		cmdFn := fn
		applets[cmdName] = func() {
			os.Exit(cmdFn(os.Args[1:]))
		}
	}
	applets["runtime"] = Main
}

// Main is the applet entry point when invoked as `zteplus-box runtime ...`
// or standalone via cmd/zteplus-runtime.
func Main() {
	os.Exit(RunCLI(os.Args))
}

// RunCLI dispatches standalone zteplus-runtime invocations, symlinks, and
// --version / --list / --has / --install queries.
func RunCLI(args []string) int {
	if len(args) == 0 {
		printUsage()
		return 2
	}
	base := filepath.Base(args[0])
	if fn, ok := subcommands[base]; ok {
		return fn(args[1:])
	}
	if len(args) < 2 {
		printUsage()
		return 2
	}
	switch args[1] {
	case "-h", "--help", "help":
		printUsage()
		return 0
	case "--version", "-v":
		fmt.Println(Version)
		return 0
	case "--list":
		for _, name := range CommandNames() {
			fmt.Println(name)
		}
		return 0
	case "--has":
		if len(args) >= 3 {
			if _, ok := subcommands[args[2]]; ok {
				return 0
			}
		}
		return 1
	case "--install":
		if len(args) < 3 {
			fmt.Fprintln(os.Stderr, "usage: zteplus-runtime --install <dir>")
			return 2
		}
		exe, err := os.Executable()
		if err != nil {
			fmt.Fprintf(os.Stderr, "zteplus-runtime: %v\n", err)
			return 1
		}
		dir := args[2]
		if err := os.MkdirAll(dir, 0o755); err != nil {
			fmt.Fprintf(os.Stderr, "zteplus-runtime: %v\n", err)
			return 1
		}
		for _, name := range CommandNames() {
			link := filepath.Join(dir, name)
			_ = os.Remove(link)
			if err := os.Symlink(exe, link); err != nil {
				fmt.Fprintf(os.Stderr, "zteplus-runtime: symlink %s: %v\n", link, err)
				return 1
			}
		}
		return 0
	}
	if fn, ok := subcommands[args[1]]; ok {
		return fn(args[2:])
	}
	fmt.Fprintf(os.Stderr, "zteplus-runtime: unknown command %q (available: %s)\n", args[1], strings.Join(CommandNames(), ", "))
	return 2
}

func printUsage() {
	fmt.Fprintf(os.Stderr, "zteplus-runtime %s — ZTEPlus universal plugin runtime\n", Version)
	fmt.Fprintln(os.Stderr, "usage: zteplus-runtime [--version | --list | --has <cmd> | --install <dir> | <cmd> [args...]]")
	fmt.Fprintf(os.Stderr, "commands: %s\n", strings.Join(CommandNames(), ", "))
}
