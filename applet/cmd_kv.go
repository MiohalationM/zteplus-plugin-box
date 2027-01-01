package applet

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"sort"
)

func runKVCLI(args []string) int {
	fs := flag.NewFlagSet("kv", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	var (
		dataDir  string
		fileName string
		asJSON   bool
	)
	fs.StringVar(&dataDir, "dir", "", "Override RPKG_DATA_DIR")
	fs.StringVar(&fileName, "file", "kv.json", "KV file name inside data dir")
	fs.BoolVar(&asJSON, "json", false, "Parse set value as JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() < 1 {
		fmt.Fprintln(os.Stderr, "usage: kv [--dir d] [--file f] [--json] <get|set|del|list> ...")
		return 2
	}
	dir, err := resolveDataDir(dataDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "kv: %v\n", err)
		return 1
	}
	store := newKVStore(dir, fileName)
	op := fs.Arg(0)

	switch op {
	case "get":
		if fs.NArg() != 2 {
			fmt.Fprintln(os.Stderr, "usage: kv get <key>")
			return 2
		}
		v, ok, err := store.Get(fs.Arg(1))
		if err != nil {
			fmt.Fprintf(os.Stderr, "kv: %v\n", err)
			return 1
		}
		if !ok {
			return 1
		}
		return printJSONValue(v)

	case "set":
		if fs.NArg() != 3 {
			fmt.Fprintln(os.Stderr, "usage: kv set <key> <value>")
			return 2
		}
		var val any = fs.Arg(2)
		if asJSON {
			if err := json.Unmarshal([]byte(fs.Arg(2)), &val); err != nil {
				fmt.Fprintf(os.Stderr, "kv: invalid JSON value: %v\n", err)
				return 2
			}
		}
		if err := store.Set(fs.Arg(1), val); err != nil {
			fmt.Fprintf(os.Stderr, "kv: %v\n", err)
			return 1
		}
		return 0

	case "del":
		if fs.NArg() != 2 {
			fmt.Fprintln(os.Stderr, "usage: kv del <key>")
			return 2
		}
		if err := store.Delete(fs.Arg(1)); err != nil {
			fmt.Fprintf(os.Stderr, "kv: %v\n", err)
			return 1
		}
		return 0

	case "list":
		all, err := store.All()
		if err != nil {
			fmt.Fprintf(os.Stderr, "kv: %v\n", err)
			return 1
		}
		if asJSON {
			return printJSONIndented(all)
		}
		keys := make([]string, 0, len(all))
		for k := range all {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Println(k)
		}
		return 0

	default:
		fmt.Fprintf(os.Stderr, "kv: unknown subcommand %q (expected get|set|del|list)\n", op)
		return 2
	}
}
