package applet

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
)

func runJSONCLI(args []string) int {
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "usage: json <get|set|del|fmt> [flags] ...")
		return 2
	}
	op := args[0]
	rest := args[1:]

	switch op {
	case "get":
		fs := flag.NewFlagSet("json get", flag.ContinueOnError)
		fs.SetOutput(os.Stderr)
		var defVal string
		fs.StringVar(&defVal, "default", "", "Default output when path is missing")
		if err := fs.Parse(rest); err != nil {
			return 2
		}
		if fs.NArg() < 1 || fs.NArg() > 2 {
			fmt.Fprintln(os.Stderr, "usage: json get [--default v] <path> [file]")
			return 2
		}
		doc, err := readJSONInput(fs.Arg(1))
		if err != nil {
			fmt.Fprintf(os.Stderr, "json: %v\n", err)
			return 1
		}
		val, ok := jsonPathGet(doc, fs.Arg(0))
		if !ok {
			if defVal != "" {
				fmt.Println(defVal)
				return 0
			}
			return 1
		}
		return printJSONValue(val)

	case "set":
		fs := flag.NewFlagSet("json set", flag.ContinueOnError)
		fs.SetOutput(os.Stderr)
		var rawString bool
		fs.BoolVar(&rawString, "raw", false, "Treat value as a plain string instead of JSON")
		if err := fs.Parse(rest); err != nil {
			return 2
		}
		if fs.NArg() < 2 || fs.NArg() > 3 {
			fmt.Fprintln(os.Stderr, "usage: json set [--raw] <path> <value> [file]")
			return 2
		}
		doc, err := readJSONInput(fs.Arg(2))
		if err != nil {
			fmt.Fprintf(os.Stderr, "json: %v\n", err)
			return 1
		}
		var newVal any
		if rawString {
			newVal = fs.Arg(1)
		} else if err := json.Unmarshal([]byte(fs.Arg(1)), &newVal); err != nil {
			newVal = fs.Arg(1)
		}
		updated, err := jsonPathSet(doc, fs.Arg(0), newVal)
		if err != nil {
			fmt.Fprintf(os.Stderr, "json: %v\n", err)
			return 1
		}
		return printJSONIndented(updated)

	case "del":
		fs := flag.NewFlagSet("json del", flag.ContinueOnError)
		fs.SetOutput(os.Stderr)
		if err := fs.Parse(rest); err != nil {
			return 2
		}
		if fs.NArg() < 1 || fs.NArg() > 2 {
			fmt.Fprintln(os.Stderr, "usage: json del <path> [file]")
			return 2
		}
		doc, err := readJSONInput(fs.Arg(1))
		if err != nil {
			fmt.Fprintf(os.Stderr, "json: %v\n", err)
			return 1
		}
		updated, err := jsonPathDelete(doc, fs.Arg(0))
		if err != nil {
			fmt.Fprintf(os.Stderr, "json: %v\n", err)
			return 1
		}
		return printJSONIndented(updated)

	case "fmt":
		fs := flag.NewFlagSet("json fmt", flag.ContinueOnError)
		fs.SetOutput(os.Stderr)
		var compact bool
		fs.BoolVar(&compact, "compact", false, "Output minified single-line JSON")
		if err := fs.Parse(rest); err != nil {
			return 2
		}
		doc, err := readJSONInput(fs.Arg(0))
		if err != nil {
			fmt.Fprintf(os.Stderr, "json: %v\n", err)
			return 1
		}
		if compact {
			raw, err := json.Marshal(doc)
			if err != nil {
				fmt.Fprintf(os.Stderr, "json: %v\n", err)
				return 1
			}
			fmt.Println(string(raw))
			return 0
		}
		return printJSONIndented(doc)

	default:
		fmt.Fprintf(os.Stderr, "json: unknown subcommand %q (expected get|set|del|fmt)\n", op)
		return 2
	}
}

func readJSONInput(filePath string) (any, error) {
	var raw []byte
	var err error
	if strings.TrimSpace(filePath) == "" || filePath == "-" {
		raw, err = io.ReadAll(io.LimitReader(os.Stdin, defaultMaxDataFileBytes+1))
	} else {
		f, oerr := os.Open(filePath)
		if oerr != nil {
			return nil, oerr
		}
		defer f.Close()
		raw, err = io.ReadAll(io.LimitReader(f, defaultMaxDataFileBytes+1))
	}
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > defaultMaxDataFileBytes {
		return nil, errors.New("JSON 输入超过 2 MiB 上限")
	}
	var doc any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	return doc, nil
}

func splitJSONPath(p string) []string {
	p = strings.TrimSpace(p)
	p = strings.TrimPrefix(p, ".")
	if p == "" {
		return nil
	}
	return strings.Split(p, ".")
}

func jsonPathGet(doc any, p string) (any, bool) {
	parts := splitJSONPath(p)
	cur := doc
	for _, seg := range parts {
		switch node := cur.(type) {
		case map[string]any:
			v, ok := node[seg]
			if !ok {
				return nil, false
			}
			cur = v
		case []any:
			idx, err := strconv.Atoi(seg)
			if err != nil || idx < 0 || idx >= len(node) {
				return nil, false
			}
			cur = node[idx]
		default:
			return nil, false
		}
	}
	return cur, true
}

func jsonPathSet(doc any, p string, val any) (any, error) {
	parts := splitJSONPath(p)
	if len(parts) == 0 {
		return val, nil
	}
	root, ok := doc.(map[string]any)
	if !ok {
		return nil, errors.New("根节点必须是 JSON 对象")
	}
	cur := root
	for i := 0; i < len(parts)-1; i++ {
		seg := parts[i]
		next, exists := cur[seg]
		if !exists || next == nil {
			child := map[string]any{}
			cur[seg] = child
			cur = child
			continue
		}
		child, ok := next.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("路径段 %q 不是对象", seg)
		}
		cur = child
	}
	cur[parts[len(parts)-1]] = val
	return root, nil
}

func jsonPathDelete(doc any, p string) (any, error) {
	parts := splitJSONPath(p)
	if len(parts) == 0 {
		return nil, errors.New("路径不能为空")
	}
	root, ok := doc.(map[string]any)
	if !ok {
		return nil, errors.New("根节点必须是 JSON 对象")
	}
	cur := root
	for i := 0; i < len(parts)-1; i++ {
		next, ok := cur[parts[i]].(map[string]any)
		if !ok {
			return root, nil
		}
		cur = next
	}
	delete(cur, parts[len(parts)-1])
	return root, nil
}

func printJSONValue(v any) int {
	switch x := v.(type) {
	case string:
		fmt.Println(x)
		return 0
	case nil:
		fmt.Println("null")
		return 0
	default:
		raw, err := json.Marshal(x)
		if err != nil {
			fmt.Fprintf(os.Stderr, "json: %v\n", err)
			return 1
		}
		fmt.Println(string(raw))
		return 0
	}
}

func printJSONIndented(v any) int {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "json: %v\n", err)
		return 1
	}
	fmt.Println(string(raw))
	return 0
}
