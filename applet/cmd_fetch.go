package applet

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type headerFlags []string

func (h *headerFlags) String() string { return strings.Join(*h, ", ") }
func (h *headerFlags) Set(v string) error {
	*h = append(*h, v)
	return nil
}

func runFetchCLI(args []string) int {
	fs := flag.NewFlagSet("fetch", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	var (
		method     string
		bodyArg    string
		outPath    string
		timeout    time.Duration
		maxBytes   int64
		noRedirect bool
		failHTTP   bool
		showStatus bool
		headers    headerFlags
	)
	fs.StringVar(&method, "X", "GET", "HTTP method (GET/HEAD/POST/PUT/PATCH/DELETE)")
	fs.StringVar(&bodyArg, "d", "", "Request body (use @- to read stdin)")
	fs.StringVar(&outPath, "o", "", "Write response body to file instead of stdout")
	fs.DurationVar(&timeout, "timeout", defaultFetchTimeout, "Request timeout (max 60s)")
	fs.Int64Var(&maxBytes, "max-bytes", defaultFetchMaxBytes, "Max response bytes (max 8 MiB)")
	fs.BoolVar(&noRedirect, "no-redirect", false, "Do not follow HTTP redirects")
	fs.BoolVar(&failHTTP, "f", false, "Exit non-zero on HTTP status >= 400")
	fs.BoolVar(&showStatus, "i", false, "Print HTTP status and headers to stderr")
	fs.Var(&headers, "H", "Request header 'Key: Value' (repeatable)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: fetch [flags] <http(s)://url>")
		return 2
	}
	hdrMap := make(map[string]string, len(headers))
	for _, h := range headers {
		k, v, ok := strings.Cut(h, ":")
		if !ok || strings.TrimSpace(k) == "" {
			fmt.Fprintf(os.Stderr, "fetch: invalid header %q\n", h)
			return 2
		}
		hdrMap[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	var body []byte
	if bodyArg == "@-" {
		var err error
		body, err = io.ReadAll(io.LimitReader(os.Stdin, maxFetchMaxBytes))
		if err != nil {
			fmt.Fprintf(os.Stderr, "fetch: read stdin: %v\n", err)
			return 1
		}
	} else if bodyArg != "" {
		body = []byte(bodyArg)
	}

	resp, err := doFetch(context.Background(), fetchRequest{
		Method:          method,
		URL:             fs.Arg(0),
		Headers:         hdrMap,
		Body:            body,
		Timeout:         timeout,
		MaxBytes:        maxBytes,
		FollowRedirects: !noRedirect,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "fetch: %v\n", err)
		return 1
	}
	if showStatus {
		fmt.Fprintf(os.Stderr, "HTTP %d\n", resp.Status)
		keys := make([]string, 0, len(resp.Headers))
		for k := range resp.Headers {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(os.Stderr, "%s: %s\n", k, resp.Headers[k])
		}
	}
	if failHTTP && resp.Status >= 400 {
		if len(resp.Body) > 0 && outPath == "" {
			_, _ = os.Stderr.Write(resp.Body)
			if resp.Body[len(resp.Body)-1] != '\n' {
				_, _ = os.Stderr.Write([]byte{'\n'})
			}
		}
		fmt.Fprintf(os.Stderr, "fetch: HTTP %d\n", resp.Status)
		return 22
	}
	if outPath != "" {
		dir := filepath.Dir(outPath)
		if err := checkSpace(dir, len(resp.Body)); err != nil {
			fmt.Fprintf(os.Stderr, "fetch: %v\n", err)
			return 1
		}
		tmp, err := os.CreateTemp(dir, ".fetch-*")
		if err != nil {
			fmt.Fprintf(os.Stderr, "fetch: %v\n", err)
			return 1
		}
		tmpName := tmp.Name()
		_, werr := tmp.Write(resp.Body)
		cerr := tmp.Close()
		if werr != nil || cerr != nil {
			_ = os.Remove(tmpName)
			fmt.Fprintf(os.Stderr, "fetch: write output failed\n")
			return 1
		}
		if err := os.Rename(tmpName, outPath); err != nil {
			_ = os.Remove(tmpName)
			fmt.Fprintf(os.Stderr, "fetch: rename output: %v\n", err)
			return 1
		}
		return 0
	}
	if _, err := os.Stdout.Write(resp.Body); err != nil {
		fmt.Fprintf(os.Stderr, "fetch: stdout: %v\n", err)
		return 1
	}
	return 0
}
