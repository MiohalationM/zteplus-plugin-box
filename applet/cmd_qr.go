package applet

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const maxQRStdinBytes = 1024

func runQRCLI(args []string) int {
	applyEmbeddedDefaults()
	fs := flag.NewFlagSet("qr", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	var (
		dataURI bool
		outPath string
	)
	fs.BoolVar(&dataURI, "data-uri", false, "Output data:image/svg+xml;base64,... URI instead of raw SVG")
	fs.StringVar(&outPath, "o", "", "Write output to file instead of stdout")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: qr [-data-uri] [-o <path>] <text | ->")
		return 2
	}

	text := fs.Arg(0)
	if text == "-" {
		raw, err := io.ReadAll(io.LimitReader(os.Stdin, maxQRStdinBytes+1))
		if err != nil {
			fmt.Fprintf(os.Stderr, "qr: read stdin: %v\n", err)
			return 1
		}
		if len(raw) > maxQRStdinBytes {
			fmt.Fprintf(os.Stderr, "qr: stdin exceeds %d bytes limit\n", maxQRStdinBytes)
			return 1
		}
		text = string(raw)
		if strings.HasSuffix(text, "\r\n") {
			text = text[:len(text)-2]
		} else if strings.HasSuffix(text, "\n") {
			text = text[:len(text)-1]
		}
	}

	var (
		out string
		err error
	)
	if dataURI {
		out, err = qrDataURI(text)
	} else {
		out, err = renderQRSVG(text)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "qr: %v\n", err)
		return 1
	}

	outBytes := []byte(out)
	if outPath != "" {
		dir := filepath.Dir(outPath)
		if err := checkSpace(dir, len(outBytes)); err != nil {
			fmt.Fprintf(os.Stderr, "qr: %v\n", err)
			return 1
		}
		tmp, err := os.CreateTemp(dir, ".qr-*")
		if err != nil {
			fmt.Fprintf(os.Stderr, "qr: %v\n", err)
			return 1
		}
		tmpName := tmp.Name()
		_, werr := tmp.Write(outBytes)
		cerr := tmp.Close()
		if werr != nil || cerr != nil {
			_ = os.Remove(tmpName)
			fmt.Fprintln(os.Stderr, "qr: write output failed")
			return 1
		}
		if err := os.Rename(tmpName, outPath); err != nil {
			_ = os.Remove(tmpName)
			fmt.Fprintf(os.Stderr, "qr: rename output: %v\n", err)
			return 1
		}
		return 0
	}

	if _, err := os.Stdout.Write(outBytes); err != nil {
		fmt.Fprintf(os.Stderr, "qr: stdout: %v\n", err)
		return 1
	}
	return 0
}
