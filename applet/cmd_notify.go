package applet

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"
)

func runNotifyCLI(args []string) int {
	fs := flag.NewFlagSet("notify", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	var (
		title   string
		body    string
		message string
		level   string
		event   string
		key     string
		summary string
	)
	fs.StringVar(&title, "title", "", "Notification title")
	fs.StringVar(&message, "message", "", "Notification message")
	fs.StringVar(&body, "body", "", "Alias for --message")
	fs.StringVar(&level, "level", "info", "Severity level: info|warn|error")
	fs.StringVar(&key, "key", "", "Optional dedupe event key")
	fs.StringVar(&event, "event", "", "Alias for --key")
	fs.StringVar(&summary, "summary", "", "Update host summary text instead of sending notification")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	client := newHostClientFromEnv()
	if strings.TrimSpace(summary) != "" {
		if err := client.Summary(context.Background(), summary, nil); err != nil {
			fmt.Fprintf(os.Stderr, "notify: %v\n", err)
			return 1
		}
		return 0
	}
	msg := strings.TrimSpace(message)
	if msg == "" {
		msg = strings.TrimSpace(body)
	}
	evKey := strings.TrimSpace(key)
	if evKey == "" {
		evKey = strings.TrimSpace(event)
	}
	if strings.TrimSpace(title) == "" && msg == "" {
		fmt.Fprintln(os.Stderr, "usage: notify --title <title> --message <msg> [--level info|warn|error] [--key tag]")
		fmt.Fprintln(os.Stderr, "   or: notify --summary <text>")
		return 2
	}
	if err := client.Notify(context.Background(), title, msg, level, evKey); err != nil {
		fmt.Fprintf(os.Stderr, "notify: %v\n", err)
		return 1
	}
	return 0
}
