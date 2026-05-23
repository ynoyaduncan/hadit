package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

const defaultMinScore = 3

type options struct {
	minScore int
	timeout  time.Duration
	jsonOut  bool
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("hadit", flag.ContinueOnError)
	fs.SetOutput(stderr)
	opts := options{}
	fs.IntVar(&opts.minScore, "min-score", defaultMinScore, "minimum passing score")
	fs.DurationVar(&opts.timeout, "timeout", 10*time.Second, "per-request timeout")
	fs.BoolVar(&opts.jsonOut, "json", false, "write JSON instead of a table")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: hadit [flags] urls.txt")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return 2
	}
	if opts.minScore < 0 {
		fmt.Fprintln(stderr, "min-score must be zero or greater")
		return 2
	}
	urls, err := readURLs(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(stderr, "read urls: %v\n", err)
		return 2
	}
	if len(urls) == 0 {
		fmt.Fprintln(stderr, "no urls found")
		return 2
	}
	client := &http.Client{Timeout: opts.timeout}
	results := make([]Result, 0, len(urls))
	failed := false
	for _, raw := range urls {
		res := Audit(context.Background(), client, raw)
		results = append(results, res)
		if res.Err != "" || res.Score < opts.minScore {
			failed = true
		}
	}
	if opts.jsonOut {
		err = writeJSON(stdout, results, opts.minScore)
	} else {
		err = writeTable(stdout, results, opts.minScore)
	}
	if err != nil {
		fmt.Fprintf(stderr, "write report: %v\n", err)
		return 2
	}
	if failed {
		return 1
	}
	return 0
}

func readURLs(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var urls []string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		urls = append(urls, line)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return urls, nil
}
