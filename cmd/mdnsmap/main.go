package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/nikuleo/mdnsmap/internal/cli"
	"github.com/nikuleo/mdnsmap/internal/mdns"
	"github.com/nikuleo/mdnsmap/internal/output"
)

const usage = `mdnsmap — mDNS/DNS-SD asset discovery on the local link

Usage: mdnsmap [flags]

Flags:
`

func main() {
	fs := flag.NewFlagSet("mdnsmap", flag.ContinueOnError)
	fs.Usage = func() {
		fmt.Fprint(os.Stderr, usage)
		fs.PrintDefaults()
	}
	f := cli.Register(fs)
	verbose := fs.Bool("v", false, "verbose logging to stderr")

	if err := fs.Parse(os.Args[1:]); err != nil {
		os.Exit(2)
	}
	cfg, err := f.Build()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(2)
	}

	var logger *log.Logger
	if *verbose {
		logger = log.New(os.Stderr, "mdnsmap: ", log.LstdFlags)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigCh
		cancel()
	}()

	res, err := mdns.Scan(ctx, cfg, logger)
	if err != nil {
		fmt.Fprintf(os.Stderr, "scan failed: %v\n", err)
		os.Exit(1)
	}
	res = mdns.Filter(res, cfg)

	switch cfg.Format {
	case "json":
		err = output.JSON(os.Stdout, res)
	case "yaml":
		err = output.YAML(os.Stdout, res)
	default:
		err = output.Text(os.Stdout, res)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "output error: %v\n", err)
		os.Exit(1)
	}
}
