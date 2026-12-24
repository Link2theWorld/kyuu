package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"
)

// version is set at build time via -ldflags="-X main.version=..." (see Dockerfile).
var version = "0.7.1"

// program is how KYUU was started, for the commands it prints.
var program = "kyuu"

func main() {
	program = os.Args[0]
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	code := Execute(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	os.Exit(code)
}
