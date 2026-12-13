package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"

	"miniacs/internal/app"
	"miniacs/internal/cli"
	"miniacs/internal/config"
	"miniacs/internal/logging"
)

var version = "dev"

func main() {
	showVersion := flag.Bool("version", false, "Print MiniACS CLI version and exit")
	debugMode := flag.Bool("debug", false, "Emit structured logs to stderr")
	cliOpts := cli.RegisterFlags(flag.CommandLine)
	flag.Parse()

	if *showVersion {
		fmt.Printf("MiniACS CLI %s (%s/%s)\n", version, runtime.GOOS, runtime.GOARCH)
		return
	}

	cfgPath, err := config.DefaultPath()
	if err != nil {
		fmt.Fprintf(os.Stderr, "resolve config path: %v\n", err)
		os.Exit(1)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "load config %s: %v\n", cfgPath, err)
	}

	var stderrWriter io.Writer
	if *debugMode {
		stderrWriter = os.Stderr
	}
	logMgr := logging.NewManager(logging.Options{
		Level:      logging.ParseLevel(cfg.Logging.Level),
		EnableFile: cfg.Logging.FileLogging,
		LogDir:     cfg.Logging.LogDir,
		Stderr:     stderrWriter,
	})
	defer logMgr.Close()

	logMgr.For(logging.ModAPP).Info("MiniACS CLI started", "version", version, "os", runtime.GOOS, "arch", runtime.GOARCH)

	ctrl := app.NewController(cfgPath, cfg, logMgr)
	cliOpts.Version = version
	if err := cli.Run(context.Background(), ctrl, flag.CommandLine, *cliOpts); err != nil {
		fmt.Fprintf(os.Stderr, "miniacs cli error: %v\n", err)
		os.Exit(1)
	}
}
