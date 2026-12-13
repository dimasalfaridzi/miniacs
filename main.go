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
	"miniacs/internal/gui"
	"miniacs/internal/logging"
)

var version = "dev"

func main() {
	showVersion := flag.Bool("version", false, "Print MiniACS version and exit")
	debugMode := flag.Bool("debug", false, "Emit structured logs to stderr")
	cliMode := flag.Bool("cli", false, "Run MiniACS in interactive CLI / headless mode without GUI")
	cliOpts := cli.RegisterFlags(flag.CommandLine)
	flag.Parse()

	if *showVersion {
		fmt.Printf("MiniACS %s\n", version)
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

	logMgr.For(logging.ModAPP).Info("MiniACS started", "version", version, "os", runtime.GOOS, "arch", runtime.GOARCH)

	ctrl := app.NewController(cfgPath, cfg, logMgr)

	headlessLinux := runtime.GOOS == "linux" && os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == ""
	if *cliMode || cliOpts.ListAdapters || headlessLinux {
		if headlessLinux && !*cliMode && !cliOpts.ListAdapters {
			fmt.Fprintln(os.Stderr, "No DISPLAY or WAYLAND_DISPLAY detected on Linux; starting MiniACS in CLI mode.")
		}
		cliOpts.Version = version
		if err := cli.Run(context.Background(), ctrl, flag.CommandLine, *cliOpts); err != nil {
			fmt.Fprintf(os.Stderr, "miniacs cli error: %v\n", err)
			os.Exit(1)
		}
		return
	}

	gui.Run(ctrl)
}
