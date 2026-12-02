package main

import (
	"flag"
	"fmt"
	"io"
	"os"

	"miniacs/internal/app"
	"miniacs/internal/config"
	"miniacs/internal/gui"
	"miniacs/internal/logging"
)

var version = "dev"

func main() {
	showVersion := flag.Bool("version", false, "Print MiniACS version and exit")
	debugMode := flag.Bool("debug", false, "Emit structured logs to stderr")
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

	logMgr.For(logging.ModAPP).Info("MiniACS started", "version", version)

	ctrl := app.NewController(cfgPath, cfg, logMgr)
	gui.Run(ctrl)
}
