package main

import (
	"log/slog"
	"os"

	"vulnmanager/services/portal/internal/app"
)

var version = "dev"

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil)).With("service", "portal", "version", version)
	if err := app.Run(log); err != nil {
		log.Error("portal stopped", "error", err)
		os.Exit(1)
	}
}
