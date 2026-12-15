package main

import (
	"log/slog"
	"os"
	"vulnmanager/services/enrichment/internal/app"
)

var version = "dev"

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil)).With("service", "enrichment", "version", version)
	if err := app.Run(log); err != nil {
		log.Error("enrichment stopped", "error", err)
		os.Exit(1)
	}
}
