package main

import (
	"context"
	"log"
	"os"

	"github.com/wesleydeal/netgather/internal/db"
	"github.com/wesleydeal/netgather/internal/ingest"
)

func main() {
	if len(os.Args) != 2 || os.Args[1] == "" {
		log.Fatal("usage: seed-demo PATH_TO_DEMO_DB")
	}
	ctx := context.Background()
	database, err := db.Open(ctx, os.Args[1])
	if err != nil {
		log.Fatal(err)
	}
	defer database.Close()
	if err := SeedDemo(ctx, database, ingest.NewService(database)); err != nil {
		log.Fatal(err)
	}
}
