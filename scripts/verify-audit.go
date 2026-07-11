package main

import (
	"context"
	"flag"
	"fmt"
	"log"

	"github.com/oarkflow/authx/authx"
	"github.com/oarkflow/authx/store/sqlstore"
)

func main() {
	driver := flag.String("driver", "sqlite", "sqlite, postgres, or mysql")
	dsn := flag.String("dsn", "file:authx.db?_pragma=foreign_keys(1)", "database DSN")
	flag.Parse()
	store, err := sqlstore.Open(context.Background(), sqlstore.Config{Driver: *driver, DSN: *dsn, ID: "audit-verify"})
	if err != nil {
		log.Fatal(err)
	}
	defer store.Close()
	records, err := store.ListAudit(context.Background(), 0, 1_000_000)
	if err != nil {
		log.Fatal(err)
	}
	if err := authx.VerifyAuditChain(records); err != nil {
		log.Fatal(err)
	}
	fmt.Printf("verified records=%d\n", len(records))
}
