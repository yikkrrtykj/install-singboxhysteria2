//go:build linux || windows || darwin

// Command um-pg-schema-dump opens a fresh SQLite center, applies the complete
// v17 migration chain and prints the resulting sqlite_master schema. It is a
// development tool used to derive the PostgreSQL schema from the actual SQLite
// ground truth; it never touches a real center database.
package main

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"

	"github.com/yikkrrtykj/install-singboxhysteria2/um/internal/store"
)

func main() {
	parent, err := os.MkdirTemp("", "um-schema-dump-")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(parent)
	// Use a not-yet-existing child directory: store.Open creates and hardens it
	// with a private DACL; an existing default temp dir would fail fileguard.
	path := filepath.Join(parent, "private", "center.db")
	st, err := store.Open(path)
	if err != nil {
		panic(err)
	}
	defer st.Close()
	// The store does not expose its *sql.DB; open a second read-only handle on
	// the already-migrated file for schema introspection.
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(path)+"?mode=ro")
	if err != nil {
		panic(err)
	}
	defer db.Close()
	ctx := context.Background()
	rows, err := db.QueryContext(ctx, `SELECT type, name, sql FROM sqlite_master WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite_%' ORDER BY CASE type WHEN 'table' THEN 0 WHEN 'index' THEN 1 WHEN 'view' THEN 2 WHEN 'trigger' THEN 3 ELSE 4 END, name`)
	if err != nil {
		panic(err)
	}
	defer rows.Close()
	fmt.Println("-- SQLite v17 schema dump (generated from the real migration chain)")
	for rows.Next() {
		var typ, name, ddl string
		if err := rows.Scan(&typ, &name, &ddl); err != nil {
			panic(err)
		}
		fmt.Printf("\n-- %s %s\n%s;\n", typ, name, ddl)
	}
	if err := rows.Err(); err != nil {
		panic(err)
	}
}
