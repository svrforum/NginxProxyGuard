package database

import (
	"os"
	"testing"
)

func TestFitPool(t *testing.T) {
	dsn := os.Getenv("NPG_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("NPG_TEST_DATABASE_URL is not set")
	}
	db, err := New(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var takes int
	if err := db.QueryRow(`SELECT current_setting('max_connections')::int - current_setting('superuser_reserved_connections')::int`).Scan(&takes); err != nil {
		t.Fatal(err)
	}
	if got := db.FitPool(takes + 50); got != takes-connectionsLeftFree {
		t.Errorf("a pool too large: %d, want %d", got, takes-connectionsLeftFree)
	}
	if got := db.FitPool(6); got != 6 {
		t.Errorf("a pool that fits: %d, want 6", got)
	}
}
