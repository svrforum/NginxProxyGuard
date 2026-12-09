package repository

import (
	"context"
	"database/sql"
	"errors"
	"testing"
)

// GetRoleLabel names a role the way Settings › Roles lists it. It must fail
// rather than guess when the role is gone or the RBAC tables are missing, so
// the caller can leave the label out and fall back to the legacy role.
func TestGetRoleLabel(t *testing.T) {
	db, schema := openSchemaTestDB(t)
	repo := NewAuthRepository(db)
	ctx := context.Background()
	const viewer = "00000000-0000-4000-8000-00000000a001"
	const custom = "00000000-0000-4000-8000-00000000a002"
	const gone = "00000000-0000-4000-8000-00000000a003"

	// An install whose RBAC migration failed has no roles table at all; the
	// test database's own public.roles must not stand in for it.
	mustExec(t, db, `SET search_path TO `+schema)
	if _, _, err := repo.GetRoleLabel(ctx, viewer); err == nil {
		t.Fatal("no roles table: want an error, got none")
	}

	mustExec(t, db,
		`CREATE TABLE roles (id uuid PRIMARY KEY, name varchar(64) NOT NULL, is_builtin boolean NOT NULL DEFAULT false)`,
		`INSERT INTO roles VALUES ('`+viewer+`', 'builtin.viewer', true), ('`+custom+`', 'Proxy readers', false)`,
	)
	tests := []struct {
		name, id, wantName string
		wantBuiltin        bool
		wantErr            error
	}{
		{"a built-in role gives its key", viewer, "builtin.viewer", true, nil},
		{"a custom role gives the name typed for it", custom, "Proxy readers", false, nil},
		{"a deleted role is no rows", gone, "", false, sql.ErrNoRows},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			name, builtin, err := repo.GetRoleLabel(ctx, tt.id)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("err = %v, want %v", err, tt.wantErr)
			}
			if name != tt.wantName || builtin != tt.wantBuiltin {
				t.Errorf("got (%q, %v), want (%q, %v)", name, builtin, tt.wantName, tt.wantBuiltin)
			}
		})
	}
}
