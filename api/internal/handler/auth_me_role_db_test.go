package handler

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"testing"
	"time"

	"github.com/labstack/echo/v4"

	"nginx-proxy-guard/internal/model"
	"nginx-proxy-guard/internal/repository"
	"nginx-proxy-guard/internal/service"
)

// openInitTablesDB returns a database of its own on the server
// NPG_TEST_DATABASE_URL names, holding the given tables as a fresh install
// creates them (001_init.sql, without their constraints). Skipped without the
// variable, as in CI.
func openInitTablesDB(t *testing.T, tables ...string) *sql.DB {
	t.Helper()
	dsn := os.Getenv("NPG_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("NPG_TEST_DATABASE_URL not set — skipping DB-backed test")
	}
	admin, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	if err := admin.Ping(); err != nil {
		admin.Close()
		t.Fatalf("ping test database: %v", err)
	}
	name := fmt.Sprintf("npg_test_tbl_%d_%d", os.Getpid(), time.Now().UnixNano())
	if _, err := admin.Exec(`CREATE DATABASE ` + name); err != nil {
		admin.Close()
		t.Fatalf("create database %s: %v", name, err)
	}
	db, err := sql.Open("postgres", accessListTestDSN(dsn, name))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		db.Close()
		if _, err := admin.Exec(`DROP DATABASE IF EXISTS ` + name + ` WITH (FORCE)`); err != nil {
			t.Logf("drop database %s: %v", name, err)
		}
		admin.Close()
	})
	if _, err := db.Exec(`CREATE EXTENSION IF NOT EXISTS "uuid-ossp"`); err != nil {
		t.Fatalf("uuid-ossp: %v", err)
	}
	b, err := os.ReadFile(filepath.Join("..", "database", "migrations", "001_init.sql"))
	if err != nil {
		t.Fatal(err)
	}
	for _, table := range tables {
		ddl := regexp.MustCompile(`(?s)CREATE TABLE IF NOT EXISTS public\.` + table + ` \(.*?\n\);`).FindString(string(b))
		if ddl == "" {
			t.Fatalf("001_init.sql has no CREATE TABLE for %s", table)
		}
		if _, err := db.Exec(ddl); err != nil {
			t.Fatalf("create %s: %v", table, err)
		}
	}
	return db
}

// rolesTablesAbsent stands for an install without the RBAC tables, on which
// the authorizer reports every permission — enough to reach /auth/me's own
// shape rather than the bare User fallback.
type rolesTablesAbsent struct{}

func (rolesTablesAbsent) TablesExist(context.Context) bool { return false }
func (rolesTablesAbsent) GetEffectivePermissions(context.Context, string) ([]string, bool, error) {
	return nil, false, nil
}

// The account area showed the legacy role ("user") instead of the role the
// account has ("Viewer"). /auth/me — in both of its shapes — and /auth/account
// now carry the role's stored name and whether it is built-in, and leave the
// name out when there is no role to name.
func TestWhoAmICarriesTheRoleName(t *testing.T) {
	db := openInitTablesDB(t, "users", "roles")
	const viewer = "00000000-0000-4000-8000-00000000b001"
	const custom = "00000000-0000-4000-8000-00000000b002"
	const gone = "00000000-0000-4000-8000-00000000b003"
	if _, err := db.Exec(`INSERT INTO roles (id, name, is_builtin) VALUES ($1, 'builtin.viewer', true), ($2, 'Proxy readers', false)`, viewer, custom); err != nil {
		t.Fatal(err)
	}
	auth := service.NewAuthService(repository.NewAuthRepository(db), "test")
	t.Cleanup(auth.Close)
	bare := NewAuthHandler(auth, nil)
	withAuthz := NewAuthHandler(auth, nil)
	withAuthz.SetAuthzService(service.NewAuthzService(rolesTablesAbsent{}))

	call := func(h echo.HandlerFunc, u *model.User) map[string]interface{} {
		t.Helper()
		rec := httptest.NewRecorder()
		c := echo.New().NewContext(httptest.NewRequest(http.MethodGet, "/", nil), rec)
		c.Set("user", u)
		if err := h(c); err != nil {
			t.Fatal(err)
		}
		if rec.Code != http.StatusOK {
			t.Fatalf("status %d: %s", rec.Code, rec.Body)
		}
		var out map[string]interface{}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}

	viewerID, customID, goneID := viewer, custom, gone
	tests := []struct {
		name        string
		roleID      *string
		wantName    interface{} // nil: absent
		wantBuiltin bool
	}{
		{"built-in role", &viewerID, "builtin.viewer", true},
		{"custom role", &customID, "Proxy readers", false},
		{"role deleted since", &goneID, nil, false},
		{"no role", nil, nil, false},
	}
	for i, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			id := fmt.Sprintf("00000000-0000-4000-8000-0000000000%02d", i+1)
			if _, err := db.Exec(`INSERT INTO users (id, email, username, password_hash, role, role_id)
				VALUES ($1, $2, $2, 'x', 'user', $3)`, id, fmt.Sprintf("u%d@example.com", i), tt.roleID); err != nil {
				t.Fatal(err)
			}
			for shape, h := range map[string]echo.HandlerFunc{
				"/auth/me (bare)": bare.GetCurrentUser,
				"/auth/me":        withAuthz.GetCurrentUser,
				"/auth/account":   bare.GetAccountInfo,
			} {
				out := call(h, &model.User{ID: id, Username: "u", Role: "user", RoleID: tt.roleID})
				if got := out["role_name"]; got != tt.wantName {
					t.Errorf("%s: role_name = %v, want %v", shape, got, tt.wantName)
				}
				if got := out["role_is_builtin"]; got != tt.wantBuiltin {
					t.Errorf("%s: role_is_builtin = %v, want %v", shape, got, tt.wantBuiltin)
				}
				if got := out["role"]; got != "user" {
					t.Errorf("%s: legacy role = %v, want it kept as \"user\"", shape, got)
				}
			}
		})
	}
}
