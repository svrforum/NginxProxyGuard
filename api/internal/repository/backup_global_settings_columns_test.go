package repository

import (
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"nginx-proxy-guard/internal/model"
)

// A global setting that the backup does not carry is silently reset by a
// restore onto a new server. Every column must be in the export struct.
func TestBackupCarriesEveryGlobalSetting(t *testing.T) {
	// connection_upgrade_empty is a leftover column nothing reads.
	inBackup := map[string]bool{"id": true, "created_at": true, "updated_at": true, "connection_upgrade_empty": true}
	var collect func(reflect.Type)
	collect = func(typ reflect.Type) {
		for i := 0; i < typ.NumField(); i++ {
			if f := typ.Field(i); f.Anonymous {
				collect(f.Type)
			} else {
				inBackup[strings.Split(f.Tag.Get("json"), ",")[0]] = true
			}
		}
	}
	collect(reflect.TypeOf(model.GlobalSettingsExport{}))

	schema, err := os.ReadFile("../database/migrations/001_init.sql")
	if err != nil {
		t.Fatal(err)
	}
	table := regexp.MustCompile(`(?s)CREATE TABLE (?:IF NOT EXISTS )?public\.global_settings \((.*?)\n\);`).FindSubmatch(schema)
	if table == nil {
		t.Fatal("global_settings is not in 001_init.sql")
	}
	var columns []string
	for _, line := range strings.Split(string(table[1]), "\n") {
		if m := regexp.MustCompile(`^\s+([a-z_0-9]+) `).FindStringSubmatch(line); m != nil {
			columns = append(columns, m[1])
		}
	}
	for _, m := range regexp.MustCompile(`ALTER TABLE (?:public\.)?global_settings\s+ADD COLUMN IF NOT EXISTS (\w+)`).FindAllSubmatch(schema, -1) {
		columns = append(columns, string(m[1]))
	}
	if len(columns) < 70 {
		t.Fatalf("read only %d columns", len(columns))
	}
	for _, c := range columns {
		if !inBackup[c] {
			t.Errorf("global_settings.%s is not in the backup", c)
		}
	}

	var tuning model.GlobalTuningExport
	if got, want := len(globalTuningColumns(&tuning)), reflect.TypeOf(tuning).NumField(); got != want {
		t.Errorf("globalTuningColumns has %d columns, the struct %d", got, want)
	}
}
