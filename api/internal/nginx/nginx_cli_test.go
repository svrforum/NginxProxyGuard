package nginx

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A command ended by its time limit is tried again; an answer of nginx and a
// request the caller gave up on are not.
func TestDockerNginxCLITimeoutIsTransient(t *testing.T) {
	dir := t.TempDir()
	docker := func(script string) {
		if err := os.WriteFile(filepath.Join(dir, "docker"), []byte("#!/bin/sh\n"+script+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	cli := newDockerNginxCLI("npg-proxy")
	run := map[string]func(context.Context) error{"test": cli.Test, "reload": cli.Reload}

	for name, call := range run {
		docker("exec sleep 5")
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		if err := call(ctx); !isTransientReloadError(err) {
			t.Errorf("%s: a time limit is not tried again: %v", name, err)
		}
		cancel()

		ctx, cancel = context.WithCancel(context.Background())
		time.AfterFunc(50*time.Millisecond, cancel)
		if err := call(ctx); err == nil || isTransientReloadError(err) {
			t.Errorf("%s: a cancelled request is tried again: %v", name, err)
		}

		docker("echo 'nginx: [emerg] unknown directive' >&2; exit 1")
		if err := call(context.Background()); err == nil || isTransientReloadError(err) {
			t.Errorf("%s: an error of nginx is tried again: %v", name, err)
		}
	}
}
