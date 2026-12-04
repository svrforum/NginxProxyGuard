package nginx

import (
	"bytes"
	_ "embed"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"nginx-proxy-guard/internal/model"
)

// MaintenancePageRenderDir holds the maintenance pages (#419) as host configs
// name them: the built-in page, the operator's shared page and each host's own.
// A host in maintenance tries its own, the shared one, the custom 503 error
// page (#424) and the built-in one, in that order, read per request, so
// changing the shared or the 503 page needs no reload.
const MaintenancePageRenderDir = "/etc/nginx/conf.d/includes/maintenance"

const (
	maintenanceBuiltinFile = "_builtin.html"
	maintenanceSharedFile  = "_shared.html"
)

//go:embed maintenance_builtin.html
var maintenanceBuiltinHTML []byte

// MaintenanceBuiltinHTML is the page shown when neither the host nor the
// operator set one. The settings screen offers it as a starting point.
func MaintenanceBuiltinHTML() string {
	return string(maintenanceBuiltinHTML)
}

func (m *Manager) maintenanceDiskDir() string {
	return filepath.Join(m.configPath, "includes", "maintenance")
}

// writeMaintenanceFile writes one page unless it already holds content, and
// removes it when content is empty.
func (m *Manager) writeMaintenanceFile(name string, content []byte) error {
	path := filepath.Join(m.maintenanceDiskDir(), name)
	if len(content) == 0 {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove maintenance page %s: %w", name, err)
		}
		return nil
	}
	if cur, err := os.ReadFile(path); err == nil && bytes.Equal(cur, content) {
		return nil
	}
	// Workers read it as the nginx user, not the API's.
	if err := m.writeFileAtomic(path, content, 0644); err != nil {
		return fmt.Errorf("write maintenance page %s: %w", name, err)
	}
	return nil
}

// SyncMaintenancePages writes the built-in page, the shared page ("" removes
// it) and exactly the given hosts' own pages, removing any other. Run at
// startup and when the shared page changes; it does not reload nginx, since
// the files are read per request.
func (m *Manager) SyncMaintenancePages(shared string, hostPages map[string]string) error {
	if err := m.writeMaintenanceFile(maintenanceBuiltinFile, maintenanceBuiltinHTML); err != nil {
		return err
	}
	if err := m.writeMaintenanceFile(maintenanceSharedFile, []byte(shared)); err != nil {
		return err
	}
	entries, err := os.ReadDir(m.maintenanceDiskDir())
	if err != nil {
		return fmt.Errorf("read maintenance pages: %w", err)
	}
	for _, e := range entries {
		name := e.Name()
		if name == maintenanceBuiltinFile || name == maintenanceSharedFile || !strings.HasSuffix(name, ".html") {
			continue
		}
		if _, keep := hostPages[strings.TrimSuffix(name, ".html")]; !keep {
			if err := os.Remove(filepath.Join(m.maintenanceDiskDir(), name)); err != nil && !os.IsNotExist(err) {
				return fmt.Errorf("remove maintenance page %s: %w", name, err)
			}
		}
	}
	for id, html := range hostPages {
		if err := m.writeMaintenanceFile(id+".html", []byte(html)); err != nil {
			return err
		}
	}
	return nil
}

// SetSharedMaintenancePage writes the shared page ("" removes it). Hosts read
// it per request, so no reload is needed.
func (m *Manager) SetSharedMaintenancePage(html string) error {
	if err := m.writeMaintenanceFile(maintenanceBuiltinFile, maintenanceBuiltinHTML); err != nil {
		return err
	}
	return m.writeMaintenanceFile(maintenanceSharedFile, []byte(html))
}

// ensureHostMaintenancePage puts the files a host's config names in place
// before it is rendered: the built-in page, and the host's own page or none.
func (m *Manager) ensureHostMaintenancePage(data ProxyHostConfigData) error {
	if data.Host == nil {
		return nil
	}
	html := ""
	if data.Maintenance != nil {
		html = data.Maintenance.HTML
	}
	if data.InMaintenance() {
		if err := m.writeMaintenanceFile(maintenanceBuiltinFile, maintenanceBuiltinHTML); err != nil {
			return err
		}
	}
	return m.writeMaintenanceFile(data.Host.ID+".html", []byte(html))
}

// InMaintenance reports whether the host serves its maintenance page.
func (d ProxyHostConfigData) InMaintenance() bool {
	return d.Maintenance != nil && d.Maintenance.Enabled
}

// MaintenanceRoot is the root the maintenance page is looked up from: it
// holds both the maintenance pages and the custom error pages.
func (d ProxyHostConfigData) MaintenanceRoot() string {
	return filepath.Dir(MaintenancePageRenderDir)
}

// MaintenanceFiles is the try_files list of the host's maintenance page,
// relative to MaintenanceRoot. The operator's custom 503 page comes before the
// built-in one: it is their page for this status (#424).
func (d ProxyHostConfigData) MaintenanceFiles() string {
	dir := "/" + filepath.Base(MaintenancePageRenderDir) + "/"
	custom503 := "/" + filepath.Base(CustomErrorPageRenderDir) + "/503.html"
	return dir + d.Host.ID + ".html " + dir + maintenanceSharedFile + " " + custom503 + " " + dir + maintenanceBuiltinFile
}

// MaintenanceCSP is sent with every maintenance page, as with custom error
// pages: the HTML is served on the proxied site's own origin, so no script in
// it may run. The built-in page has none.
func (d ProxyHostConfigData) MaintenanceCSP() string {
	return customErrorPageCSP
}

// MaintenanceRetryAfter is the Retry-After the page is sent with.
func (d ProxyHostConfigData) MaintenanceRetryAfter() int {
	return model.MaintenanceRetryAfterSeconds
}
