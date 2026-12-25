package service

import (
	"context"
	"slices"
	"strings"

	"nginx-proxy-guard/internal/model"
	"nginx-proxy-guard/internal/repository"
)

// builtInExploitPaths are exceptions nobody made: those of a new host, and one
// more of a new install.
var builtInExploitPaths = append([]string{"^/wp-admin/admin-ajax.php"}, model.NewHostExploitPaths...)

// ExceptionService shows the exceptions of every feature as one list: what is
// stored stays where it is.
type ExceptionService struct {
	repo   *repository.ExceptionRepository
	system *repository.SystemSettingsRepository
	hosts  *ProxyHostService
}

func NewExceptionService(repo *repository.ExceptionRepository, system *repository.SystemSettingsRepository, hosts *ProxyHostService) *ExceptionService {
	return &ExceptionService{repo: repo, system: system, hosts: hosts}
}

// neededForException is what somebody who may read the WAF needs on top to see
// a row: the permission of the page the row is edited on.
func neededForException(e model.Exception) string {
	switch e.Kind {
	case model.ExceptionTrusted:
		return model.PermissionSettingsRead
	case model.ExceptionAccessList:
		return "access:read"
	case model.ExceptionExploitPaths:
		if e.HostID == "" {
			return model.PermissionSettingsRead
		}
		return model.PermissionProxyRead
	case model.ExceptionPriority, model.ExceptionRateLimit, model.ExceptionPaths, model.ExceptionBot, model.ExceptionSignIn:
		if e.HostID != "" {
			return model.PermissionProxyRead
		}
	}
	return model.PermissionWAFRead
}

// List returns every exception the caller may see, says of each whether it
// changes anything at the moment, and counts the ones that are held back.
func (s *ExceptionService) List(ctx context.Context, may func(string) bool) (*model.ExceptionList, error) {
	settings, err := s.system.Get(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := s.repo.List(ctx)
	if err != nil {
		return nil, err
	}
	overview, err := s.hosts.ProtectionOverview(ctx)
	if err != nil {
		return nil, err
	}
	return listExceptions(settings, rows, overview, may), nil
}

func listExceptions(settings *model.SystemSettings, rows []repository.ExceptionRow, overview *model.ProtectionOverview, may func(string) bool) *model.ExceptionList {
	all := make([]repository.ExceptionRow, 0, len(rows))
	add := func(e model.Exception, on bool) { all = append(all, repository.ExceptionRow{Exception: e, On: on}) }
	for _, ip := range ParseGlobalTrustedIPs(settings.GlobalTrustedIPs) {
		add(model.Exception{Kind: model.ExceptionTrusted, Value: ip}, true)
	}
	for _, name := range settings.GlobalTrustedHostnames {
		add(model.Exception{Kind: model.ExceptionTrusted, Value: name, IsName: true}, true)
	}
	add(model.Exception{Kind: model.ExceptionExploitPaths, Value: settings.GlobalBlockExploitsExceptions}, true)
	all = append(all, rows...)

	hosts := make(map[string]model.ProtectionOverviewHost, len(overview.Hosts))
	for _, h := range overview.Hosts {
		hosts[h.ID] = h
	}
	count := func(match func(model.ProtectionOverviewHost) bool) (n int) {
		for _, h := range overview.Hosts {
			if h.Protection != nil && match(h) {
				n++
			}
		}
		return n
	}
	follows := func(feature string) int {
		return count(func(h model.ProtectionOverviewHost) bool {
			return h.States[feature] == model.StateDefaultOn || h.States[feature] == model.StateDefaultOff
		})
	}
	withWAF := count(func(h model.ProtectionOverviewHost) bool { return h.Protection.WAF != model.WAFStateOff })
	withExploits := count(func(h model.ProtectionOverviewHost) bool { return h.Protection.BlockExploits })

	out := &model.ExceptionList{Items: []model.Exception{}, TrustedSkipWAF: settings.GlobalTrustedIPsBypassWAF && may(model.PermissionSettingsRead), Hidden: map[string]int{}}
	for _, row := range all {
		for _, value := range exceptionValues(row.Exception) {
			e := row.Exception
			e.Value = value
			used := row.On
			if e.HostID != "" {
				h, ok := hosts[e.HostID]
				if !ok || h.Protection == nil { // a TCP/UDP host uses none of them
					continue
				}
				e.Host = h.Name
				switch e.Kind {
				case model.ExceptionWAFRule:
					used = h.Protection.WAF != model.WAFStateOff
				case model.ExceptionExploitRule, model.ExceptionExploitPaths:
					used = used && h.Protection.BlockExploits
				}
				if !h.Enabled {
					e.Unused = model.UnusedHostOff
				}
			} else {
				switch e.Kind {
				case model.ExceptionCountry:
					e.Hosts = follows("country")
				case model.ExceptionRateLimit:
					e.Hosts = follows("rate_limit")
				case model.ExceptionBot:
					e.Hosts = follows("bots")
				case model.ExceptionWAFRule:
					e.Hosts, used = withWAF, withWAF > 0
				case model.ExceptionExploitRule, model.ExceptionExploitPaths:
					e.Hosts, used = withExploits, used && withExploits > 0
				case model.ExceptionAccessList:
					if e.Hosts == 0 {
						e.Unused = model.UnusedNoHost
					}
				}
			}
			switch e.Kind {
			case model.ExceptionPriority, model.ExceptionCountry, model.ExceptionRateLimit, model.ExceptionPaths:
				if _, ok := model.NormalizeIPOrCIDR(value); !ok && !e.IsName {
					e.Unused = model.UnusedIgnored
				}
			}
			if e.Unused == "" && !used {
				e.Unused = model.UnusedFeatureOff
			}
			if need := neededForException(e); !may(need) {
				out.Hidden[need]++
				continue
			}
			out.Items = append(out.Items, e)
		}
	}
	return out
}

// exceptionValues splits the texts that hold several entries. What a new host
// starts with is left out: with sixty hosts it would be most of the list.
func exceptionValues(e model.Exception) []string {
	switch e.Kind {
	case model.ExceptionRateLimit:
		if !e.IsName {
			return strings.FieldsFunc(stripLineComments(e.Value), func(r rune) bool { return r == ',' || r == ';' || r == '\n' || r == '\r' || r == ' ' || r == '\t' })
		}
	case model.ExceptionBot, model.ExceptionExploitPaths:
		var out []string
		for _, line := range strings.Split(stripLineComments(e.Value), "\n") {
			if line = strings.TrimSpace(line); line != "" && (e.Kind == model.ExceptionBot || !slices.Contains(builtInExploitPaths, line)) {
				out = append(out, line)
			}
		}
		return out
	}
	return []string{e.Value}
}

// stripLineComments drops the lines and line ends after a "#".
func stripLineComments(text string) string {
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		if at := strings.Index(line, "#"); at == 0 || at > 0 && (line[at-1] == ' ' || line[at-1] == '\t') {
			lines[i] = line[:at]
		}
	}
	return strings.Join(lines, "\n")
}
