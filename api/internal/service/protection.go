package service

import (
	"context"
	"errors"
	"fmt"
	"log"
	"regexp"

	"nginx-proxy-guard/internal/metrics"
	"nginx-proxy-guard/internal/model"
	"nginx-proxy-guard/internal/nginx"
	"nginx-proxy-guard/internal/repository"
)

// ProtectionRefusedError is a change nginx did not take: every host has the
// values it had before. Host is the one nginx names, if it names one.
type ProtectionRefusedError struct {
	Host string
	Err  error
}

func (e *ProtectionRefusedError) Error() string { return e.Err.Error() }
func (e *ProtectionRefusedError) Unwrap() error { return e.Err }

var requestBufferingOff = regexp.MustCompile(`(?m)^\s*proxy_request_buffering\s+off\s*;`)

// streamsUploads reports whether the config rendered for a host passes request
// bodies on while they arrive: its own setting, Advanced Config, or the
// setting for all hosts.
func streamsUploads(h *model.ProxyHost, forAll string) bool {
	switch {
	case requestBufferingOff.MatchString(h.AdvancedConfig):
		return true
	case h.ProxyRequestBuffering != "":
		return h.ProxyRequestBuffering == "off"
	}
	return forAll == "off"
}

// ChangeProtection changes the protection of some hosts at once: one write of
// the values a level stands for, one nginx -t and one reload. When nginx
// refuses the files, the values are written back and the error is a
// ProtectionRefusedError. When the running nginx refuses the reload the change
// stays, as for a single save, and the error comes with the answer.
func (s *ProxyHostService) ChangeProtection(ctx context.Context, req *model.ChangeProtectionRequest) (*model.ChangeProtectionResponse, error) {
	ids, err := req.Validate()
	if err != nil {
		return nil, err
	}
	global, err := s.globalWAFRepo.GetGlobal(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to read the default for all hosts: %w", err)
	}
	forAll := ""
	if s.globalSettingsRepo != nil {
		if gs, err := s.globalSettingsRepo.Get(ctx); err == nil && gs != nil {
			forAll = gs.ProxyRequestBuffering
		}
	}

	out := &model.ChangeProtectionResponse{Changes: []model.ProtectionChange{}, Skipped: []model.ProtectionSkip{}}
	runsSince, err := s.repo.WAFSince(ctx, ids)
	if err != nil {
		return nil, err
	}
	var writes []repository.ProtectionWrite
	hosts := map[string]*model.ProxyHost{}
	for _, id := range ids {
		h, err := s.repo.GetByID(ctx, id)
		if err != nil {
			return nil, fmt.Errorf("failed to read host %s: %w", id, err)
		}
		skip := model.ProtectionSkip{ID: id}
		if h == nil {
			skip.Reason = model.SkippedMissing
			out.Skipped = append(out.Skipped, skip)
			continue
		}
		if len(h.DomainNames) > 0 {
			skip.Name = h.DomainNames[0]
		}
		if h.IsStream() {
			skip.Reason = model.SkippedStream
			out.Skipped = append(out.Skipped, skip)
			continue
		}
		if req.ChangedSince(h) {
			skip.Reason = model.SkippedChanged
			out.Skipped = append(out.Skipped, skip)
			continue
		}
		change, to, changes := req.PlanProtection(global, h, streamsUploads(h, forAll))
		if !changes {
			skip.Reason = model.SkippedUnchanged
			out.Skipped = append(out.Skipped, skip)
			continue
		}
		hosts[id] = h
		out.Changes = append(out.Changes, change)
		write := repository.ProtectionWrite{ID: id, From: change.Stored, To: to}
		if at, ok := runsSince[id]; ok && change.Before.SameWAF(change.After) {
			write.Since = &at // the same WAF with values from elsewhere: what it recorded still counts
		}
		writes = append(writes, write)
	}
	if req.DryRun || len(writes) == 0 {
		return out, nil
	}

	written, since, err := s.repo.WriteProtection(ctx, writes)
	if err != nil {
		return nil, err
	}
	out.Changes, writes = keepWritten(out, writes, written)

	if err := s.RegenerateConfigsForHostIDs(ctx, written); err != nil {
		if errors.Is(err, nginx.ErrReloadRejected) {
			for _, id := range written {
				if hosts[id].Enabled {
					_ = s.repo.UpdateConfigStatus(ctx, id, "error", err.Error())
					metrics.NginxConfigStatus.WithLabelValues(id).Set(0)
				}
			}
			return out, err
		}
		back := make([]repository.ProtectionWrite, len(writes))
		for i, w := range writes {
			at := since[w.ID]
			back[i] = repository.ProtectionWrite{ID: w.ID, From: w.To, To: w.From, Since: &at}
		}
		if _, _, undo := s.repo.WriteProtection(ctx, back); undo != nil {
			log.Printf("[ERROR] The protection of %d host(s) could not be written back after nginx refused it: %v", len(back), undo)
		}
		list := make([]model.ProxyHost, 0, len(hosts))
		for _, h := range hosts {
			list = append(list, *h)
		}
		return nil, protectionRefused(list, err)
	}
	for _, id := range written {
		if h := hosts[id]; h.Enabled && h.ConfigStatus != "ok" {
			_ = s.repo.UpdateConfigStatus(ctx, id, "ok", "")
			metrics.NginxConfigStatus.WithLabelValues(id).Set(1)
		}
	}
	return out, nil
}

func protectionRefused(hosts []model.ProxyHost, err error) *ProtectionRefusedError {
	refused := &ProtectionRefusedError{Err: err}
	if h := findHostByConfigError(hosts, err.Error()); h != nil && len(h.DomainNames) > 0 {
		refused.Host = h.DomainNames[0]
	}
	return refused
}

// ChangeDefaultWAF changes the WAF default for all hosts and what nginx runs for
// the ones that follow it. When nginx refuses the files, the default is put back
// and the error is a ProtectionRefusedError. The other hosts are not touched, so
// a fault in one of them does not decide about this.
func (s *ProxyHostService) ChangeDefaultWAF(ctx context.Context, req *model.UpdateGlobalWAFRequest) (*model.GlobalWAF, error) {
	putBack, err := s.globalWAFRepo.Snapshot(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to read the default for all hosts: %w", err)
	}
	g, err := s.globalWAFRepo.Upsert(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("failed to update global WAF: %w", err)
	}
	enabled, err := s.repo.GetAllEnabled(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to read the hosts: %w", err)
	}
	var following []model.ProxyHost
	var ids []string
	for i := range enabled {
		if enabled[i].WAFUseGlobal && !enabled[i].IsStream() {
			following, ids = append(following, enabled[i]), append(ids, enabled[i].ID)
		}
	}
	if len(ids) == 0 {
		return g, nil
	}
	err = s.RegenerateConfigsForHostIDs(ctx, ids)
	if err == nil {
		for i := range following {
			if h := &following[i]; h.ConfigStatus != "ok" {
				_ = s.repo.UpdateConfigStatus(ctx, h.ID, "ok", "")
				metrics.NginxConfigStatus.WithLabelValues(h.ID).Set(1)
			}
		}
		return g, nil
	}
	if errors.Is(err, nginx.ErrReloadRejected) {
		for _, id := range ids {
			_ = s.repo.UpdateConfigStatus(ctx, id, "error", err.Error())
			metrics.NginxConfigStatus.WithLabelValues(id).Set(0)
		}
		return nil, fmt.Errorf("failed to regenerate configs: %w", err)
	}
	if undo := putBack(ctx); undo != nil {
		log.Printf("[ERROR] The WAF default for all hosts could not be put back after nginx refused it: %v", undo)
	}
	return nil, protectionRefused(following, err)
}

// keepWritten moves the changes that were not written, because the host was
// changed in the meantime, to the ones left out.
func keepWritten(out *model.ChangeProtectionResponse, writes []repository.ProtectionWrite, written []string) ([]model.ProtectionChange, []repository.ProtectionWrite) {
	done := make(map[string]bool, len(written))
	for _, id := range written {
		done[id] = true
	}
	changes, kept := []model.ProtectionChange{}, []repository.ProtectionWrite{}
	for i, c := range out.Changes {
		if done[c.ID] {
			changes, kept = append(changes, c), append(kept, writes[i])
		} else {
			out.Skipped = append(out.Skipped, model.ProtectionSkip{ID: c.ID, Name: c.Name, Reason: model.SkippedChanged})
		}
	}
	return changes, kept
}

// hostsProtectedAs returns the ids of the hosts of one kind of protection.
// hidden: the caller may not read the default, so a host that follows it has no
// level for them.
func (s *ProxyHostService) hostsProtectedAs(ctx context.Context, filter string, hidden bool) ([]string, error) {
	global, err := s.globalWAFRepo.GetGlobal(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to read the default for all hosts: %w", err)
	}
	hosts, err := s.repo.ListProtectionValues(ctx)
	if err != nil {
		return nil, err
	}
	ids := []string{}
	for i := range hosts {
		p := model.ProtectionOf(global, &hosts[i])
		if hidden {
			p = p.WithoutDefault()
		}
		if p.Matches(filter) {
			ids = append(ids, hosts[i].ID)
		}
	}
	return ids, nil
}

// ProtectionOverview tells what every host is protected with. Every state is
// worked out by the function the config is generated with (global_default_mode.go),
// so the page cannot say anything else than nginx runs.
func (s *ProxyHostService) ProtectionOverview(ctx context.Context) (*model.ProtectionOverview, error) {
	waf, err := s.globalWAFRepo.GetGlobal(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to read the default for all hosts: %w", err)
	}
	out := &model.ProtectionOverview{Defaults: map[string]bool{}, Hosts: []model.ProtectionOverviewHost{}}
	out.Default = model.ProtectionOf(waf, &model.ProxyHost{WAFUseGlobal: true, BlockExploits: true})
	geo, err := s.globalGeoRepo.GetGlobal(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to read the default country restriction: %w", err)
	}
	bots, err := s.globalBotFilterRepo.GetGlobal(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to read the default bot blocking: %w", err)
	}
	headers, err := s.globalSecHeadersRepo.GetGlobal(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to read the default security headers: %w", err)
	}
	cloud, err := s.globalCloudRepo.GetGlobal(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to read the default cloud blocking: %w", err)
	}
	rate, err := s.globalRateLimitRepo.GetGlobal(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to read the default rate limit: %w", err)
	}
	out.Defaults["country"] = geo != nil && geo.Enabled
	out.Defaults["bots"] = bots != nil && bots.Enabled
	out.Defaults["headers"] = headers != nil && headers.Enabled
	out.Defaults["cloud"] = cloud != nil && len(cloud.BlockedProviders) > 0
	out.Defaults["rate_limit"] = rate != nil && rate.Enabled

	rows, err := s.repo.ProtectionRows(ctx)
	if err != nil {
		return nil, err
	}
	described := make([]*model.ProxyHost, len(rows))
	for i := range rows {
		described[i] = &rows[i].Host
	}
	s.DescribeProtection(ctx, described...)
	for i := range rows {
		r := &rows[i]
		h := model.ProtectionOverviewHost{ID: r.Host.ID, Enabled: r.Host.Enabled, ProxyType: r.Host.ProxyType, ConfigStatus: r.Host.ConfigStatus,
			Tags: r.Host.Tags, Protection: r.Host.Protection}
		if h.Tags == nil {
			h.Tags = []string{}
		}
		if len(r.Host.DomainNames) > 0 {
			h.Name = r.Host.DomainNames[0]
		}
		if !r.Host.IsStream() {
			h.States = map[string]string{
				"country":     overviewState(toggleModeOf(r.Geo), out.Defaults["country"]),
				"cloud":       overviewState(cloudProvidersMode(r.Cloud), out.Defaults["cloud"]),
				"bots":        overviewState(toggleModeOf(r.Bots), out.Defaults["bots"]),
				"rate_limit":  overviewState(toggleModeOf(r.Rate), out.Defaults["rate_limit"]),
				"headers":     overviewState(toggleModeOf(r.Heads), out.Defaults["headers"]),
				"fail2ban":    onOff(r.Jail),
				"sign_in":     onOff(r.Host.AuthProviderID != nil),
				"access_list": onOff(r.Host.AccessListID != nil),
			}
		}
		out.Hosts = append(out.Hosts, h)
	}
	return out, nil
}

func toggleModeOf(t *repository.HostToggle) globalDefaultMode {
	return toggleMode(t != nil, t != nil && t.Enabled, t != nil && t.DisableGlobal)
}

func overviewState(mode globalDefaultMode, defaultOn bool) string {
	switch {
	case mode == modeOverride:
		return model.StateOn
	case mode == modeDisable:
		return model.StateOff
	case defaultOn:
		return model.StateDefaultOn
	}
	return model.StateDefaultOff
}

func onOff(on bool) string {
	if on {
		return model.StateOn
	}
	return model.StateOff
}

// ReadyToReview returns the hosts whose WAF has only logged for a week by now:
// time to look at what it would have blocked. It says so for one week.
func (s *ProxyHostService) ReadyToReview(ctx context.Context) ([]string, error) {
	values, err := s.repo.ListProtectionValues(ctx)
	if err != nil {
		return nil, err
	}
	global, err := s.globalWAFRepo.GetGlobal(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to read the default for all hosts: %w", err)
	}
	var logging []string
	for i := range values {
		if p := model.ProtectionOf(global, &values[i]); p != nil && p.WAF == model.WAFStateLogOnly {
			logging = append(logging, values[i].ID)
		}
	}
	if len(logging) == 0 {
		return nil, nil
	}
	return s.repo.RecordedForAWeek(ctx, logging)
}
