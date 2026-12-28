package service

import (
	"context"
	"errors"
	"testing"

	"github.com/DATA-DOG/go-sqlmock"

	"nginx-proxy-guard/internal/model"
)

// An update checks the sizes and times it sends. What is stored already comes
// back with every save of the panel and stays allowed.
func TestUpdateChecksTheWordsItSends(t *testing.T) {
	const clientMaxBodySize = 39 // in savedHostRow
	for _, tc := range []struct {
		stored, sent string
		refused      bool
	}{
		{"", "10 g", true},
		{"", "10g;", true},
		{"1g", `10g"`, true},
		{"", "10g", false},
		{"", "10g ", false},
		{"1g", "", false},
		{"10 g", "10 g", false},
	} {
		s, mock, _ := newRejectingHostService(t)
		row := savedHostRow("h1", model.ProxyTypeHTTP, "app.example.com", 0)
		row[clientMaxBodySize] = tc.stored
		mock.ExpectQuery("FROM proxy_hosts").WillReturnRows(sqlmock.NewRows(positionalColumns(len(row))).AddRow(row...))
		_, _, err := s.prepareUpdateProxyHostRequest(context.Background(), "h1", &model.UpdateProxyHostRequest{ClientMaxBodySize: &tc.sent})
		if errors.Is(err, model.ErrInvalidInput) != tc.refused {
			t.Errorf("stored %q, sent %q: %v", tc.stored, tc.sent, err)
		}
	}
}

// NginxWords names six values, and an update carries all of them over.
func TestUpdateCandidateHasEveryWord(t *testing.T) {
	sent := []string{"1", "2", "3", "4", "5", "6"}
	got := applyUpdateCandidate(&model.ProxyHost{}, &model.UpdateProxyHostRequest{ClientMaxBodySize: &sent[0], ProxyMaxTempFileSize: &sent[1],
		ProxyBuffering: &sent[2], ProxyRequestBuffering: &sent[3], CacheTTL: &sent[4], WAFMode: &sent[5]})
	for i, v := range got.NginxWords() {
		if *v.Value != sent[i] {
			t.Errorf("%s = %q, sent %q", v.Name, *v.Value, sent[i])
		}
	}
}
