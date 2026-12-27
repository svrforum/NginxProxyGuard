package service

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"nginx-proxy-guard/internal/model"
)

type refusing struct{}

func (refusing) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("dial tcp 192.0.2.10:443: connect: connection refused")
}

// A failed download is stored in last_error, written to the log and shown to
// everyone who may look at the lists.
func TestDownloadErrorCarriesNoKey(t *testing.T) {
	s := &FilterSubscriptionService{httpClient: &http.Client{Transport: refusing{}}}
	for _, raw := range []string{
		"https://lists.example.com/bad.txt?apikey=DEMOKEY",
		"https://lists.example.com/bad.txt?DEMOKEY",
		"https://demo:DEMOKEY@lists.example.com/bad.txt",
		"https://DEMOKEY@lists.example.com/bad.txt",
		"https://lists.example.com/bad.txt?apikey=DEMOKEY\x7f", // refused before it is sent
	} {
		_, _, _, _, _, err := s.fetchAndParse(context.Background(), raw)
		if err == nil {
			t.Fatalf("%q was fetched", raw)
		}
		if strings.Contains(err.Error(), "DEMOKEY") || !strings.Contains(err.Error(), "lists.example.com/bad.txt") {
			t.Errorf("%q: %v", raw, err)
		}
	}
	_, _, _, _, _, err := s.fetchAndParse(context.Background(), "https://lists.example.com/bad.txt?apikey=DEMOKEY")
	if !errors.Is(err, model.ErrInvalidInput) || !strings.Contains(err.Error(), "connection refused") {
		t.Errorf("the cause and the kind of the error are gone: %v", err)
	}
}

func TestNameFromURLCarriesNoKey(t *testing.T) {
	for raw, want := range map[string]string{
		"https://lists.example.com/bad.txt":                "https://lists.example.com/bad.txt",
		"https://lists.example.com/bad.txt?apikey=DEMOKEY": "https://lists.example.com/bad.txt",
		"https://demo:DEMOKEY@lists.example.com/bad.txt":   "https://lists.example.com/bad.txt",
	} {
		if got := nameFromURL(raw); got != want {
			t.Errorf("nameFromURL(%q) = %q, want %q", raw, got, want)
		}
	}
}
