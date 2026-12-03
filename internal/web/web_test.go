package web

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/NotAFlightRisk/patchcall/internal/check"
	"github.com/NotAFlightRisk/patchcall/internal/match"
	"github.com/NotAFlightRisk/patchcall/internal/source"
)

func TestGuardTurnsAwayUnknownHostnames(t *testing.T) {
	server := Server{Allowed: ParseHosts("patchcall.home.lan, nas.lan:7282,,")}
	handler := server.guard(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	cases := map[string]int{
		"localhost:7282":          http.StatusOK,
		"192.168.1.20:7282":       http.StatusOK,
		"[::1]:7282":              http.StatusOK,
		"patchcall.home.lan":      http.StatusOK,
		"PATCHCALL.home.lan.:443": http.StatusOK,
		"nas.lan:7282":            http.StatusOK,
		"evil.example.com:7282":   http.StatusForbidden,
	}
	for host, want := range cases {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Host = host
		res := httptest.NewRecorder()
		handler.ServeHTTP(res, req)
		if res.Code != want {
			t.Errorf("%s: got %d, want %d", host, res.Code, want)
		}
		if want == http.StatusForbidden && !strings.Contains(res.Body.String(), `"evil.example.com"`) {
			t.Errorf("%s: 403 says %q", host, res.Body.String())
		}
	}
}

func TestStatusSaysWhileTheFirstCheckIsRunning(t *testing.T) {
	checker, err := check.New(check.Options{Inventory: "unused.yaml", StateFile: t.TempDir() + "/state.json"})
	if err != nil {
		t.Fatal(err)
	}
	handler, err := (&Server{Checker: checker}).Handler()
	if err != nil {
		t.Fatal(err)
	}
	for _, pending := range []bool{true, false} {
		res := httptest.NewRecorder()
		handler.ServeHTTP(res, httptest.NewRequest(http.MethodGet, "http://localhost/api/status", nil))
		var status struct {
			Pending bool            `json:"pending"`
			Apps    json.RawMessage `json:"apps"`
		}
		if err := json.Unmarshal(res.Body.Bytes(), &status); err != nil ||
			status.Pending != pending || string(status.Apps) != "[]" {
			t.Errorf("status = %s", res.Body.String())
		}
		checker.Run(context.Background(), false)
	}
}

func TestViewNeverCallsABlindRunAllClear(t *testing.T) {
	app := func(status check.Status) check.App {
		return check.App{Resolved: source.Resolved{Name: string(status)}, Status: status}
	}
	cases := []struct {
		apps []check.App
		tone string
	}{
		{[]check.App{app(check.Clear), app(check.Quiet), app(check.Untracked)}, "ok"},
		{[]check.App{app(check.Clear), app(check.Stale)}, "blind"},
		{[]check.App{app(check.Clear), app(check.Unknown)}, "blind"},
		{[]check.App{app(check.Untracked)}, "blind"},
		{[]check.App{app(check.Clear), app(check.Watch)}, "blind"},
		{[]check.App{{Status: check.Affected, Result: match.Result{Hits: []match.Hit{{}}}}}, "affected"},
	}
	for _, tc := range cases {
		report := check.Report{Checked: time.Now(), Apps: tc.apps}
		if got := newView(report, "test", false).Tone; got != tc.tone {
			t.Errorf("%v: tone %q, want %q", tc.apps, got, tc.tone)
		}
	}
}

func TestPageRendersEveryState(t *testing.T) {
	page, _, err := parse("")
	if err != nil {
		t.Fatal(err)
	}
	report := check.Report{Checked: time.Now(), Source: "Docker", Apps: []check.App{
		{Resolved: source.Resolved{Name: "Vaultwarden", Version: "1.35.3"}, Status: check.Affected,
			Result: match.Result{MoveTo: "1.36.0", Hits: []match.Hit{{Advisory: match.Advisory{
				ID: "GHSA-1", Severity: "high", Summary: "<script>"}, Fix: "1.36.0", KEV: true}}}},
		{Resolved: source.Resolved{Name: "Open WebUI", Problem: "No version"}, Status: check.Unknown},
		{Resolved: source.Resolved{Name: "bugsink", Image: "bugsink/bugsink:2",
			Containers: []string{"bugsink-bugsink-1"}}, Status: check.Unmapped},
		{Resolved: source.Resolved{Name: "postgres", Untracked: "No advisories"}, Status: check.Untracked},
		{Resolved: source.Resolved{Name: "Immich", Version: "2.7.0"}, Status: check.Watch,
			Result: match.Result{Unreadable: []match.Hit{{Advisory: match.Advisory{ID: "GHSA-2"}, Fix: "3.0"}},
				Unfixed: []match.Hit{{Advisory: match.Advisory{ID: "GHSA-3"}}}}},
	}}
	var out strings.Builder
	if err := page.Execute(&out, newView(report, "test", false)); err != nil {
		t.Fatal(err)
	}
	html := out.String()
	for _, want := range []string{"1 app to patch", "1.36.0", "Exploited in the wild", "No version",
		"Not covered", "&lt;script&gt;", "Worth a look by hand", "1 to check by hand", "No fix out yet",
		"bugsink-bugsink-1 · bugsink/bugsink:2"} {
		if !strings.Contains(html, want) {
			t.Errorf("page is missing %q", want)
		}
	}
}

func TestHandlerServesThePageAndItsFiles(t *testing.T) {
	checker, err := check.New(check.Options{Inventory: "unused.yaml", StateFile: t.TempDir() + "/state.json"})
	if err != nil {
		t.Fatal(err)
	}
	handler, err := (&Server{Checker: checker, Version: "test"}).Handler()
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{"/": "First check is running", "/style.css": "--surface",
		"/favicon-affected.svg": "#ff7f6b", "/feed.xml": "<link>http://localhost:7282/</link>", "/api/status": `"apps"`, "/healthz": "ok"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Host = "localhost:7282"
		res := httptest.NewRecorder()
		handler.ServeHTTP(res, req)
		if res.Code != http.StatusOK || !strings.Contains(res.Body.String(), want) {
			t.Errorf("%s: %d, body missing %q", path, res.Code, want)
		}
	}
}

func TestFeedGUIDIncludesTheAffectedVersion(t *testing.T) {
	var buf bytes.Buffer
	items := []check.FeedItem{
		{App: "example", Version: "1.0", Hit: match.Hit{Advisory: match.Advisory{ID: "GHSA-example"}}},
		{App: "example", Version: "1.1", Hit: match.Hit{Advisory: match.Advisory{ID: "GHSA-example"}}},
	}
	if err := writeFeed(&buf, items, "https://example.org"); err != nil {
		t.Fatal(err)
	}
	var rss struct {
		GUIDs []string `xml:"channel>item>guid"`
	}
	if err := xml.Unmarshal(buf.Bytes(), &rss); err != nil {
		t.Fatal(err)
	}
	if len(rss.GUIDs) != 2 || rss.GUIDs[0] == rss.GUIDs[1] {
		t.Fatalf("guids = %v", rss.GUIDs)
	}
}

func TestFeedLinksToThePublicURL(t *testing.T) {
	checker, err := check.New(check.Options{Inventory: "unused.yaml", StateFile: t.TempDir() + "/state.json", PublicURL: "https://public.example/patchcall/"})
	if err != nil {
		t.Fatal(err)
	}
	handler, err := (&Server{Checker: checker}).Handler()
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "http://localhost/feed.xml", nil)
	res := httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	if res.Code != http.StatusOK || !strings.Contains(res.Body.String(), "<link>https://public.example/patchcall/</link>") {
		t.Fatalf("feed = %d %s", res.Code, res.Body.String())
	}
}
