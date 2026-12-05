package launcher

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"github.com/appthrust/appserver-go/accesskey"
	"github.com/appthrust/appserver-go/appserver/identity"
	"github.com/appthrust/appserver-go/appserver/platformclient"
)

func TestCatalogHomeMarker(t *testing.T) {
	for _, tc := range []struct {
		name    string
		body    string
		status  int
		state   string
		entryID string
	}{
		{
			name:  "resolved installation, not definition",
			body:  `{"state":"Resolved","installation":{"id":"installed-home","definitionId":"custom-home","displayName":"Home","url":"https://apps.example/home"}}`,
			state: "Resolved", entryID: "installed-home",
		},
		{name: "resolved outside list", body: `{"state":"Resolved","installation":{"id":"absent"}}`, state: "Resolved"},
		{name: "no provider despite legacy portal", body: `{"state":"NoProvider"}`, state: "NoProvider"},
		{name: "multiple providers despite legacy portal", body: `{"state":"MultipleProviders"}`, state: "MultipleProviders"},
		{name: "unknown state with matching installation", body: `{"state":"FutureState","installation":{"id":"installed-home"}}`, state: "FutureState"},
		{name: "route absent", status: http.StatusNotFound},
		{name: "server failure", status: http.StatusInternalServerError},
		{name: "forbidden", status: http.StatusForbidden},
		{name: "invalid JSON", body: `{"state":`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case projectPath:
					writeProject(w, "Project")
				case installationsPath:
					writeList(w, []platformclient.AppInstallation{
						{ID: "installed-home", DefinitionID: "custom-home"},
						{ID: "another-home", DefinitionID: "custom-home"},
						{ID: "intranet-portal", DefinitionID: "intranet-portal"},
					})
				case definitionsPath:
					writeList(w, []platformclient.ApplicationStackDefinition{})
				case homePath:
					if tc.status != 0 {
						w.WriteHeader(tc.status)
					}
					_, _ = w.Write([]byte(tc.body))
				default:
					t.Errorf("unexpected endpoint %s", r.URL.Path)
					http.NotFound(w, r)
				}
			}))
			defer server.Close()
			catalog := NewCatalog(platformclient.New(server.URL, "pj-test"), "custom-home")
			handler := NewHandler(catalog, func(context.Context, string) (identity.Identity, string, error) {
				return identity.Identity{Principal: accesskey.Principal{Kind: "user", Subject: "viewer"}}, "Bearer viewer", nil
			})
			// Check the actual response both before and after the snapshot is cached.
			for range 2 {
				request := httptest.NewRequest(http.MethodGet, "/launcher", nil)
				request.Header.Set("Authorization", "Bearer viewer")
				response := httptest.NewRecorder()
				handler.ServeHTTP(response, request)
				if response.Code != http.StatusOK {
					t.Fatalf("launcher = %d %s", response.Code, response.Body.String())
				}
				var wire map[string]json.RawMessage
				if err := json.Unmarshal(response.Body.Bytes(), &wire); err != nil {
					t.Fatal(err)
				}
				home, present := wire["home"]
				if present != (tc.state != "") {
					t.Fatalf("home presence = %t: %s", present, response.Body.String())
				}
				if present {
					var got map[string]string
					if err := json.Unmarshal(home, &got); err != nil || !reflect.DeepEqual(got, map[string]string{"state": tc.state}) {
						t.Fatalf("home = %s, %v; want state %q only", home, err, tc.state)
					}
				}
				var entries []map[string]json.RawMessage
				if err := json.Unmarshal(wire["entries"], &entries); err != nil {
					t.Fatal(err)
				}
				if len(entries) != 3 {
					t.Fatalf("home read changed the entry list: %s", wire["entries"])
				}
				for _, entry := range entries {
					var id string
					if err := json.Unmarshal(entry["installationId"], &id); err != nil {
						t.Fatal(err)
					}
					marker, present := entry["home"]
					if want := id == tc.entryID; present != want || (present && string(marker) != "true") {
						t.Fatalf("entry %q: home = %s, present = %t; want marked = %t", id, marker, present, want)
					}
				}
			}
		})
	}
}

func TestCatalogHomeSharesSnapshotCache(t *testing.T) {
	var homeCalls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case projectPath:
			writeProject(w, "Project")
		case installationsPath:
			writeList(w, []platformclient.AppInstallation{{ID: "installed-home", DefinitionID: "custom-home"}})
		case homePath:
			switch homeCalls.Add(1) {
			case 1:
				w.WriteHeader(http.StatusInternalServerError)
			case 2:
				_, _ = w.Write([]byte(`{"state":"Resolved","installation":{"id":"installed-home"}}`))
			default:
				_, _ = w.Write([]byte(`{"state":"NoProvider"}`))
			}
		default:
			writeList(w, []any{})
		}
	}))
	defer server.Close()
	catalog := NewCatalog(platformclient.New(server.URL, "pj-test"), "custom-home")
	now := time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC)
	catalog.now = func() time.Time { return now }
	load := func(state string, marked bool) {
		t.Helper()
		snapshot, err := catalog.Load(context.Background(), "viewer", "Bearer viewer")
		if err != nil || len(snapshot.Entries) != 1 || snapshot.Entries[0].Home != marked {
			t.Fatalf("snapshot = %#v, %v", snapshot, err)
		}
		if state == "" {
			if snapshot.Home != nil {
				t.Fatalf("failed read supplied home = %#v", snapshot.Home)
			}
		} else if snapshot.Home == nil || snapshot.Home.State != state {
			t.Fatalf("home = %#v; want %q", snapshot.Home, state)
		}
	}
	load("", false)
	load("", false)
	if homeCalls.Load() != 1 {
		t.Fatalf("home failure bypassed successful snapshot cache: %d calls", homeCalls.Load())
	}
	catalog.Invalidate("viewer")
	load("Resolved", true)
	load("Resolved", true)
	if homeCalls.Load() != 2 {
		t.Fatalf("home did not share invalidation and caching: %d calls", homeCalls.Load())
	}
	now = now.Add(cacheTTL)
	load("NoProvider", false)
	if homeCalls.Load() != 3 {
		t.Fatalf("home did not refresh at snapshot expiry: %d calls", homeCalls.Load())
	}
}

func TestCatalogHomeReadOverlapsRequiredReads(t *testing.T) {
	homeStarted := make(chan struct{})
	definitionsRead := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case homePath:
			close(homeStarted)
			select {
			case <-definitionsRead:
				_, _ = w.Write([]byte(`{"state":"NoProvider"}`))
			case <-r.Context().Done():
			}
		case projectPath:
			select {
			case <-homeStarted:
				writeProject(w, "Project")
			case <-r.Context().Done():
			}
		case definitionsPath:
			close(definitionsRead)
			writeList(w, []any{})
		default:
			writeList(w, []platformclient.AppInstallation{{ID: "intranet-portal", DefinitionID: "intranet-portal"}})
		}
	}))
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	catalog := NewCatalog(platformclient.New(server.URL, "pj-test"), "portal")
	snapshot, err := catalog.Load(ctx, "viewer", "Bearer viewer")
	if err != nil || snapshot.Home == nil || snapshot.Home.State != "NoProvider" || len(snapshot.Entries) != 1 {
		t.Fatalf("overlapping home read = %#v, %v", snapshot, err)
	}
}

func TestCatalogRequiredFailureCancelsHomeRead(t *testing.T) {
	homeStarted := make(chan struct{})
	homeCanceled := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == homePath {
			close(homeStarted)
			<-r.Context().Done()
			close(homeCanceled)
			return
		}
		select {
		case <-homeStarted:
			w.WriteHeader(http.StatusInternalServerError)
		case <-r.Context().Done():
		}
	}))
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	catalog := NewCatalog(platformclient.New(server.URL, "pj-test"), "portal")
	if _, err := catalog.Load(ctx, "viewer", "Bearer viewer"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("required read failure = %v", err)
	}
	select {
	case <-homeCanceled:
	case <-time.After(time.Second):
		t.Fatal("required read failure left the home request running")
	}
}

type homeFailureTransport struct {
	http.RoundTripper
	err error
}

func (transport homeFailureTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.URL.Path == homePath {
		return nil, transport.err
	}
	return transport.RoundTripper.RoundTrip(request)
}

func TestCatalogHomeTransportFailuresServeEntries(t *testing.T) {
	for _, failure := range []error{context.DeadlineExceeded, errors.New("connection reset")} {
		t.Run(failure.Error(), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == projectPath {
					writeProject(w, "Project")
					return
				}
				writeList(w, []platformclient.AppInstallation{{ID: "intranet-portal", DefinitionID: "intranet-portal"}})
			}))
			defer server.Close()
			client := platformclient.New(server.URL, "pj-test", platformclient.WithHTTPClient(&http.Client{
				Transport: homeFailureTransport{RoundTripper: http.DefaultTransport, err: failure},
			}))
			snapshot, err := NewCatalog(client, "portal").Load(context.Background(), "viewer", "Bearer viewer")
			if err != nil || snapshot.Home != nil || len(snapshot.Entries) != 1 || snapshot.Entries[0].Home {
				t.Fatalf("home failure blocked entries: %#v, %v", snapshot, err)
			}
		})
	}
}
