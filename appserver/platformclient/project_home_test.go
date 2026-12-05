package platformclient

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync/atomic"
	"testing"
)

func TestProjectHomeReadModel(t *testing.T) {
	for _, tc := range []struct {
		name   string
		body   string
		status int
		want   ProjectHome
	}{
		{
			name: "resolved",
			body: `{"state":"Resolved","installation":{"id":"installed-home","definitionId":"custom-home","displayName":"Project entrance","url":"https://apps.example/home"}}`,
			want: ProjectHome{State: "Resolved", Installation: &ProjectHomeInstallation{
				ID: "installed-home", DefinitionID: "custom-home", DisplayName: "Project entrance", URL: "https://apps.example/home",
			}},
		},
		{name: "no provider", body: `{"state":"NoProvider"}`, want: ProjectHome{State: "NoProvider"}},
		{name: "multiple providers", body: `{"state":"MultipleProviders"}`, want: ProjectHome{State: "MultipleProviders"}},
		{name: "unknown state", body: `{"state":"FutureState"}`, want: ProjectHome{State: "FutureState"}},
		{name: "route absent", status: http.StatusNotFound},
		{name: "server failure", status: http.StatusInternalServerError},
		{name: "forbidden", status: http.StatusForbidden},
		{name: "invalid JSON", body: `{"state":`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			const path = "/api/v1/projects/pj-test/home"
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.Method != http.MethodGet || r.URL.Path != path ||
					r.Header.Get("Authorization") != "bearer caller-token" ||
					r.Header.Get("Accept") != "application/json" || r.Header.Get("Cookie") != "" {
					t.Errorf("unexpected home request: %s %s %v", r.Method, r.URL.Path, r.Header)
				}
				if tc.status != 0 {
					w.WriteHeader(tc.status)
				}
				_, _ = w.Write([]byte(tc.body))
			}))
			defer server.Close()
			client := New(server.URL, "pj-test")
			for range 2 {
				home, err := client.ProjectHome(context.Background(), "bearer caller-token")
				if tc.want.State != "" {
					if err != nil || !reflect.DeepEqual(home, tc.want) {
						t.Fatalf("home = %#v, %v; want %#v", home, err, tc.want)
					}
					continue
				}
				if err == nil || home != (ProjectHome{}) {
					t.Fatalf("failure returned home data: %#v, %v", home, err)
				}
				var responseError *HTTPError
				if tc.status != 0 {
					if !errors.As(err, &responseError) || responseError.StatusCode != tc.status ||
						responseError.Path != path || err.Error() != fmt.Sprintf("platform %s: HTTP %d", path, tc.status) {
						t.Fatalf("lost HTTP error status/path: %v", err)
					}
				} else if errors.As(err, &responseError) {
					t.Fatalf("decode failure became HTTP error: %v", err)
				}
			}
			if calls.Load() != 2 {
				t.Fatalf("home read must not cache independently: %d calls", calls.Load())
			}
		})
	}
}
