package platformclient

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync/atomic"
	"testing"
	"time"
)

func TestAccessActionsCacheAndExpiry(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		actions := []string{"project.read", "application.create"}
		if calls.Add(1) > 1 {
			actions = []string{"project.read", "project.application.write"}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"member": true, "roles": []string{"custom"}, "actions": actions})
	}))
	defer server.Close()
	client := New(server.URL, "pj-test")
	want := []string{"project.read", "application.create"}
	for range 3 {
		access, err := client.Access(t.Context(), "viewer", "Bearer viewer")
		if err != nil || !reflect.DeepEqual(access.Actions, want) || access.Role != "custom" || !access.CanCreateApps || access.IsConsoleAdmin {
			t.Fatalf("application.create must allow creation without console admin: %+v, %v", access, err)
		}
		// Both the initial response and cache hits must be caller-owned.
		access.Actions[1] = "project.manage"
	}
	if calls.Load() != 1 {
		t.Fatalf("actions did not share the subject cache: %d calls", calls.Load())
	}
	client.mu.Lock()
	cached := client.cache["viewer"]
	cached.expires = time.Now().Add(-time.Second)
	client.cache["viewer"] = cached
	client.mu.Unlock()
	access, err := client.Access(t.Context(), "viewer", "Bearer viewer")
	if err != nil || !reflect.DeepEqual(access.Actions, []string{"project.read", "project.application.write"}) || access.CanCreateApps || calls.Load() != 2 {
		t.Fatalf("expired actions did not refresh: %+v, %v, calls=%d", access, err, calls.Load())
	}
}

func TestAccessEmptyActions(t *testing.T) {
	for _, tc := range []struct {
		name      string
		status    int
		body      string
		notMember bool
	}{
		{"non-member", 200, `{"member":false,"roles":[],"actions":["application.create"]}`, true},
		{"non-member with stale role", 200, `{"member":false,"roles":["Editor"],"actions":[]}`, true},
		{"member without actions", 200, `{"member":true,"roles":["Admin"]}`, false},
		{"member empty actions", 200, `{"member":true,"roles":[],"actions":[]}`, false},
		{"unauthorized", 401, "", true},
		{"forbidden", 403, "", true},
		{"not found", 404, "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer server.Close()
			client := New(server.URL, "pj-test")
			for range 2 {
				access, err := client.Access(t.Context(), "viewer", "Bearer viewer")
				if err != nil || access.NotMember != tc.notMember || !reflect.DeepEqual(access.Actions, []string{}) {
					t.Fatalf("expected empty actions: %+v, %v", access, err)
				}
				if tc.notMember && access.CanCreateApps {
					t.Fatalf("non-member can create apps: %+v", access)
				}
			}
			if calls.Load() != 1 {
				t.Fatalf("empty actions were not cached: %d calls", calls.Load())
			}
		})
	}
}
