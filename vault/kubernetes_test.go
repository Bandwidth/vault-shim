package vault

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const labKeyId = "exEAhQZMWgqsIvuPhQesFQ3Q-Gp8Wnfk0AArDXH_Tko"

func fakeJwt(header string) string {
	enc := base64.RawURLEncoding
	return enc.EncodeToString([]byte(header)) + "." + enc.EncodeToString([]byte(`{"sub":"system:serviceaccount:ns:sa"}`)) + ".sig"
}

func writeJwt(t *testing.T, jwt string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(path, []byte(jwt), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func fakeVault(t *testing.T, allowed map[string]bool, calls *[]string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mount := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/auth/"), "/login")
		*calls = append(*calls, mount)
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.Header().Set("Content-Type", "application/json")
		if !allowed[mount] || body["role"] != "default" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"errors":["permission denied"]}`))
			return
		}
		_, _ = w.Write([]byte(`{"data":null,"auth":{"client_token":"token-` + mount + `"}}`))
	}))
}

func TestJwtKeyId(t *testing.T) {
	cases := map[string]string{
		fakeJwt(`{"alg":"RS256","kid":"abc"}`): "abc",
		fakeJwt(`{"alg":"RS256"}`):             "",
		"not-a-jwt":                            "",
		"%%%.payload.sig":                      "",
		fakeJwt(`not json`):                    "",
	}
	for jwt, want := range cases {
		if got := jwtKeyId(jwt); got != want {
			t.Errorf("jwtKeyId(%q) = %q, want %q", jwt, got, want)
		}
	}
}

func TestKubernetesAuthMounts(t *testing.T) {
	known := fakeJwt(`{"alg":"RS256","kid":"` + labKeyId + `"}`)
	unknown := fakeJwt(`{"alg":"RS256","kid":"unknown"}`)
	cases := []struct {
		name     string
		jwt      string
		override string
		want     []string
	}{
		{"known kid", known, "", []string{"kubernetes-app1-lab1", "kubernetes"}},
		{"unknown kid", unknown, "", []string{"kubernetes"}},
		{"override wins", known, "kubernetes-app1-rdu1", []string{"kubernetes-app1-rdu1", "kubernetes"}},
		{"override default", known, "kubernetes", []string{"kubernetes"}},
	}
	for _, c := range cases {
		if got := kubernetesAuthMounts(c.jwt, c.override); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

func TestGetVaultTokenKubeJwtAuth(t *testing.T) {
	known := fakeJwt(`{"alg":"RS256","kid":"` + labKeyId + `"}`)
	unknown := fakeJwt(`{"alg":"RS256","kid":"unknown"}`)
	cases := []struct {
		name      string
		jwt       string
		allowed   map[string]bool
		wantToken string
		wantCalls []string
		wantErr   bool
	}{
		{"cluster mount", known, map[string]bool{"kubernetes-app1-lab1": true, "kubernetes": true}, "token-kubernetes-app1-lab1", []string{"kubernetes-app1-lab1"}, false},
		{"falls back to shared mount", known, map[string]bool{"kubernetes": true}, "token-kubernetes", []string{"kubernetes-app1-lab1", "kubernetes"}, false},
		{"unknown cluster uses shared mount", unknown, map[string]bool{"kubernetes": true}, "token-kubernetes", []string{"kubernetes"}, false},
		{"both fail", known, map[string]bool{}, "", []string{"kubernetes-app1-lab1", "kubernetes"}, true},
	}
	for _, c := range cases {
		var calls []string
		server := fakeVault(t, c.allowed, &calls)
		token, attempts, err := GetVaultTokenKubeJwtAuth("", server.URL, writeJwt(t, c.jwt), "")
		server.Close()
		if (err != nil) != c.wantErr {
			t.Errorf("%s: err = %v, wantErr %v", c.name, err, c.wantErr)
		}
		if token != c.wantToken {
			t.Errorf("%s: token = %q, want %q", c.name, token, c.wantToken)
		}
		if !reflect.DeepEqual(calls, c.wantCalls) {
			t.Errorf("%s: calls = %v, want %v", c.name, calls, c.wantCalls)
		}
		if len(attempts) != len(c.wantCalls) {
			t.Errorf("%s: %d attempts, want %d", c.name, len(attempts), len(c.wantCalls))
		}
	}
}
