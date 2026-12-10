package vault

import (
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const testJwt = "header.payload.sig"

func writeJwt(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(path, []byte(testJwt+"\n"), 0600); err != nil {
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
		if !allowed[mount] || body["role"] != "default" || body["jwt"] != testJwt {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"errors":["permission denied"]}`))
			return
		}
		_, _ = w.Write([]byte(`{"data":null,"auth":{"client_token":"token-` + mount + `"}}`))
	}))
}

func fakeKubernetesApi(t *testing.T, status int, body string) *httptest.Server {
	t.Helper()
	return httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != consolePublicConfigMapPath || r.Header.Get("Authorization") != "Bearer "+testJwt {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
}

func TestClusterMountFromConsoleURL(t *testing.T) {
	cases := map[string]string{
		"https://console-openshift-console.apps.app1.lab1.ocp.bandwidth.com":     "kubernetes-app1-lab1",
		"https://console-openshift-console.apps.app1.rdu1.ocp.bandwidth.com/":    "kubernetes-app1-rdu1",
		"https://console-openshift-console.apps.sbx-app1.lab1.ocp.bandwidth.com": "kubernetes-sbx-app1-lab1",
		"https://console.apps.app1.syd1.ocp.bandwidth.com:443":                   "kubernetes-app1-syd1",
		"https://console-openshift-console.apps.example.com":                     "",
		"https://console-openshift-console.app1.lab1.ocp.bandwidth.com":          "",
		"https://console-openshift-console.apps.ocp.bandwidth.com":               "",
		"": "",
	}
	for consoleURL, want := range cases {
		got, err := clusterMountFromConsoleURL(consoleURL)
		if got != want || (err == nil) != (want != "") {
			t.Errorf("clusterMountFromConsoleURL(%q) = %q, %v; want %q", consoleURL, got, err, want)
		}
	}
}

func TestInClusterKubernetesApiClusterMount(t *testing.T) {
	cases := []struct {
		name    string
		status  int
		body    string
		want    string
		wantErr bool
	}{
		{"console-public", http.StatusOK, `{"data":{"consoleURL":"https://console-openshift-console.apps.app1.lab1.ocp.bandwidth.com"}}`, "kubernetes-app1-lab1", false},
		{"forbidden", http.StatusForbidden, `{}`, "", true},
		{"no console URL", http.StatusOK, `{"data":{}}`, "", true},
		{"not json", http.StatusOK, `nope`, "", true},
	}
	for _, c := range cases {
		server := fakeKubernetesApi(t, c.status, c.body)
		dir := t.TempDir()
		ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
		if err := os.WriteFile(filepath.Join(dir, "ca.crt"), ca, 0600); err != nil {
			t.Fatal(err)
		}
		u, _ := url.Parse(server.URL)
		t.Setenv("KUBERNETES_SERVICE_HOST", u.Hostname())
		t.Setenv("KUBERNETES_SERVICE_PORT", u.Port())
		api, err := inClusterKubernetesApi(filepath.Join(dir, "token"))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		got, err := api.clusterMount(testJwt)
		server.Close()
		if got != c.want || (err != nil) != c.wantErr {
			t.Errorf("%s: got %q, %v; want %q, wantErr %v", c.name, got, err, c.want, c.wantErr)
		}
	}
}

func TestInClusterKubernetesApiOutsideCluster(t *testing.T) {
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	t.Setenv("KUBERNETES_SERVICE_PORT", "")
	if _, err := inClusterKubernetesApi(filepath.Join(t.TempDir(), "token")); err == nil {
		t.Error("expected an error without KUBERNETES_SERVICE_HOST")
	}
	t.Setenv("KUBERNETES_SERVICE_HOST", "127.0.0.1")
	t.Setenv("KUBERNETES_SERVICE_PORT", "443")
	if _, err := inClusterKubernetesApi(filepath.Join(t.TempDir(), "token")); err == nil {
		t.Error("expected an error without ca.crt")
	}
}

func TestKubeJwtLogin(t *testing.T) {
	lab := func(string) (string, error) { return "kubernetes-app1-lab1", nil }
	unknown := func(string) (string, error) { return "", errors.New("no console") }
	cases := []struct {
		name      string
		override  string
		discover  func(string) (string, error)
		allowed   map[string]bool
		wantToken string
		wantCalls []string
		wantErr   bool
	}{
		{"cluster mount", "", lab, map[string]bool{"kubernetes-app1-lab1": true, "kubernetes": true}, "token-kubernetes-app1-lab1", []string{"kubernetes-app1-lab1"}, false},
		{"falls back to shared mount", "", lab, map[string]bool{"kubernetes": true}, "token-kubernetes", []string{"kubernetes-app1-lab1", "kubernetes"}, false},
		{"unknown cluster uses shared mount", "", unknown, map[string]bool{"kubernetes": true}, "token-kubernetes", []string{"kubernetes"}, false},
		{"override wins", "kubernetes-app1-rdu1", lab, map[string]bool{"kubernetes-app1-rdu1": true}, "token-kubernetes-app1-rdu1", []string{"kubernetes-app1-rdu1"}, false},
		{"override shared mount", "kubernetes", lab, map[string]bool{"kubernetes": true}, "token-kubernetes", []string{"kubernetes"}, false},
		{"both fail", "", lab, map[string]bool{}, "", []string{"kubernetes-app1-lab1", "kubernetes"}, true},
	}
	for _, c := range cases {
		var calls []string
		server := fakeVault(t, c.allowed, &calls)
		login, err := kubeJwtLogin("", server.URL, writeJwt(t), c.override, c.discover)
		server.Close()
		if (err != nil) != c.wantErr {
			t.Errorf("%s: err = %v, wantErr %v", c.name, err, c.wantErr)
		}
		if login.Token != c.wantToken {
			t.Errorf("%s: token = %q, want %q", c.name, login.Token, c.wantToken)
		}
		if !reflect.DeepEqual(calls, c.wantCalls) {
			t.Errorf("%s: calls = %v, want %v", c.name, calls, c.wantCalls)
		}
		if len(login.Attempts) != len(c.wantCalls) {
			t.Errorf("%s: %d attempts, want %d", c.name, len(login.Attempts), len(c.wantCalls))
		}
	}
}
