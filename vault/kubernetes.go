package vault

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const DefaultKubernetesAuthMount = "kubernetes"
const consolePublicConfigMapPath = "/api/v1/namespaces/openshift-config-managed/configmaps/console-public"
const clusterDomainSuffix = ".ocp.bandwidth.com"

type KubernetesLoginAttempt struct {
	Mount string
	Err   error
}

type KubernetesLogin struct {
	Token           string
	ClusterMount    string
	ClusterMountErr error
	Attempts        []KubernetesLoginAttempt
}

type kubernetesApi struct {
	baseURL string
	client  *http.Client
}

func inClusterKubernetesApi(kubernetesJwtLocation string) (*kubernetesApi, error) {
	host := os.Getenv("KUBERNETES_SERVICE_HOST")
	port := os.Getenv("KUBERNETES_SERVICE_PORT")
	if host == "" || port == "" {
		return nil, fmt.Errorf("KUBERNETES_SERVICE_HOST and KUBERNETES_SERVICE_PORT are not set")
	}
	caFile := filepath.Join(filepath.Dir(kubernetesJwtLocation), "ca.crt")
	ca, err := os.ReadFile(caFile)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, fmt.Errorf("no certificates found in %s", caFile)
	}
	return &kubernetesApi{
		baseURL: "https://" + net.JoinHostPort(host, port),
		client: &http.Client{
			Timeout:   5 * time.Second,
			Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}},
		},
	}, nil
}

func (k *kubernetesApi) clusterMount(jwt string) (string, error) {
	req, err := http.NewRequest(http.MethodGet, k.baseURL+consolePublicConfigMapPath, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+jwt)
	req.Header.Set("Accept", "application/json")
	resp, err := k.client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("reading console-public config map: %s", resp.Status)
	}
	var configMap struct {
		Data struct {
			ConsoleURL string `json:"consoleURL"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&configMap); err != nil {
		return "", fmt.Errorf("reading console-public config map: %w", err)
	}
	return clusterMountFromConsoleURL(configMap.Data.ConsoleURL)
}

func clusterMountFromConsoleURL(consoleURL string) (string, error) {
	parsed, err := url.Parse(consoleURL)
	if err != nil {
		return "", err
	}
	_, cluster, found := strings.Cut(parsed.Hostname(), ".apps.")
	if !found || !strings.HasSuffix(cluster, clusterDomainSuffix) {
		return "", fmt.Errorf("console URL %q is not under apps.<cluster>%s", consoleURL, clusterDomainSuffix)
	}
	cluster = strings.TrimSuffix(cluster, clusterDomainSuffix)
	if cluster == "" {
		return "", fmt.Errorf("console URL %q has no cluster name", consoleURL)
	}
	return DefaultKubernetesAuthMount + "-" + strings.ReplaceAll(cluster, ".", "-"), nil
}

func GetVaultTokenKubeJwtAuth(vaultRoleName string, vaultAddr string, kubernetesJwtLocation string, mountOverride string) (*KubernetesLogin, error) {
	return kubeJwtLogin(vaultRoleName, vaultAddr, kubernetesJwtLocation, mountOverride, func(jwt string) (string, error) {
		api, err := inClusterKubernetesApi(kubernetesJwtLocation)
		if err != nil {
			return "", err
		}
		return api.clusterMount(jwt)
	})
}

func kubeJwtLogin(vaultRoleName string, vaultAddr string, kubernetesJwtLocation string, mountOverride string, discoverClusterMount func(string) (string, error)) (*KubernetesLogin, error) {
	client, err := GetVaultClient(vaultAddr)
	if err != nil {
		return nil, err
	}

	b, err := os.ReadFile(kubernetesJwtLocation)
	if err != nil {
		return nil, err
	}
	jwt := strings.TrimSpace(string(b))

	login := &KubernetesLogin{ClusterMount: mountOverride}
	if login.ClusterMount == "" {
		login.ClusterMount, login.ClusterMountErr = discoverClusterMount(jwt)
	}

	mounts := []string{DefaultKubernetesAuthMount}
	if login.ClusterMount != "" && login.ClusterMount != DefaultKubernetesAuthMount {
		mounts = []string{login.ClusterMount, DefaultKubernetesAuthMount}
	}

	role := vaultRoleName
	if role == "" {
		role = "default"
	}
	jwtLoginRequest := map[string]interface{}{
		"role": role,
		"jwt":  jwt,
	}

	var errs []error
	for _, mount := range mounts {
		secret, err := client.Write(context.Background(), fmt.Sprintf("auth/%s/login", mount), jwtLoginRequest)
		if err == nil && (secret == nil || secret.Auth == nil) {
			err = fmt.Errorf("empty response from credential provider")
		}
		login.Attempts = append(login.Attempts, KubernetesLoginAttempt{Mount: mount, Err: err})
		if err == nil {
			login.Token = secret.Auth.ClientToken
			return login, nil
		}
		errs = append(errs, fmt.Errorf("auth/%s: %w", mount, err))
	}
	return login, errors.Join(errs...)
}
