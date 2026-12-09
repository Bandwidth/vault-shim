package vault

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
)

const DefaultKubernetesAuthMount = "kubernetes"

var kubernetesClusterMountsByKeyId = map[string]string{
	"AfA-R973yuyslNjvilEMyO7oLBDIKSGxmhcedOOUGCE": "kubernetes-app1-atl1",
	"UrSs7eVH_9L7dSVhZM9S1zn8SYrUVSEovWgQPcbGxTI": "kubernetes-app1-atl1",
	"mWYFShFOayRodc3MWHzXSFEra0V35wHgvAyhk_T5084": "kubernetes-app1-atl1",
	"MJcGddOdAbqu8ceUhyDsmr-UkbvvZj7dcqOXeQ11wlo": "kubernetes-app1-bru1",
	"_GZkx18VEXDMiBFS1ZSPE8-bwqbpPPwyJ-1v9GBSV5o": "kubernetes-app1-bru1",
	"DV3UdJHCj7wkYq_NBhQIjbDSwobUSI7npKDts0ikRz0": "kubernetes-app1-bru1",
	"wrYLO9FesxdRFSLjsA2kBts9upWnq1wOMJpAOvwwak4": "kubernetes-app1-dfw1",
	"CwfyO8t1jIqIm7Bntyt8J2p4WP86iLWRg8OTXUQsdrs": "kubernetes-app1-dfw1",
	"5LQjrvHICt8yvazp4miZK8fTWt8SGhHagFTLIC0LkD8": "kubernetes-app1-dfw1",
	"X_x5M2FH7FOXs_k3KJov7-AvzmBWBPM6INCqD3Hj9d4": "kubernetes-app1-fra1",
	"KecbIwP9EhnHB6Qyc4OWYvvZQ6iIKhobHIWU4aG56MM": "kubernetes-app1-fra1",
	"pc5EHQbDjCvnYv0cydP8OgpWPf1r11I45B8Zd1np6Uk": "kubernetes-app1-fra1",
	"bXEGFqbCUZ3BBfP5D2RDZg0l7P-paQfa7qkmk_57vQw": "kubernetes-app1-jfk1",
	"t1VdHrWjtPzqNp-PVgdiT_LfF1Lnb9qW-Snkj8AF1EM": "kubernetes-app1-jfk1",
	"KGA1OscDT0QqcEzhO-ICaJgJtu-8fDNWlqokavh4iB0": "kubernetes-app1-jfk1",
	"66hNhpbEziq0kGgvnN2XIT7Njo5a9DQUHrbi2XHJr68": "kubernetes-app1-lab1",
	"N2lAABwf6WUVEGjeSIs-edEjiecp9DEflbna1b4Y9ZM": "kubernetes-app1-lab1",
	"exEAhQZMWgqsIvuPhQesFQ3Q-Gp8Wnfk0AArDXH_Tko": "kubernetes-app1-lab1",
	"4N0Qfy9NBG5_VrMFfUTZOTL29xj4bezKpBsnBVSDBKA": "kubernetes-app1-lax2",
	"Evhj2FcAZ4CwRbTUmAgaaCrajz0chQADwGeFeufnofo": "kubernetes-app1-lax2",
	"hNpxv89bneTScY4olAQeyGz-EPzC-uMO8xHw102oBKA": "kubernetes-app1-lax2",
	"1Xz8N540HlCnIgzgw29i231D6DzG2_pINd1lSzNZOOA": "kubernetes-app1-rdu1",
	"4LEkkhpWFF-cAjHxSYeLoFGqYIaEymBK_v3RsRH0Z3I": "kubernetes-app1-rdu1",
	"qrl521iyxSy15-KwYkUUW9tFq14M30CqDvHWdafMElo": "kubernetes-app1-rdu1",
	"n_qcqCsPeVt2ZMM4QiwVctKgdYq8Wom2UjG9uiMIiDg": "kubernetes-app1-sin1",
	"2kXXuXVvDc8zIG-v2N64fUj7WaUb_5orlcJJ5TNhdVI": "kubernetes-app1-sin1",
	"NCyRXLjBY4ixyVQcPzqv2e0EvFmReoujZbUp4eTI6Gc": "kubernetes-app1-sin1",
	"GKf7kkF-DHh35bNlSBKDfqVkFfT9pcV2c8v20NDohg4": "kubernetes-app1-syd1",
	"kIYD6_uyfBsMiwr2_2KaJtpOiafqxO2VJzGbwim1KIQ": "kubernetes-app1-syd1",
	"_v-dT5OPGznJz176DMC5IzEnQvBGFZKJAMO43CnKJCQ": "kubernetes-app1-syd1",
	"kyIxgS8MlGshvhU6IjxAnDVjY93ND7erPJVwaN5qiE4": "kubernetes-app1-syd1",
	"4N00JTLRg-w7xJYqgaLvtxzSrrQkItV0ny6ddC5CIjY": "kubernetes-app1-yvr1",
	"9vH15I66RjHZfNDSNUekxHDyblM01XUTSHLw3hgJou8": "kubernetes-app1-yvr1",
	"nc1AE-YIcwsuVwB1kpRnxHmKBIpsiCJ_wYSd9B-Tmmg": "kubernetes-app1-yvr1",
	"3pWarF1mu14wmnfbf_xJpAyrZNJaEZtFAU2UFmAWTlo": "kubernetes-app1-yyz1",
	"brd3fkOls7D6qxHF90ydJKopep1DJj55NVSUL1EEQaQ": "kubernetes-app1-yyz1",
	"0h45MnASynkFMuzqcG_g2pDNPztv6zBS3X6mcfPniKI": "kubernetes-app1-yyz1",
	"0EwoKW2QmkcsksF5aM59SeSGDzxcZPDiZJrnfrM_stE": "kubernetes-sbx-app1",
	"wEBpUu9h5-AZMTPDV3rh6dHwTbDecTeVzoxtFwUr7Qo": "kubernetes-sbx-app1",
	"Jwuzskw9RUVyxqcE6ckuebZvjutoI9FdbOft1L6j8kg": "kubernetes-sbx-app1",
	"MC8vu5iKNzBP-a45kMrC3H6zJJxkT0D4M6gTDs0cHE8": "kubernetes-sbx-mgmt-usea1-lab",
	"6JsLyTJSUOdx8gX7cyy1Hyw1G7O3iICeY6gLc1I3KXE": "kubernetes-sbx-mgmt-usea1-lab",
	"JS2T7PDzkciCYoEKrZ1MKqyTr14Q-3E6_iDl7micXNY": "kubernetes-sbx-mgmt-usea1-lab",
}

type KubernetesLoginAttempt struct {
	Mount string
	Err   error
}

func jwtKeyId(jwt string) string {
	header, _, found := strings.Cut(strings.TrimSpace(jwt), ".")
	if !found {
		return ""
	}
	decoded, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(header, "="))
	if err != nil {
		return ""
	}
	var parsed struct {
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(decoded, &parsed); err != nil {
		return ""
	}
	return parsed.Kid
}

func KubernetesClusterMountForJwt(jwt string) string {
	return kubernetesClusterMountsByKeyId[jwtKeyId(jwt)]
}

func kubernetesAuthMounts(jwt string, mountOverride string) []string {
	first := mountOverride
	if first == "" {
		first = KubernetesClusterMountForJwt(jwt)
	}
	if first == "" || first == DefaultKubernetesAuthMount {
		return []string{DefaultKubernetesAuthMount}
	}
	return []string{first, DefaultKubernetesAuthMount}
}

func GetVaultTokenKubeJwtAuth(vaultRoleName string, vaultAddr string, kubernetesJwtLocation string, mountOverride string) (string, []KubernetesLoginAttempt, error) {
	client, err := GetVaultClient(vaultAddr)
	if err != nil {
		return "", nil, err
	}

	b, err := os.ReadFile(kubernetesJwtLocation)
	if err != nil {
		return "", nil, err
	}
	jwt := strings.TrimSpace(string(b))

	role := vaultRoleName
	if role == "" {
		role = "default"
	}
	jwtLoginRequest := map[string]interface{}{
		"role": role,
		"jwt":  jwt,
	}

	var attempts []KubernetesLoginAttempt
	var errs []error
	for _, mount := range kubernetesAuthMounts(jwt, mountOverride) {
		secret, err := client.Write(context.Background(), fmt.Sprintf("auth/%s/login", mount), jwtLoginRequest)
		if err == nil && (secret == nil || secret.Auth == nil) {
			err = fmt.Errorf("empty response from credential provider")
		}
		attempts = append(attempts, KubernetesLoginAttempt{Mount: mount, Err: err})
		if err == nil {
			return secret.Auth.ClientToken, attempts, nil
		}
		errs = append(errs, fmt.Errorf("auth/%s: %w", mount, err))
	}
	return "", attempts, errors.Join(errs...)
}
