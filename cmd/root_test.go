package cmd

import (
	"testing"

	"github.com/spf13/pflag"
)

func TestGetVaultRole(t *testing.T) {
	t.Setenv("VAULT_SHIM_ROLE", "")
	if got := GetVaultRole(); got != "" {
		t.Errorf("GetVaultRole() with VAULT_SHIM_ROLE unset = %q, want empty", got)
	}
	t.Setenv("VAULT_SHIM_ROLE", "123456789012_app_uat")
	if got := GetVaultRole(); got != "123456789012_app_uat" {
		t.Errorf("GetVaultRole() = %q, want %q", got, "123456789012_app_uat")
	}
}

// The --vault-role flag uses GetVaultRole() as its default, like --vault-addr uses GetVaultAddr().
// This checks the resulting precedence with a flag set built the same way.
func TestVaultRoleFlagPrecedence(t *testing.T) {
	t.Setenv("VAULT_SHIM_ROLE", "env_role")
	tests := []struct {
		name string
		args []string
		want string
	}{
		{"env is the default when the flag is not passed", nil, "env_role"},
		{"flag wins over env", []string{"--vault-role", "flag_role"}, "flag_role"},
		{"explicit empty flag wins over env", []string{"--vault-role="}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var role string
			fs := pflag.NewFlagSet("test", pflag.ContinueOnError)
			fs.StringVar(&role, "vault-role", GetVaultRole(), "")
			if err := fs.Parse(tt.args); err != nil {
				t.Fatal(err)
			}
			if role != tt.want {
				t.Errorf("role = %q, want %q", role, tt.want)
			}
		})
	}
}
