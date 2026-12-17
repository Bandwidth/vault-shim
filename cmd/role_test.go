package cmd

import "testing"

func TestResolveVaultRole(t *testing.T) {
	tests := []struct {
		name      string
		flagValue string
		flagSet   bool
		envValue  string
		want      string
	}{
		{"neither set keeps the existing default", "", false, "", ""},
		{"env used when flag not passed", "", false, "123_app_uat", "123_app_uat"},
		{"flag wins over env", "flag_role", true, "123_app_uat", "flag_role"},
		{"flag without env", "flag_role", true, "", "flag_role"},
		{"explicit empty flag wins over env", "", true, "123_app_uat", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := resolveVaultRole(tt.flagValue, tt.flagSet, tt.envValue); got != tt.want {
				t.Errorf("resolveVaultRole(%q, %v, %q) = %q, want %q", tt.flagValue, tt.flagSet, tt.envValue, got, tt.want)
			}
		})
	}
}
