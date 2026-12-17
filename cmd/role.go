package cmd

// vaultRoleEnvVar names the environment variable that supplies the Vault auth role when
// --vault-role is not passed. It lets one image use a different role per environment (for
// example UAT and prod in the same AWS account) by setting it in the task or pod definition.
const vaultRoleEnvVar = "VAULT_SHIM_ROLE"

// resolveVaultRole returns the Vault auth role to log in with. An explicitly passed
// --vault-role always wins, even when empty, so existing invocations (including the generated
// credential_process config, which always passes --vault-role) behave exactly as before.
// Otherwise the VAULT_SHIM_ROLE value is used. An empty result keeps the existing defaults:
// the AWS account id for AWS auth and "default" for Kubernetes auth.
func resolveVaultRole(flagValue string, flagSet bool, envValue string) string {
	if flagSet {
		return flagValue
	}
	return envValue
}
