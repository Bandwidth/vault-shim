package cmd

import (
	"fmt"
	"log"
	"os"
	"strings"

	"github.com/Bandwidth/vault-shim/vault"
	"github.com/davecgh/go-spew/spew"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

var (
	// Used for flags.
	cfgFile               string
	vaultRoleName         string
	vaultAddr             string
	vaultToken            string
	vaultAwsAuthMount     string
	kubernetesJwtLocation string
	kubernetesAuthMount   string
	authType              string

	rootCmd = &cobra.Command{
		Use:          "vault-shim",
		Short:        "Various utility functions to configure initialize a process' environment",
		SilenceUsage: true,
	}
)

// Execute executes the root command.
func Execute() error {
	return rootCmd.Execute()
}

func getAwsAccountId() string {
	if viper.GetBool("verbose") {
		log.Printf("Verbose")

	}
	var err error = fmt.Errorf("Failed to get AWS account id... Are we running in AWS")
	if err != nil {
		fmt.Println("Failed to get AWS account id... Are we running in AWS?", err)
		os.Exit(1)
	}
	return "fooo"
}

func init() {
	cobra.OnInitialize(initConfig)

	//rootCmd.PersistentFlags().StringVar(&cfgFile, "config", "", "config file (default is $HOME/.cobra.yaml)")
	rootCmd.PersistentFlags().BoolP("verbose", "v", false, "Verbose output")
	rootCmd.PersistentFlags().StringVar(&vaultRoleName, "vault-role", GetVaultRole(), "the vault role name; defaults to $VAULT_SHIM_ROLE, and when that is unset to the AWS account id for AWS auth or default for Kubernetes auth")
	rootCmd.PersistentFlags().StringVar(&vaultAddr, "vault-addr", GetVaultAddr(), "the vault address")
	rootCmd.PersistentFlags().StringVar(&vaultAwsAuthMount, "vault-aws-mount", "aws_iam", "the vault mount point for AWS auth")
	rootCmd.PersistentFlags().StringVar(&kubernetesJwtLocation, "kubernetes-jwt-location", "/var/run/secrets/kubernetes.io/serviceaccount/token", "the location of kubernetes jwt token")
	rootCmd.PersistentFlags().StringVar(&kubernetesAuthMount, "vault-kubernetes-mount", os.Getenv("VAULT_KUBERNETES_MOUNT"), "the vault mount point for Kubernetes auth, detected from the OpenShift console domain when unset, falling back to kubernetes")
	rootCmd.PersistentFlags().StringVar(&authType, "auth-type", "", "aws or kubernetes, for EKS use AWS")

	//rootCmd.PersistentFlags().Bool("viper", true, "use Viper for configuration")
	//if err := viper.ReadInConfig(); err != nil && !os.IsNotExist(err) {

	viper.BindPFlag("verbose", rootCmd.PersistentFlags().Lookup("verbose"))
	viper.SetDefault("verbose", false)
	//viper.BindPFlag("useViper", rootCmd.PersistentFlags().Lookup("viper"))
	viper.BindPFlag("vault-role", rootCmd.PersistentFlags().Lookup("vault-role"))
	viper.BindPFlag("vault-addr", rootCmd.PersistentFlags().Lookup("vault-addr"))
	viper.BindPFlag("vault-aws-mount", rootCmd.PersistentFlags().Lookup("vault-aws-mount"))
	viper.BindPFlag("kubernetes-jwt-location", rootCmd.PersistentFlags().Lookup("kubernetes-jwt-location"))
	viper.BindPFlag("vault-kubernetes-mount", rootCmd.PersistentFlags().Lookup("vault-kubernetes-mount"))
	viper.BindPFlag("auth-type", rootCmd.PersistentFlags().Lookup("auth-type"))
}

func initConfig() {
	if cfgFile != "" {
		// Use config file from the flag.
		viper.SetConfigFile(cfgFile)
	} else {
		// Find home directory.
		home, err := os.UserHomeDir()
		cobra.CheckErr(err)

		// Search config in home directory with name ".cobra" (without extension).
		viper.AddConfigPath(home)
		viper.SetConfigType("yaml")
		viper.SetConfigName(".cobra")
	}

	viper.AutomaticEnv()

	if err := viper.ReadInConfig(); err == nil {
		fmt.Println("Using config file:", viper.ConfigFileUsed())
	}
	if viper.GetBool("verbose") {
		fmt.Print("Config Map: ")
		spew.Dump(viper.AllSettings())
		fmt.Printf("\n")
	}
}

func awsAuth() error {
	token, err := vault.GetVaultTokenAwsAuth(vaultRoleName, vaultAddr, vaultAwsAuthMount)
	if err != nil {
		return fmt.Errorf("vault aws auth error: %w", err)
	}
	vaultToken = token
	return nil
}

func kubeAuth() error {
	if vault.IsKubeServiceAccountJwtOnFile(kubernetesJwtLocation) {
		login, err := vault.GetVaultTokenKubeJwtAuth(vaultRoleName, vaultAddr, kubernetesJwtLocation, kubernetesAuthMount)
		if viper.GetBool("verbose") && login != nil {
			if login.ClusterMountErr != nil {
				log.Printf("vault kube auth could not determine the cluster mount: %v", login.ClusterMountErr)
			}
			for _, attempt := range login.Attempts {
				if attempt.Err != nil {
					log.Printf("vault kube auth on mount %s failed: %v", attempt.Mount, attempt.Err)
				} else {
					log.Printf("vault kube auth on mount %s succeeded", attempt.Mount)
				}
			}
		}
		if err != nil {
			return fmt.Errorf("vault kube auth error: %w", err)
		}
		vaultToken = login.Token
	}
	return nil
}

func GetVaultToken() error {
	existingVaultToken := vault.GetExistingVaultToken()
	if len(existingVaultToken) != 0 && vault.IsTokenValid(existingVaultToken, vaultAddr) {
		vaultToken = existingVaultToken
		return nil
	}
	switch authType {
	case "aws":
		err := awsAuth()
		if err != nil {
			return err
		}
	case "kubernetes":
		err := kubeAuth()
		if err != nil {
			return err
		}
	default:
		if vault.IsKubeServiceAccountJwtOnFile(kubernetesJwtLocation) {
			err := kubeAuth()
			if err != nil {
				return err
			}
			return nil
		}
		err := awsAuth()
		if err != nil {
			return err
		}
	}
	return nil
}

// GetVaultRole returns the default for --vault-role: VAULT_SHIM_ROLE when set, otherwise empty
// (vault-shim then uses the AWS account id for AWS auth or "default" for Kubernetes auth). Setting it
// lets one image log in with a different Vault role per environment, for example UAT and prod in the
// same AWS account. VAULT_ROLE is deliberately not used: several Bandwidth repos already set it for
// other purposes. An explicitly passed --vault-role, even empty, still takes precedence.
func GetVaultRole() string {
	return os.Getenv("VAULT_SHIM_ROLE")
}

func GetVaultAddr() string {
	envVaultAddr := os.Getenv("VAULT_ADDR")
	if len(envVaultAddr) != 0 {
		return envVaultAddr
	}
	return "http://localhost:8200"
}

func HasVaultEnvVariables(env []string) bool {
	for i := range env {
		if strings.HasPrefix(env[i], vault.VAULT_ENV_PREFIX) {
			return true
		}
	}

	return false
}
