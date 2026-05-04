package sign

import (
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"

	"github.com/ThalesGroup/crypto11"
	"gopkg.in/yaml.v3"
)

// PKCS11Config represents the YAML configuration structure for the PKCS#11 driver.
type PKCS11Config struct {
	Path        string `yaml:"path"`
	TokenSerial string `yaml:"token_serial,omitempty"`
	TokenLabel  string `yaml:"token_label,omitempty"`
	Pin         string `yaml:"pin"`
	MaxSessions int    `yaml:"max_sessions,omitempty"`
	SlotNumber  *int   `yaml:"slot_number,omitempty"`
}

// Sign generates and signs a JSON document containing a set of custom claims using a PKCS#11 smartcard.
type Sign struct {
	ConfigFile string `short:"c" long:"config" description:"Path to the PKCS#11 configuration file" required:"true"`
	ClaimsFile string `short:"p" long:"claims" description:"Path to the JSON document containing custom claims" required:"true"`
	Output     string `short:"o" long:"output" description:"Path to the output file (default: stdout)"`
}

func (cmd *Sign) Execute(args []string) error {
	slog.Debug("running sign command")

	// 1. Read and parse claims JSON
	claimsData, err := os.ReadFile(cmd.ClaimsFile)
	if err != nil {
		return fmt.Errorf("failed to read claims file: %w", err)
	}

	var claims map[string]interface{}
	if err := json.Unmarshal(claimsData, &claims); err != nil {
		return fmt.Errorf("failed to parse claims JSON: %w", err)
	}

	// 2. Read and parse PKCS#11 configuration YAML
	configData, err := os.ReadFile(cmd.ConfigFile)
	if err != nil {
		return fmt.Errorf("failed to read config file: %w", err)
	}

	var yamlConfig PKCS11Config
	if err := yaml.Unmarshal(configData, &yamlConfig); err != nil {
		return fmt.Errorf("failed to parse config YAML: %w", err)
	}

	p11Config := crypto11.Config{
		Path:        yamlConfig.Path,
		TokenSerial: yamlConfig.TokenSerial,
		TokenLabel:  yamlConfig.TokenLabel,
		Pin:         yamlConfig.Pin,
		MaxSessions: yamlConfig.MaxSessions,
		SlotNumber:  yamlConfig.SlotNumber,
	}

	// 3. Initialize crypto11 context
	ctx, err := crypto11.Configure(&p11Config)
	if err != nil {
		return fmt.Errorf("failed to initialize PKCS#11 context: %w", err)
	}
	defer ctx.Close()

	// 4. Find certificate with DigitalSignature and NonRepudiation (ContentCommitment) usages
	certs, err := ctx.FindAllPairedCertificates()
	if err != nil {
		return fmt.Errorf("failed to list certificates from token: %w", err)
	}

	var targetCert *x509.Certificate
	for _, cert := range certs {
		if (cert.Leaf.KeyUsage&x509.KeyUsageDigitalSignature != 0) && (cert.Leaf.KeyUsage&x509.KeyUsageContentCommitment != 0) {
			targetCert = cert
			break
		}
	}

	if targetCert == nil {
		return fmt.Errorf("no certificate found with both DigitalSignature and NonRepudiation key usages")
	}

	// 5. Match the certificate's public key with a signing key pair
	signers, err := ctx.FindAllKeyPairs()
	if err != nil {
		return fmt.Errorf("failed to list key pairs from token: %w", err)
	}

	var targetSigner crypto.Signer
	for _, signer := range signers {
		pubKey := signer.Public()
		if equaler, ok := targetCert.PublicKey.(interface{ Equal(crypto.PublicKey) bool }); ok {
			if equaler.Equal(pubKey) {
				targetSigner = signer
				break
			}
		}
	}

	if targetSigner == nil {
		return fmt.Errorf("failed to find a private key matching the selected certificate")
	}

	// 6. Generate the JWT header
	header := map[string]interface{}{
		"alg": "RS256", // Assuming RSA for the signature
		"typ": "JWT",
	}
	headerJSON, err := json.Marshal(header)
	if err != nil {
		return fmt.Errorf("failed to marshal JWT header: %w", err)
	}

	claimsJSON, err := json.Marshal(claims)
	if err != nil {
		return fmt.Errorf("failed to marshal JWT claims: %w", err)
	}

	// Base64url encode without padding
	headerB64 := base64.RawURLEncoding.EncodeToString(headerJSON)
	claimsB64 := base64.RawURLEncoding.EncodeToString(claimsJSON)

	signingInput := headerB64 + "." + claimsB64

	// 7. Compute SHA256 hash
	hasher := sha256.New()
	hasher.Write([]byte(signingInput))
	hashed := hasher.Sum(nil)

	// 8. Sign the hash
	sig, err := targetSigner.Sign(nil, hashed, crypto.SHA256)
	if err != nil {
		return fmt.Errorf("failed to sign JWT: %w", err)
	}

	// 9. Base64url encode the signature and append it
	sigB64 := base64.RawURLEncoding.EncodeToString(sig)
	jwtStr := signingInput + "." + sigB64

	// 10. Write output
	if cmd.Output != "" {
		if err := os.WriteFile(cmd.Output, []byte(jwtStr+"\n"), 0644); err != nil {
			return fmt.Errorf("failed to write output file: %w", err)
		}
		slog.Debug("successfully wrote JWT to output file", "path", cmd.Output)
	} else {
		fmt.Println(jwtStr)
	}

	slog.Debug("sign command done")
	return nil
}
