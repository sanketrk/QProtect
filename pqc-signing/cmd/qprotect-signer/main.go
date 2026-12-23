package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

type signRequest struct {
	Algorithm string `json:"algorithm"`
	KeyID     string `json:"key_id"`
	Payload   string `json:"payload"`
}

type signResponse struct {
	KeyID     string `json:"key_id"`
	Algorithm string `json:"algorithm"`
	JWS       string `json:"jws"`
}

type errorResponse struct {
	Error string `json:"error"`
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func decodeAlgorithm(value string) (string, error) {
	switch value {
	case "ML-DSA-44", "ML-DSA-65", "ML-DSA-87":
		return value, nil
	default:
		return "", fmt.Errorf("unsupported algorithm")
	}
}

func keyPaths(keyID, algorithm string) (privateKey, publicKey string, err error) {
	if keyID == "" || strings.Contains(keyID, "/") || strings.Contains(keyID, "\\") ||
		keyID == "." || keyID == ".." {
		return "", "", fmt.Errorf("invalid key_id")
	}
	for _, char := range keyID {
		if (char < 'a' || char > 'z') && (char < 'A' || char > 'Z') &&
			(char < '0' || char > '9') && char != '-' && char != '_' && char != '.' {
			return "", "", fmt.Errorf("invalid key_id")
		}
	}
	base := os.Getenv("QPROTECT_SIGNING_KEYS")
	if base == "" {
		base = "/etc/qprotect/signing"
	}
	normalized := strings.ToLower(strings.ReplaceAll(algorithm, "-", "_"))
	privateKey = filepath.Join(base, keyID, normalized+".key")
	publicKey = filepath.Join(base, keyID, normalized+".pub")
	return privateKey, publicKey, nil
}

func openssl(args ...string) ([]byte, error) {
	command := exec.Command("/opt/openssl-3.5.9/bin/openssl", args...)
	command.Env = append(os.Environ(),
		"OPENSSL_CONF=/opt/openssl-3.5.9/ssl/openssl.cnf",
		"OPENSSL_MODULES=/opt/openssl-3.5.9/lib64/ossl-modules",
		"LD_LIBRARY_PATH=/opt/openssl-3.5.9/lib64",
	)
	output, err := command.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("openssl failed: %s", strings.TrimSpace(string(output)))
	}
	return output, nil
}

func opensslInput(input []byte, args ...string) ([]byte, error) {
	command := exec.Command("/opt/openssl-3.5.9/bin/openssl", args...)
	command.Env = append(os.Environ(),
		"OPENSSL_CONF=/opt/openssl-3.5.9/ssl/openssl.cnf",
		"OPENSSL_MODULES=/opt/openssl-3.5.9/lib64/ossl-modules",
		"LD_LIBRARY_PATH=/opt/openssl-3.5.9/lib64",
	)
	command.Stdin = strings.NewReader(string(input))
	output, err := command.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("openssl failed: %s", strings.TrimSpace(string(output)))
	}
	return output, nil
}

func signHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, errorResponse{"method not allowed"})
		return
	}
	var request signRequest
	if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{"invalid JSON"})
		return
	}
	algorithm, err := decodeAlgorithm(request.Algorithm)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{err.Error()})
		return
	}
	privateKey, _, err := keyPaths(request.KeyID, algorithm)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{err.Error()})
		return
	}
	headerJSON, err := json.Marshal(map[string]string{
		"alg": algorithm, "kid": request.KeyID, "typ": "JWT",
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, errorResponse{"could not encode header"})
		return
	}
	header := base64.RawURLEncoding.EncodeToString(headerJSON)
	payload := base64.RawURLEncoding.EncodeToString([]byte(request.Payload))
	signingInput := header + "." + payload
	sigFile, err := os.CreateTemp("", "qprotect-signature-")
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, errorResponse{"could not create signature temp file"})
		return
	}
	sigPath := sigFile.Name()
	_ = sigFile.Close()
	defer os.Remove(sigPath)
	if _, err := opensslInput([]byte(signingInput), "dgst", "-sign", privateKey, "-out", sigPath, "-"); err != nil {
		writeJSON(w, http.StatusBadGateway, errorResponse{err.Error()})
		return
	}
	signature, err := os.ReadFile(sigPath)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, errorResponse{"could not read signature"})
		return
	}
	writeJSON(w, http.StatusOK, signResponse{
		KeyID: request.KeyID, Algorithm: algorithm,
		JWS: signingInput + "." + base64.RawURLEncoding.EncodeToString(signature),
	})
}

func verifyHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, errorResponse{"method not allowed"})
		return
	}
	var request struct {
		JWS string `json:"jws"`
	}
	if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{"invalid JSON"})
		return
	}
	parts := strings.Split(request.JWS, ".")
	if len(parts) != 3 {
		writeJSON(w, http.StatusBadRequest, errorResponse{"invalid compact JWS"})
		return
	}
	headerJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{"invalid header"})
		return
	}
	var header struct {
		Algorithm string `json:"alg"`
		KeyID     string `json:"kid"`
		Type      string `json:"typ"`
	}
	if err := json.Unmarshal(headerJSON, &header); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{"invalid header JSON"})
		return
	}
	if header.Type != "JWT" {
		writeJSON(w, http.StatusBadRequest, errorResponse{"unsupported token type"})
		return
	}
	algorithm, err := decodeAlgorithm(header.Algorithm)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{err.Error()})
		return
	}
	_, publicKey, err := keyPaths(header.KeyID, algorithm)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{err.Error()})
		return
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{"invalid signature"})
		return
	}
	sigFile, err := os.CreateTemp("", "qprotect-verify-signature-")
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, errorResponse{"could not create signature temp file"})
		return
	}
	sigPath := sigFile.Name()
	defer os.Remove(sigPath)
	if _, err := sigFile.Write(signature); err != nil {
		writeJSON(w, http.StatusInternalServerError, errorResponse{"could not write signature"})
		return
	}
	_ = sigFile.Close()
	dataFile, err := os.CreateTemp("", "qprotect-verify-data-")
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, errorResponse{"could not create data temp file"})
		return
	}
	dataPath := dataFile.Name()
	defer os.Remove(dataPath)
	if _, err := dataFile.WriteString(parts[0] + "." + parts[1]); err != nil {
		writeJSON(w, http.StatusInternalServerError, errorResponse{"could not write data"})
		return
	}
	_ = dataFile.Close()
	if _, err := openssl("dgst", "-verify", publicKey, "-signature", sigPath, dataPath); err != nil {
		writeJSON(w, http.StatusUnauthorized, errorResponse{"signature verification failed"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"valid": true, "key_id": header.KeyID, "algorithm": algorithm})
}

func main() {
	provider := os.Getenv("QPROTECT_SIGNING_PROVIDER")
	if provider == "" {
		provider = "software"
	}
	if provider != "software" {
		log.Fatalf("unsupported signing provider %q; production HSM/KMS provider is not implemented", provider)
	}
	http.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
	})
	http.HandleFunc("/sign", signHandler)
	http.HandleFunc("/verify", verifyHandler)
	address := os.Getenv("QPROTECT_SIGNER_ADDRESS")
	if address == "" {
		address = ":9445"
	}
	log.Printf("qprotect signer listening on %s", address)
	log.Fatal(http.ListenAndServe(address, nil))
}
