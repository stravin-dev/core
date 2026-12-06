package wasm

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func buildSignedSSHCommit(t *testing.T, signer ssh.Signer, payload string) []byte {
	t.Helper()
	sigArmor := createSSHSIGArmor(t, signer, "git", []byte(payload))
	lines := strings.Split(sigArmor, "\n")

	sep := strings.Index(payload, "\n\n")
	if sep < 0 {
		t.Fatalf("commit payload missing header/body separator")
	}
	headers := payload[:sep]
	body := payload[sep+2:]

	var buf bytes.Buffer
	buf.WriteString(headers)
	buf.WriteString("\ngpgsig ")
	for i, line := range lines {
		if i > 0 {
			buf.WriteString("\n ")
		}
		buf.WriteString(line)
	}
	buf.WriteString("\n\n")
	buf.WriteString(body)
	return buf.Bytes()
}

func createSSHSIGArmor(t *testing.T, signer ssh.Signer, namespace string, message []byte) string {
	t.Helper()
	hashAlgo := "sha256"
	digest := sha256.Sum256(message)

	var signed bytes.Buffer
	signed.WriteString("SSHSIG")
	signed.Write(ssh.Marshal(struct {
		Namespace string
		Reserved  string
		HashAlgo  string
		Hash      []byte
	}{
		Namespace: namespace,
		Reserved:  "",
		HashAlgo:  hashAlgo,
		Hash:      digest[:],
	}))

	sig, err := signer.Sign(rand.Reader, signed.Bytes())
	if err != nil {
		t.Fatalf("signer.Sign: %v", err)
	}

	var blob bytes.Buffer
	blob.WriteString("SSHSIG")
	blob.Write(ssh.Marshal(struct {
		Version   uint32
		PubKey    []byte
		Namespace string
		Reserved  string
		HashAlgo  string
		Signature []byte
	}{
		Version:   1,
		PubKey:    signer.PublicKey().Marshal(),
		Namespace: namespace,
		Reserved:  "",
		HashAlgo:  hashAlgo,
		Signature: ssh.Marshal(sig),
	}))

	encoded := base64.StdEncoding.EncodeToString(blob.Bytes())
	var armor bytes.Buffer
	armor.WriteString("-----BEGIN SSH SIGNATURE-----\n")
	for i := 0; i < len(encoded); i += 70 {
		end := min(i+70, len(encoded))
		armor.WriteString(encoded[i:end])
		armor.WriteByte('\n')
	}
	armor.WriteString("-----END SSH SIGNATURE-----")
	return armor.String()
}

type stubSigningKeyResolver struct {
	mu    sync.Mutex
	keys  map[string]SigningKey
	calls atomic.Int32
	err   error
	delay time.Duration
}

func (r *stubSigningKeyResolver) ResolveSigningKey(ctx context.Context, tenantID, fingerprint, _ string) (SigningKey, error) {
	r.calls.Add(1)
	if r.delay > 0 {
		select {
		case <-time.After(r.delay):
		case <-ctx.Done():
			return SigningKey{}, ctx.Err()
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.err != nil {
		return SigningKey{}, r.err
	}
	k, ok := r.keys[tenantID+":"+fingerprint]
	if !ok {
		return SigningKey{}, ErrSigningKeyNotFound
	}
	return k, nil
}

func makeSampleCommitPayload(msg string) string {
	treeHex := strings.Repeat("a", 40)
	return fmt.Sprintf("tree %s\nauthor Alice <alice@example.com> 1000 +0000\ncommitter Alice <alice@example.com> 1000 +0000\n\n%s\n", treeHex, msg)
}

func TestSignatureVerifierSSHVerifyMemoAndRevocationEviction(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("NewSignerFromKey: %v", err)
	}
	fp := ssh.FingerprintSHA256(signer.PublicKey())
	pubAuthorized := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))

	payload := makeSampleCommitPayload("signed commit")
	rawCommit := buildSignedSSHCommit(t, signer, payload)
	commitOID := strings.Repeat("a", 40)

	resolver := &stubSigningKeyResolver{
		keys: map[string]SigningKey{
			"acme:" + fp: {
				TenantID:       "acme",
				KeyFingerprint: fp,
				KeyType:        "ssh",
				PublicKey:      pubAuthorized,
				PrincipalID:    "usr_alice",
				Revoked:        false,
			},
		},
	}

	verifier := NewSignatureVerifier(SignatureVerifierConfig{
		Resolver: resolver,
		KeyTTL:   5 * time.Minute,
	})

	res1 := verifier.VerifyCommit(context.Background(), "acme", commitOID, rawCommit)
	if res1.Status != SignatureVerified {
		t.Fatalf("first verify status = %s (reason=%s), want VERIFIED", res1.Status, res1.Reason)
	}
	if res1.PrincipalID != "usr_alice" || res1.KeyFingerprint != fp {
		t.Fatalf("unexpected verify metadata: %+v", res1)
	}
	if resolver.calls.Load() != 1 {
		t.Fatalf("resolver calls = %d, want 1", resolver.calls.Load())
	}

	res2 := verifier.VerifyCommit(context.Background(), "acme", commitOID, rawCommit)
	if res2.Status != SignatureVerified {
		t.Fatalf("second verify status = %s, want VERIFIED", res2.Status)
	}
	if resolver.calls.Load() != 1 {
		t.Fatalf("resolver calls after memo hit = %d, want 1", resolver.calls.Load())
	}

	resolver.mu.Lock()
	k := resolver.keys["acme:"+fp]
	k.Revoked = true
	resolver.keys["acme:"+fp] = k
	resolver.mu.Unlock()

	verifier.HandleRevocationEvent(EventSSHSigningKeyRevoked, "acme", fp)

	res3 := verifier.VerifyCommit(context.Background(), "acme", commitOID, rawCommit)
	if res3.Status != SignatureUnverified {
		t.Fatalf("post-revocation verify status = %s, want UNVERIFIED", res3.Status)
	}
	if resolver.calls.Load() != 2 {
		t.Fatalf("resolver calls after revocation = %d, want 2", resolver.calls.Load())
	}
}

func TestSignatureVerifierUnsignedAndUnknownOutcomes(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(priv)
	payload := makeSampleCommitPayload("hello")
	signedRaw := buildSignedSSHCommit(t, signer, payload)

	v := NewSignatureVerifier(SignatureVerifierConfig{})
	res := v.VerifyCommit(context.Background(), "acme", strings.Repeat("b", 40), []byte(payload))
	if res.Status != SignatureUnverified {
		t.Fatalf("unsigned commit status = %s, want UNVERIFIED", res.Status)
	}

	vErr := NewSignatureVerifier(SignatureVerifierConfig{
		Resolver: &stubSigningKeyResolver{err: errors.New("connection refused")},
	})
	resErr := vErr.VerifyCommit(context.Background(), "acme", strings.Repeat("c", 40), signedRaw)
	if resErr.Status != SignatureUnknown {
		t.Fatalf("unreachable resolver status = %s, want UNKNOWN", resErr.Status)
	}

	vSlow := NewSignatureVerifier(SignatureVerifierConfig{
		Resolver: &stubSigningKeyResolver{delay: 100 * time.Millisecond},
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	resTimeout := vSlow.VerifyCommit(ctx, "acme", strings.Repeat("d", 40), signedRaw)
	if resTimeout.Status != SignatureUnknown {
		t.Fatalf("timed-out verify status = %s, want UNKNOWN", resTimeout.Status)
	}
}

func TestSignatureVerifierBatchAndOverCapDegradation(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(priv)
	payload := makeSampleCommitPayload("batch")
	signedRaw := buildSignedSSHCommit(t, signer, payload)

	vSlow := NewSignatureVerifier(SignatureVerifierConfig{
		Resolver: &stubSigningKeyResolver{delay: 80 * time.Millisecond},
	})
	pool := NewContentPool(ContentPoolConfig{
		MaxConcurrency: 2,
		ContentBudget:  20 * time.Millisecond,
	})
	commits := []RawCommitData{
		{OIDHex: strings.Repeat("1", 40), Raw: signedRaw},
		{OIDHex: strings.Repeat("2", 40), Raw: signedRaw},
	}

	_, err := vSlow.VerifyCommitsBatch(context.Background(), pool, "acme", commits, true, "sig-rule-1")
	if !errors.Is(err, ErrInlineEvaluationBudgetExceeded) {
		t.Fatalf("protected batch over-cap err = %v, want ErrInlineEvaluationBudgetExceeded", err)
	}

	res, err := vSlow.VerifyCommitsBatch(context.Background(), pool, "acme", commits, false, "sig-rule-1")
	if err != nil {
		t.Fatalf("unprotected batch over-cap err = %v, want nil", err)
	}
	if !res.BudgetExceeded || len(res.DeferredRuleIDs) != 1 || res.DeferredRuleIDs[0] != "sig-rule-1" {
		t.Fatalf("unexpected unprotected over-cap result: %+v", res)
	}
}

func TestHTTPSigningKeyResolverClient(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/auth/signing-keys/resolve" {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		var req map[string]string
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(SigningKey{
			TenantID:       req["tenant_id"],
			KeyFingerprint: req["key_fingerprint"],
			KeyType:        req["key_type"],
			PublicKey:      "ssh-ed25519 test-key",
			PrincipalID:    "usr_bob",
		})
	}))
	defer srv.Close()

	client := NewHTTPSigningKeyResolver(srv.URL, srv.Client())
	key, err := client.ResolveSigningKey(context.Background(), "acme", "SHA256:test-fp", "ssh")
	if err != nil {
		t.Fatalf("ResolveSigningKey error = %v", err)
	}
	if key.PrincipalID != "usr_bob" || key.TenantID != "acme" || key.KeyFingerprint != "SHA256:test-fp" {
		t.Fatalf("unexpected key: %+v", key)
	}
}

func TestSignatureVerifierGPGRevocationEvent(t *testing.T) {
	var verifyCalls atomic.Int32
	pgp := PGPVerifierFunc(func(_, _, _ string) (bool, error) {
		verifyCalls.Add(1)
		return true, nil
	})
	fp := "GPG-TEST-KEY-1"
	resolver := &stubSigningKeyResolver{
		keys: map[string]SigningKey{
			"acme:" + fp: {
				TenantID:       "acme",
				KeyFingerprint: fp,
				KeyType:        "gpg",
				PublicKey:      "-----BEGIN PGP PUBLIC KEY BLOCK-----\nfake\n-----END PGP PUBLIC KEY BLOCK-----",
				PrincipalID:    "usr_gpg",
			},
		},
	}

	rawCommit := []byte(fmt.Sprintf(
		"tree %s\n"+
			"author Alice <alice@example.com> 1000 +0000\n"+
			"committer Alice <alice@example.com> 1000 +0000\n"+
			"gpgsig -----BEGIN PGP SIGNATURE-----\n"+
			" KeyID: %s\n"+
			" fake-pgp-sig\n"+
			" -----END PGP SIGNATURE-----\n\n"+
			"gpg commit\n", strings.Repeat("a", 40), fp))

	verifier := NewSignatureVerifier(SignatureVerifierConfig{
		Resolver:    resolver,
		PGPVerifier: pgp,
	})
	commitOID := strings.Repeat("e", 40)

	res1 := verifier.VerifyCommit(context.Background(), "acme", commitOID, rawCommit)
	if res1.Status != SignatureVerified {
		t.Fatalf("gpg verify 1 = %s (%s), want VERIFIED", res1.Status, res1.Reason)
	}
	res2 := verifier.VerifyCommit(context.Background(), "acme", commitOID, rawCommit)
	if res2.Status != SignatureVerified {
		t.Fatalf("gpg verify 2 = %s, want VERIFIED", res2.Status)
	}
	if verifyCalls.Load() != 1 {
		t.Fatalf("pgp verify called %d times, want 1 (memoized)", verifyCalls.Load())
	}

	resolver.mu.Lock()
	delete(resolver.keys, "acme:"+fp)
	resolver.mu.Unlock()
	verifier.HandleRevocationEvent(EventGPGKeyRevoked, "acme", fp)

	res3 := verifier.VerifyCommit(context.Background(), "acme", commitOID, rawCommit)
	if res3.Status != SignatureUnverified {
		t.Fatalf("post gpg_key.revoked verify = %s, want UNVERIFIED", res3.Status)
	}
}
