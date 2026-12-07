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
	var (
		mu      sync.Mutex
		revoked = make(map[string]bool)
	)
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("ssh.NewSignerFromKey: %v", err)
	}
	sshFP := ssh.FingerprintSHA256(signer.PublicKey())
	sshPub := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/auth/signing-keys/resolve" {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		tenantID := strings.TrimSpace(r.Header.Get("X-Stravin-Tenant-ID"))
		if tenantID == "" {
			http.Error(w, "missing X-Stravin-Tenant-ID", http.StatusBadRequest)
			return
		}
		var req map[string]any
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if _, hasLegacy := req["key_fingerprint"]; hasLegacy {
			http.Error(w, "legacy key_fingerprint not accepted", http.StatusBadRequest)
			return
		}
		fp, _ := req["fingerprint"].(string)
		if strings.TrimSpace(fp) == "" {
			http.Error(w, "fingerprint is required", http.StatusBadRequest)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		mu.Lock()
		isRevoked := revoked[fp]
		mu.Unlock()

		switch {
		case tenantID == "acme" && fp == sshFP && !isRevoked:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]any{
					{
						"id":                  "gpgk_ignore",
						"kind":                "gpg",
						"principal_id":        "usr_other",
						"fingerprint":         fp,
						"public_key_material": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nother\n-----END PGP PUBLIC KEY BLOCK-----",
						"key_rev_epoch":       1,
					},
					{
						"id":                  "sshk_1",
						"kind":                "ssh",
						"principal_id":        "usr_bob",
						"fingerprint":         fp,
						"public_key_material": sshPub,
						"key_rev_epoch":       3,
					},
				},
			})
		case tenantID == "acme" && fp == "SHA256:revoked-flag-fp":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]any{
					{
						"id":                  "sshk_rev",
						"kind":                "ssh",
						"principal_id":        "usr_bob",
						"fingerprint":         fp,
						"public_key_material": sshPub,
						"key_rev_epoch":       5,
						"revoked":             true,
					},
				},
			})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []any{},
			})
		}
	}))
	defer srv.Close()

	client := NewHTTPSigningKeyResolver(srv.URL, srv.Client())

	t.Run("valid_ssh_key", func(t *testing.T) {
		key, err := client.ResolveSigningKey(context.Background(), "acme", sshFP, "ssh")
		if err != nil {
			t.Fatalf("ResolveSigningKey error = %v", err)
		}
		if key.PrincipalID != "usr_bob" || key.TenantID != "acme" || key.KeyFingerprint != sshFP ||
			key.KeyType != "ssh" || key.PublicKey != sshPub || key.RevEpoch != 3 || key.Revoked {
			t.Fatalf("unexpected key: %+v", key)
		}
	})

	t.Run("not_found_empty_keys", func(t *testing.T) {
		_, err := client.ResolveSigningKey(context.Background(), "acme", "SHA256:unknown-fp", "ssh")
		if !errors.Is(err, ErrSigningKeyNotFound) {
			t.Fatalf("ResolveSigningKey(unknown) err = %v, want ErrSigningKeyNotFound", err)
		}
	})

	t.Run("revoked_flag_and_revocation_event", func(t *testing.T) {
		revKey, err := client.ResolveSigningKey(context.Background(), "acme", "SHA256:revoked-flag-fp", "ssh")
		if err != nil {
			t.Fatalf("ResolveSigningKey(revoked) err = %v", err)
		}
		if !revKey.Revoked || revKey.RevEpoch != 5 {
			t.Fatalf("unexpected revoked key: %+v", revKey)
		}

		verifier := NewSignatureVerifier(SignatureVerifierConfig{Resolver: client})
		rawCommit := buildSignedSSHCommit(t, signer, makeSampleCommitPayload("signed via http resolver"))
		commitOID := strings.Repeat("c", 40)

		res1 := verifier.VerifyCommit(context.Background(), "acme", commitOID, rawCommit)
		if res1.Status != SignatureVerified || res1.PrincipalID != "usr_bob" {
			t.Fatalf("VerifyCommit before revocation = %+v, want VERIFIED by usr_bob", res1)
		}

		mu.Lock()
		revoked[sshFP] = true
		mu.Unlock()
		verifier.HandleRevocationEvent(EventSSHSigningKeyRevoked, "acme", sshFP)

		res2 := verifier.VerifyCommit(context.Background(), "acme", commitOID, rawCommit)
		if res2.Status != SignatureUnverified {
			t.Fatalf("VerifyCommit after revocation = %+v, want UNVERIFIED", res2)
		}
	})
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

func TestSignatureVerifierCrossTenantMemoIsolation(t *testing.T) {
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

	payload := makeSampleCommitPayload("cross-tenant commit")
	rawCommit := buildSignedSSHCommit(t, signer, payload)
	commitOID := strings.Repeat("f", 40)

	resolver := &stubSigningKeyResolver{
		keys: map[string]SigningKey{
			"tenant-a:" + fp: {
				TenantID:       "tenant-a",
				KeyFingerprint: fp,
				KeyType:        "ssh",
				PublicKey:      pubAuthorized,
				PrincipalID:    "usr_alice",
			},
		},
	}

	verifier := NewSignatureVerifier(SignatureVerifierConfig{
		Resolver: resolver,
		KeyTTL:   5 * time.Minute,
	})

	// Tenant A verifies commit C -> VERIFIED as usr_alice.
	resA := verifier.VerifyCommit(context.Background(), "tenant-a", commitOID, rawCommit)
	if resA.Status != SignatureVerified || resA.PrincipalID != "usr_alice" {
		t.Fatalf("tenant-a verify = %+v, want VERIFIED usr_alice", resA)
	}

	// Tenant B does not have fp registered -> must NOT hit Tenant A's memo or leak usr_alice.
	resBUnreg := verifier.VerifyCommit(context.Background(), "tenant-b", commitOID, rawCommit)
	if resBUnreg.Status != SignatureUnverified {
		t.Fatalf("tenant-b unregistered verify = %+v, want UNVERIFIED (cross-tenant memo leak!)", resBUnreg)
	}
	if resBUnreg.PrincipalID != "" {
		t.Fatalf("tenant-b leaked principal %q", resBUnreg.PrincipalID)
	}

	// Register fp for Tenant B under a distinct principal usr_bob.
	resolver.mu.Lock()
	resolver.keys["tenant-b:"+fp] = SigningKey{
		TenantID:       "tenant-b",
		KeyFingerprint: fp,
		KeyType:        "ssh",
		PublicKey:      pubAuthorized,
		PrincipalID:    "usr_bob",
	}
	resolver.mu.Unlock()

	resB := verifier.VerifyCommit(context.Background(), "tenant-b", commitOID, rawCommit)
	if resB.Status != SignatureVerified || resB.PrincipalID != "usr_bob" {
		t.Fatalf("tenant-b verify = %+v, want VERIFIED usr_bob", resB)
	}

	// Revoking fp in Tenant A invalidates Tenant A only; Tenant B remains VERIFIED.
	resolver.mu.Lock()
	ka := resolver.keys["tenant-a:"+fp]
	ka.Revoked = true
	resolver.keys["tenant-a:"+fp] = ka
	resolver.mu.Unlock()
	verifier.HandleRevocationEvent(EventSSHSigningKeyRevoked, "tenant-a", fp)

	resAAfter := verifier.VerifyCommit(context.Background(), "tenant-a", commitOID, rawCommit)
	if resAAfter.Status != SignatureUnverified {
		t.Fatalf("tenant-a post-revocation = %+v, want UNVERIFIED", resAAfter)
	}
	resBAfter := verifier.VerifyCommit(context.Background(), "tenant-b", commitOID, rawCommit)
	if resBAfter.Status != SignatureVerified || resBAfter.PrincipalID != "usr_bob" {
		t.Fatalf("tenant-b after tenant-a revocation = %+v, want VERIFIED usr_bob", resBAfter)
	}
}

func TestSignatureVerifierAdvancesRevEpochFromResolvedKey(t *testing.T) {
	t.Run("ssh", func(t *testing.T) {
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
		rawCommit := buildSignedSSHCommit(t, signer, makeSampleCommitPayload("rev-epoch ssh"))
		commitOID := strings.Repeat("1", 40)

		resolver := &stubSigningKeyResolver{
			keys: map[string]SigningKey{
				"acme:" + fp: {
					TenantID:       "acme",
					KeyFingerprint: fp,
					KeyType:        "ssh",
					PublicKey:      pubAuthorized,
					PrincipalID:    "usr_alice",
					RevEpoch:       7,
				},
			},
		}
		verifier := NewSignatureVerifier(SignatureVerifierConfig{
			Resolver: resolver,
			KeyTTL:   time.Nanosecond, // expire keyCache immediately so only verifiedMemo avoids resolver call
		})

		res1 := verifier.VerifyCommit(context.Background(), "acme", commitOID, rawCommit)
		if res1.Status != SignatureVerified {
			t.Fatalf("verify 1 = %+v, want VERIFIED", res1)
		}
		if resolver.calls.Load() != 1 {
			t.Fatalf("resolver calls after verify 1 = %d, want 1", resolver.calls.Load())
		}

		// Second call must hit verifiedMemo at epoch 7 (zero extra resolver calls).
		res2 := verifier.VerifyCommit(context.Background(), "acme", commitOID, rawCommit)
		if res2.Status != SignatureVerified {
			t.Fatalf("verify 2 = %+v, want VERIFIED", res2)
		}
		if resolver.calls.Load() != 1 {
			t.Fatalf("resolver calls after verify 2 = %d, want 1 (memo miss because revEpochs was not advanced)", resolver.calls.Load())
		}

		// Revocation advances epoch from 7 -> 8 and invalidates the memo.
		resolver.mu.Lock()
		k := resolver.keys["acme:"+fp]
		k.Revoked = true
		resolver.keys["acme:"+fp] = k
		resolver.mu.Unlock()
		verifier.HandleRevocationEvent(EventSSHSigningKeyRevoked, "acme", fp)

		res3 := verifier.VerifyCommit(context.Background(), "acme", commitOID, rawCommit)
		if res3.Status != SignatureUnverified {
			t.Fatalf("verify 3 after revocation = %+v, want UNVERIFIED", res3)
		}
		if resolver.calls.Load() != 2 {
			t.Fatalf("resolver calls after revocation = %d, want 2", resolver.calls.Load())
		}
	})

	t.Run("gpg", func(t *testing.T) {
		var pgpCalls atomic.Int32
		pgp := PGPVerifierFunc(func(_, _, _ string) (bool, error) {
			pgpCalls.Add(1)
			return true, nil
		})
		fp := "GPG-REV-EPOCH-KEY"
		resolver := &stubSigningKeyResolver{
			keys: map[string]SigningKey{
				"acme:" + fp: {
					TenantID:       "acme",
					KeyFingerprint: fp,
					KeyType:        "gpg",
					PublicKey:      "-----BEGIN PGP PUBLIC KEY BLOCK-----\nfake\n-----END PGP PUBLIC KEY BLOCK-----",
					PrincipalID:    "usr_gpg",
					RevEpoch:       5,
				},
			},
		}
		rawCommit := []byte(fmt.Sprintf(
			"tree %s\nauthor Alice <alice@example.com> 1000 +0000\ncommitter Alice <alice@example.com> 1000 +0000\n"+
				"gpgsig -----BEGIN PGP SIGNATURE-----\n KeyID: %s\n fake-pgp-sig\n -----END PGP SIGNATURE-----\n\ngpg rev epoch\n",
			strings.Repeat("a", 40), fp))

		verifier := NewSignatureVerifier(SignatureVerifierConfig{
			Resolver:    resolver,
			PGPVerifier: pgp,
		})
		commitOID := strings.Repeat("2", 40)

		res1 := verifier.VerifyCommit(context.Background(), "acme", commitOID, rawCommit)
		if res1.Status != SignatureVerified {
			t.Fatalf("gpg verify 1 = %+v, want VERIFIED", res1)
		}
		res2 := verifier.VerifyCommit(context.Background(), "acme", commitOID, rawCommit)
		if res2.Status != SignatureVerified {
			t.Fatalf("gpg verify 2 = %+v, want VERIFIED", res2)
		}
		if pgpCalls.Load() != 1 {
			t.Fatalf("pgpCalls = %d, want 1 (memo miss because revEpochs was not advanced)", pgpCalls.Load())
		}
	})
}

// buildOpenPGPV4SignatureArmor builds a standards-compliant RFC 4880 v4 OpenPGP
// ASCII-armored signature packet without any non-standard KeyID armor header.
func buildOpenPGPV4SignatureArmor(oldFormat bool, issuerFingerprint, issuerKeyID []byte) string {
	var hashedSub bytes.Buffer
	if len(issuerFingerprint) > 0 {
		// Subpacket type 33 (Issuer Fingerprint): 1 byte version (4) + fingerprint bytes.
		subLen := 1 + 1 + len(issuerFingerprint)
		hashedSub.WriteByte(byte(subLen))
		hashedSub.WriteByte(33)
		hashedSub.WriteByte(4)
		hashedSub.Write(issuerFingerprint)
	}

	var unhashedSub bytes.Buffer
	if len(issuerKeyID) > 0 {
		// Subpacket type 16 (Issuer Key ID): 8 bytes.
		subLen := 1 + len(issuerKeyID)
		unhashedSub.WriteByte(byte(subLen))
		unhashedSub.WriteByte(16)
		unhashedSub.Write(issuerKeyID)
	}

	var body bytes.Buffer
	body.WriteByte(4)  // version 4
	body.WriteByte(0)  // binary document signature
	body.WriteByte(22) // EdDSA
	body.WriteByte(8)  // SHA-256
	hLen := hashedSub.Len()
	body.WriteByte(byte(hLen >> 8))
	body.WriteByte(byte(hLen))
	body.Write(hashedSub.Bytes())
	uLen := unhashedSub.Len()
	body.WriteByte(byte(uLen >> 8))
	body.WriteByte(byte(uLen))
	body.Write(unhashedSub.Bytes())
	body.Write([]byte{0x12, 0x34}) // left 16 bits of signed hash value
	body.Write([]byte{0x00, 0x10, 0xaa, 0xbb})

	var pkt bytes.Buffer
	if oldFormat {
		// Old format, tag 2 (signature), 2-octet length (lenType=1): 0x80 | (2<<2) | 1 = 0x89
		pkt.WriteByte(0x89)
		pkt.WriteByte(byte(body.Len() >> 8))
		pkt.WriteByte(byte(body.Len()))
	} else {
		// New format, tag 2 (signature): 0xC0 | 2 = 0xC2, 1-octet length (< 192)
		pkt.WriteByte(0xC2)
		pkt.WriteByte(byte(body.Len()))
	}
	pkt.Write(body.Bytes())

	encoded := base64.StdEncoding.EncodeToString(pkt.Bytes())
	return "-----BEGIN PGP SIGNATURE-----\nVersion: GnuPG v2\n\n" + encoded + "\n=AAAA\n-----END PGP SIGNATURE-----"
}

func buildOpenPGPV3SignatureArmor(issuerKeyID []byte) string {
	var body bytes.Buffer
	body.WriteByte(3)                          // version 3
	body.WriteByte(5)                          // length of hashed material
	body.WriteByte(0)                          // sig type
	body.Write([]byte{0x65, 0x00, 0x00, 0x01}) // creation time
	body.Write(issuerKeyID)                    // 8-byte signer key ID
	body.WriteByte(1)                          // RSA
	body.WriteByte(8)                          // SHA-256
	body.Write([]byte{0xde, 0xad, 0x00, 0x08, 1})

	var pkt bytes.Buffer
	// Old format, tag 2 (signature), 1-octet length (lenType=0): 0x80 | (2<<2) | 0 = 0x88
	pkt.WriteByte(0x88)
	pkt.WriteByte(byte(body.Len()))
	pkt.Write(body.Bytes())

	encoded := base64.StdEncoding.EncodeToString(pkt.Bytes())
	return "-----BEGIN PGP SIGNATURE-----\n\n" + encoded + "\n=BBBB\n-----END PGP SIGNATURE-----"
}

func wrapPGPCommit(sigArmor string) []byte {
	lines := strings.Split(sigArmor, "\n")
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "tree %s\nauthor Alice <alice@example.com> 1000 +0000\ncommitter Alice <alice@example.com> 1000 +0000\n", strings.Repeat("a", 40))
	buf.WriteString("gpgsig ")
	for i, line := range lines {
		if i > 0 {
			buf.WriteString("\n ")
		}
		buf.WriteString(line)
	}
	buf.WriteString("\n\nreal pgp commit\n")
	return buf.Bytes()
}

func TestSignatureVerifierRealOpenPGPArmoredPackets(t *testing.T) {
	fullFPBytes := []byte{
		0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc,
		0xba, 0x98, 0x76, 0x54, 0x32, 0x10, 0x11, 0x22, 0x33, 0x44,
	}
	fullFPHex := "0123456789ABCDEFFEDCBA987654321011223344"
	keyIDBytes := []byte{0x76, 0x54, 0x32, 0x10, 0x11, 0x22, 0x33, 0x44}
	keyIDHex := "7654321011223344"

	t.Run("v4_new_format_issuer_fingerprint", func(t *testing.T) {
		armor := buildOpenPGPV4SignatureArmor(false, fullFPBytes, keyIDBytes)
		got := extractPGPKeyHint(armor)
		if got != fullFPHex {
			t.Fatalf("extractPGPKeyHint() = %q, want %q", got, fullFPHex)
		}

		resolver := &stubSigningKeyResolver{
			keys: map[string]SigningKey{
				"acme:" + fullFPHex: {
					TenantID:       "acme",
					KeyFingerprint: fullFPHex,
					KeyType:        "gpg",
					PublicKey:      "-----BEGIN PGP PUBLIC KEY BLOCK-----\npub\n-----END PGP PUBLIC KEY BLOCK-----",
					PrincipalID:    "usr_real_gpg",
				},
			},
		}
		verifier := NewSignatureVerifier(SignatureVerifierConfig{
			Resolver:    resolver,
			PGPVerifier: PGPVerifierFunc(func(_, _, _ string) (bool, error) { return true, nil }),
		})
		res := verifier.VerifyCommit(context.Background(), "acme", strings.Repeat("3", 40), wrapPGPCommit(armor))
		if res.Status != SignatureVerified || res.KeyFingerprint != fullFPHex || res.PrincipalID != "usr_real_gpg" {
			t.Fatalf("VerifyCommit(real v4 PGP) = %+v, want VERIFIED with fp=%s", res, fullFPHex)
		}
	})

	t.Run("v4_old_format_issuer_key_id_only", func(t *testing.T) {
		armor := buildOpenPGPV4SignatureArmor(true, nil, keyIDBytes)
		got := extractPGPKeyHint(armor)
		if got != keyIDHex {
			t.Fatalf("extractPGPKeyHint() = %q, want %q", got, keyIDHex)
		}
	})

	t.Run("v3_old_format_signer_key_id", func(t *testing.T) {
		armor := buildOpenPGPV3SignatureArmor(keyIDBytes)
		got := extractPGPKeyHint(armor)
		if got != keyIDHex {
			t.Fatalf("extractPGPKeyHint() = %q, want %q", got, keyIDHex)
		}
	})

	t.Run("malformed_pgp_armor_returns_empty", func(t *testing.T) {
		armor := "-----BEGIN PGP SIGNATURE-----\n\n!!!not-base64!!!\n-----END PGP SIGNATURE-----"
		if got := extractPGPKeyHint(armor); got != "" {
			t.Fatalf("extractPGPKeyHint(malformed) = %q, want empty", got)
		}
	})
}

func TestSignatureVerifierAnnotatedTagSSHAndGPG(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("NewSignerFromKey: %v", err)
	}
	fp := ssh.FingerprintSHA256(signer.PublicKey())
	targetCommitOID := strings.Repeat("a", 40)
	tagOID := strings.Repeat("b", 40)

	tagPayload := fmt.Sprintf("object %s\ntype commit\ntag v1.2.3\ntagger Release Bot <rel@acme.io> 1700000000 +0000\n\nRelease v1.2.3\n", targetCommitOID)
	sshArmor := createSSHSIGArmor(t, signer, "git", []byte(tagPayload))
	signedTag := []byte(tagPayload + sshArmor + "\n")

	if !HasTagSignature(signedTag) {
		t.Fatal("HasTagSignature(signedTag) = false, want true")
	}
	if HasTagSignature([]byte(tagPayload)) {
		t.Fatal("HasTagSignature(unsignedTag) = true, want false")
	}
	gotTarget, gotType, ok := ParseTagTarget(signedTag)
	if !ok || gotTarget != targetCommitOID || gotType != "commit" {
		t.Fatalf("ParseTagTarget() = (%q, %q, %v), want (%q, commit, true)", gotTarget, gotType, ok, targetCommitOID)
	}

	resolver := &stubSigningKeyResolver{
		keys: map[string]SigningKey{
			"acme:" + fp: {
				TenantID:       "acme",
				KeyFingerprint: fp,
				KeyType:        "ssh",
				PublicKey:      string(ssh.MarshalAuthorizedKey(signer.PublicKey())),
				PrincipalID:    "usr_release",
			},
			"acme:GPG-TAG-KEY": {
				TenantID:       "acme",
				KeyFingerprint: "GPG-TAG-KEY",
				KeyType:        "gpg",
				PublicKey:      "-----BEGIN PGP PUBLIC KEY BLOCK-----\npub\n-----END PGP PUBLIC KEY BLOCK-----",
				PrincipalID:    "usr_gpg_release",
			},
		},
	}
	verifier := NewSignatureVerifier(SignatureVerifierConfig{
		Resolver:    resolver,
		PGPVerifier: PGPVerifierFunc(func(_, _, _ string) (bool, error) { return true, nil }),
	})

	// 1. Valid SSH-signed annotated tag verifies and memoizes.
	res1 := verifier.VerifyTag(context.Background(), "acme", tagOID, signedTag)
	if res1.Status != SignatureVerified || res1.PrincipalID != "usr_release" || res1.KeyType != "ssh" {
		t.Fatalf("VerifyTag(ssh) = %+v, want VERIFIED", res1)
	}
	res2 := verifier.VerifyTag(context.Background(), "acme", tagOID, signedTag)
	if res2.Status != SignatureVerified || resolver.calls.Load() != 1 {
		t.Fatalf("VerifyTag(memoized) = %+v calls=%d, want VERIFIED with 1 resolve call", res2, resolver.calls.Load())
	}

	// 2. Tampered annotated tag payload fails verification.
	tampered := bytes.Replace(signedTag, []byte("Release v1.2.3"), []byte("Release v9.9.9"), 1)
	resTampered := verifier.VerifyTag(context.Background(), "acme", strings.Repeat("c", 40), tampered)
	if resTampered.Status != SignatureUnverified {
		t.Fatalf("VerifyTag(tampered) = %+v, want UNVERIFIED", resTampered)
	}

	// 3. Unsigned annotated tag returns UNVERIFIED.
	resUnsigned := verifier.VerifyTag(context.Background(), "acme", strings.Repeat("d", 40), []byte(tagPayload))
	if resUnsigned.Status != SignatureUnverified {
		t.Fatalf("VerifyTag(unsigned) = %+v, want UNVERIFIED", resUnsigned)
	}

	// 4. Valid GPG-signed annotated tag verifies.
	gpgSignedTag := []byte(tagPayload + "-----BEGIN PGP SIGNATURE-----\nKeyID: GPG-TAG-KEY\n\nsigdata\n-----END PGP SIGNATURE-----\n")
	resGPG := verifier.VerifyTag(context.Background(), "acme", strings.Repeat("e", 40), gpgSignedTag)
	if resGPG.Status != SignatureVerified || resGPG.PrincipalID != "usr_gpg_release" || resGPG.KeyType != "gpg" {
		t.Fatalf("VerifyTag(gpg) = %+v, want VERIFIED", resGPG)
	}

	// 5. Revoked key invalidates tag verification.
	verifier.RevokeKey("acme", fp)
	resolver.mu.Lock()
	k := resolver.keys["acme:"+fp]
	k.Revoked = true
	resolver.keys["acme:"+fp] = k
	resolver.mu.Unlock()
	resRevoked := verifier.VerifyTag(context.Background(), "acme", tagOID, signedTag)
	if resRevoked.Status != SignatureUnverified {
		t.Fatalf("VerifyTag(revoked) = %+v, want UNVERIFIED", resRevoked)
	}
}
