package node

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"stravin.dev/core/internal/cache"
	"stravin.dev/core/internal/gitexec"
	"stravin.dev/core/internal/hooks/ruleset"
	"stravin.dev/core/internal/hooks/wasm"
	"stravin.dev/core/internal/lease"
	"stravin.dev/core/internal/pack"
	"stravin.dev/core/internal/rpc"
	"stravin.dev/core/internal/storage/ddb"
	"stravin.dev/core/internal/telemetry"
	"stravin.dev/core/internal/tenant"
)

func buildPhase6EvaluatorForPolicy(t *testing.T, policy ruleset.PolicyData, pool *wasm.ContentPool) *CompositeHookEvaluator {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	verifier, err := ruleset.NewEnvelopeVerifier(benchStaticKeyProvider{kid: "phase6-kid", pub: pub}, nil)
	if err != nil {
		t.Fatalf("NewEnvelopeVerifier: %v", err)
	}
	stores := newCountingRulesetStores()
	rawEnv, sha, err := ruleset.SignPolicyEnvelopeEd25519(policy, "phase6-kid", priv)
	if err != nil {
		t.Fatalf("SignPolicyEnvelopeEd25519: %v", err)
	}
	sc := ruleset.ScopeKey{TenantID: policy.TenantID, ScopeType: policy.ScopeType, ScopeID: policy.ScopeID}
	stores.pointers[sc] = ruleset.PolicyPointer{Scope: sc, BundleSHA256: sha, S3Key: "policies/" + sha + ".json"}
	stores.docs[sha] = rawEnv

	policyCache, err := ruleset.NewPolicyCache(ruleset.PolicyCacheConfig{
		Pointers:  stores,
		Documents: countingDocStore{s: stores},
		Verifier:  verifier,
	})
	if err != nil {
		t.Fatalf("NewPolicyCache: %v", err)
	}
	if pool == nil {
		pool = wasm.NewContentPool(wasm.ContentPoolConfig{})
	}
	nativeEval, err := ruleset.NewEvaluator(ruleset.EvaluatorConfig{
		Cache:       policyCache,
		ContentPool: pool,
	})
	if err != nil {
		t.Fatalf("NewEvaluator: %v", err)
	}
	return NewCompositeHookEvaluator(nativeEval, nil, nil)
}

type captureVerdictStore struct {
	mu      sync.Mutex
	records []ddb.HookVerdictRecord
}

func (s *captureVerdictStore) PutHookVerdict(_ context.Context, in ddb.PutHookVerdictInput) (string, error) {
	s.mu.Lock()
	s.records = append(s.records, in.Verdict)
	s.mu.Unlock()
	return "01JPHASE6VERDICT", nil
}

// TestPhase6_Contract_SecretAddedThenDeletedInSamePushRejectedByNativeRuleset proves
// ADR-0007 §2.3 / core#230: a secret/forbidden file added in commit 1 and deleted in
// commit 2 of one push is still rejected by the native Go RulesetEvaluator.
func TestPhase6_Contract_SecretAddedThenDeletedInSamePushRejectedByNativeRuleset(t *testing.T) {
	readmeBlob := makeBenchObj(pack.ObjBlob, []byte("# repo\n"))
	baseTree := makeBenchObj(pack.ObjTree, buildBenchTreeBytes([]pack.TreeEntry{
		{Mode: 0o100644, Name: "README.md", OID: readmeBlob.OID},
	}))
	baseCommit := makeBenchCommit(baseTree.OID, nil, "initial\n")
	existingFallback := pack.MapBaseResolver{
		readmeBlob.OID: *readmeBlob,
		baseTree.OID:   *baseTree,
		baseCommit.OID: *baseCommit,
	}

	// Commit 1 adds secrets/api.key; Commit 2 deletes it so tip tree diff is clean.
	secretBlob := makeBenchObj(pack.ObjBlob, []byte("sk_live_phase6_secret"))
	secretsSubTree := makeBenchObj(pack.ObjTree, buildBenchTreeBytes([]pack.TreeEntry{
		{Mode: 0o100644, Name: "api.key", OID: secretBlob.OID},
	}))
	tree1 := makeBenchObj(pack.ObjTree, buildBenchTreeBytes([]pack.TreeEntry{
		{Mode: 0o100644, Name: "README.md", OID: readmeBlob.OID},
		{Mode: 0o040000, Name: "secrets", OID: secretsSubTree.OID},
	}))
	commit1 := makeBenchCommit(tree1.OID, []pack.OID{baseCommit.OID}, "commit 1: add secret\n")

	readme2Blob := makeBenchObj(pack.ObjBlob, []byte("# repo\nupdated\n"))
	tree2 := makeBenchObj(pack.ObjTree, buildBenchTreeBytes([]pack.TreeEntry{
		{Mode: 0o100644, Name: "README.md", OID: readme2Blob.OID},
	}))
	commit2 := makeBenchCommit(tree2.OID, []pack.OID{commit1.OID}, "commit 2: delete secret\n")

	parsed := &pack.ParsedPack{
		HashAlgorithm: pack.SHA1,
		Objects: map[pack.OID]*pack.Object{
			secretBlob.OID:     secretBlob,
			secretsSubTree.OID: secretsSubTree,
			tree1.OID:          tree1,
			commit1.OID:        commit1,
			readme2Blob.OID:    readme2Blob,
			tree2.OID:          tree2,
			commit2.OID:        commit2,
		},
		Entries: []pack.Entry{
			{OID: secretBlob.OID, Type: pack.ObjBlob, Size: int64(len(secretBlob.Data))},
			{OID: secretsSubTree.OID, Type: pack.ObjTree, Size: int64(len(secretsSubTree.Data))},
			{OID: tree1.OID, Type: pack.ObjTree, Size: int64(len(tree1.Data))},
			{OID: commit1.OID, Type: pack.ObjCommit, Size: int64(len(commit1.Data))},
			{OID: readme2Blob.OID, Type: pack.ObjBlob, Size: int64(len(readme2Blob.Data))},
			{OID: tree2.OID, Type: pack.ObjTree, Size: int64(len(tree2.Data))},
			{OID: commit2.OID, Type: pack.ObjCommit, Size: int64(len(commit2.Data))},
		},
	}

	policy := ruleset.PolicyData{
		SchemaVersion: ruleset.PolicySchemaVersionV1,
		TenantID:      "acme",
		ScopeType:     ruleset.ScopeTypeOrg,
		ScopeID:       "org_root",
		Rulesets: []ruleset.Ruleset{{
			RulesetID:      "rs-push-secrets",
			PolicyVersion:  1,
			TargetCategory: ruleset.CategoryPush,
			Enforcement:    ruleset.EnforcementActive,
			RepoTarget:     &ruleset.RepoTarget{MatchAll: true},
			Rules: []ruleset.Rule{
				{
					RuleID:       "r-no-secrets-dir",
					Type:         ruleset.RuleFilePathRestriction,
					BypassPolicy: ruleset.BypassPolicyNone,
					Params:       ruleset.RuleParams{Patterns: []string{"secrets/**"}},
				},
				{
					RuleID:       "r-no-key-ext",
					Type:         ruleset.RuleFileExtensionRestriction,
					BypassPolicy: ruleset.BypassPolicyNone,
					Params:       ruleset.RuleParams{Extensions: []string{".key"}},
				},
			},
		}},
	}

	composite := buildPhase6EvaluatorForPolicy(t, policy, nil)
	reader := NewPackObjectReaderAdapter(pack.NewPackReader(parsed, existingFallback))
	pushCtx := wasm.PushContext{
		TenantID:       "acme",
		RepoID:         "repo-1",
		AncestorOrgIDs: []string{"org_root"},
		DefaultBranch:  "refs/heads/main",
		Operation:      wasm.OperationReceivePack,
		ActorID:        "usr_dev",
		Updates: []wasm.RefUpdate{{
			Ref:       "refs/heads/feat/oops",
			OldOIDHex: baseCommit.OID.String(),
			NewOIDHex: commit2.OID.String(),
		}},
	}

	res, err := composite.EvaluatePush(context.Background(), pushCtx, reader)
	if err != nil {
		t.Fatalf("EvaluatePush error = %v", err)
	}
	if res.Allowed {
		t.Fatalf("expected push with secret added in commit 1 & deleted in commit 2 to be rejected, got %+v", res)
	}
	failedRules := make(map[string]bool)
	for _, o := range res.RuleOutcomes {
		if o.Result == string(ruleset.RuleResultFail) {
			failedRules[o.RuleID] = true
		}
	}
	if !failedRules["r-no-secrets-dir"] || !failedRules["r-no-key-ext"] {
		t.Fatalf("expected both r-no-secrets-dir and r-no-key-ext to fail, got outcomes=%+v", res.RuleOutcomes)
	}
}

// TestPhase6_Contract_50MiBBlobRejectedWithoutBlobReadsByNativeRuleset proves
// ADR-0007 §2.3 / core#230: a 50 MiB blob is rejected by native RulesetEvaluator
// (max_file_size) using pack-index size metadata alone with zero blob reads.
func TestPhase6_Contract_50MiBBlobRejectedWithoutBlobReadsByNativeRuleset(t *testing.T) {
	const (
		fiftyMiB = 50 << 20
		tenMiB   = 10 << 20
	)
	hugeOID := pack.ComputeOID(pack.ObjBlob, []byte("50-mib-native-placeholder"))
	hugePlaceholder := &pack.Object{OID: hugeOID, Type: pack.ObjBlob, Data: nil}
	assetsTree := makeBenchObj(pack.ObjTree, buildBenchTreeBytes([]pack.TreeEntry{
		{Mode: 0o100644, Name: "weights.bin", OID: hugeOID},
	}))
	rootTree := makeBenchObj(pack.ObjTree, buildBenchTreeBytes([]pack.TreeEntry{
		{Mode: 0o040000, Name: "models", OID: assetsTree.OID},
	}))
	commit := makeBenchCommit(rootTree.OID, nil, "add 50 MiB weights\n")

	parsed := &pack.ParsedPack{
		HashAlgorithm: pack.SHA1,
		Objects: map[pack.OID]*pack.Object{
			hugeOID:        hugePlaceholder,
			assetsTree.OID: assetsTree,
			rootTree.OID:   rootTree,
			commit.OID:     commit,
		},
		Entries: []pack.Entry{
			{OID: hugeOID, Type: pack.ObjBlob, Size: fiftyMiB},
			{OID: assetsTree.OID, Type: pack.ObjTree, Size: int64(len(assetsTree.Data))},
			{OID: rootTree.OID, Type: pack.ObjTree, Size: int64(len(rootTree.Data))},
			{OID: commit.OID, Type: pack.ObjCommit, Size: int64(len(commit.Data))},
		},
	}

	var resolveBaseCalls atomic.Int32
	forbidFallback := pack.FuncBaseResolver(func(oid pack.OID) (pack.ObjectType, []byte, error) {
		resolveBaseCalls.Add(1)
		t.Errorf("fallback ResolveBase(%s) called; expected 0", oid)
		return 0, nil, pack.ErrObjectNotFound
	})
	guarded := &noBlobReadPackReader{
		PackReader:       pack.NewPackReader(parsed, forbidFallback),
		t:                t,
		forbiddenBlobOID: hugeOID,
	}

	policy := ruleset.PolicyData{
		SchemaVersion: ruleset.PolicySchemaVersionV1,
		TenantID:      "acme",
		ScopeType:     ruleset.ScopeTypeRepo,
		ScopeID:       "repo-1",
		Rulesets: []ruleset.Ruleset{{
			RulesetID:      "rs-push-size",
			PolicyVersion:  1,
			TargetCategory: ruleset.CategoryPush,
			Enforcement:    ruleset.EnforcementActive,
			Rules: []ruleset.Rule{{
				RuleID:       "r-max-10m",
				Type:         ruleset.RuleMaxFileSize,
				BypassPolicy: ruleset.BypassPolicyNone,
				Params:       ruleset.RuleParams{MaxFileSizeBytes: tenMiB},
			}},
		}},
	}

	composite := buildPhase6EvaluatorForPolicy(t, policy, nil)
	res, err := composite.EvaluatePush(context.Background(), wasm.PushContext{
		TenantID:      "acme",
		RepoID:        "repo-1",
		DefaultBranch: "refs/heads/main",
		Operation:     wasm.OperationReceivePack,
		ActorID:       "usr_dev",
		Updates: []wasm.RefUpdate{{
			Ref:       "refs/heads/feat/model",
			OldOIDHex: ddb.ZeroOID,
			NewOIDHex: commit.OID.String(),
		}},
	}, NewPackObjectReaderAdapter(guarded))
	if err != nil {
		t.Fatalf("EvaluatePush error = %v", err)
	}
	if res.Allowed || res.RejectedBy != "rs-push-size/r-max-10m" {
		t.Fatalf("expected 50 MiB blob rejected by rs-push-size/r-max-10m, got %+v", res)
	}
	if guarded.readObjectCalls.Load() != 0 || guarded.readBlobChunkCalls.Load() != 0 || resolveBaseCalls.Load() != 0 {
		t.Fatalf("unexpected blob reads: ReadObject=%d ReadBlobChunk=%d ResolveBase=%d",
			guarded.readObjectCalls.Load(), guarded.readBlobChunkCalls.Load(), resolveBaseCalls.Load())
	}
}

type slowImportReader struct {
	wasm.ObjectReader
	delay time.Duration
}

func (r *slowImportReader) WalkNewObjects(ctx context.Context, _ func(wasm.NewObjectEntry) error) error {
	select {
	case <-time.After(r.delay):
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (r *slowImportReader) ListNewObjects(_ context.Context, _ string, _ uint32) (wasm.NewObjectPage, error) {
	return wasm.NewObjectPage{}, nil
}

// TestPhase6_Contract_LargeImportDeferralAndProtectedRefBudgetExceededInVerdict proves
// ADR-0007 §5.4 / core#230: large imports to unprotected branches defer with
// deferred_rule_ids[] in hook.verdict rather than false-rejecting, while protected refs
// reject with INLINE_EVALUATION_BUDGET_EXCEEDED and persist the rejection verdict.
func TestPhase6_Contract_LargeImportDeferralAndProtectedRefBudgetExceededInVerdict(t *testing.T) {
	tightPool := wasm.NewContentPool(wasm.ContentPoolConfig{
		MaxConcurrency: 2,
		HookBudget:     15 * time.Millisecond,
		ContentBudget:  15 * time.Millisecond,
	})

	policy := ruleset.PolicyData{
		SchemaVersion: ruleset.PolicySchemaVersionV1,
		TenantID:      "acme",
		ScopeType:     ruleset.ScopeTypeOrg,
		ScopeID:       "org_root",
		Rulesets: []ruleset.Ruleset{
			{
				RulesetID:      "rs-push-guard",
				PolicyVersion:  1,
				TargetCategory: ruleset.CategoryPush,
				Enforcement:    ruleset.EnforcementActive,
				RepoTarget:     &ruleset.RepoTarget{MatchAll: true},
				Rules: []ruleset.Rule{
					{RuleID: "r-push-ext", Type: ruleset.RuleFileExtensionRestriction, Params: ruleset.RuleParams{Extensions: []string{".pem"}}},
					{RuleID: "r-push-size", Type: ruleset.RuleMaxFileSize, Params: ruleset.RuleParams{MaxFileSizeBytes: 50 << 20}},
				},
			},
			{
				RulesetID:      "rs-main-protect",
				PolicyVersion:  1,
				TargetCategory: ruleset.CategoryBranch,
				Enforcement:    ruleset.EnforcementActive,
				RepoTarget:     &ruleset.RepoTarget{MatchAll: true},
				RefSelector:    ruleset.RefSelector{Include: []string{ruleset.SelectorDefaultBranch}},
				Rules: []ruleset.Rule{
					{RuleID: "r-main-nff", Type: ruleset.RuleNonFastForward, BypassPolicy: ruleset.BypassPolicyNone},
				},
			},
		},
	}

	composite := buildPhase6EvaluatorForPolicy(t, policy, tightPool)
	slowReader := &slowImportReader{delay: 50 * time.Millisecond}

	// 1. Unprotected branch large import -> allowed + deferred_rule_ids[] in hook.verdict.
	unprotCtx := wasm.PushContext{
		TenantID:       "acme",
		RepoID:         "repo-1",
		AncestorOrgIDs: []string{"org_root"},
		DefaultBranch:  "refs/heads/main",
		Operation:      wasm.OperationReceivePack,
		ActorID:        "usr_importer",
		Updates: []wasm.RefUpdate{{
			Ref:       "refs/heads/import/legacy-monorepo",
			OldOIDHex: ddb.ZeroOID,
			NewOIDHex: strings.Repeat("1", 40),
		}},
	}
	resUnprot, err := composite.EvaluatePush(context.Background(), unprotCtx, slowReader)
	if err != nil {
		t.Fatalf("EvaluatePush(unprotected) error = %v", err)
	}
	if !resUnprot.Allowed {
		t.Fatalf("large import to unprotected branch must defer, got rejected: %+v", resUnprot)
	}
	verdict := BuildAcceptedVerdict(unprotCtx, resUnprot, time.Now().UTC())
	if verdict == nil {
		t.Fatal("expected non-nil HookVerdictRecord for deferred unprotected push")
	}
	if len(verdict.DeferredRuleIDs) != 2 || verdict.DeferredRuleIDs[0] != "r-push-ext" || verdict.DeferredRuleIDs[1] != "r-push-size" {
		t.Fatalf("verdict.DeferredRuleIDs = %v, want [r-push-ext r-push-size]", verdict.DeferredRuleIDs)
	}
	if verdict.Decision != ddb.VerdictDecisionAllow {
		t.Fatalf("verdict.Decision = %q, want ALLOW", verdict.Decision)
	}

	// 2. Protected branch over budget -> rejected with INLINE_EVALUATION_BUDGET_EXCEEDED & recorded in VerdictOutbox.
	protCtx := unprotCtx
	protCtx.Updates = []wasm.RefUpdate{{
		Ref:       "refs/heads/main",
		OldOIDHex: strings.Repeat("a", 40),
		NewOIDHex: strings.Repeat("b", 40),
	}}
	resProt, err := composite.EvaluatePush(context.Background(), protCtx, slowReader)
	if err != nil {
		t.Fatalf("EvaluatePush(protected) error = %v", err)
	}
	if resProt.Allowed || !resProt.ProtectedRef || !strings.Contains(resProt.Message, wasm.InlineEvaluationBudgetExceededCode) {
		t.Fatalf("protected ref over budget must reject with INLINE_EVALUATION_BUDGET_EXCEEDED, got %+v", resProt)
	}

	store := &captureVerdictStore{}
	outbox := NewVerdictOutbox(VerdictOutboxConfig{Store: store})
	rk, _ := tenant.NewRepoKey("acme", "repo-1")
	outbox.RecordRejection(context.Background(), rk, 4, "", protCtx, resProt, resProt.Message)
	if len(store.records) != 1 {
		t.Fatalf("captured rejection verdicts = %d, want 1", len(store.records))
	}
	if store.records[0].Decision != ddb.VerdictDecisionReject || !store.records[0].ProtectedRef {
		t.Fatalf("unexpected rejection verdict: %+v", store.records[0])
	}
}

func makePhase6SSHSIGArmor(t *testing.T, signer ssh.Signer, message []byte) string {
	t.Helper()
	digest := sha256.Sum256(message)
	var signed bytes.Buffer
	signed.WriteString("SSHSIG")
	signed.Write(ssh.Marshal(struct {
		Namespace string
		Reserved  string
		HashAlgo  string
		Hash      []byte
	}{
		Namespace: "git",
		Reserved:  "",
		HashAlgo:  "sha256",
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
		Namespace: "git",
		Reserved:  "",
		HashAlgo:  "sha256",
		Signature: ssh.Marshal(sig),
	}))
	enc := base64.StdEncoding.EncodeToString(blob.Bytes())
	return "-----BEGIN SSH SIGNATURE-----\n" + enc + "\n-----END SSH SIGNATURE-----"
}

type staticKeyResolver struct {
	keys map[string]wasm.SigningKey
}

func (r staticKeyResolver) ResolveSigningKey(_ context.Context, tenantID, fp, _ string) (wasm.SigningKey, error) {
	if k, ok := r.keys[tenantID+":"+fp]; ok {
		return k, nil
	}
	return wasm.SigningKey{}, wasm.ErrSigningKeyNotFound
}

// TestPhase6_Contract_AnnotatedTagAndTargetCommitSignatureVerification verifies
// end-to-end Category B Tag required_signatures through packObjectReaderAdapter
// and native RulesetEvaluator for signed annotated tags, unsigned annotated tags
// peeling to signed target commits, lightweight tags, and tampered tags.
func TestPhase6_Contract_AnnotatedTagAndTargetCommitSignatureVerification(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("NewSignerFromKey: %v", err)
	}
	fp := ssh.FingerprintSHA256(signer.PublicKey())

	sigVerifier := wasm.NewSignatureVerifier(wasm.SignatureVerifierConfig{
		Resolver: staticKeyResolver{
			keys: map[string]wasm.SigningKey{
				"acme:" + fp: {
					TenantID:       "acme",
					KeyFingerprint: fp,
					KeyType:        "ssh",
					PublicKey:      string(ssh.MarshalAuthorizedKey(signer.PublicKey())),
					PrincipalID:    "usr_releng",
				},
			},
		},
	})

	treeObj := makeBenchObj(pack.ObjTree, buildBenchTreeBytes(nil))
	unsignedCommit := makeBenchCommit(treeObj.OID, nil, "unsigned commit\n")

	signedCommitPayload := fmt.Sprintf("tree %s\nauthor Rel <rel@acme.io> 1000 +0000\ncommitter Rel <rel@acme.io> 1000 +0000\n\nsigned commit\n", treeObj.OID.String())
	commitArmor := makePhase6SSHSIGArmor(t, signer, []byte(signedCommitPayload))
	commitArmorIndented := strings.ReplaceAll(commitArmor, "\n", "\n ")
	signedCommitRaw := fmt.Sprintf("tree %s\nauthor Rel <rel@acme.io> 1000 +0000\ncommitter Rel <rel@acme.io> 1000 +0000\ngpgsig %s\n\nsigned commit\n", treeObj.OID.String(), commitArmorIndented)
	signedCommit := makeBenchObj(pack.ObjCommit, []byte(signedCommitRaw))

	// 1. Signed annotated tag pointing to unsignedCommit.
	signedTagPayload := fmt.Sprintf("object %s\ntype commit\ntag v1.0.0\ntagger Rel <rel@acme.io> 1000 +0000\n\nRelease v1.0.0\n", unsignedCommit.OID.String())
	signedTag := makeBenchObj(pack.ObjTag, []byte(signedTagPayload+makePhase6SSHSIGArmor(t, signer, []byte(signedTagPayload))+"\n"))

	// 2. Unsigned annotated tag pointing to signedCommit (peels to verified target commit).
	unsignedTagSignedTarget := makeBenchObj(pack.ObjTag, []byte(fmt.Sprintf("object %s\ntype commit\ntag v1.0.1\ntagger Rel <rel@acme.io> 1000 +0000\n\nRelease v1.0.1\n", signedCommit.OID.String())))

	// 3. Tampered signed annotated tag pointing to signedCommit (must fail closed, NOT fall back to commit).
	tamperedPayload := fmt.Sprintf("object %s\ntype commit\ntag v1.0.2\ntagger Rel <rel@acme.io> 1000 +0000\n\nRelease v1.0.2\n", signedCommit.OID.String())
	tamperedRaw := strings.Replace(tamperedPayload+makePhase6SSHSIGArmor(t, signer, []byte(tamperedPayload))+"\n", "Release v1.0.2", "Release v9.9.9", 1)
	tamperedTag := makeBenchObj(pack.ObjTag, []byte(tamperedRaw))

	// 4. Unsigned annotated tag pointing to unsignedCommit.
	unsignedTagUnsignedTarget := makeBenchObj(pack.ObjTag, []byte(fmt.Sprintf("object %s\ntype commit\ntag v1.0.3\ntagger Rel <rel@acme.io> 1000 +0000\n\nRelease v1.0.3\n", unsignedCommit.OID.String())))

	parsed := &pack.ParsedPack{
		HashAlgorithm: pack.SHA1,
		Objects: map[pack.OID]*pack.Object{
			treeObj.OID:                   treeObj,
			unsignedCommit.OID:            unsignedCommit,
			signedCommit.OID:              signedCommit,
			signedTag.OID:                 signedTag,
			unsignedTagSignedTarget.OID:   unsignedTagSignedTarget,
			tamperedTag.OID:               tamperedTag,
			unsignedTagUnsignedTarget.OID: unsignedTagUnsignedTarget,
		},
	}
	reader := NewPackObjectReaderAdapterWithSignatures(pack.NewPackReader(parsed, nil), sigVerifier, "acme")

	policy := ruleset.PolicyData{
		SchemaVersion: ruleset.PolicySchemaVersionV1,
		TenantID:      "acme",
		ScopeType:     ruleset.ScopeTypeRepo,
		ScopeID:       "repo-1",
		Rulesets: []ruleset.Ruleset{{
			RulesetID:      "rs-tags",
			PolicyVersion:  1,
			TargetCategory: ruleset.CategoryTag,
			Enforcement:    ruleset.EnforcementActive,
			RefSelector:    ruleset.RefSelector{Include: []string{"refs/tags/v*"}},
			Rules: []ruleset.Rule{
				{RuleID: "r-tag-sig", Type: ruleset.RuleRequiredSignatures, BypassPolicy: ruleset.BypassPolicyNone},
			},
		}},
	}
	composite := buildPhase6EvaluatorForPolicy(t, policy, nil)

	cases := []struct {
		name      string
		ref       string
		newOID    string
		wantAllow bool
	}{
		{"signed_annotated_tag", "refs/tags/v1.0.0", signedTag.OID.String(), true},
		{"unsigned_annotated_tag_peels_to_signed_commit", "refs/tags/v1.0.1", unsignedTagSignedTarget.OID.String(), true},
		{"lightweight_tag_pointing_to_signed_commit", "refs/tags/v1.0.4", signedCommit.OID.String(), true},
		{"tampered_annotated_tag_fails_closed", "refs/tags/v1.0.2", tamperedTag.OID.String(), false},
		{"unsigned_annotated_tag_unsigned_commit_rejected", "refs/tags/v1.0.3", unsignedTagUnsignedTarget.OID.String(), false},
		{"lightweight_tag_pointing_to_unsigned_commit_rejected", "refs/tags/v1.0.5", unsignedCommit.OID.String(), false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := composite.EvaluatePush(context.Background(), wasm.PushContext{
				TenantID:      "acme",
				RepoID:        "repo-1",
				DefaultBranch: "refs/heads/main",
				Operation:     wasm.OperationReceivePack,
				ActorID:       "usr_releng",
				Updates:       []wasm.RefUpdate{{Ref: tc.ref, OldOIDHex: ddb.ZeroOID, NewOIDHex: tc.newOID}},
			}, reader)
			if err != nil {
				t.Fatalf("EvaluatePush error = %v", err)
			}
			if res.Allowed != tc.wantAllow {
				t.Fatalf("Allowed = %v, want %v (res=%+v)", res.Allowed, tc.wantAllow, res)
			}
		})
	}
}

// TestPhase6_Benchmark2b_100Commits100Rules200kRepo verifies ADR-0007 §8.2 Benchmark 2b
// end-to-end through the native Go RulesetEvaluator: a 100-commit push against 100
// path/extension/length/size rules on a 200k-file repo completes in < 50 ms.
func TestPhase6_Benchmark2b_100Commits100Rules200kRepo(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping Benchmark 2b latency gate in short mode")
	}

	parsed, fallback := build200kRepoBranchCreatePack(100)
	desc := build100RulesDescriptor()
	rules := make([]ruleset.Rule, 0, len(desc.Rules))
	for _, r := range desc.Rules {
		rules = append(rules, ruleset.Rule{
			RuleID:       r.RuleID,
			Type:         ruleset.RuleType(r.Type),
			BypassPolicy: ruleset.BypassPolicyNone,
			Params: ruleset.RuleParams{
				Patterns:         r.Patterns,
				Extensions:       r.Extensions,
				Exceptions:       r.Exceptions,
				MaxPathLength:    r.MaxPathLength,
				MaxFileSizeBytes: r.MaxFileSizeBytes,
			},
		})
	}

	policy := ruleset.PolicyData{
		SchemaVersion: ruleset.PolicySchemaVersionV1,
		TenantID:      "acme",
		ScopeType:     ruleset.ScopeTypeOrg,
		ScopeID:       "org_root",
		Rulesets: []ruleset.Ruleset{{
			RulesetID:      "rs-bench-2b-100-rules",
			PolicyVersion:  1,
			TargetCategory: ruleset.CategoryPush,
			Enforcement:    ruleset.EnforcementActive,
			RepoTarget:     &ruleset.RepoTarget{MatchAll: true},
			Rules:          rules,
		}},
	}

	composite := buildPhase6EvaluatorForPolicy(t, policy, nil)
	reader := NewPackObjectReaderAdapter(pack.NewPackReader(parsed, fallback))
	pushCtx := wasm.PushContext{
		TenantID:       "acme",
		RepoID:         "monorepo-200k",
		AncestorOrgIDs: []string{"org_root"},
		DefaultBranch:  "refs/heads/main",
		Operation:      wasm.OperationReceivePack,
		ActorID:        "usr_dev",
		Updates: []wasm.RefUpdate{{
			Ref:       "refs/heads/feat/100-commits",
			OldOIDHex: ddb.ZeroOID,
			NewOIDHex: strings.Repeat("f", 40),
		}},
	}

	// Warm policy cache once.
	if res, err := composite.EvaluatePush(context.Background(), pushCtx, reader); err != nil || !res.Allowed {
		t.Fatalf("warmup EvaluatePush failed: res=%+v err=%v", res, err)
	}

	const samples = 3
	durations := make([]time.Duration, samples)
	for i := range samples {
		start := time.Now()
		res, err := composite.EvaluatePush(context.Background(), pushCtx, reader)
		durations[i] = time.Since(start)
		if err != nil || !res.Allowed {
			t.Fatalf("Benchmark 2b sample %d EvaluatePush failed: res=%+v err=%v", i, res, err)
		}
	}
	// Median of 3 samples avoids false failures from a single CI VM steal-time or GC spike
	// while still enforcing the strict < 50ms ADR-0007 §8.2 budget.
	if durations[0] > durations[1] {
		durations[0], durations[1] = durations[1], durations[0]
	}
	if durations[1] > durations[2] {
		durations[1], durations[2] = durations[2], durations[1]
	}
	if durations[0] > durations[1] {
		durations[0], durations[1] = durations[1], durations[0]
	}
	median := durations[1]
	budget := 50 * time.Millisecond
	if raceDetectorEnabled {
		// The Go race detector adds ~10x instrumentation overhead (amplified under
		// Docker Compose CI contention); enforce the strict < 50ms ADR-0007 §8.2 budget
		// on non-race builds and keep a 250ms regression ceiling under -race.
		budget = 250 * time.Millisecond
	}
	t.Logf("ADR-0007 §8.2 Benchmark 2b (100 commits x 100 rules on 200k-file repo via native RulesetEvaluator): median=%v samples=%v (budget < %v, race=%t)", median, durations, budget, raceDetectorEnabled)
	if median >= budget {
		t.Fatalf("Benchmark 2b median took %v, exceeds ADR-0007 §8.2 budget (< %v, race=%t)", median, budget, raceDetectorEnabled)
	}
}

// TestPhase6_Contract_FastForwardMergeRefsAndAtomicRefCASEnforceRepoBackedRules verifies that
// fast-forward MergeRefs (len(PackBytes) == 0) and non-gate AtomicRefCAS both pass a repo-backed
// ObjectReader with SignatureVerifier so non_fast_forward, required_signatures, and A4 metadata
// rules are genuinely enforced without breaking legitimate Gate-authenticated merges.
func TestPhase6_Contract_FastForwardMergeRefsAndAtomicRefCASEnforceRepoBackedRules(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("ssh.NewSignerFromKey: %v", err)
	}
	fp := ssh.FingerprintSHA256(signer.PublicKey())
	sigVerifier := wasm.NewSignatureVerifier(wasm.SignatureVerifierConfig{
		Resolver: staticKeyResolver{
			keys: map[string]wasm.SigningKey{
				"acme:" + fp: {
					TenantID:       "acme",
					KeyFingerprint: fp,
					KeyType:        "ssh",
					PublicKey:      string(ssh.MarshalAuthorizedKey(signer.PublicKey())),
					PrincipalID:    "usr_dev",
				},
			},
		},
	})

	// Build a real Git repo with base, unsigned FF, signed bad-msg FF, signed good FF, and divergent commits.
	workDir := t.TempDir()
	runGit := func(stdin string, args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = workDir
		if stdin != "" {
			cmd.Stdin = strings.NewReader(stdin)
		}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
		return strings.TrimSpace(string(out))
	}

	runGit("", "init", "-b", "main")
	blobOID := runGit("hello\n", "hash-object", "-t", "blob", "-w", "--stdin")
	treeOID := runGit(fmt.Sprintf("100644 blob %s\tREADME.md\n", blobOID), "mktree")
	baseOID := runGit(fmt.Sprintf("tree %s\nauthor Dev <dev@acme.io> 1000 +0000\ncommitter Dev <dev@acme.io> 1000 +0000\n\ninitial commit\n", treeOID), "hash-object", "-t", "commit", "-w", "--stdin")

	writeCommit := func(parent, msg string, sign bool) string {
		var parentLine string
		if parent != "" {
			parentLine = "parent " + parent + "\n"
		}
		if !sign {
			raw := fmt.Sprintf("tree %s\n%sauthor Dev <dev@acme.io> 1001 +0000\ncommitter Dev <dev@acme.io> 1001 +0000\n\n%s", treeOID, parentLine, msg)
			return runGit(raw, "hash-object", "-t", "commit", "-w", "--stdin")
		}
		payload := fmt.Sprintf("tree %s\n%sauthor Dev <dev@acme.io> 1001 +0000\ncommitter Dev <dev@acme.io> 1001 +0000\n\n%s", treeOID, parentLine, msg)
		armor := strings.ReplaceAll(makePhase6SSHSIGArmor(t, signer, []byte(payload)), "\n", "\n ")
		raw := fmt.Sprintf("tree %s\n%sauthor Dev <dev@acme.io> 1001 +0000\ncommitter Dev <dev@acme.io> 1001 +0000\ngpgsig %s\n\n%s", treeOID, parentLine, armor, msg)
		return runGit(raw, "hash-object", "-t", "commit", "-w", "--stdin")
	}

	unsignedFF := writeCommit(baseOID, "feat: unsigned ff\n", false)
	signedBadMsgFF := writeCommit(baseOID, "wip: bad prefix\n", true)
	signedGoodFF := writeCommit(baseOID, "feat: signed ff commit\n", true)
	signedGoodFF2 := writeCommit(signedGoodFF, "feat: signed ff commit 2\n", true)
	divergentSignedGood := writeCommit("", "feat: divergent root\n", true)

	for ref, oid := range map[string]string{
		"refs/heads/main":          baseOID,
		"refs/heads/release/1.0":   baseOID,
		"refs/heads/release/2.0":   baseOID,
		"refs/heads/feat-unsigned": unsignedFF,
		"refs/heads/feat-badmsg":   signedBadMsgFF,
		"refs/heads/feat-good":     signedGoodFF,
		"refs/heads/feat-good-2":   signedGoodFF2,
		"refs/heads/feat-diverge":  divergentSignedGood,
	} {
		runGit("", "update-ref", ref, oid)
	}
	runGit("", "repack", "-a", "-d")

	packDir := filepath.Join(workDir, ".git", "objects", "pack")
	packFiles, err := filepath.Glob(filepath.Join(packDir, "*.pack"))
	if err != nil || len(packFiles) == 0 {
		t.Fatalf("glob pack files: %v (count=%d)", err, len(packFiles))
	}
	packBytes, err := os.ReadFile(packFiles[0])
	if err != nil {
		t.Fatal(err)
	}
	idxBytes, err := os.ReadFile(strings.TrimSuffix(packFiles[0], ".pack") + ".idx")
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(packBytes)
	packID := hex.EncodeToString(sum[:])

	rk, err := tenant.NewRepoKey("acme", "ff-rules-repo")
	if err != nil {
		t.Fatal(err)
	}
	metaStore := newFakeMetadataStore()
	metaStore.PutMeta(ddb.RepoMeta{
		Repo:            rk,
		HomeRegion:      "us-east-1",
		FailoverEpoch:   1,
		RefShards:       1,
		ManifestShards:  1,
		WriteState:      lease.ModeActive,
		DefaultBranch:   "refs/heads/main",
		RefVersion:      1,
		ManifestVersion: 1,
	})
	metaStore.SetRefs(rk, []ddb.RefState{
		{Repo: rk, RefName: "refs/heads/main", OID: baseOID},
		{Repo: rk, RefName: "refs/heads/release/1.0", OID: baseOID},
		{Repo: rk, RefName: "refs/heads/release/2.0", OID: baseOID},
		{Repo: rk, RefName: "refs/heads/feat-unsigned", OID: unsignedFF},
		{Repo: rk, RefName: "refs/heads/feat-badmsg", OID: signedBadMsgFF},
		{Repo: rk, RefName: "refs/heads/feat-good", OID: signedGoodFF},
		{Repo: rk, RefName: "refs/heads/feat-good-2", OID: signedGoodFF2},
		{Repo: rk, RefName: "refs/heads/feat-diverge", OID: divergentSignedGood},
	})
	metaStore.AddManifest(rk, 0, ddb.PackManifest{
		Repo:      rk,
		ULID:      "01JDF8Z7Q2K9M4N6P8R0T2V4W6",
		PackID:    packID,
		SizeBytes: int64(len(packBytes)),
		Status:    ddb.PackStatusActive,
	})
	packFetcher := newFakePackFetcher()
	packFetcher.Put(packID, packBytes, idxBytes)

	nvmeCache, err := cache.New(cache.Config{Root: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	gitExec := gitexec.NewSubprocessExecutor(gitexec.Config{DefaultTimeout: 10 * time.Second})
	mat, err := NewMaterializer(MaterializerConfig{
		Meta:                    metaStore,
		Packs:                   packFetcher,
		Cache:                   nvmeCache,
		GitExecutor:             gitExec,
		Telemetry:               telemetry.NewNoopProvider(),
		AuxIndexRefreshInterval: -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer mat.Close()

	policy := ruleset.PolicyData{
		SchemaVersion: ruleset.PolicySchemaVersionV1,
		TenantID:      "acme",
		ScopeType:     ruleset.ScopeTypeRepo,
		ScopeID:       "ff-rules-repo",
		Rulesets: []ruleset.Ruleset{
			{
				RulesetID:      "rs-release-rules",
				PolicyVersion:  1,
				TargetCategory: ruleset.CategoryBranch,
				Enforcement:    ruleset.EnforcementActive,
				RefSelector:    ruleset.RefSelector{Include: []string{"refs/heads/release/*"}},
				Rules: []ruleset.Rule{
					{RuleID: "r-nff", Type: ruleset.RuleNonFastForward, BypassPolicy: ruleset.BypassPolicyNone},
					{RuleID: "r-sig", Type: ruleset.RuleRequiredSignatures, BypassPolicy: ruleset.BypassPolicyNone},
					{RuleID: "r-msg", Type: ruleset.RuleCommitMessagePattern, BypassPolicy: ruleset.BypassPolicyNone, Params: ruleset.RuleParams{Operator: "starts_with", Pattern: "feat:"}},
				},
			},
			{
				RulesetID:      "rs-main-protected",
				PolicyVersion:  1,
				TargetCategory: ruleset.CategoryBranch,
				Enforcement:    ruleset.EnforcementActive,
				RefSelector:    ruleset.RefSelector{Include: []string{"refs/heads/main"}},
				Rules: []ruleset.Rule{
					{RuleID: "r-main-pr", Type: ruleset.RulePullRequestApprovals, BypassPolicy: ruleset.BypassPolicyNone},
					{RuleID: "r-main-nff", Type: ruleset.RuleNonFastForward, BypassPolicy: ruleset.BypassPolicyNone},
					{RuleID: "r-main-sig", Type: ruleset.RuleRequiredSignatures, BypassPolicy: ruleset.BypassPolicyNone},
					{RuleID: "r-main-msg", Type: ruleset.RuleCommitMessagePattern, BypassPolicy: ruleset.BypassPolicyNone, Params: ruleset.RuleParams{Operator: "starts_with", Pattern: "feat:"}},
				},
			},
		},
	}
	composite := buildPhase6EvaluatorForPolicy(t, policy, nil)

	gatePriv, gateKS := newEd25519KeySet(t, "gate-k1")
	defer gateKS.Close()
	mergeVerifier, err := NewJWKSGateMergeTokenVerifier(JWKSGateMergeTokenVerifierConfig{
		KeyProvider: gateKS,
	})
	if err != nil {
		t.Fatal(err)
	}
	protected := &staticProtectedRefChecker{protected: map[string]bool{"refs/heads/main": true}}
	committer := &jtiEnforcingCommitter{
		inner:    &fakeMergeCommitter{metaStore: metaStore},
		usedJTIs: make(map[string]struct{}),
	}

	gitDataSrv, err := NewGitDataServer(GitDataServerConfig{
		Materializer:       mat,
		GitDataExec:        gitExec,
		Cache:              nvmeCache,
		Packs:              &fakeInitPackStore{fetcher: packFetcher},
		Committer:          committer,
		HookEngine:         composite,
		SignatureVerifier:  sigVerifier,
		MergeTokenVerifier: mergeVerifier,
		ProtectedRefs:      protected,
		Region:             "us-east-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	gateOpsSrv, err := NewGateOpsServer(GateOpsServerConfig{
		Materializer:       mat,
		Committer:          committer,
		HookEngine:         composite,
		SignatureVerifier:  sigVerifier,
		MergeTokenVerifier: mergeVerifier,
		ProtectedRefs:      protected,
		Region:             "us-east-1",
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs(
		rpc.HeaderTenantID, "acme",
		rpc.HeaderRepoID, "ff-rules-repo",
		rpc.HeaderActorID, "usr_dev",
	))

	// 1. Fast-forward MergeRefs (rebase strategy, len(PackBytes) == 0) rejects unsigned commit.
	_, err = gitDataSrv.MergeRefs(ctx, &rpc.MergeRefsRequest{
		TenantID: "acme", RepoID: "ff-rules-repo",
		BaseRef: "refs/heads/release/1.0", HeadRef: "refs/heads/feat-unsigned",
		Strategy: "rebase",
	})
	if status.Code(err) != codes.FailedPrecondition || !strings.Contains(err.Error(), "VERIFIED") {
		t.Fatalf("FF MergeRefs(unsigned) err = %v, want FailedPrecondition mentioning VERIFIED", err)
	}

	// 2. Fast-forward MergeRefs rejects signed commit violating commit_message_pattern.
	_, err = gitDataSrv.MergeRefs(ctx, &rpc.MergeRefsRequest{
		TenantID: "acme", RepoID: "ff-rules-repo",
		BaseRef: "refs/heads/release/1.0", HeadRef: "refs/heads/feat-badmsg",
		Strategy: "rebase",
	})
	if status.Code(err) != codes.FailedPrecondition || !strings.Contains(err.Error(), "commit") {
		t.Fatalf("FF MergeRefs(bad msg) err = %v, want FailedPrecondition mentioning commit message", err)
	}

	// 3. Fast-forward MergeRefs succeeds for validly signed, compliant commit.
	ffResp, err := gitDataSrv.MergeRefs(ctx, &rpc.MergeRefsRequest{
		TenantID: "acme", RepoID: "ff-rules-repo",
		BaseRef: "refs/heads/release/1.0", HeadRef: "refs/heads/feat-good",
		Strategy: "rebase",
	})
	if err != nil || ffResp.MergeCommitOID != signedGoodFF {
		t.Fatalf("FF MergeRefs(signed good) = (%+v, %v), want %s", ffResp, err, signedGoodFF)
	}

	// 4. Non-gate AtomicRefCAS rejects non-fast-forward update.
	_, err = gateOpsSrv.AtomicRefCAS(ctx, &rpc.AtomicRefCASRequest{
		TenantID: "acme", RepoID: "ff-rules-repo", ExpectedEpoch: 1,
		Updates: []rpc.RefTransition{{RefName: "refs/heads/release/2.0", OldOID: baseOID, NewOID: divergentSignedGood}},
	})
	if status.Code(err) != codes.FailedPrecondition || !strings.Contains(err.Error(), "non-fast-forward") {
		t.Fatalf("AtomicRefCAS(non-ff) err = %v, want FailedPrecondition mentioning non-fast-forward", err)
	}

	// 5. Non-gate AtomicRefCAS rejects unsigned commit.
	_, err = gateOpsSrv.AtomicRefCAS(ctx, &rpc.AtomicRefCASRequest{
		TenantID: "acme", RepoID: "ff-rules-repo", ExpectedEpoch: 1,
		Updates: []rpc.RefTransition{{RefName: "refs/heads/release/2.0", OldOID: baseOID, NewOID: unsignedFF}},
	})
	if status.Code(err) != codes.FailedPrecondition || !strings.Contains(err.Error(), "VERIFIED") {
		t.Fatalf("AtomicRefCAS(unsigned) err = %v, want FailedPrecondition mentioning VERIFIED", err)
	}

	// 6. Non-gate AtomicRefCAS rejects signed commit violating commit_message_pattern.
	_, err = gateOpsSrv.AtomicRefCAS(ctx, &rpc.AtomicRefCASRequest{
		TenantID: "acme", RepoID: "ff-rules-repo", ExpectedEpoch: 1,
		Updates: []rpc.RefTransition{{RefName: "refs/heads/release/2.0", OldOID: baseOID, NewOID: signedBadMsgFF}},
	})
	if status.Code(err) != codes.FailedPrecondition || !strings.Contains(err.Error(), "commit") {
		t.Fatalf("AtomicRefCAS(bad msg) err = %v, want FailedPrecondition mentioning commit message", err)
	}

	// 7. Non-gate AtomicRefCAS succeeds for validly signed, compliant FF commit.
	casResp, err := gateOpsSrv.AtomicRefCAS(ctx, &rpc.AtomicRefCASRequest{
		TenantID: "acme", RepoID: "ff-rules-repo", ExpectedEpoch: 1,
		Updates: []rpc.RefTransition{{RefName: "refs/heads/release/2.0", OldOID: baseOID, NewOID: signedGoodFF}},
	})
	if err != nil || !casResp.Committed {
		t.Fatalf("AtomicRefCAS(signed good) = (%+v, %v), want committed", casResp, err)
	}

	// 8. Legitimate Gate-authenticated fast-forward MergeRefs on protected refs/heads/main succeeds.
	gateCtx := metadata.NewIncomingContext(context.Background(), metadata.Pairs(
		rpc.HeaderTenantID, "acme",
		rpc.HeaderRepoID, "ff-rules-repo",
		rpc.HeaderActorID, ServiceActorGate,
	))
	now := time.Now().UTC().Unix()
	mergeTok := signMergeToken(t, "gate-k1", gatePriv, GateMergeTokenClaims{
		Iss:                   DefaultGateMergeTokenIssuer,
		TenantID:              "acme",
		RepoID:                "ff-rules-repo",
		TargetRef:             "refs/heads/main",
		ExpectedBaseOID:       baseOID,
		EvaluatedHeadOID:      signedGoodFF,
		ResultOID:             signedGoodFF,
		DecisionID:            "dec_ff_merge_1",
		EvaluatedPolicyDigest: "epd_ff_1",
		JTI:                   "jti_ff_merge_1",
		IAT:                   int64Ptr(now),
		Exp:                   int64Ptr(now + 60),
	})
	gateMergeResp, err := gitDataSrv.MergeRefs(gateCtx, &rpc.MergeRefsRequest{
		TenantID: "acme", RepoID: "ff-rules-repo",
		BaseRef: "refs/heads/main", HeadRef: "refs/heads/feat-good",
		Strategy: "rebase", MergeToken: mergeTok,
	})
	if err != nil || gateMergeResp.MergeCommitOID != signedGoodFF {
		t.Fatalf("Gate MergeRefs(signed good) = (%+v, %v), want %s", gateMergeResp, err, signedGoodFF)
	}

	// 9. Legitimate Gate-authenticated AtomicRefCAS on protected refs/heads/main succeeds.
	casTok := signMergeToken(t, "gate-k1", gatePriv, GateMergeTokenClaims{
		Iss:                   DefaultGateMergeTokenIssuer,
		TenantID:              "acme",
		RepoID:                "ff-rules-repo",
		TargetRef:             "refs/heads/main",
		ExpectedBaseOID:       signedGoodFF,
		EvaluatedHeadOID:      signedGoodFF2,
		ResultOID:             signedGoodFF2,
		DecisionID:            "dec_ff_cas_2",
		EvaluatedPolicyDigest: "epd_ff_2",
		JTI:                   "jti_ff_cas_2",
		IAT:                   int64Ptr(now),
		Exp:                   int64Ptr(now + 60),
	})
	gateCASResp, err := gateOpsSrv.AtomicRefCAS(gateCtx, &rpc.AtomicRefCASRequest{
		TenantID: "acme", RepoID: "ff-rules-repo", ExpectedEpoch: 1,
		MergeToken: casTok,
		Updates:    []rpc.RefTransition{{RefName: "refs/heads/main", OldOID: signedGoodFF, NewOID: signedGoodFF2}},
	})
	if err != nil || !gateCASResp.Committed {
		t.Fatalf("Gate AtomicRefCAS(signed good 2) = (%+v, %v), want committed", gateCASResp, err)
	}
}
