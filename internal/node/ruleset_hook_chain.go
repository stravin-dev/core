package node

import (
	"context"
	"errors"
	"strings"

	"stravin.dev/core/internal/hooks/ruleset"
	"stravin.dev/core/internal/hooks/wasm"
	"stravin.dev/core/internal/storage/ddb"
	"stravin.dev/core/internal/tenant"
)

// RulesetPolicyPointerStore is the narrow DynamoDB seam satisfied by *ddb.Repository.
type RulesetPolicyPointerStore interface {
	GetRulesetPolicy(ctx context.Context, scope ddb.RulesetPolicyScope) (ddb.RulesetPolicyPointer, error)
	BatchGetRulesetPolicies(ctx context.Context, scopes []ddb.RulesetPolicyScope) (map[ddb.RulesetPolicyScope]ddb.RulesetPolicyPointer, error)
}

// RulesetPolicyBlobStore is the narrow S3 seam satisfied by *s3.Store.
type RulesetPolicyBlobStore interface {
	GetRulesetPolicy(ctx context.Context, bundleSHA256 string) ([]byte, error)
}

// DefaultBranchLookup optionally resolves a repository's default branch from META
// for ~DEFAULT_BRANCH ruleset selectors.
type DefaultBranchLookup func(ctx context.Context, repo tenant.RepoKey) string

// ddbRulesetPointerAdapter adapts RulesetPolicyPointerStore to ruleset.PointerStore (GoF Adapter).
type ddbRulesetPointerAdapter struct {
	store RulesetPolicyPointerStore
}

var _ ruleset.PointerStore = (*ddbRulesetPointerAdapter)(nil)

// NewDDBRulesetPointerAdapter wraps a DynamoDB repository as a ruleset.PointerStore.
func NewDDBRulesetPointerAdapter(store RulesetPolicyPointerStore) ruleset.PointerStore {
	return &ddbRulesetPointerAdapter{store: store}
}

func (a *ddbRulesetPointerAdapter) GetRulesetPolicy(ctx context.Context, scope ruleset.ScopeKey) (ruleset.PolicyPointer, error) {
	if a.store == nil {
		return ruleset.PolicyPointer{}, ruleset.ErrPointerNotFound
	}
	ptr, err := a.store.GetRulesetPolicy(ctx, ddb.RulesetPolicyScope{
		TenantID:  tenant.TenantID(scope.TenantID),
		ScopeType: scope.ScopeType,
		ScopeID:   scope.ScopeID,
	})
	if err != nil {
		if errors.Is(err, ddb.ErrNotFound) {
			return ruleset.PolicyPointer{}, ruleset.ErrPointerNotFound
		}
		return ruleset.PolicyPointer{}, err
	}
	return ruleset.PolicyPointer{
		Scope:        scope,
		BundleSHA256: ptr.BundleSHA256,
		S3Key:        ptr.S3Key,
	}, nil
}

func (a *ddbRulesetPointerAdapter) BatchGetRulesetPolicies(ctx context.Context, scopes []ruleset.ScopeKey) (map[ruleset.ScopeKey]ruleset.PolicyPointer, error) {
	out := make(map[ruleset.ScopeKey]ruleset.PolicyPointer, len(scopes))
	if a.store == nil || len(scopes) == 0 {
		return out, nil
	}
	ddbScopes := make([]ddb.RulesetPolicyScope, 0, len(scopes))
	for _, sc := range scopes {
		ddbScopes = append(ddbScopes, ddb.RulesetPolicyScope{
			TenantID:  tenant.TenantID(sc.TenantID),
			ScopeType: sc.ScopeType,
			ScopeID:   sc.ScopeID,
		})
	}
	got, err := a.store.BatchGetRulesetPolicies(ctx, ddbScopes)
	if err != nil {
		return nil, err
	}
	for ddbScope, ptr := range got {
		sc := ruleset.ScopeKey{
			TenantID:  string(ddbScope.TenantID),
			ScopeType: ddbScope.ScopeType,
			ScopeID:   ddbScope.ScopeID,
		}
		out[sc] = ruleset.PolicyPointer{
			Scope:        sc,
			BundleSHA256: ptr.BundleSHA256,
			S3Key:        ptr.S3Key,
		}
	}
	return out, nil
}

// s3RulesetDocumentAdapter adapts RulesetPolicyBlobStore to ruleset.DocumentStore (GoF Adapter).
type s3RulesetDocumentAdapter struct {
	store RulesetPolicyBlobStore
}

var _ ruleset.DocumentStore = (*s3RulesetDocumentAdapter)(nil)

// NewS3RulesetDocumentAdapter wraps an S3 store as a ruleset.DocumentStore.
func NewS3RulesetDocumentAdapter(store RulesetPolicyBlobStore) ruleset.DocumentStore {
	return &s3RulesetDocumentAdapter{store: store}
}

func (a *s3RulesetDocumentAdapter) GetRulesetPolicy(ctx context.Context, bundleSHA256 string) ([]byte, error) {
	if a.store == nil {
		return nil, ruleset.ErrPolicyLoadFailed
	}
	return a.store.GetRulesetPolicy(ctx, bundleSHA256)
}

// CompositeHookEvaluator runs the fleet-wide native Go RulesetEvaluator over the
// ancestor chain FIRST (never acquiring the Wasm bulkhead semaphore) and delegates
// to the custom Wasm HookEvaluator only after all native rulesets allow (ADR-0007 §5.2).
type CompositeHookEvaluator struct {
	native        *ruleset.Evaluator
	wasmEngine    HookEvaluator
	defaultBranch DefaultBranchLookup
}

var _ HookEvaluator = (*CompositeHookEvaluator)(nil)

// NewCompositeHookEvaluator composes a native Go ruleset.Evaluator ahead of a custom
// Wasm HookEvaluator. Either argument may be nil (nil native skips built-in rulesets;
// nil wasmEngine skips custom Wasm hooks).
func NewCompositeHookEvaluator(native *ruleset.Evaluator, wasmEngine HookEvaluator, defaultBranch DefaultBranchLookup) *CompositeHookEvaluator {
	return &CompositeHookEvaluator{
		native:        native,
		wasmEngine:    wasmEngine,
		defaultBranch: defaultBranch,
	}
}

// EvaluatePush runs native Go rulesets first, short-circuiting on rejection or error,
// then runs custom Wasm hooks.
func (c *CompositeHookEvaluator) EvaluatePush(ctx context.Context, pushCtx wasm.PushContext, reader wasm.ObjectReader) (wasm.PipelineResult, error) {
	if c == nil || len(pushCtx.Updates) == 0 {
		return wasm.PipelineResult{Allowed: true}, nil
	}

	var nativePipe wasm.PipelineResult
	nativePipe.Allowed = true

	if c.native != nil {
		req := buildRulesetEvalRequest(ctx, pushCtx, c.defaultBranch)
		evalRes, err := c.native.Evaluate(ctx, req, reader)
		if err != nil {
			return wasm.PipelineResult{Allowed: false}, err
		}
		nativePipe = pipelineResultFromRuleset(evalRes)
		if !evalRes.Allowed {
			return nativePipe, nil
		}
	}

	if c.wasmEngine != nil {
		wasmRes, err := c.wasmEngine.EvaluatePush(ctx, pushCtx, reader)
		if err != nil {
			return wasm.PipelineResult{Allowed: false}, err
		}
		wasmRes.RulesetEvaluated = wasmRes.RulesetEvaluated || nativePipe.RulesetEvaluated
		wasmRes.ProtectedRef = wasmRes.ProtectedRef || nativePipe.ProtectedRef
		wasmRes.BundleSHA256s = append(nativePipe.BundleSHA256s, wasmRes.BundleSHA256s...)
		wasmRes.RuleOutcomes = append(nativePipe.RuleOutcomes, wasmRes.RuleOutcomes...)
		wasmRes.DeferredRuleIDs = append(nativePipe.DeferredRuleIDs, wasmRes.DeferredRuleIDs...)
		return wasmRes, nil
	}
	return nativePipe, nil
}

func pipelineResultFromRuleset(evalRes ruleset.EvalResult) wasm.PipelineResult {
	outcomes := make([]wasm.RuleOutcomeSummary, 0, len(evalRes.RuleOutcomes)+len(evalRes.ShadowOutcomes))
	for _, o := range evalRes.RuleOutcomes {
		outcomes = append(outcomes, toRuleOutcomeSummary(o))
	}
	for _, o := range evalRes.ShadowOutcomes {
		outcomes = append(outcomes, toRuleOutcomeSummary(o))
	}
	evaluated := len(evalRes.BundleSHA256s) > 0 || len(outcomes) > 0 || len(evalRes.DeferredRuleIDs) > 0 || evalRes.ProtectedRef
	return wasm.PipelineResult{
		Allowed:          evalRes.Allowed,
		RejectedBy:       evalRes.RejectedBy,
		Message:          evalRes.Message,
		RulesetEvaluated: evaluated,
		ProtectedRef:     evalRes.ProtectedRef,
		BundleSHA256s:    append([]string(nil), evalRes.BundleSHA256s...),
		RuleOutcomes:     outcomes,
		DeferredRuleIDs:  append([]string(nil), evalRes.DeferredRuleIDs...),
	}
}

func toRuleOutcomeSummary(o ruleset.RuleOutcome) wasm.RuleOutcomeSummary {
	return wasm.RuleOutcomeSummary{
		ScopeType:       o.ScopeType,
		ScopeID:         o.ScopeID,
		RulesetID:       o.RulesetID,
		PolicyVersion:   o.PolicyVersion,
		Enforcement:     o.Enforcement,
		RuleID:          o.RuleID,
		RuleType:        string(o.RuleType),
		Ref:             o.Ref,
		Result:          string(o.Result),
		Message:         o.Message,
		BypassActorID:   o.BypassActorID,
		BypassActorType: o.BypassActorType,
		BypassMode:      o.BypassMode,
		BypassReason:    o.BypassReason,
	}
}

// PolicyCacheProtectedRefChecker implements ProtectedRefChecker backed by
// stravin-node's in-RAM PolicyCache across the repository's ancestor org chain.
type PolicyCacheProtectedRefChecker struct {
	cache *ruleset.PolicyCache
}

var _ ProtectedRefChecker = (*PolicyCacheProtectedRefChecker)(nil)

// NewPolicyCacheProtectedRefChecker wraps cache as a ProtectedRefChecker.
func NewPolicyCacheProtectedRefChecker(cache *ruleset.PolicyCache) *PolicyCacheProtectedRefChecker {
	if cache == nil {
		return nil
	}
	return &PolicyCacheProtectedRefChecker{cache: cache}
}

// IsProtectedRef reports whether refName in repo is covered by an active PR-protection
// ruleset in any ancestor org or repo scope. Fails closed on policy load error.
func (p *PolicyCacheProtectedRefChecker) IsProtectedRef(ctx context.Context, repo tenant.RepoKey, meta ddb.RepoMeta, refName string) (bool, error) {
	if p == nil || p.cache == nil {
		return false, nil
	}
	defaultBranch := meta.DefaultBranch
	if defaultBranch == "" {
		defaultBranch = "refs/heads/main"
	}
	scopes := make([]ruleset.ScopeKey, 0, len(meta.AncestorOrgIDs)+1)
	for _, orgID := range meta.AncestorOrgIDs {
		scopes = append(scopes, ruleset.ScopeKey{
			TenantID:  string(repo.TenantID),
			ScopeType: ruleset.ScopeTypeOrg,
			ScopeID:   orgID,
		})
	}
	scopes = append(scopes, ruleset.ScopeKey{
		TenantID:  string(repo.TenantID),
		ScopeType: ruleset.ScopeTypeRepo,
		ScopeID:   string(repo.RepoID),
	})
	for _, sc := range scopes {
		cp, err := p.cache.GetScopePolicy(ctx, sc)
		if err != nil {
			return false, err
		}
		if cp.HasActivePRRuleForRef(string(repo.RepoID), refName, defaultBranch) {
			return true, nil
		}
	}
	return false, nil
}

func buildRulesetEvalRequest(ctx context.Context, pushCtx wasm.PushContext, lookup DefaultBranchLookup) ruleset.EvalRequest {
	updates := make([]ruleset.RefUpdate, 0, len(pushCtx.Updates))
	for _, u := range pushCtx.Updates {
		updates = append(updates, ruleset.RefUpdate{
			Ref:       u.Ref,
			OldOIDHex: u.EffectiveOldOIDHex(),
			NewOIDHex: u.EffectiveNewOIDHex(),
		})
	}

	var gateAuth *ruleset.GateAuthorization
	if pushCtx.GateAuthorization != nil {
		gateAuth = &ruleset.GateAuthorization{
			Verified:   pushCtx.GateAuthorization.Verified,
			DecisionID: pushCtx.GateAuthorization.DecisionID,
			TargetRef:  pushCtx.GateAuthorization.TargetRef,
		}
	}

	defaultBranch := strings.TrimSpace(pushCtx.DefaultBranch)
	if defaultBranch == "" && lookup != nil {
		if rk, err := tenant.NewRepoKey(pushCtx.TenantID, pushCtx.RepoID); err == nil {
			if resolved := strings.TrimSpace(lookup(ctx, rk)); resolved != "" {
				defaultBranch = resolved
			}
		}
	}
	if defaultBranch == "" {
		defaultBranch = "refs/heads/main"
	}

	principal := ruleset.PrincipalClaims{
		ActorID: pushCtx.ActorID,
	}
	if pushCtx.Principal != nil {
		principal.ActorID = pushCtx.Principal.ActorID
		if principal.ActorID == "" {
			principal.ActorID = pushCtx.ActorID
		}
		principal.ActorKind = pushCtx.Principal.ActorKind
		principal.OnBehalfOf = pushCtx.Principal.OnBehalfOf
		principal.RepoRole = pushCtx.Principal.RepoRole
		principal.TeamIDs = pushCtx.Principal.TeamIDs
		principal.TeamIDsTruncated = pushCtx.Principal.TeamIDsTruncated
		if pushCtx.Principal.ClaimsEpoch > 0 {
			principal.ClaimsEpoch = uint64(pushCtx.Principal.ClaimsEpoch)
		}
		if len(pushCtx.Principal.OrgRoles) > 0 {
			principal.OrgRoles = make([]ruleset.OrgRoleClaim, 0, len(pushCtx.Principal.OrgRoles))
			for _, r := range pushCtx.Principal.OrgRoles {
				principal.OrgRoles = append(principal.OrgRoles, ruleset.OrgRoleClaim{
					OrgID: r.OrgID,
					Role:  r.Role,
				})
			}
		}
	}

	return ruleset.EvalRequest{
		TenantID:          pushCtx.TenantID,
		RepoID:            pushCtx.RepoID,
		AncestorOrgIDs:    pushCtx.EffectiveAncestorOrgIDs(),
		DefaultBranch:     defaultBranch,
		Operation:         pushCtx.Operation,
		ObjectFormat:      pushCtx.EffectiveObjectFormat(),
		Principal:         principal,
		PushOptions:       pushCtx.PushOptions,
		GateAuthorization: gateAuth,
		Updates:           updates,
	}
}
