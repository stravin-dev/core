package ruleset

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"unicode/utf8"

	"stravin.dev/core/internal/hooks/wasm"
	"stravin.dev/core/internal/storage/ddb"
)

const (
	defaultMaxCommitWalkPerRef = 1000
	defaultCommitPageSize      = 500
	pushOptionBypassReasonKey  = "bypass-reason="
)

type cachedCommitWalk struct {
	commits        []wasm.CommitMeta
	budgetExceeded bool
}

// EvaluatorConfig configures the fleet-wide native Go RulesetEvaluator.
type EvaluatorConfig struct {
	Cache                *PolicyCache
	ContentPool          *wasm.ContentPool
	RequireAncestorChain bool
	MaxCommitWalkPerRef  uint32
	Logger               *slog.Logger
}

// Evaluator evaluates built-in Branch, Tag, and Push rulesets natively in Go
// across the ancestor scope chain [root_org, parent_orgs..., direct_org, repo]
// without ever acquiring the Wasm bulkhead semaphore (ADR-0007 §5.2).
type Evaluator struct {
	cache                *PolicyCache
	contentPool          *wasm.ContentPool
	requireAncestorChain bool
	maxCommitWalkPerRef  uint32
	logger               *slog.Logger
}

// NewEvaluator constructs a validated native Go RulesetEvaluator.
func NewEvaluator(cfg EvaluatorConfig) (*Evaluator, error) {
	if cfg.Cache == nil {
		return nil, fmt.Errorf("%w: policy cache is required", ErrInvalidPolicy)
	}
	pool := cfg.ContentPool
	if pool == nil {
		pool = wasm.NewContentPool(wasm.ContentPoolConfig{})
	}
	maxWalk := cfg.MaxCommitWalkPerRef
	if maxWalk == 0 {
		maxWalk = defaultMaxCommitWalkPerRef
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &Evaluator{
		cache:                cfg.Cache,
		contentPool:          pool,
		requireAncestorChain: cfg.RequireAncestorChain,
		maxCommitWalkPerRef:  maxWalk,
		logger:               logger,
	}, nil
}

// Evaluate runs all matching active and evaluate-mode rulesets across the
// repository's ancestor scope chain [root_org, parent_orgs..., direct_org, repo].
// All active scopes must allow; shadow (evaluate) rulesets report outcomes
// without blocking. Any policy load or verification failure fails closed.
func (e *Evaluator) Evaluate(ctx context.Context, req EvalRequest, reader wasm.ObjectReader) (EvalResult, error) {
	result := EvalResult{Allowed: true}
	if len(req.Updates) == 0 {
		return result, nil
	}
	if strings.TrimSpace(req.TenantID) == "" || strings.TrimSpace(req.RepoID) == "" {
		return EvalResult{Allowed: false}, fmt.Errorf("%w: tenant_id and repo_id are required", ErrInvalidPolicy)
	}
	if e.requireAncestorChain && len(req.AncestorOrgIDs) == 0 {
		return EvalResult{Allowed: false}, wasm.ErrMissingAncestorChain
	}

	scopes := make([]ScopeKey, 0, len(req.AncestorOrgIDs)+1)
	for _, rawOrg := range req.AncestorOrgIDs {
		orgID := strings.TrimSpace(rawOrg)
		if orgID == "" {
			return EvalResult{Allowed: false}, fmt.Errorf("%w: empty ancestor_org_id", ErrInvalidPolicy)
		}
		scopes = append(scopes, ScopeKey{
			TenantID:  req.TenantID,
			ScopeType: ScopeTypeOrg,
			ScopeID:   orgID,
		})
	}
	scopes = append(scopes, ScopeKey{
		TenantID:  req.TenantID,
		ScopeType: ScopeTypeRepo,
		ScopeID:   req.RepoID,
	})

	policies := make([]*CompiledPolicy, 0, len(scopes))
	for _, scope := range scopes {
		cp, err := e.cache.GetScopePolicy(ctx, scope)
		if err != nil {
			// Fail closed on any policy load, signature, or corruption error.
			return EvalResult{Allowed: false}, err
		}
		if cp != nil {
			policies = append(policies, cp)
			result.BundleSHA256s = append(result.BundleSHA256s, cp.BundleSHA256)
		}
	}
	if len(policies) == 0 {
		return result, nil
	}

	bypassReason := extractBypassReason(req.PushOptions)
	protectedRefs, anyProtectedRef := computeProtectedRefs(policies, req.RepoID, req.DefaultBranch, req.Updates)
	var commitCache map[string]cachedCommitWalk

	for _, policy := range policies {
		for i := range policy.Rulesets {
			rs := &policy.Rulesets[i]
			if !rs.matchesRepo(policy.Scope.ScopeType, req.RepoID) {
				continue
			}

			if rs.raw.TargetCategory == CategoryPush {
				if err := e.evaluatePushRuleset(ctx, policy.Scope, rs, req, reader, bypassReason, anyProtectedRef, &result); err != nil {
					return EvalResult{Allowed: false}, err
				}
				continue
			}

			for _, upd := range req.Updates {
				if !rs.matchesRef(upd.Ref, req.DefaultBranch) {
					continue
				}
				if err := e.evaluateRefRuleset(ctx, policy.Scope, rs, req, upd, reader, bypassReason, protectedRefs[upd.Ref], &commitCache, &result); err != nil {
					return EvalResult{Allowed: false}, err
				}
			}
		}
	}

	return result, nil
}

func computeProtectedRefs(policies []*CompiledPolicy, repoID, defaultBranch string, updates []RefUpdate) (map[string]bool, bool) {
	protected := make(map[string]bool, len(updates))
	anyProtected := false
	for _, upd := range updates {
		for _, policy := range policies {
			for i := range policy.Rulesets {
				if policy.Rulesets[i].protectsRefForBudget(policy.Scope.ScopeType, repoID, upd.Ref, defaultBranch) {
					protected[upd.Ref] = true
					anyProtected = true
					break
				}
			}
			if protected[upd.Ref] {
				break
			}
		}
	}
	return protected, anyProtected
}

func (e *Evaluator) evaluatePushRuleset(
	ctx context.Context,
	scope ScopeKey,
	rs *compiledRuleset,
	req EvalRequest,
	reader wasm.ObjectReader,
	bypassReason string,
	anyProtectedRef bool,
	result *EvalResult,
) error {
	if !rs.hasContentRules || rs.contentRules == nil {
		return nil
	}
	hasNonDelete := false
	for _, upd := range req.Updates {
		if !ddb.IsZeroOID(upd.NewOIDHex) {
			hasNonDelete = true
			break
		}
	}
	if !hasNonDelete {
		for _, cr := range rs.rules {
			if !isContentRuleType(cr.raw.Type) {
				continue
			}
			recordPass(scope, rs, cr, "", result)
		}
		return nil
	}
	newObjReader, ok := reader.(wasm.NewObjectReader)
	if !ok || newObjReader == nil {
		for _, cr := range rs.rules {
			if !isContentRuleType(cr.raw.Type) {
				continue
			}
			recordFailureOrBypass(
				scope,
				req.AncestorOrgIDs,
				rs,
				cr,
				"",
				fmt.Sprintf("push content rule %s cannot be evaluated: object reader unavailable (fail closed)", cr.raw.Type),
				req.Principal,
				bypassReason,
				result,
			)
		}
		return nil
	}

	// Active rulesets on protected refs reject with INLINE_EVALUATION_BUDGET_EXCEEDED;
	// unprotected refs (and shadow-mode rulesets) defer with deferred_rule_ids[] (ADR-0007 §5.4).
	enforceProtected := anyProtectedRef && rs.raw.Enforcement == EnforcementActive
	contentRes, evalErr := e.contentPool.RunContentPass(
		ctx,
		0,
		enforceProtected,
		rs.contentRules.RuleIDs(),
		func(runCtx context.Context) (wasm.ContentEvalResult, error) {
			return rs.contentRules.EvaluateStream(runCtx, newObjReader.WalkNewObjects)
		},
	)
	if evalErr != nil {
		if errors.Is(evalErr, wasm.ErrInlineEvaluationBudgetExceeded) {
			result.ProtectedRef = true
			for _, cr := range rs.rules {
				if !isContentRuleType(cr.raw.Type) {
					continue
				}
				recordBudgetExceeded(scope, rs, cr, "", true, result)
			}
			return nil
		}
		return fmt.Errorf("hooks/ruleset: content pass for ruleset %q: %w", rs.raw.RulesetID, evalErr)
	}

	if contentRes.BudgetExceeded {
		for _, cr := range rs.rules {
			if !isContentRuleType(cr.raw.Type) {
				continue
			}
			recordBudgetExceeded(scope, rs, cr, "", false, result)
		}
		return nil
	}

	violationsByRule := make(map[string]wasm.ContentViolation, len(contentRes.Violations))
	for _, v := range contentRes.Violations {
		if _, exists := violationsByRule[v.RuleID]; !exists {
			violationsByRule[v.RuleID] = v
		}
	}

	for _, cr := range rs.rules {
		if !isContentRuleType(cr.raw.Type) {
			continue
		}
		v, failed := violationsByRule[cr.raw.RuleID]
		if !failed {
			recordPass(scope, rs, cr, "", result)
			continue
		}
		recordFailureOrBypass(scope, req.AncestorOrgIDs, rs, cr, "", v.Message, req.Principal, bypassReason, result)
	}
	return nil
}

func (e *Evaluator) evaluateRefRuleset(
	ctx context.Context,
	scope ScopeKey,
	rs *compiledRuleset,
	req EvalRequest,
	upd RefUpdate,
	reader wasm.ObjectReader,
	bypassReason string,
	refProtected bool,
	commitCache *map[string]cachedCommitWalk,
	result *EvalResult,
) error {
	isCreate := ddb.IsZeroOID(upd.OldOIDHex)
	isDelete := ddb.IsZeroOID(upd.NewOIDHex)
	isUpdate := !isCreate && !isDelete
	gateAuthed := gateAuthorizedForRef(req.GateAuthorization, upd.Ref)

	for _, cr := range rs.rules {
		var (
			failed         bool
			budgetExceeded bool
			msg            string
		)

		switch cr.raw.Type {
		case RuleCreation:
			if isCreate {
				failed = true
				msg = fmt.Sprintf("creation of %s is restricted by ruleset %s", upd.Ref, rs.raw.RulesetID)
			}
		case RuleDeletion:
			if isDelete {
				failed = true
				msg = fmt.Sprintf("deletion of %s is blocked by ruleset %s", upd.Ref, rs.raw.RulesetID)
			}
		case RuleUpdate:
			if isUpdate && !gateAuthed && (rs.raw.TargetCategory != CategoryTag || upd.OldOIDHex != upd.NewOIDHex) {
				failed = true
				msg = fmt.Sprintf("updates to %s are restricted by ruleset %s", upd.Ref, rs.raw.RulesetID)
			}
		case RuleNonFastForward:
			if isUpdate && upd.OldOIDHex != upd.NewOIDHex {
				if reader == nil {
					failed = true
					msg = fmt.Sprintf("non_fast_forward check on %s cannot be evaluated: object reader unavailable (fail closed)", upd.Ref)
				} else {
					commits, overBudget, err := e.loadNewCommitsPaged(ctx, upd, reader, commitCache)
					if err != nil {
						return fmt.Errorf("hooks/ruleset: list commits for non_fast_forward on %s: %w", upd.Ref, err)
					}
					if overBudget {
						budgetExceeded = true
					} else if !isFastForwardCommits(upd.OldOIDHex, commits) {
						failed = true
						msg = fmt.Sprintf("non-fast-forward update to %s is blocked by ruleset %s", upd.Ref, rs.raw.RulesetID)
					}
				}
			}
		case RulePullRequestApprovals, RuleCodeOwnersReview, RuleRequiredStatusChecks, RuleMergeQueue:
			if rs.raw.Enforcement == EnforcementActive {
				result.ProtectedRef = true
			}
			if !gateAuthed {
				failed = true
				msg = fmt.Sprintf("%s: %s requires a Gate Merge Token (%s)", ErrMergeTokenRequired.Error(), upd.Ref, cr.raw.Type)
			}
		case RuleBranchNamePattern:
			if isCreate {
				shortName := strings.TrimPrefix(upd.Ref, "refs/heads/")
				if !matchTextRule(cr, shortName) {
					failed = true
					msg = fmt.Sprintf("branch name %q violates pattern rule %s", shortName, cr.raw.RuleID)
				}
			}
		case RuleTagNamePattern:
			if isCreate {
				shortName := strings.TrimPrefix(upd.Ref, "refs/tags/")
				if !matchTextRule(cr, shortName) {
					failed = true
					msg = fmt.Sprintf("tag name %q violates pattern rule %s", shortName, cr.raw.RuleID)
				}
			}
		case RuleRequiredSignatures:
			if !isDelete {
				switch {
				case reader == nil:
					failed = true
					msg = fmt.Sprintf("required_signatures check on %s cannot be evaluated: object reader unavailable (fail closed)", upd.Ref)
				case rs.raw.TargetCategory == CategoryTag:
					failed, budgetExceeded, msg = e.evaluateTagSignature(ctx, upd.NewOIDHex, reader)
				default:
					commits, overBudget, err := e.loadNewCommitsPaged(ctx, upd, reader, commitCache)
					if err != nil {
						return fmt.Errorf("hooks/ruleset: list commits for %s on %s: %w", cr.raw.Type, upd.Ref, err)
					}
					if overBudget {
						budgetExceeded = true
					} else {
						failed, budgetExceeded, msg = e.evaluateCommitSignatures(ctx, commits, reader)
					}
				}
			}
		case RuleRequiredLinearHistory, RuleRequiredSignoff,
			RuleCommitMessagePattern, RuleCommitAuthorEmailPattern,
			RuleCommitterEmailPattern:
			if !isDelete {
				if reader == nil {
					failed = true
					msg = fmt.Sprintf("%s check on %s cannot be evaluated: object reader unavailable (fail closed)", cr.raw.Type, upd.Ref)
				} else {
					commits, overBudget, err := e.loadNewCommitsPaged(ctx, upd, reader, commitCache)
					if err != nil {
						return fmt.Errorf("hooks/ruleset: list commits for %s on %s: %w", cr.raw.Type, upd.Ref, err)
					}
					if overBudget {
						budgetExceeded = true
					} else {
						failed, msg = evaluateCommitMetadataRule(cr, commits)
					}
				}
			}
		}

		if budgetExceeded {
			if refProtected && rs.raw.Enforcement == EnforcementActive {
				result.ProtectedRef = true
			}
			recordBudgetExceeded(scope, rs, cr, upd.Ref, refProtected, result)
			continue
		}
		if !failed {
			recordPass(scope, rs, cr, upd.Ref, result)
			continue
		}
		recordFailureOrBypass(scope, req.AncestorOrgIDs, rs, cr, upd.Ref, msg, req.Principal, bypassReason, result)
	}
	return nil
}

func (e *Evaluator) loadNewCommitsPaged(
	ctx context.Context,
	upd RefUpdate,
	reader wasm.ObjectReader,
	commitCache *map[string]cachedCommitWalk,
) ([]wasm.CommitMeta, bool, error) {
	key := upd.OldOIDHex + ".." + upd.NewOIDHex
	if *commitCache != nil {
		if entry, ok := (*commitCache)[key]; ok {
			return entry.commits, entry.budgetExceeded, nil
		}
	}

	var (
		commits        []wasm.CommitMeta
		budgetExceeded bool
	)

	if paged, ok := reader.(wasm.PagedCommitReader); ok {
		walkCtx, cancel := context.WithTimeout(ctx, e.contentPool.HookBudget())
		defer cancel()

		pageSize := uint32(defaultCommitPageSize)
		if e.maxCommitWalkPerRef > 0 && e.maxCommitWalkPerRef < pageSize {
			pageSize = e.maxCommitWalkPerRef
		}
		cursor := ""
		for {
			page, err := paged.ListNewCommitsPaged(walkCtx, upd.OldOIDHex, upd.NewOIDHex, cursor, pageSize)
			if err != nil {
				if isBudgetExceededErr(walkCtx, err) {
					budgetExceeded = true
					break
				}
				return nil, false, err
			}
			commits = append(commits, page.Commits...)
			if !page.HasMore || page.NextCursor == "" {
				break
			}
			cursor = page.NextCursor
		}
	} else if dual, ok := reader.(wasm.DualHashObjectReader); ok {
		var err error
		commits, err = dual.ListNewCommitsByHex(upd.OldOIDHex, upd.NewOIDHex, e.maxCommitWalkPerRef)
		if err != nil {
			if isBudgetExceededErr(ctx, err) {
				budgetExceeded = true
			} else {
				return nil, false, err
			}
		}
	} else {
		return nil, false, nil
	}

	if *commitCache == nil {
		*commitCache = make(map[string]cachedCommitWalk, 2)
	}
	(*commitCache)[key] = cachedCommitWalk{commits: commits, budgetExceeded: budgetExceeded}
	return commits, budgetExceeded, nil
}

func (e *Evaluator) evaluateTagSignature(ctx context.Context, tagOIDHex string, reader wasm.ObjectReader) (failed, budgetExceeded bool, msg string) {
	sigReader, ok := reader.(wasm.SignatureStatusReader)
	if !ok || sigReader == nil {
		return true, false, "tag signature verification unavailable (fail closed)"
	}
	poolCtx, cancel := context.WithTimeout(ctx, e.contentPool.EffectiveContentBudget(0))
	defer cancel()

	if err := e.contentPool.Acquire(poolCtx); err != nil {
		if isBudgetExceededErr(poolCtx, err) {
			return false, true, ""
		}
		return true, false, fmt.Sprintf("tag %s signature verification pool error: %v", tagOIDHex, err)
	}
	sigRes, err := sigReader.GetSignatureStatus(poolCtx, tagOIDHex)
	e.contentPool.Release()

	if err != nil {
		if isBudgetExceededErr(poolCtx, err) {
			return false, true, ""
		}
		return true, false, fmt.Sprintf("tag %s signature verification error: %v", tagOIDHex, err)
	}
	if sigRes.Status == wasm.SignatureUnknown && isBudgetExceededErr(poolCtx, poolCtx.Err()) {
		return false, true, ""
	}
	if sigRes.Status != wasm.SignatureVerified {
		return true, false, fmt.Sprintf("tag %s signature status %s (VERIFIED required)", tagOIDHex, sigRes.Status)
	}
	return false, false, ""
}

func (e *Evaluator) evaluateCommitSignatures(ctx context.Context, commits []wasm.CommitMeta, reader wasm.ObjectReader) (failed, budgetExceeded bool, msg string) {
	if len(commits) == 0 {
		return false, false, ""
	}
	sigReader, ok := reader.(wasm.SignatureStatusReader)
	if !ok || sigReader == nil {
		return true, false, "commit signature verification unavailable (fail closed)"
	}

	runCtx, cancel := context.WithTimeout(ctx, e.contentPool.EffectiveContentBudget(0))
	defer cancel()

	results := make([]wasm.SignatureResult, len(commits))
	err := e.contentPool.RunBatch(runCtx, len(commits), func(workerCtx context.Context, idx int) error {
		sigRes, err := sigReader.GetSignatureStatus(workerCtx, commits[idx].EffectiveOIDHex())
		if err != nil {
			return err
		}
		results[idx] = sigRes
		if workerCtx.Err() != nil {
			return workerCtx.Err()
		}
		return nil
	})
	if err != nil {
		if isBudgetExceededErr(runCtx, err) {
			return false, true, ""
		}
		return true, false, fmt.Sprintf("commit signature verification error: %v", err)
	}
	for i, sigRes := range results {
		if sigRes.Status == wasm.SignatureUnknown && isBudgetExceededErr(runCtx, runCtx.Err()) {
			return false, true, ""
		}
		if sigRes.Status != wasm.SignatureVerified {
			return true, false, fmt.Sprintf("commit %s signature status %s (VERIFIED required)", commits[i].EffectiveOIDHex(), sigRes.Status)
		}
	}
	return false, false, ""
}

func evaluateCommitMetadataRule(cr compiledRule, commits []wasm.CommitMeta) (bool, string) {
	switch cr.raw.Type {
	case RuleRequiredLinearHistory:
		for _, c := range commits {
			if len(c.EffectiveParentHexes()) > 1 {
				return true, fmt.Sprintf("commit %s is a merge commit; linear history required", c.EffectiveOIDHex())
			}
		}
	case RuleRequiredSignoff:
		for _, c := range commits {
			if !hasSignedOffByTrailer(c.Message) {
				return true, fmt.Sprintf("commit %s is missing Signed-off-by trailer", c.EffectiveOIDHex())
			}
		}
	case RuleCommitMessagePattern:
		for _, c := range commits {
			if !matchTextRule(cr, c.Message) {
				return true, fmt.Sprintf("commit %s message violates pattern rule %s", c.EffectiveOIDHex(), cr.raw.RuleID)
			}
		}
	case RuleCommitAuthorEmailPattern:
		for _, c := range commits {
			if !matchTextRule(cr, c.Author.Email) {
				return true, fmt.Sprintf("commit %s author email %q violates rule %s", c.EffectiveOIDHex(), c.Author.Email, cr.raw.RuleID)
			}
		}
	case RuleCommitterEmailPattern:
		for _, c := range commits {
			if !matchTextRule(cr, c.Committer.Email) {
				return true, fmt.Sprintf("commit %s committer email %q violates rule %s", c.EffectiveOIDHex(), c.Committer.Email, cr.raw.RuleID)
			}
		}
	}
	return false, ""
}

func isBudgetExceededErr(ctx context.Context, err error) bool {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, wasm.ErrInlineEvaluationBudgetExceeded) {
		return true
	}
	return ctx != nil && errors.Is(ctx.Err(), context.DeadlineExceeded)
}

func recordBudgetExceeded(scope ScopeKey, rs *compiledRuleset, cr compiledRule, ref string, isProtectedRef bool, result *EvalResult) {
	msg := wasm.ErrInlineEvaluationBudgetExceeded.Error()
	if rs.raw.Enforcement == EnforcementEvaluate {
		result.ShadowOutcomes = append(result.ShadowOutcomes, RuleOutcome{
			ScopeType:     scope.ScopeType,
			ScopeID:       scope.ScopeID,
			RulesetID:     rs.raw.RulesetID,
			PolicyVersion: rs.raw.PolicyVersion,
			Enforcement:   rs.raw.Enforcement,
			RuleID:        cr.raw.RuleID,
			RuleType:      cr.raw.Type,
			Ref:           ref,
			Result:        RuleResultEvaluateFailed,
			Message:       msg,
		})
		return
	}
	if isProtectedRef {
		result.Allowed = false
		if result.RejectedBy == "" {
			result.RejectedBy = fmt.Sprintf("%s/%s", rs.raw.RulesetID, cr.raw.RuleID)
			result.Message = msg
		}
		result.RuleOutcomes = append(result.RuleOutcomes, RuleOutcome{
			ScopeType:     scope.ScopeType,
			ScopeID:       scope.ScopeID,
			RulesetID:     rs.raw.RulesetID,
			PolicyVersion: rs.raw.PolicyVersion,
			Enforcement:   rs.raw.Enforcement,
			RuleID:        cr.raw.RuleID,
			RuleType:      cr.raw.Type,
			Ref:           ref,
			Result:        RuleResultFail,
			Message:       msg,
		})
		return
	}
	appendUniqueDeferredRuleID(result, cr.raw.RuleID)
	result.RuleOutcomes = append(result.RuleOutcomes, RuleOutcome{
		ScopeType:     scope.ScopeType,
		ScopeID:       scope.ScopeID,
		RulesetID:     rs.raw.RulesetID,
		PolicyVersion: rs.raw.PolicyVersion,
		Enforcement:   rs.raw.Enforcement,
		RuleID:        cr.raw.RuleID,
		RuleType:      cr.raw.Type,
		Ref:           ref,
		Result:        RuleResultDeferred,
		Message:       "deferred: inline evaluation budget exceeded on unprotected ref",
	})
}

func appendUniqueDeferredRuleID(result *EvalResult, ruleID string) {
	if ruleID == "" {
		return
	}
	for _, existing := range result.DeferredRuleIDs {
		if existing == ruleID {
			return
		}
	}
	result.DeferredRuleIDs = append(result.DeferredRuleIDs, ruleID)
}

func recordPass(scope ScopeKey, rs *compiledRuleset, cr compiledRule, ref string, result *EvalResult) {
	if rs.raw.Enforcement == EnforcementEvaluate {
		result.ShadowOutcomes = append(result.ShadowOutcomes, RuleOutcome{
			ScopeType:     scope.ScopeType,
			ScopeID:       scope.ScopeID,
			RulesetID:     rs.raw.RulesetID,
			PolicyVersion: rs.raw.PolicyVersion,
			Enforcement:   rs.raw.Enforcement,
			RuleID:        cr.raw.RuleID,
			RuleType:      cr.raw.Type,
			Ref:           ref,
			Result:        RuleResultEvaluatePassed,
		})
		return
	}
	result.RuleOutcomes = append(result.RuleOutcomes, RuleOutcome{
		ScopeType:     scope.ScopeType,
		ScopeID:       scope.ScopeID,
		RulesetID:     rs.raw.RulesetID,
		PolicyVersion: rs.raw.PolicyVersion,
		Enforcement:   rs.raw.Enforcement,
		RuleID:        cr.raw.RuleID,
		RuleType:      cr.raw.Type,
		Ref:           ref,
		Result:        RuleResultPass,
	})
}

func recordFailureOrBypass(
	scope ScopeKey,
	ancestorOrgIDs []string,
	rs *compiledRuleset,
	cr compiledRule,
	ref, msg string,
	principal PrincipalClaims,
	bypassReason string,
	result *EvalResult,
) {
	if rs.raw.Enforcement == EnforcementEvaluate {
		// Shadow mode never blocks; report outcome for compliance visibility.
		result.ShadowOutcomes = append(result.ShadowOutcomes, RuleOutcome{
			ScopeType:     scope.ScopeType,
			ScopeID:       scope.ScopeID,
			RulesetID:     rs.raw.RulesetID,
			PolicyVersion: rs.raw.PolicyVersion,
			Enforcement:   rs.raw.Enforcement,
			RuleID:        cr.raw.RuleID,
			RuleType:      cr.raw.Type,
			Ref:           ref,
			Result:        RuleResultEvaluateFailed,
			Message:       msg,
		})
		return
	}

	actor, mode, reason, denialHint, ok := matchDirectPushBypass(cr, rs, scope, ancestorOrgIDs, principal, bypassReason)
	if ok {
		resCode := RuleResultBypassed
		if mode == BypassModeExempt {
			resCode = RuleResultExempt
		}
		result.RuleOutcomes = append(result.RuleOutcomes, RuleOutcome{
			ScopeType:       scope.ScopeType,
			ScopeID:         scope.ScopeID,
			RulesetID:       rs.raw.RulesetID,
			PolicyVersion:   rs.raw.PolicyVersion,
			Enforcement:     rs.raw.Enforcement,
			RuleID:          cr.raw.RuleID,
			RuleType:        cr.raw.Type,
			Ref:             ref,
			Result:          resCode,
			Message:         msg,
			BypassActorID:   principal.ActorID,
			BypassActorType: actor.ActorType,
			BypassMode:      mode,
			BypassReason:    reason,
		})
		return
	}

	failMsg := msg
	if denialHint != "" {
		failMsg = msg + "; " + denialHint
	}
	result.Allowed = false
	if result.RejectedBy == "" {
		result.RejectedBy = fmt.Sprintf("%s/%s", rs.raw.RulesetID, cr.raw.RuleID)
		result.Message = failMsg
	}
	result.RuleOutcomes = append(result.RuleOutcomes, RuleOutcome{
		ScopeType:     scope.ScopeType,
		ScopeID:       scope.ScopeID,
		RulesetID:     rs.raw.RulesetID,
		PolicyVersion: rs.raw.PolicyVersion,
		Enforcement:   rs.raw.Enforcement,
		RuleID:        cr.raw.RuleID,
		RuleType:      cr.raw.Type,
		Ref:           ref,
		Result:        RuleResultFail,
		Message:       failMsg,
	})
}

func matchDirectPushBypass(
	cr compiledRule,
	rs *compiledRuleset,
	scope ScopeKey,
	ancestorOrgIDs []string,
	principal PrincipalClaims,
	bypassReason string,
) (BypassActor, string, string, string, bool) {
	actorID := strings.TrimSpace(principal.ActorID)
	actorKind := strings.ToLower(strings.TrimSpace(principal.ActorKind))
	if len(cr.effectiveBypassActors) == 0 || actorID == "" {
		return BypassActor{}, "", "", "", false
	}
	// ADR-0007 §0.1 & §3.1: service principals (including svc:stravin-gate) never bypass rules.
	if strings.EqualFold(actorID, ServiceActorGate) || actorKind == "service" {
		return BypassActor{}, "", "", "", false
	}

	var denialHint string
	reasonRunes := utf8.RuneCountInString(bypassReason)

	for _, actor := range cr.effectiveBypassActors {
		if strings.EqualFold(strings.TrimSpace(actor.ActorRef), ServiceActorGate) {
			continue
		}
		if !principalMatchesActor(scope, ancestorOrgIDs, principal, actor) {
			continue
		}
		// pull_request_only actors are always blocked on Core push/ref-write paths (ADR-0007 §3.2).
		if actor.BypassMode == BypassModePullRequestOnly {
			if denialHint == "" {
				denialHint = "pull_request_only bypass is not permitted on direct ref writes"
			}
			continue
		}
		if actor.BypassMode == BypassModeExempt {
			exemptReason := strings.TrimSpace(actor.ExemptReason)
			if actor.ActorType == ActorTypeApp && actorKind == ActorTypeApp && exemptReason != "" {
				return actor, BypassModeExempt, exemptReason, "", true
			}
			continue
		}
		if actor.BypassMode == BypassModeAlways {
			if reasonRunes > MaxBypassReasonLen {
				denialHint = fmt.Sprintf("bypass-reason exceeds maximum length of %d characters", MaxBypassReasonLen)
				continue
			}
			if rs.requireBypassReason && bypassReason == "" {
				denialHint = `push bypass requires -o bypass-reason="..."`
				continue
			}
			return actor, BypassModeAlways, bypassReason, "", true
		}
	}
	return BypassActor{}, "", "", denialHint, false
}

func principalMatchesActor(scope ScopeKey, ancestorOrgIDs []string, p PrincipalClaims, actor BypassActor) bool {
	actorKind := strings.ToLower(strings.TrimSpace(p.ActorKind))
	switch actor.ActorType {
	case ActorTypeOrgRole:
		return orgRoleMatchesScope(scope, ancestorOrgIDs, p.OrgRoles, actor.ActorRef)
	case ActorTypeRepoRole:
		if scope.ScopeType != ScopeTypeRepo {
			return false
		}
		return roleAtLeast(p.RepoRole, actor.ActorRef)
	case ActorTypeTeam:
		// ADR-0007 §5.1: fail closed for team actors when team_ids_truncated is true.
		if p.TeamIDsTruncated {
			return false
		}
		for _, tid := range p.TeamIDs {
			if tid == actor.ActorRef {
				return true
			}
		}
		return false
	case ActorTypeUser:
		// Agents acting on_behalf_of a human never inherit that human's bypass authority.
		return actorKind == "human" && p.ActorID == actor.ActorRef
	case ActorTypeApp:
		return actorKind == ActorTypeApp && p.ActorID == actor.ActorRef
	default:
		return false
	}
}

// orgRoleMatchesScope enforces ADR-0007 §3.1: org_role matches ONLY the ruleset's
// owning org or its ancestors (never descendant sub-orgs or unrelated orgs).
// On a repository-scoped ruleset, the owning org is the repository's direct org.
func orgRoleMatchesScope(scope ScopeKey, ancestorOrgIDs []string, orgRoles []OrgRoleClaim, requiredRole string) bool {
	if len(ancestorOrgIDs) == 0 || len(orgRoles) == 0 {
		return false
	}
	owningIdx := -1
	switch scope.ScopeType {
	case ScopeTypeOrg:
		for i, orgID := range ancestorOrgIDs {
			if strings.TrimSpace(orgID) == scope.ScopeID {
				owningIdx = i
				break
			}
		}
	case ScopeTypeRepo:
		owningIdx = len(ancestorOrgIDs) - 1
	default:
		return false
	}
	if owningIdx < 0 {
		return false
	}
	allowedOrgs := ancestorOrgIDs[:owningIdx+1]
	for _, claim := range orgRoles {
		if !roleAtLeast(claim.Role, requiredRole) {
			continue
		}
		for _, allowed := range allowedOrgs {
			if strings.TrimSpace(allowed) == claim.OrgID {
				return true
			}
		}
	}
	return false
}

func roleAtLeast(actual, required string) bool {
	return roleRank(actual) > 0 && roleRank(actual) >= roleRank(required)
}

func roleRank(role string) int {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case "read":
		return 1
	case "write":
		return 2
	case "maintainer":
		return 3
	case "admin":
		return 4
	case "owner":
		return 5
	default:
		return 0
	}
}

func gateAuthorizedForRef(auth *GateAuthorization, ref string) bool {
	if auth == nil || !auth.Verified {
		return false
	}
	return auth.TargetRef == "" || auth.TargetRef == ref
}

func extractBypassReason(pushOptions []string) string {
	for _, opt := range pushOptions {
		if val, ok := strings.CutPrefix(opt, pushOptionBypassReasonKey); ok {
			return strings.TrimSpace(val)
		}
	}
	return ""
}

func isFastForwardCommits(oldOIDHex string, newCommits []wasm.CommitMeta) bool {
	if len(newCommits) == 0 {
		return true
	}
	for _, c := range newCommits {
		for _, p := range c.EffectiveParentHexes() {
			if p == oldOIDHex {
				return true
			}
		}
	}
	return false
}

func hasSignedOffByTrailer(msg string) bool {
	for _, line := range strings.Split(msg, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "Signed-off-by:") {
			return true
		}
	}
	return false
}

func matchTextRule(cr compiledRule, value string) bool {
	var matched bool
	op := strings.ToLower(strings.TrimSpace(cr.raw.Params.Operator))
	switch op {
	case "starts_with":
		matched = strings.HasPrefix(value, cr.raw.Params.Pattern)
	case "ends_with":
		matched = strings.HasSuffix(value, cr.raw.Params.Pattern)
	case "contains":
		matched = strings.Contains(value, cr.raw.Params.Pattern)
	default: // "regex"
		if cr.patternRe != nil {
			matched = cr.patternRe.MatchString(value)
		} else {
			matched = true
		}
	}
	if cr.raw.Params.Negate {
		return !matched
	}
	return matched
}
