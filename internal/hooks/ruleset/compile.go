package ruleset

import (
	"fmt"
	"regexp"
	"strings"

	"stravin.dev/core/internal/hooks/wasm"
)

// CompiledPolicy is an immutable, pre-compiled representation of a verified
// PolicyData document stored in stravin-node RAM for sub-millisecond evaluation.
type CompiledPolicy struct {
	Scope        ScopeKey
	BundleSHA256 string
	Rulesets     []compiledRuleset
}

type compiledRuleset struct {
	raw                 Ruleset
	requireBypassReason bool
	matchAllRepos       bool
	includedRepos       map[string]struct{}
	excludedRepos       map[string]struct{}
	includeRefs         []CompiledRefPattern
	excludeRefs         []CompiledRefPattern
	rules               []compiledRule
	rulesByID           map[string]compiledRule
	contentRules        *wasm.CompiledContentRules
	hasContentRules     bool
}

type compiledRule struct {
	raw                   Rule
	effectiveBypassActors []BypassActor
	patternRe             *regexp.Regexp
}

// CompilePolicy validates and pre-compiles a verified PolicyData document into
// an immutable CompiledPolicy ready for lock-free concurrent evaluation.
func CompilePolicy(policy PolicyData) (*CompiledPolicy, error) {
	if err := policy.Validate(); err != nil {
		return nil, err
	}

	cp := &CompiledPolicy{
		Scope: ScopeKey{
			TenantID:  policy.TenantID,
			ScopeType: policy.ScopeType,
			ScopeID:   policy.ScopeID,
		},
		BundleSHA256: policy.BundleSHA256,
		Rulesets:     make([]compiledRuleset, 0, len(policy.Rulesets)),
	}

	for _, rs := range policy.Rulesets {
		if rs.Enforcement == EnforcementDisabled {
			continue
		}
		crs, err := compileRuleset(policy.ScopeType, rs)
		if err != nil {
			return nil, err
		}
		cp.Rulesets = append(cp.Rulesets, crs)
	}
	return cp, nil
}

// HasActivePRRuleForRef reports whether cp contains any active branch ruleset
// matching (repoID, refName) with an A2/A3 PR-protection rule requiring a Gate Merge Token.
func (cp *CompiledPolicy) HasActivePRRuleForRef(repoID, refName, defaultBranch string) bool {
	if cp == nil {
		return false
	}
	for i := range cp.Rulesets {
		rs := &cp.Rulesets[i]
		if rs.raw.Enforcement != EnforcementActive || rs.raw.TargetCategory != CategoryBranch {
			continue
		}
		if !rs.matchesRepo(cp.Scope.ScopeType, repoID) {
			continue
		}
		if !rs.matchesRef(refName, defaultBranch) {
			continue
		}
		for _, cr := range rs.rules {
			switch cr.raw.Type {
			case RulePullRequestApprovals, RuleCodeOwnersReview, RuleRequiredStatusChecks, RuleMergeQueue:
				return true
			}
		}
	}
	return false
}

func compileRuleset(scopeType string, rs Ruleset) (compiledRuleset, error) {
	reqReason := true
	if rs.RequireBypassReason != nil {
		reqReason = *rs.RequireBypassReason
	}

	crs := compiledRuleset{
		raw:                 rs,
		requireBypassReason: reqReason,
		rules:               make([]compiledRule, 0, len(rs.Rules)),
		rulesByID:           make(map[string]compiledRule, len(rs.Rules)),
	}

	if scopeType == ScopeTypeOrg && rs.RepoTarget != nil {
		crs.matchAllRepos = rs.RepoTarget.MatchAll
		if len(rs.RepoTarget.IncludedRepoIDs) > 0 {
			crs.includedRepos = make(map[string]struct{}, len(rs.RepoTarget.IncludedRepoIDs))
			for _, id := range rs.RepoTarget.IncludedRepoIDs {
				crs.includedRepos[id] = struct{}{}
			}
		}
		if len(rs.RepoTarget.ExcludedRepoIDs) > 0 {
			crs.excludedRepos = make(map[string]struct{}, len(rs.RepoTarget.ExcludedRepoIDs))
			for _, id := range rs.RepoTarget.ExcludedRepoIDs {
				crs.excludedRepos[id] = struct{}{}
			}
		}
	}

	if rs.TargetCategory != CategoryPush {
		crs.includeRefs = make([]CompiledRefPattern, 0, len(rs.RefSelector.Include))
		for _, pat := range rs.RefSelector.Include {
			compiled, err := CompileRefPattern(pat)
			if err != nil {
				return compiledRuleset{}, fmt.Errorf("ruleset %q include pattern %q: %w", rs.RulesetID, pat, err)
			}
			crs.includeRefs = append(crs.includeRefs, compiled)
		}
		crs.excludeRefs = make([]CompiledRefPattern, 0, len(rs.RefSelector.Exclude))
		for _, pat := range rs.RefSelector.Exclude {
			compiled, err := CompileRefPattern(pat)
			if err != nil {
				return compiledRuleset{}, fmt.Errorf("ruleset %q exclude pattern %q: %w", rs.RulesetID, pat, err)
			}
			crs.excludeRefs = append(crs.excludeRefs, compiled)
		}
	}

	var pushContentSpecs []wasm.ContentRule
	for _, r := range rs.Rules {
		cr, err := compileRule(rs, r)
		if err != nil {
			return compiledRuleset{}, err
		}
		crs.rules = append(crs.rules, cr)
		crs.rulesByID[r.RuleID] = cr

		if isContentRuleType(r.Type) {
			pushContentSpecs = append(pushContentSpecs, wasm.ContentRule{
				RuleID:           r.RuleID,
				Type:             wasm.ContentRuleType(r.Type),
				Patterns:         r.Params.Patterns,
				Extensions:       r.Params.Extensions,
				Exceptions:       r.Params.Exceptions,
				MaxPathLength:    r.Params.MaxPathLength,
				MaxFileSizeBytes: r.Params.MaxFileSizeBytes,
			})
		}
	}

	if len(pushContentSpecs) > 0 {
		compiledContent, err := wasm.CompileContentRules(wasm.ContentRuleDescriptor{
			Rules: pushContentSpecs,
		})
		if err != nil {
			return compiledRuleset{}, fmt.Errorf("%w: ruleset %q content rules: %w", ErrInvalidPolicy, rs.RulesetID, err)
		}
		crs.contentRules = compiledContent
		crs.hasContentRules = true
	}

	return crs, nil
}

func compileRule(rs Ruleset, r Rule) (compiledRule, error) {
	cr := compiledRule{raw: r}
	switch r.BypassPolicy {
	case BypassPolicyNone:
		cr.effectiveBypassActors = nil
	case BypassPolicyOverride:
		cr.effectiveBypassActors = append([]BypassActor(nil), r.BypassActors...)
	default: // BypassPolicyInherit or empty
		cr.effectiveBypassActors = append([]BypassActor(nil), rs.DefaultBypassActors...)
	}

	if r.Params.Pattern != "" {
		op := strings.ToLower(strings.TrimSpace(r.Params.Operator))
		if op == "" || op == "regex" {
			re, err := regexp.Compile(r.Params.Pattern)
			if err != nil {
				return compiledRule{}, fmt.Errorf("%w: ruleset %q rule %q invalid regex %q: %w",
					ErrInvalidPolicy, rs.RulesetID, r.RuleID, r.Params.Pattern, err)
			}
			cr.patternRe = re
		}
	}
	return cr, nil
}

// matchesRepo reports whether this ruleset applies to repoID within scopeType.
func (rs *compiledRuleset) matchesRepo(scopeType, repoID string) bool {
	if scopeType == ScopeTypeRepo {
		return true
	}
	if rs.excludedRepos != nil {
		if _, excluded := rs.excludedRepos[repoID]; excluded {
			return false
		}
	}
	if rs.matchAllRepos {
		return true
	}
	if rs.includedRepos != nil {
		_, ok := rs.includedRepos[repoID]
		return ok
	}
	return false
}

// matchesRef reports whether this ruleset applies to ref given defaultBranch.
func (rs *compiledRuleset) matchesRef(ref, defaultBranch string) bool {
	if rs.raw.TargetCategory == CategoryPush {
		return true
	}
	if len(rs.includeRefs) == 0 {
		return false
	}
	matched := false
	for _, inc := range rs.includeRefs {
		if inc.Match(ref, defaultBranch, rs.raw.TargetCategory) {
			matched = true
			break
		}
	}
	if !matched {
		return false
	}
	for _, exc := range rs.excludeRefs {
		if exc.Match(ref, defaultBranch, rs.raw.TargetCategory) {
			return false
		}
	}
	return true
}

// protectsRefForBudget reports whether this active ruleset classifies ref as a
// protected target for ADR-0007 §5.4 inline-budget enforcement (protected refs
// reject with INLINE_EVALUATION_BUDGET_EXCEEDED; unprotected refs defer).
func (rs *compiledRuleset) protectsRefForBudget(scopeType, repoID, ref, defaultBranch string) bool {
	if rs.raw.Enforcement != EnforcementActive || rs.raw.TargetCategory == CategoryPush {
		return false
	}
	if !rs.matchesRepo(scopeType, repoID) || !rs.matchesRef(ref, defaultBranch) {
		return false
	}
	if rs.raw.TargetCategory == CategoryTag {
		return true
	}
	for _, cr := range rs.rules {
		switch cr.raw.Type {
		case RulePullRequestApprovals, RuleCodeOwnersReview, RuleRequiredStatusChecks, RuleMergeQueue,
			RuleCreation, RuleUpdate, RuleDeletion, RuleNonFastForward:
			return true
		}
	}
	// A branch ruleset with only A4 rules protects explicitly targeted refs
	// (e.g. ~DEFAULT_BRANCH, refs/heads/main, refs/heads/release/*), whereas a
	// blanket ~ALL / refs/heads/* / refs/heads/** A4 ruleset defers on feature branches.
	for _, inc := range rs.includeRefs {
		if !isBlanketBranchPattern(inc) && inc.Match(ref, defaultBranch, rs.raw.TargetCategory) {
			return true
		}
	}
	return false
}

func isBlanketBranchPattern(p CompiledRefPattern) bool {
	if p.kind == patternAll {
		return true
	}
	return (p.kind == patternSingleSegPrefix || p.kind == patternRecursivePrefix) && p.prefix == "refs/heads/"
}

func isContentRuleType(t RuleType) bool {
	switch t {
	case RuleFilePathRestriction, RuleMaxFilePathLength, RuleFileExtensionRestriction, RuleMaxFileSize:
		return true
	default:
		return false
	}
}
