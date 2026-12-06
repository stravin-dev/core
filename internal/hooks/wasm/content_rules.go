package wasm

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"
)

// ContentRuleType identifies a built-in Push ruleset content rule (ADR-0007 §2.3).
type ContentRuleType string

const (
	ContentRuleFilePathRestriction      ContentRuleType = "file_path_restriction"
	ContentRuleMaxFilePathLength        ContentRuleType = "max_file_path_length"
	ContentRuleFileExtensionRestriction ContentRuleType = "file_extension_restriction"
	ContentRuleMaxFileSize              ContentRuleType = "max_file_size"
)

// NewObjectEntry describes a newly introduced repository object with path attribution and size.
type NewObjectEntry struct {
	OIDHex    string `json:"oid"`
	Path      string `json:"path"`
	Type      string `json:"type"`
	Mode      uint32 `json:"mode"`
	SizeBytes int64  `json:"size_bytes"`
}

// NewObjectPage holds a cursor-paged batch of new objects returned by list_new_objects_v3.
type NewObjectPage struct {
	Objects    []NewObjectEntry `json:"objects"`
	NextCursor string           `json:"next_cursor,omitempty"`
	HasMore    bool             `json:"has_more"`
}

// ContentRule defines a single Push content rule inside a ContentRuleDescriptor.
type ContentRule struct {
	RuleID           string          `json:"rule_id"`
	Type             ContentRuleType `json:"type"`
	Patterns         []string        `json:"patterns,omitempty"`
	Extensions       []string        `json:"extensions,omitempty"`
	Exceptions       []string        `json:"exceptions,omitempty"`
	MaxPathLength    int             `json:"max_path_length,omitempty"`
	MaxFileSizeBytes int64           `json:"max_file_size_bytes,omitempty"`
}

// ContentRuleDescriptor is the input payload to evaluate_content_rules_v3.
type ContentRuleDescriptor struct {
	Rules          []ContentRule `json:"rules"`
	IsProtectedRef bool          `json:"is_protected_ref,omitempty"`
	BudgetMS       int           `json:"budget_ms,omitempty"`
}

// ContentViolation records a single content rule violation on a new object.
type ContentViolation struct {
	RuleID    string          `json:"rule_id"`
	RuleType  ContentRuleType `json:"rule_type"`
	Path      string          `json:"path"`
	ObjectOID string          `json:"object_oid,omitempty"`
	SizeBytes int64           `json:"size_bytes,omitempty"`
	Message   string          `json:"message"`
}

// ContentEvalResult is the output of evaluate_content_rules_v3.
type ContentEvalResult struct {
	Passed          bool               `json:"passed"`
	Violations      []ContentViolation `json:"violations,omitempty"`
	ObjectsScanned  int                `json:"objects_scanned"`
	DeferredRuleIDs []string           `json:"deferred_rule_ids,omitempty"`
	BudgetExceeded  bool               `json:"budget_exceeded,omitempty"`
}

type compiledPathRule struct {
	ruleID     string
	exceptions *compiledPatternSet
}

type compiledExtRule struct {
	ruleID     string
	exceptions *compiledPatternSet
}

type compiledGlobRule struct {
	ruleIdx int
	re      *regexp.Regexp
}

type compiledPatternSet struct {
	trie  *pathRadixTrie
	globs []*regexp.Regexp
}

func compilePatternSet(patterns []string) (*compiledPatternSet, error) {
	if len(patterns) == 0 {
		return nil, nil
	}
	ps := &compiledPatternSet{}
	for _, raw := range patterns {
		p := strings.TrimPrefix(strings.TrimSpace(raw), "/")
		if p == "" {
			continue
		}
		if prefix, isPrefix := extractSimplePrefix(p); isPrefix {
			if ps.trie == nil {
				ps.trie = newPathRadixTrie()
			}
			ps.trie.Insert(prefix, 0, true)
			continue
		}
		if !hasWildcard(p) {
			if ps.trie == nil {
				ps.trie = newPathRadixTrie()
			}
			ps.trie.Insert(p, 0, false)
			continue
		}
		re, err := wildmatchToRegexp(p)
		if err != nil {
			return nil, fmt.Errorf("hooks/wasm: compile exception pattern %q: %w", raw, err)
		}
		ps.globs = append(ps.globs, re)
	}
	if ps.trie == nil && len(ps.globs) == 0 {
		return nil, nil
	}
	return ps, nil
}

func (ps *compiledPatternSet) Matches(path string) bool {
	if ps == nil {
		return false
	}
	if ps.trie != nil {
		matched := false
		ps.trie.Match(path, func(int) { matched = true })
		if matched {
			return true
		}
	}
	for _, re := range ps.globs {
		if re.MatchString(path) {
			return true
		}
	}
	return false
}

// CompiledContentRules holds pre-compiled O(1) extension sets, a compressed radix trie
// for exact/prefix paths, linear-time RE2-class wildmatch automata, and threshold fast-paths.
type CompiledContentRules struct {
	ruleIDs []string

	extRules  map[string][]compiledExtRule
	pathRules []compiledPathRule
	pathTrie  *pathRadixTrie
	pathGlobs []compiledGlobRule

	maxPathLenRules   []ContentRule
	minMaxPathLen     int
	maxFileSizeRules  []ContentRule
	minMaxFileSize    int64
	hasPathLenRules   bool
	hasFileSizeRules  bool
	hasExtensionRules bool
	hasPathRules      bool
}

// CompileContentRules compiles a ContentRuleDescriptor into fast native matchers.
func CompileContentRules(desc ContentRuleDescriptor) (*CompiledContentRules, error) {
	c := &CompiledContentRules{
		ruleIDs: make([]string, 0, len(desc.Rules)),
	}
	for _, r := range desc.Rules {
		if r.RuleID != "" {
			c.ruleIDs = append(c.ruleIDs, r.RuleID)
		}
		switch r.Type {
		case ContentRuleFileExtensionRestriction:
			if err := c.compileExtensionRule(r); err != nil {
				return nil, err
			}
		case ContentRuleFilePathRestriction:
			if err := c.compilePathRule(r); err != nil {
				return nil, err
			}
		case ContentRuleMaxFilePathLength:
			if r.MaxPathLength > 0 {
				c.maxPathLenRules = append(c.maxPathLenRules, r)
				if !c.hasPathLenRules || r.MaxPathLength < c.minMaxPathLen {
					c.minMaxPathLen = r.MaxPathLength
				}
				c.hasPathLenRules = true
			}
		case ContentRuleMaxFileSize:
			if r.MaxFileSizeBytes > 0 {
				c.maxFileSizeRules = append(c.maxFileSizeRules, r)
				if !c.hasFileSizeRules || r.MaxFileSizeBytes < c.minMaxFileSize {
					c.minMaxFileSize = r.MaxFileSizeBytes
				}
				c.hasFileSizeRules = true
			}
		default:
			return nil, fmt.Errorf("hooks/wasm: unsupported content rule type %q", r.Type)
		}
	}
	return c, nil
}

// RuleIDs returns the list of rule IDs compiled into this matcher set.
func (c *CompiledContentRules) RuleIDs() []string {
	return c.ruleIDs
}

func (c *CompiledContentRules) compileExtensionRule(r ContentRule) error {
	if len(r.Extensions) == 0 {
		return nil
	}
	excs, err := compilePatternSet(r.Exceptions)
	if err != nil {
		return err
	}
	if c.extRules == nil {
		c.extRules = make(map[string][]compiledExtRule, len(r.Extensions))
	}
	entry := compiledExtRule{ruleID: r.RuleID, exceptions: excs}
	for _, rawExt := range r.Extensions {
		ext := normalizeExtension(rawExt)
		if ext == "" {
			continue
		}
		c.extRules[ext] = append(c.extRules[ext], entry)
		c.hasExtensionRules = true
	}
	return nil
}

func (c *CompiledContentRules) compilePathRule(r ContentRule) error {
	if len(r.Patterns) == 0 {
		return nil
	}
	excs, err := compilePatternSet(r.Exceptions)
	if err != nil {
		return err
	}
	ruleIdx := len(c.pathRules)
	c.pathRules = append(c.pathRules, compiledPathRule{
		ruleID:     r.RuleID,
		exceptions: excs,
	})
	for _, rawPat := range r.Patterns {
		p := strings.TrimPrefix(strings.TrimSpace(rawPat), "/")
		if p == "" {
			continue
		}
		if prefix, isPrefix := extractSimplePrefix(p); isPrefix {
			if c.pathTrie == nil {
				c.pathTrie = newPathRadixTrie()
			}
			c.pathTrie.Insert(prefix, ruleIdx, true)
			c.hasPathRules = true
			continue
		}
		if !hasWildcard(p) {
			if c.pathTrie == nil {
				c.pathTrie = newPathRadixTrie()
			}
			c.pathTrie.Insert(p, ruleIdx, false)
			c.hasPathRules = true
			continue
		}
		re, err := wildmatchToRegexp(p)
		if err != nil {
			return fmt.Errorf("hooks/wasm: compile path pattern %q: %w", rawPat, err)
		}
		c.pathGlobs = append(c.pathGlobs, compiledGlobRule{ruleIdx: ruleIdx, re: re})
		c.hasPathRules = true
	}
	return nil
}

// EvaluateStream runs the compiled rules over a streaming object walk in a single pass,
// respecting ctx cancellation/deadline without materializing all objects in memory.
func (c *CompiledContentRules) EvaluateStream(
	ctx context.Context,
	walk func(ctx context.Context, fn func(NewObjectEntry) error) error,
) (ContentEvalResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	res := ContentEvalResult{Passed: true}
	err := walk(ctx, func(obj NewObjectEntry) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		res.ObjectsScanned++
		c.CheckObject(obj, &res.Violations)
		return nil
	})
	if err != nil {
		return ContentEvalResult{}, err
	}
	res.Passed = len(res.Violations) == 0
	return res, nil
}

// CheckObject evaluates a single new object against all compiled rules and appends any violations.
func (c *CompiledContentRules) CheckObject(obj NewObjectEntry, out *[]ContentViolation) {
	if c.hasFileSizeRules && obj.SizeBytes > c.minMaxFileSize {
		for _, r := range c.maxFileSizeRules {
			if obj.SizeBytes > r.MaxFileSizeBytes {
				*out = append(*out, ContentViolation{
					RuleID:    r.RuleID,
					RuleType:  ContentRuleMaxFileSize,
					Path:      obj.Path,
					ObjectOID: obj.OIDHex,
					SizeBytes: obj.SizeBytes,
					Message:   fmt.Sprintf("file %q size %d bytes exceeds limit of %d bytes", obj.Path, obj.SizeBytes, r.MaxFileSizeBytes),
				})
			}
		}
	}

	if c.hasPathLenRules && len(obj.Path) > c.minMaxPathLen {
		runeLen := utf8.RuneCountInString(obj.Path)
		if runeLen > c.minMaxPathLen {
			for _, r := range c.maxPathLenRules {
				if runeLen > r.MaxPathLength {
					*out = append(*out, ContentViolation{
						RuleID:    r.RuleID,
						RuleType:  ContentRuleMaxFilePathLength,
						Path:      obj.Path,
						ObjectOID: obj.OIDHex,
						SizeBytes: obj.SizeBytes,
						Message:   fmt.Sprintf("path %q length %d exceeds limit of %d characters", obj.Path, runeLen, r.MaxPathLength),
					})
				}
			}
		}
	}

	if c.hasExtensionRules {
		if ext := extractLowerExt(obj.Path); ext != "" {
			if rules, ok := c.extRules[ext]; ok {
				for _, r := range rules {
					if r.exceptions != nil && r.exceptions.Matches(obj.Path) {
						continue
					}
					*out = append(*out, ContentViolation{
						RuleID:    r.ruleID,
						RuleType:  ContentRuleFileExtensionRestriction,
						Path:      obj.Path,
						ObjectOID: obj.OIDHex,
						SizeBytes: obj.SizeBytes,
						Message:   fmt.Sprintf("file %q has restricted extension %q", obj.Path, ext),
					})
				}
			}
		}
	}

	if c.hasPathRules {
		c.checkPathRules(obj, out)
	}
}

func (c *CompiledContentRules) checkPathRules(obj NewObjectEntry, out *[]ContentViolation) {
	var fired map[int]struct{}
	recordHit := func(ruleIdx int) {
		if fired != nil {
			if _, dup := fired[ruleIdx]; dup {
				return
			}
		}
		rule := c.pathRules[ruleIdx]
		if rule.exceptions != nil && rule.exceptions.Matches(obj.Path) {
			return
		}
		if fired == nil {
			fired = make(map[int]struct{}, 2)
		}
		fired[ruleIdx] = struct{}{}
		*out = append(*out, ContentViolation{
			RuleID:    rule.ruleID,
			RuleType:  ContentRuleFilePathRestriction,
			Path:      obj.Path,
			ObjectOID: obj.OIDHex,
			SizeBytes: obj.SizeBytes,
			Message:   fmt.Sprintf("path %q is restricted by push rule %s", obj.Path, rule.ruleID),
		})
	}

	if c.pathTrie != nil {
		c.pathTrie.Match(obj.Path, recordHit)
	}
	for _, g := range c.pathGlobs {
		if g.re.MatchString(obj.Path) {
			recordHit(g.ruleIdx)
		}
	}
}

func normalizeExtension(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return ""
	}
	if !strings.HasPrefix(s, ".") {
		s = "." + s
	}
	return s
}

func extractLowerExt(path string) string {
	lastSlash := strings.LastIndexByte(path, '/')
	lastDot := strings.LastIndexByte(path, '.')
	if lastDot <= lastSlash+1 {
		return ""
	}
	ext := path[lastDot:]
	for i := 0; i < len(ext); i++ {
		if ext[i] >= 'A' && ext[i] <= 'Z' {
			return strings.ToLower(ext)
		}
	}
	return ext
}

func hasWildcard(pattern string) bool {
	return strings.ContainsAny(pattern, "*?[")
}

// extractSimplePrefix recognizes pure prefix patterns like "secrets/**", "secrets/", or "a/b/**"
// (containing no wildcards before the trailing "/**" or "/") so they can be indexed in the radix trie.
func extractSimplePrefix(pattern string) (string, bool) {
	if trimmed, ok := strings.CutSuffix(pattern, "/**"); ok && trimmed != "" && !hasWildcard(trimmed) {
		return trimmed + "/", true
	}
	if strings.HasSuffix(pattern, "/") && len(pattern) > 1 && !hasWildcard(pattern) {
		return pattern, true
	}
	return "", false
}

// wildmatchToRegexp translates a gitignore-style wildmatch glob into a linear-time Go RE2 regexp.
// Go's regexp engine guarantees O(len(text)) matching with zero catastrophic backtracking (no ReDoS).
func wildmatchToRegexp(pattern string) (*regexp.Regexp, error) {
	var b strings.Builder
	b.WriteString("^")
	for i := 0; i < len(pattern); i++ {
		ch := pattern[i]
		switch {
		case ch == '*' && i+1 < len(pattern) && pattern[i+1] == '*':
			if i+2 < len(pattern) && pattern[i+2] == '/' {
				b.WriteString("(?:.*/)?")
				i += 2
			} else {
				b.WriteString(".*")
				i++
			}
		case ch == '*':
			b.WriteString("[^/]*")
		case ch == '?':
			b.WriteString("[^/]")
		default:
			b.WriteString(regexp.QuoteMeta(string(ch)))
		}
	}
	b.WriteString("$")
	return regexp.Compile(b.String())
}

// pathRadixTrie is a compressed radix trie (Patricia tree) supporting O(len(path))
// exact and directory-prefix path rule matching independent of rule count.
type pathRadixTrie struct {
	root radixNode
}

type radixNode struct {
	prefix    string
	exactIDs  []int
	prefixIDs []int
	children  []*radixNode
}

func newPathRadixTrie() *pathRadixTrie {
	return &pathRadixTrie{}
}

func (t *pathRadixTrie) Insert(key string, ruleIdx int, isPrefix bool) {
	curr := &t.root
	rem := key
	for {
		var matched *radixNode
		for _, child := range curr.children {
			if len(child.prefix) > 0 && len(rem) > 0 && child.prefix[0] == rem[0] {
				matched = child
				break
			}
		}
		if matched == nil {
			node := &radixNode{prefix: rem}
			if isPrefix {
				node.prefixIDs = append(node.prefixIDs, ruleIdx)
			} else {
				node.exactIDs = append(node.exactIDs, ruleIdx)
			}
			curr.children = append(curr.children, node)
			return
		}

		common := commonPrefixLen(matched.prefix, rem)
		if common < len(matched.prefix) {
			// Split matched node at common prefix.
			splitChild := &radixNode{
				prefix:    matched.prefix[common:],
				exactIDs:  matched.exactIDs,
				prefixIDs: matched.prefixIDs,
				children:  matched.children,
			}
			matched.prefix = matched.prefix[:common]
			matched.exactIDs = nil
			matched.prefixIDs = nil
			matched.children = []*radixNode{splitChild}
		}

		rem = rem[common:]
		if rem == "" {
			if isPrefix {
				matched.prefixIDs = append(matched.prefixIDs, ruleIdx)
			} else {
				matched.exactIDs = append(matched.exactIDs, ruleIdx)
			}
			return
		}
		curr = matched
	}
}

func (t *pathRadixTrie) Match(path string, onMatch func(ruleIdx int)) {
	curr := &t.root
	rem := path
	for {
		for _, id := range curr.prefixIDs {
			onMatch(id)
		}
		if rem == "" {
			for _, id := range curr.exactIDs {
				onMatch(id)
			}
			return
		}
		var next *radixNode
		for _, child := range curr.children {
			if len(child.prefix) > 0 && child.prefix[0] == rem[0] {
				if strings.HasPrefix(rem, child.prefix) {
					next = child
				}
				break
			}
		}
		if next == nil {
			return
		}
		rem = rem[len(next.prefix):]
		curr = next
	}
}

func commonPrefixLen(a, b string) int {
	n := min(len(a), len(b))
	i := 0
	for i < n && a[i] == b[i] {
		i++
	}
	return i
}
