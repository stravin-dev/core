package ruleset

import (
	"fmt"
	"regexp"
	"strings"
)

type patternKind uint8

const (
	patternExact patternKind = iota
	patternAll
	patternDefaultBranch
	patternSingleSegPrefix // e.g. "refs/heads/*" (no '/' in suffix)
	patternRecursivePrefix // e.g. "refs/heads/**" (any suffix including '/')
	patternRegex
)

// CompiledRefPattern is a pre-compiled gitignore-style wildmatch ref selector
// optimized for zero-allocation hot-path matching (ADR-0007 §1.4, §8.1).
type CompiledRefPattern struct {
	raw    string
	kind   patternKind
	prefix string
	re     *regexp.Regexp
}

// CompileRefPattern compiles a ref selector pattern supporting:
//   - ~ALL (all refs in the ruleset's category)
//   - ~DEFAULT_BRANCH (resolved live from repo META.DefaultBranch)
//   - Exact ref names (e.g. refs/heads/main)
//   - Gitignore-style wildmatch: * (non-/), ** (across /), ? (single non-/)
func CompileRefPattern(pattern string) (CompiledRefPattern, error) {
	p := strings.TrimSpace(pattern)
	if p == "" {
		return CompiledRefPattern{}, fmt.Errorf("%w: empty ref pattern", ErrInvalidPolicy)
	}
	if p == SelectorAll {
		return CompiledRefPattern{raw: p, kind: patternAll}, nil
	}
	if p == SelectorDefaultBranch {
		return CompiledRefPattern{raw: p, kind: patternDefaultBranch}, nil
	}
	if !strings.ContainsAny(p, "*?") {
		return CompiledRefPattern{raw: p, kind: patternExact, prefix: p}, nil
	}
	if trimmed, ok := strings.CutSuffix(p, "/**"); ok && !strings.ContainsAny(trimmed, "*?") {
		return CompiledRefPattern{raw: p, kind: patternRecursivePrefix, prefix: trimmed + "/"}, nil
	}
	if trimmed, ok := strings.CutSuffix(p, "/*"); ok && !strings.ContainsAny(trimmed, "*?") {
		return CompiledRefPattern{raw: p, kind: patternSingleSegPrefix, prefix: trimmed + "/"}, nil
	}

	re, err := compileWildmatchRegexp(p)
	if err != nil {
		return CompiledRefPattern{}, fmt.Errorf("%w: invalid wildmatch pattern %q: %w", ErrInvalidPolicy, p, err)
	}
	return CompiledRefPattern{raw: p, kind: patternRegex, re: re}, nil
}

// Match reports whether ref matches the compiled pattern, resolving ~DEFAULT_BRANCH
// against defaultBranch and constraining ~ALL to category ("branch" -> refs/heads/,
// "tag" -> refs/tags/).
func (c CompiledRefPattern) Match(ref, defaultBranch, category string) bool {
	switch c.kind {
	case patternAll:
		switch category {
		case CategoryBranch:
			return strings.HasPrefix(ref, "refs/heads/")
		case CategoryTag:
			return strings.HasPrefix(ref, "refs/tags/")
		default:
			return ref != ""
		}
	case patternDefaultBranch:
		return defaultBranch != "" && ref == defaultBranch
	case patternExact:
		return ref == c.prefix
	case patternSingleSegPrefix:
		if !strings.HasPrefix(ref, c.prefix) {
			return false
		}
		rest := ref[len(c.prefix):]
		return !strings.ContainsRune(rest, '/')
	case patternRecursivePrefix:
		return strings.HasPrefix(ref, c.prefix)
	case patternRegex:
		return c.re != nil && c.re.MatchString(ref)
	default:
		return false
	}
}

// Wildmatch reports whether text matches gitignore-style wildmatch pattern:
//   - '*' matches zero or more characters excluding '/'
//   - '**' matches across '/' boundaries
//   - '?' matches any single character excluding '/'
func Wildmatch(pattern, text string) bool {
	c, err := CompileRefPattern(pattern)
	if err != nil {
		return false
	}
	return c.Match(text, "", "")
}

// compileWildmatchRegexp translates gitignore-style wildmatch to linear-time Go RE2.
func compileWildmatchRegexp(pattern string) (*regexp.Regexp, error) {
	var b strings.Builder
	b.Grow(len(pattern)*2 + 4)
	b.WriteByte('^')
	for i := 0; i < len(pattern); i++ {
		ch := pattern[i]
		switch {
		case ch == '*' && i+1 < len(pattern) && pattern[i+1] == '*':
			// Collapse consecutive '*' runs (e.g. "***" -> "**").
			for i+1 < len(pattern) && pattern[i+1] == '*' {
				i++
			}
			if i+1 < len(pattern) && pattern[i+1] == '/' {
				b.WriteString("(?:.*/)?")
				i++ // consume '/'
			} else {
				b.WriteString(".*")
			}
		case ch == '*':
			b.WriteString("[^/]*")
		case ch == '?':
			b.WriteString("[^/]")
		default:
			b.WriteString(regexp.QuoteMeta(string(ch)))
		}
	}
	b.WriteByte('$')
	return regexp.Compile(b.String())
}
