package node

import (
	"errors"
	"fmt"
	"path"
	"strings"

	"stravin.dev/core/internal/storage/ddb"
)

// matchRefGlob matches a Git ref name against a glob pattern supporting standard
// path.Match wildcards (*, ?, [...]) within a segment and ** across zero or more
// slash-separated segments. Invalid or empty patterns fail closed with an error.
func matchRefGlob(pattern, refName string) (bool, error) {
	if pattern == "" {
		return false, errors.New("node: empty ref glob pattern")
	}
	patSegs := strings.Split(pattern, "/")
	for _, seg := range patSegs {
		if seg == "**" {
			continue
		}
		if _, err := path.Match(seg, ""); err != nil {
			return false, fmt.Errorf("node: invalid ref glob pattern %q: %w", pattern, err)
		}
	}

	refSegs := strings.Split(refName, "/")
	m, n := len(patSegs), len(refSegs)

	// dp[i][j] reports whether patSegs[i:] matches refSegs[j:].
	dp := make([][]bool, m+1)
	for i := range dp {
		dp[i] = make([]bool, n+1)
	}
	dp[m][n] = true
	for i := m - 1; i >= 0; i-- {
		if patSegs[i] == "**" {
			dp[i][n] = dp[i+1][n]
		}
	}

	for i := m - 1; i >= 0; i-- {
		for j := n - 1; j >= 0; j-- {
			if patSegs[i] == "**" {
				dp[i][j] = dp[i+1][j] || dp[i][j+1]
				continue
			}
			ok, err := path.Match(patSegs[i], refSegs[j])
			if err != nil {
				return false, fmt.Errorf("node: invalid ref glob pattern %q: %w", pattern, err)
			}
			if ok {
				dp[i][j] = dp[i+1][j+1]
			}
		}
	}
	return dp[0][0], nil
}

// findDisallowedRefUpdates validates all globs (failing closed if any glob is malformed)
// and returns the set of ref names in cmds that do not match at least one glob.
func findDisallowedRefUpdates(cmds []ddb.RefUpdate, globs []string) (map[string]bool, error) {
	for _, g := range globs {
		if _, err := matchRefGlob(g, ""); err != nil {
			return nil, err
		}
	}

	var disallowed map[string]bool
	for _, c := range cmds {
		allowed := false
		for _, g := range globs {
			ok, err := matchRefGlob(g, c.RefName)
			if err != nil {
				return nil, err
			}
			if ok {
				allowed = true
				break
			}
		}
		if !allowed {
			if disallowed == nil {
				disallowed = make(map[string]bool)
			}
			disallowed[c.RefName] = true
		}
	}
	return disallowed, nil
}
