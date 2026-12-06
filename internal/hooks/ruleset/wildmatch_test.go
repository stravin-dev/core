package ruleset

import "testing"

func TestWildmatchEdgeCases(t *testing.T) {
	tests := []struct {
		pattern string
		ref     string
		want    bool
	}{
		// Exact match
		{"refs/heads/main", "refs/heads/main", true},
		{"refs/heads/main", "refs/heads/main2", false},
		// Single-segment '*' does not cross '/'
		{"refs/heads/*", "refs/heads/main", true},
		{"refs/heads/*", "refs/heads/release/v1", false},
		{"refs/heads/release/*", "refs/heads/release/v1", true},
		{"refs/heads/release/*", "refs/heads/release/v1/hotfix", false},
		{"refs/tags/v*", "refs/tags/v1.0.0", true},
		{"refs/tags/v*", "refs/tags/v1/rc1", false},
		// '**' crosses '/' boundaries
		{"refs/heads/**", "refs/heads/main", true},
		{"refs/heads/**", "refs/heads/a/b/c", true},
		{"refs/heads/**", "refs/tags/v1", false},
		{"refs/**/main", "refs/main", true},
		{"refs/**/main", "refs/heads/main", true},
		{"refs/**/main", "refs/heads/team/main", true},
		{"**/release/*", "release/v1", true},
		{"**/release/*", "refs/heads/release/v1", true},
		{"**/release/*", "refs/heads/release/v1/extra", false},
		{"**", "refs/heads/anything/at/all", true},
		// '?' matches exactly one non-'/' character
		{"refs/tags/v?.0", "refs/tags/v1.0", true},
		{"refs/tags/v?.0", "refs/tags/v10.0", false},
		{"refs/tags/v?.0", "refs/tags/v/.0", false},
		// Regex metacharacters in ref names are escaped literally
		{"refs/tags/v1.0+build[1]", "refs/tags/v1.0+build[1]", true},
		{"refs/tags/v1.0+build[1]", "refs/tags/v1X0+build[1]", false},
	}

	for _, tc := range tests {
		if got := Wildmatch(tc.pattern, tc.ref); got != tc.want {
			t.Errorf("Wildmatch(%q, %q) = %v, want %v", tc.pattern, tc.ref, got, tc.want)
		}
	}
}

func TestCompiledRefPattern_SpecialSelectors(t *testing.T) {
	pDefault, err := CompileRefPattern(SelectorDefaultBranch)
	if err != nil {
		t.Fatalf("CompileRefPattern(~DEFAULT_BRANCH): %v", err)
	}
	if !pDefault.Match("refs/heads/trunk", "refs/heads/trunk", CategoryBranch) {
		t.Fatal("expected ~DEFAULT_BRANCH to match repo META default_branch")
	}
	if pDefault.Match("refs/heads/main", "refs/heads/trunk", CategoryBranch) {
		t.Fatal("expected ~DEFAULT_BRANCH not to match non-default branch")
	}
	if pDefault.Match("refs/heads/main", "", CategoryBranch) {
		t.Fatal("expected ~DEFAULT_BRANCH with empty defaultBranch to fail closed (no match)")
	}

	pAll, err := CompileRefPattern(SelectorAll)
	if err != nil {
		t.Fatalf("CompileRefPattern(~ALL): %v", err)
	}
	if !pAll.Match("refs/heads/feat/a", "refs/heads/main", CategoryBranch) {
		t.Fatal("expected ~ALL branch selector to match refs/heads/*")
	}
	if pAll.Match("refs/tags/v1", "refs/heads/main", CategoryBranch) {
		t.Fatal("expected ~ALL branch selector not to match refs/tags/*")
	}
	if !pAll.Match("refs/tags/v1", "refs/heads/main", CategoryTag) {
		t.Fatal("expected ~ALL tag selector to match refs/tags/*")
	}
	if pAll.Match("refs/heads/main", "refs/heads/main", CategoryTag) {
		t.Fatal("expected ~ALL tag selector not to match refs/heads/*")
	}
}
