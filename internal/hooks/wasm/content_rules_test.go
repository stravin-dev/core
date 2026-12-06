package wasm

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestCompileAndEvaluateContentRulesAllTypes(t *testing.T) {
	desc := ContentRuleDescriptor{
		Rules: []ContentRule{
			{
				RuleID:     "rule-ext",
				Type:       ContentRuleFileExtensionRestriction,
				Extensions: []string{".pem", "KEY", ".exe"},
				Exceptions: []string{"testdata/certs/dummy.pem"},
			},
			{
				RuleID:     "rule-path",
				Type:       ContentRuleFilePathRestriction,
				Patterns:   []string{"secrets/**", ".env", "src/*/private/*.yaml"},
				Exceptions: []string{"secrets/public/**"},
			},
			{
				RuleID:        "rule-path-len",
				Type:          ContentRuleMaxFilePathLength,
				MaxPathLength: 40,
			},
			{
				RuleID:           "rule-size",
				Type:             ContentRuleMaxFileSize,
				MaxFileSizeBytes: 1024,
			},
		},
	}

	compiled, err := CompileContentRules(desc)
	if err != nil {
		t.Fatalf("CompileContentRules() error = %v", err)
	}

	objects := []NewObjectEntry{
		{OIDHex: "1111111111111111111111111111111111111111", Path: "cmd/server/main.go", Type: "blob", Mode: 0o100644, SizeBytes: 512},
		{OIDHex: "2222222222222222222222222222222222222222", Path: "testdata/certs/dummy.pem", Type: "blob", Mode: 0o100644, SizeBytes: 256}, // allowed by exception
		{OIDHex: "3333333333333333333333333333333333333333", Path: "certs/prod.KEY", Type: "blob", Mode: 0o100644, SizeBytes: 128},           // fails rule-ext
		{OIDHex: "4444444444444444444444444444444444444444", Path: "secrets/db/creds.txt", Type: "blob", Mode: 0o100644, SizeBytes: 64},      // fails rule-path (radix prefix)
		{OIDHex: "5555555555555555555555555555555555555555", Path: "secrets/public/readme.md", Type: "blob", Mode: 0o100644, SizeBytes: 64},  // allowed by exception
		{OIDHex: "6666666666666666666666666666666666666666", Path: ".env", Type: "blob", Mode: 0o100644, SizeBytes: 32},                      // fails rule-path (radix exact)
		{OIDHex: "7777777777777777777777777777777777777777", Path: "src/api/private/keys.yaml", Type: "blob", Mode: 0o100644, SizeBytes: 32}, // fails rule-path (wildmatch)
		{OIDHex: "8888888888888888888888888888888888888888", Path: "a/very/deeply/nested/directory/path/that/is/way/too/long.txt", Type: "blob", Mode: 0o100644, SizeBytes: 16},
		{OIDHex: "9999999999999999999999999999999999999999", Path: "assets/large.bin", Type: "blob", Mode: 0o100644, SizeBytes: 2048},
	}

	res, err := compiled.EvaluateStream(context.Background(), func(_ context.Context, fn func(NewObjectEntry) error) error {
		for _, o := range objects {
			if err := fn(o); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("EvaluateStream() error = %v", err)
	}
	if res.Passed {
		t.Fatalf("expected Passed=false, got true")
	}
	if res.ObjectsScanned != len(objects) {
		t.Fatalf("ObjectsScanned = %d, want %d", res.ObjectsScanned, len(objects))
	}

	gotRules := make(map[string]string)
	for _, v := range res.Violations {
		gotRules[v.Path] = v.RuleID
	}
	want := map[string]string{
		"certs/prod.KEY":            "rule-ext",
		"secrets/db/creds.txt":      "rule-path",
		".env":                      "rule-path",
		"src/api/private/keys.yaml": "rule-path",
		"a/very/deeply/nested/directory/path/that/is/way/too/long.txt": "rule-path-len",
		"assets/large.bin": "rule-size",
	}
	if len(gotRules) != len(want) {
		t.Fatalf("got violations %+v, want %+v", gotRules, want)
	}
	for path, wantRule := range want {
		if gotRules[path] != wantRule {
			t.Errorf("path %q: got rule %q, want %q", path, gotRules[path], wantRule)
		}
	}
}

func TestWildmatchNoReDoSLinearTime(t *testing.T) {
	// Pathological glob with many wildcards against a long non-matching path must finish in linear time.
	pattern := "**/*a*a*a*a*a*a*a*a*a*a*b"
	desc := ContentRuleDescriptor{
		Rules: []ContentRule{
			{
				RuleID:   "redos-check",
				Type:     ContentRuleFilePathRestriction,
				Patterns: []string{pattern},
			},
		},
	}
	compiled, err := CompileContentRules(desc)
	if err != nil {
		t.Fatalf("CompileContentRules() error = %v", err)
	}

	evilPath := strings.Repeat("a", 500) + "c"
	start := time.Now()
	var violations []ContentViolation
	compiled.CheckObject(NewObjectEntry{Path: evilPath, SizeBytes: 10}, &violations)
	elapsed := time.Since(start)
	if elapsed > 20*time.Millisecond {
		t.Fatalf("RE2-class wildmatch took %v on pathological input (possible backtracking)", elapsed)
	}
	if len(violations) != 0 {
		t.Fatalf("unexpected violation on non-matching input: %+v", violations)
	}
}

func TestRadixTrieExactAndPrefixPaths(t *testing.T) {
	trie := newPathRadixTrie()
	trie.Insert("secrets/", 1, true)
	trie.Insert("secrets/prod/db.yaml", 2, false)
	trie.Insert(".env", 3, false)
	trie.Insert("config/prod/", 4, true)

	check := func(path string, wantIDs ...int) {
		t.Helper()
		var got []int
		trie.Match(path, func(idx int) { got = append(got, idx) })
		if len(got) != len(wantIDs) {
			t.Fatalf("Match(%q) = %v, want %v", path, got, wantIDs)
		}
		set := make(map[int]bool, len(got))
		for _, id := range got {
			set[id] = true
		}
		for _, w := range wantIDs {
			if !set[w] {
				t.Fatalf("Match(%q) = %v, missing %d", path, got, w)
			}
		}
	}

	check(".env", 3)
	check(".env.local")
	check("secrets/a.txt", 1)
	check("secrets/prod/db.yaml", 1, 2)
	check("config/prod/app.toml", 4)
	check("config/staging/app.toml")
}
