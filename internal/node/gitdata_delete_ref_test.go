package node

import (
	"context"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"stravin.dev/core/internal/rpc"
	"stravin.dev/core/internal/storage/ddb"
)

func seedTagRefs(t *testing.T, f *mergeTestFixture, tags map[string]string) {
	t.Helper()
	refs, err := f.metaStore.ListRefs(context.Background(), f.repoKey, 1)
	if err != nil {
		t.Fatalf("ListRefs: %v", err)
	}
	for refName, oid := range tags {
		refs = append(refs, ddb.RefState{Repo: f.repoKey, RefName: refName, OID: oid})
	}
	f.metaStore.SetRefs(f.repoKey, refs)
}

func TestGitDataDeleteRef_SuccessAndCacheInvalidation(t *testing.T) {
	f := setupMergeRefsFixture(t)
	ctx := context.Background()

	// Warm the ref cache via ListRefs before deleting.
	if gotOID, ok := findRef(t, f.client, f.repoKey, "refs/heads/feat-clean"); !ok || gotOID != f.cleanHeadOID {
		t.Fatalf("pre-delete refs/heads/feat-clean = (%q, %v), want %s", gotOID, ok, f.cleanHeadOID)
	}

	// Delete using bare branch name with matching ExpectedOID.
	resp, err := f.client.DeleteRef(ctx, &rpc.DeleteRefRequest{
		TenantID:    string(f.repoKey.TenantID),
		RepoID:      string(f.repoKey.RepoID),
		RefName:     "feat-clean",
		ExpectedOID: f.cleanHeadOID,
	})
	if err != nil {
		t.Fatalf("DeleteRef(bare): %v", err)
	}
	if !resp.Deleted || resp.RefName != "refs/heads/feat-clean" || resp.PreviousOID != f.cleanHeadOID {
		t.Fatalf("unexpected DeleteRef response: %+v", resp)
	}

	// ListRefs must immediately reflect the deletion without stale cache.
	if _, exists := findRef(t, f.client, f.repoKey, "refs/heads/feat-clean"); exists {
		t.Fatalf("refs/heads/feat-clean still present in ListRefs after deletion")
	}

	// Deleting again must return NotFound.
	if _, err := f.client.DeleteRef(ctx, &rpc.DeleteRefRequest{
		TenantID: string(f.repoKey.TenantID),
		RepoID:   string(f.repoKey.RepoID),
		RefName:  "refs/heads/feat-clean",
	}); status.Code(err) != codes.NotFound {
		t.Fatalf("second DeleteRef code = %v (%v), want NotFound", status.Code(err), err)
	}

	// Delete using full refs/heads/* name without ExpectedOID.
	resp2, err := f.client.DeleteRef(ctx, &rpc.DeleteRefRequest{
		TenantID: string(f.repoKey.TenantID),
		RepoID:   string(f.repoKey.RepoID),
		RefName:  "refs/heads/feat-ff",
	})
	if err != nil {
		t.Fatalf("DeleteRef(full): %v", err)
	}
	if !resp2.Deleted || resp2.RefName != "refs/heads/feat-ff" || resp2.PreviousOID != f.ffHeadOID {
		t.Fatalf("unexpected DeleteRef(full) response: %+v", resp2)
	}
	if _, exists := findRef(t, f.client, f.repoKey, "refs/heads/feat-ff"); exists {
		t.Fatalf("refs/heads/feat-ff still present in ListRefs after deletion")
	}

	// Other branches remain intact and repo passes fsck.
	if gotMain, ok := findRef(t, f.client, f.repoKey, "refs/heads/main"); !ok || gotMain != f.baseOID {
		t.Fatalf("refs/heads/main = (%q, %v), want %s", gotMain, ok, f.baseOID)
	}
	assertMaterializedFsck(t, f)
}

func TestGitDataDeleteRef_TagSuccessAndCacheInvalidation(t *testing.T) {
	f := setupMergeRefsFixture(t)
	ctx := context.Background()

	seedTagRefs(t, f, map[string]string{
		"refs/tags/v1.0.0":         f.baseOID,
		"refs/tags/release/v1.0.0": f.cleanHeadOID,
	})

	// Warm the ref cache via ListRefs before deleting.
	if gotOID, ok := findRef(t, f.client, f.repoKey, "refs/tags/v1.0.0"); !ok || gotOID != f.baseOID {
		t.Fatalf("pre-delete refs/tags/v1.0.0 = (%q, %v), want %s", gotOID, ok, f.baseOID)
	}

	// Delete top-level tag with matching ExpectedOID.
	resp, err := f.client.DeleteRef(ctx, &rpc.DeleteRefRequest{
		TenantID:    string(f.repoKey.TenantID),
		RepoID:      string(f.repoKey.RepoID),
		RefName:     "refs/tags/v1.0.0",
		ExpectedOID: f.baseOID,
	})
	if err != nil {
		t.Fatalf("DeleteRef(refs/tags/v1.0.0): %v", err)
	}
	if !resp.Deleted || resp.RefName != "refs/tags/v1.0.0" || resp.PreviousOID != f.baseOID {
		t.Fatalf("unexpected DeleteRef response: %+v", resp)
	}
	if _, exists := findRef(t, f.client, f.repoKey, "refs/tags/v1.0.0"); exists {
		t.Fatalf("refs/tags/v1.0.0 still present in ListRefs after deletion")
	}

	// Deleting again must return NotFound.
	if _, err := f.client.DeleteRef(ctx, &rpc.DeleteRefRequest{
		TenantID: string(f.repoKey.TenantID),
		RepoID:   string(f.repoKey.RepoID),
		RefName:  "refs/tags/v1.0.0",
	}); status.Code(err) != codes.NotFound {
		t.Fatalf("second tag DeleteRef code = %v (%v), want NotFound", status.Code(err), err)
	}

	// Delete hierarchical tag without ExpectedOID.
	resp2, err := f.client.DeleteRef(ctx, &rpc.DeleteRefRequest{
		TenantID: string(f.repoKey.TenantID),
		RepoID:   string(f.repoKey.RepoID),
		RefName:  "refs/tags/release/v1.0.0",
	})
	if err != nil {
		t.Fatalf("DeleteRef(refs/tags/release/v1.0.0): %v", err)
	}
	if !resp2.Deleted || resp2.RefName != "refs/tags/release/v1.0.0" || resp2.PreviousOID != f.cleanHeadOID {
		t.Fatalf("unexpected hierarchical tag DeleteRef response: %+v", resp2)
	}
	if _, exists := findRef(t, f.client, f.repoKey, "refs/tags/release/v1.0.0"); exists {
		t.Fatalf("refs/tags/release/v1.0.0 still present in ListRefs after deletion")
	}

	// Branches remain intact and repo passes fsck.
	if gotMain, ok := findRef(t, f.client, f.repoKey, "refs/heads/main"); !ok || gotMain != f.baseOID {
		t.Fatalf("refs/heads/main = (%q, %v), want %s", gotMain, ok, f.baseOID)
	}
	assertMaterializedFsck(t, f)
}

func TestGitDataDeleteRef_MissingRefReturnsNotFound(t *testing.T) {
	f := setupMergeRefsFixture(t)
	ctx := context.Background()

	for _, refName := range []string{"does-not-exist", "refs/tags/does-not-exist"} {
		_, err := f.client.DeleteRef(ctx, &rpc.DeleteRefRequest{
			TenantID: string(f.repoKey.TenantID),
			RepoID:   string(f.repoKey.RepoID),
			RefName:  refName,
		})
		if status.Code(err) != codes.NotFound {
			t.Fatalf("missing ref %q code = %v (%v), want NotFound", refName, status.Code(err), err)
		}
	}
}

func TestGitDataDeleteRef_ExpectedOIDMismatch(t *testing.T) {
	f := setupMergeRefsFixture(t)
	ctx := context.Background()
	wrongOID := strings.Repeat("a", 40)

	seedTagRefs(t, f, map[string]string{
		"refs/tags/v1.0.0": f.baseOID,
	})

	_, err := f.client.DeleteRef(ctx, &rpc.DeleteRefRequest{
		TenantID:    string(f.repoKey.TenantID),
		RepoID:      string(f.repoKey.RepoID),
		RefName:     "feat-clean",
		ExpectedOID: wrongOID,
	})
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("ExpectedOID mismatch code = %v (%v), want FailedPrecondition", status.Code(err), err)
	}

	// Branch must remain untouched.
	gotOID, ok := findRef(t, f.client, f.repoKey, "refs/heads/feat-clean")
	if !ok || gotOID != f.cleanHeadOID {
		t.Fatalf("refs/heads/feat-clean changed after mismatch: (%q, %v), want %s", gotOID, ok, f.cleanHeadOID)
	}

	// Tag ExpectedOID mismatch must also return FailedPrecondition and leave tag untouched.
	_, err = f.client.DeleteRef(ctx, &rpc.DeleteRefRequest{
		TenantID:    string(f.repoKey.TenantID),
		RepoID:      string(f.repoKey.RepoID),
		RefName:     "refs/tags/v1.0.0",
		ExpectedOID: wrongOID,
	})
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("tag ExpectedOID mismatch code = %v (%v), want FailedPrecondition", status.Code(err), err)
	}
	gotTagOID, ok := findRef(t, f.client, f.repoKey, "refs/tags/v1.0.0")
	if !ok || gotTagOID != f.baseOID {
		t.Fatalf("refs/tags/v1.0.0 changed after mismatch: (%q, %v), want %s", gotTagOID, ok, f.baseOID)
	}
}

func TestGitDataDeleteRef_ValidationAndAuth(t *testing.T) {
	f := setupMergeRefsFixture(t)
	ctx := context.Background()

	// Tenant mismatch -> PermissionDenied.
	badTenantCtx := metadata.AppendToOutgoingContext(ctx,
		rpc.HeaderTenantID, "other-tenant",
		rpc.HeaderRepoID, string(f.repoKey.RepoID),
	)
	if _, err := f.client.DeleteRef(badTenantCtx, &rpc.DeleteRefRequest{
		TenantID: string(f.repoKey.TenantID),
		RepoID:   string(f.repoKey.RepoID),
		RefName:  "feat-clean",
	}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("tenant mismatch code = %v (%v), want PermissionDenied", status.Code(err), err)
	}

	// Invalid / disallowed refs and malformed expected_oid -> InvalidArgument.
	invalidReqs := []*rpc.DeleteRefRequest{
		{TenantID: string(f.repoKey.TenantID), RepoID: string(f.repoKey.RepoID), RefName: ""},
		{TenantID: string(f.repoKey.TenantID), RepoID: string(f.repoKey.RepoID), RefName: "refs/notes/foo"},
		{TenantID: string(f.repoKey.TenantID), RepoID: string(f.repoKey.RepoID), RefName: "refs/pull/1/head"},
		{TenantID: string(f.repoKey.TenantID), RepoID: string(f.repoKey.RepoID), RefName: "HEAD"},
		{TenantID: string(f.repoKey.TenantID), RepoID: string(f.repoKey.RepoID), RefName: "refs/heads/HEAD"},
		{TenantID: string(f.repoKey.TenantID), RepoID: string(f.repoKey.RepoID), RefName: "refs/tags/HEAD"},
		{TenantID: string(f.repoKey.TenantID), RepoID: string(f.repoKey.RepoID), RefName: "../foo"},
		{TenantID: string(f.repoKey.TenantID), RepoID: string(f.repoKey.RepoID), RefName: "refs/tags/../bad"},
		{TenantID: string(f.repoKey.TenantID), RepoID: string(f.repoKey.RepoID), RefName: "feat\x00evil"},
		{TenantID: string(f.repoKey.TenantID), RepoID: string(f.repoKey.RepoID), RefName: "refs/tags/v1\x00evil"},
		{TenantID: string(f.repoKey.TenantID), RepoID: string(f.repoKey.RepoID), RefName: "refs/heads/"},
		{TenantID: string(f.repoKey.TenantID), RepoID: string(f.repoKey.RepoID), RefName: "refs/tags/"},
		{TenantID: string(f.repoKey.TenantID), RepoID: string(f.repoKey.RepoID), RefName: "refs/tags/v1.0.0.lock"},
		{TenantID: string(f.repoKey.TenantID), RepoID: string(f.repoKey.RepoID), RefName: "refs/tags/v1."},
		{TenantID: string(f.repoKey.TenantID), RepoID: string(f.repoKey.RepoID), RefName: "feat-clean", ExpectedOID: "not-a-hex-oid"},
	}
	for i, req := range invalidReqs {
		if _, err := f.client.DeleteRef(ctx, req); status.Code(err) != codes.InvalidArgument {
			t.Errorf("invalid case %d (%+v): code = %v (%v), want InvalidArgument", i, req, status.Code(err), err)
		}
	}
}
