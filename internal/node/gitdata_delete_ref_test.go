package node

import (
	"context"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"stravin.dev/core/internal/rpc"
)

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

func TestGitDataDeleteRef_MissingRefReturnsNotFound(t *testing.T) {
	f := setupMergeRefsFixture(t)
	ctx := context.Background()

	_, err := f.client.DeleteRef(ctx, &rpc.DeleteRefRequest{
		TenantID: string(f.repoKey.TenantID),
		RepoID:   string(f.repoKey.RepoID),
		RefName:  "does-not-exist",
	})
	if status.Code(err) != codes.NotFound {
		t.Fatalf("missing ref code = %v (%v), want NotFound", status.Code(err), err)
	}
}

func TestGitDataDeleteRef_ExpectedOIDMismatch(t *testing.T) {
	f := setupMergeRefsFixture(t)
	ctx := context.Background()
	wrongOID := strings.Repeat("a", 40)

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

	// Invalid / non-branch refs and malformed expected_oid -> InvalidArgument.
	invalidReqs := []*rpc.DeleteRefRequest{
		{TenantID: string(f.repoKey.TenantID), RepoID: string(f.repoKey.RepoID), RefName: ""},
		{TenantID: string(f.repoKey.TenantID), RepoID: string(f.repoKey.RepoID), RefName: "refs/tags/v1"},
		{TenantID: string(f.repoKey.TenantID), RepoID: string(f.repoKey.RepoID), RefName: "refs/notes/commits"},
		{TenantID: string(f.repoKey.TenantID), RepoID: string(f.repoKey.RepoID), RefName: "HEAD"},
		{TenantID: string(f.repoKey.TenantID), RepoID: string(f.repoKey.RepoID), RefName: "refs/heads/HEAD"},
		{TenantID: string(f.repoKey.TenantID), RepoID: string(f.repoKey.RepoID), RefName: "../foo"},
		{TenantID: string(f.repoKey.TenantID), RepoID: string(f.repoKey.RepoID), RefName: "feat\x00evil"},
		{TenantID: string(f.repoKey.TenantID), RepoID: string(f.repoKey.RepoID), RefName: "refs/heads/"},
		{TenantID: string(f.repoKey.TenantID), RepoID: string(f.repoKey.RepoID), RefName: "feat-clean", ExpectedOID: "not-a-hex-oid"},
	}
	for i, req := range invalidReqs {
		if _, err := f.client.DeleteRef(ctx, req); status.Code(err) != codes.InvalidArgument {
			t.Errorf("invalid case %d (%+v): code = %v (%v), want InvalidArgument", i, req, status.Code(err), err)
		}
	}
}
