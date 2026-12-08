package rpc

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"strings"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/encoding"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"stravin.dev/core/internal/tenant"
)

const (
	// GitDataServiceName is the canonical gRPC service identifier for read-only Git data queries.
	GitDataServiceName = "stravin.core.v1.GitData"
	// GitDataGetDiffMethod is the full gRPC method path for GetDiff.
	GitDataGetDiffMethod = "/" + GitDataServiceName + "/GetDiff"
	// GitDataGetBlobMethod is the full gRPC method path for GetBlob.
	GitDataGetBlobMethod = "/" + GitDataServiceName + "/GetBlob"
	// GitDataListTreeMethod is the full gRPC method path for ListTree.
	GitDataListTreeMethod = "/" + GitDataServiceName + "/ListTree"
	// GitDataListRefsMethod is the full gRPC method path for ListRefs.
	GitDataListRefsMethod = "/" + GitDataServiceName + "/ListRefs"
	// GitDataGetCommitLogMethod is the full gRPC method path for GetCommitLog.
	GitDataGetCommitLogMethod = "/" + GitDataServiceName + "/GetCommitLog"
	// GitDataInitRepoMethod is the full gRPC method path for InitRepo.
	GitDataInitRepoMethod = "/" + GitDataServiceName + "/InitRepo"
	// GitDataMergeRefsMethod is the full gRPC method path for MergeRefs.
	GitDataMergeRefsMethod = "/" + GitDataServiceName + "/MergeRefs"
	// GitDataDeleteRefMethod is the full gRPC method path for DeleteRef.
	GitDataDeleteRefMethod = "/" + GitDataServiceName + "/DeleteRef"
	// GitDataListChangedPathsMethod is the full gRPC method path for ListChangedPaths.
	GitDataListChangedPathsMethod = "/" + GitDataServiceName + "/ListChangedPaths"
	// GitDataCreateCommitAndUpdateRefMethod is the full gRPC method path for CreateCommitAndUpdateRef.
	GitDataCreateCommitAndUpdateRefMethod = "/" + GitDataServiceName + "/CreateCommitAndUpdateRef"
	// GitDataBatchGetBlobsMethod is the full gRPC method path for BatchGetBlobs.
	GitDataBatchGetBlobsMethod = "/" + GitDataServiceName + "/BatchGetBlobs"
	// GitDataBatchGetTreesMethod is the full gRPC method path for BatchGetTrees.
	GitDataBatchGetTreesMethod = "/" + GitDataServiceName + "/BatchGetTrees"
	// GitDataBatchStatMethod is the full gRPC method path for BatchStat.
	GitDataBatchStatMethod = "/" + GitDataServiceName + "/BatchStat"
	// GitDataCodecName is the registered gRPC codec name for GitData JSON messages.
	GitDataCodecName = "stravin-gitdata"

	// HeaderActorID carries the optional end-user/agent actor ID for audit trails.
	HeaderActorID = "x-stravin-actor-id"

	// MaxBatchGetBlobsOIDs is the hard per-request OID cap for BatchGetBlobs.
	MaxBatchGetBlobsOIDs = 256
	// DefaultBatchGetBlobsMaxBytes is the default total blob byte cap per BatchGetBlobs response.
	// Sized at 2 MiB so base64-encoded JSON responses fit safely under gRPC's 4 MiB default limit.
	DefaultBatchGetBlobsMaxBytes = 2 << 20
	// MaxBatchGetBlobsMaxBytes is the hard ceiling on MaxTotalBytes for BatchGetBlobs.
	MaxBatchGetBlobsMaxBytes = 2 << 20

	// MaxBatchGetTreesOIDs is the hard per-request OID cap for BatchGetTrees.
	MaxBatchGetTreesOIDs = 256
	// DefaultBatchGetTreesMaxBytes is the default total response byte cap for BatchGetTrees.
	DefaultBatchGetTreesMaxBytes = 2 << 20
	// MaxBatchGetTreesMaxBytes is the hard ceiling on MaxTotalBytes for BatchGetTrees.
	MaxBatchGetTreesMaxBytes = 2 << 20

	// MaxBatchStatOIDs is the hard per-request OID cap for BatchStat.
	MaxBatchStatOIDs = 1024
)

func init() {
	encoding.RegisterCodec(gitDataCodec{})
}

// GitDataCodec returns the registered gRPC codec for GitData RPC payloads.
func GitDataCodec() encoding.Codec {
	return gitDataCodec{}
}

type gitDataCodec struct{}

func (gitDataCodec) Name() string { return GitDataCodecName }

func (gitDataCodec) Marshal(v any) ([]byte, error) {
	if v == nil {
		return nil, fmt.Errorf("rpc: cannot marshal nil GitData payload")
	}
	return json.Marshal(v)
}

func (gitDataCodec) Unmarshal(data []byte, v any) error {
	if v == nil {
		return fmt.Errorf("rpc: cannot unmarshal into nil GitData payload")
	}
	return json.Unmarshal(data, v)
}

// GetDiffRequest requests a diff between base_oid (or head_oid's parent) and head_oid.
type GetDiffRequest struct {
	TenantID      string `json:"tenant_id"`
	RepoID        string `json:"repo_id"`
	BaseOID       string `json:"base_oid,omitempty"`
	HeadOID       string `json:"head_oid"`
	ThreeDot      bool   `json:"three_dot,omitempty"`
	ContextLines  uint32 `json:"context_lines,omitempty"`
	MaxFiles      uint32 `json:"max_files,omitempty"`
	MaxPatchBytes uint64 `json:"max_patch_bytes,omitempty"`
	PageToken     string `json:"page_token,omitempty"`
}

// GetDiffResponse returns structured diff file entries between base_oid and head_oid.
type GetDiffResponse struct {
	BaseOID       string          `json:"base_oid"`
	HeadOID       string          `json:"head_oid"`
	MergeBaseOID  string          `json:"merge_base_oid,omitempty"`
	Files         []DiffFileEntry `json:"files"`
	NextPageToken string          `json:"next_page_token,omitempty"`
}

// DiffFileEntry describes a single changed file in a diff.
type DiffFileEntry struct {
	Path           string     `json:"path"`
	OldPath        string     `json:"old_path,omitempty"`
	ChangeKind     string     `json:"change_kind"`
	MimeType       string     `json:"mime_type"`
	IsBinary       bool       `json:"is_binary"`
	OldBlobOID     string     `json:"old_blob_oid,omitempty"`
	NewBlobOID     string     `json:"new_blob_oid,omitempty"`
	OldSizeBytes   uint64     `json:"old_size_bytes"`
	NewSizeBytes   uint64     `json:"new_size_bytes"`
	Additions      uint32     `json:"additions"`
	Deletions      uint32     `json:"deletions"`
	Hunks          []DiffHunk `json:"hunks"`
	UnifiedPatch   []byte     `json:"unified_patch,omitempty"`
	PatchTruncated bool       `json:"patch_truncated,omitempty"`
}

// DiffHunk represents a unified diff hunk within a text file.
type DiffHunk struct {
	OldStart uint32     `json:"old_start"`
	OldLines uint32     `json:"old_lines"`
	NewStart uint32     `json:"new_start"`
	NewLines uint32     `json:"new_lines"`
	Header   string     `json:"header"`
	Lines    []DiffLine `json:"lines"`
}

// DiffLine represents a single line inside a DiffHunk.
type DiffLine struct {
	Kind    string `json:"kind"` // "context" | "add" | "delete"
	Content string `json:"content"`
	OldLine uint32 `json:"old_line,omitempty"`
	NewLine uint32 `json:"new_line,omitempty"`
}

// GetBlobRequest requests streaming raw blob bytes by OID.
type GetBlobRequest struct {
	TenantID string `json:"tenant_id"`
	RepoID   string `json:"repo_id"`
	BlobOID  string `json:"blob_oid"`
	MaxBytes uint64 `json:"max_bytes,omitempty"`
}

// BlobChunk carries a bounded chunk of raw blob bytes on a GetBlob server stream.
type BlobChunk struct {
	Data       []byte `json:"data,omitempty"`
	TotalBytes uint64 `json:"total_bytes,omitempty"`
	EOF        bool   `json:"eof,omitempty"`
}

// ListTreeRequest requests directory entries for a commit or tree OID and optional path.
type ListTreeRequest struct {
	TenantID  string `json:"tenant_id"`
	RepoID    string `json:"repo_id"`
	CommitOID string `json:"commit_oid,omitempty"`
	TreeOID   string `json:"tree_oid,omitempty"`
	Path      string `json:"path,omitempty"`
	Recursive bool   `json:"recursive,omitempty"`
}

// ListTreeResponse returns the resolved tree OID and its entries.
type ListTreeResponse struct {
	TreeOID string      `json:"tree_oid"`
	Entries []TreeEntry `json:"entries"`
}

// TreeEntry describes a single Git tree entry.
type TreeEntry struct {
	Name      string `json:"name"`
	Path      string `json:"path"`
	Mode      string `json:"mode"`
	Type      string `json:"type"` // "blob" | "tree" | "commit"
	OID       string `json:"oid"`
	SizeBytes uint64 `json:"size_bytes"`
}

// ListRefsRequest requests branches, tags, and other refs in a repository.
type ListRefsRequest struct {
	TenantID string `json:"tenant_id"`
	RepoID   string `json:"repo_id"`
	Prefix   string `json:"prefix,omitempty"`
	Limit    uint32 `json:"limit,omitempty"`
	Cursor   string `json:"cursor,omitempty"`
}

// ListRefsResponse returns refs, default branch resolution, counts, and pagination cursor.
type ListRefsResponse struct {
	DefaultBranch string     `json:"default_branch"`
	HeadOID       string     `json:"head_oid,omitempty"`
	Refs          []RefEntry `json:"refs"`
	BranchCount   uint32     `json:"branch_count"`
	TagCount      uint32     `json:"tag_count"`
	NextCursor    string     `json:"next_cursor,omitempty"`
}

// RefEntry describes a single Git reference.
type RefEntry struct {
	Name      string `json:"name"`
	ShortName string `json:"short_name"`
	TargetOID string `json:"target_oid"`
	Kind      string `json:"kind"` // "branch" | "tag" | "other"
	IsDefault bool   `json:"is_default,omitempty"`
}

// GetCommitLogRequest requests commit history and optional per-path last commits.
type GetCommitLogRequest struct {
	TenantID               string `json:"tenant_id"`
	RepoID                 string `json:"repo_id"`
	Ref                    string `json:"ref,omitempty"`
	Path                   string `json:"path,omitempty"`
	Limit                  uint32 `json:"limit,omitempty"`
	IncludePathLastCommits bool   `json:"include_path_last_commits,omitempty"`
}

// GetCommitLogResponse returns commit metadata, total commit count, and optional per-path last commits.
type GetCommitLogResponse struct {
	TotalCommits    uint64                   `json:"total_commits"`
	Commits         []CommitEntry            `json:"commits"`
	TreePathCommits map[string]CommitSummary `json:"tree_path_commits,omitempty"`
}

// CommitEntry describes a Git commit including optional raw cryptographic signature data.
type CommitEntry struct {
	OID            string   `json:"oid"`
	ShortOID       string   `json:"short_oid"`
	TreeOID        string   `json:"tree_oid"`
	ParentOIDs     []string `json:"parent_oids"`
	AuthorName     string   `json:"author_name"`
	AuthorEmail    string   `json:"author_email"`
	AuthorTime     string   `json:"author_time"`
	CommitterName  string   `json:"committer_name"`
	CommitterEmail string   `json:"committer_email"`
	CommitterTime  string   `json:"committer_time"`
	Subject        string   `json:"subject"`
	Body           string   `json:"body,omitempty"`
	RawSignature   string   `json:"raw_signature,omitempty"`
	SignedPayload  string   `json:"signed_payload,omitempty"`
}

// CommitSummary holds concise commit metadata for file tree last-touching commit rows.
type CommitSummary struct {
	OID        string `json:"oid"`
	ShortOID   string `json:"short_oid"`
	Subject    string `json:"subject"`
	AuthorName string `json:"author_name"`
	AuthorTime string `json:"author_time"`
}

// InitFile describes a single file to include in the initial repository commit.
type InitFile struct {
	Path    string `json:"path"`
	Content []byte `json:"content"`
}

// InitRepoRequest requests initializing an empty repository with an initial commit.
type InitRepoRequest struct {
	TenantID      string     `json:"tenant_id"`
	RepoID        string     `json:"repo_id"`
	DefaultBranch string     `json:"default_branch,omitempty"` // default "main"
	AuthorName    string     `json:"author_name,omitempty"`    // default "Stravin"
	AuthorEmail   string     `json:"author_email,omitempty"`   // default "noreply@stravin.dev"
	CommitMessage string     `json:"commit_message,omitempty"` // default "Initial commit"
	Files         []InitFile `json:"files"`
}

// InitRepoResponse returns the initialized default branch, commit OID, and root tree OID.
type InitRepoResponse struct {
	DefaultBranch string `json:"default_branch"`
	CommitOID     string `json:"commit_oid"`
	TreeOID       string `json:"tree_oid"`
}

// MergeRefsRequest requests executing a server-side Git merge of HeadRef into BaseRef
// and atomically advancing BaseRef (with optional source branch deletion).
type MergeRefsRequest struct {
	TenantID           string `json:"tenant_id"`
	RepoID             string `json:"repo_id"`
	BaseRef            string `json:"base_ref"`
	HeadRef            string `json:"head_ref"`
	ExpectedBaseOID    string `json:"expected_base_oid,omitempty"`
	ExpectedHeadOID    string `json:"expected_head_oid,omitempty"`
	Strategy           string `json:"strategy,omitempty"` // "merge" (default), "squash", "rebase"
	AuthorName         string `json:"author_name,omitempty"`
	AuthorEmail        string `json:"author_email,omitempty"`
	CommitMessage      string `json:"commit_message,omitempty"`
	DeleteSourceBranch bool   `json:"delete_source_branch,omitempty"`
	MergeToken         string `json:"merge_token,omitempty"`
}

// MergeRefsResponse returns the resulting merge commit OID and ref metadata.
type MergeRefsResponse struct {
	MergeCommitOID  string `json:"merge_commit_oid"`
	BaseRef         string `json:"base_ref"`
	PreviousBaseOID string `json:"previous_base_oid"`
	HeadOID         string `json:"head_oid"`
	Strategy        string `json:"strategy"`
}

// DeleteRefRequest requests atomically deleting a branch or tag ref with optional expected OID CAS check.
type DeleteRefRequest struct {
	TenantID    string `json:"tenant_id"`
	RepoID      string `json:"repo_id"`
	RefName     string `json:"ref_name"`
	ExpectedOID string `json:"expected_oid,omitempty"`
}

// DeleteRefResponse returns the deleted ref name and its previous OID.
type DeleteRefResponse struct {
	Deleted     bool   `json:"deleted"`
	RefName     string `json:"ref_name"`
	PreviousOID string `json:"previous_oid"`
}

// ListChangedPathsRequest requests a path-only diff stream between base_oid and head_oid
// (no hunks, no blob reads) for CODEOWNERS and Push-rule coverage (ADR-0007).
type ListChangedPathsRequest struct {
	TenantID string `json:"tenant_id"`
	RepoID   string `json:"repo_id"`
	BaseOID  string `json:"base_oid,omitempty"`
	HeadOID  string `json:"head_oid"`
	ThreeDot bool   `json:"three_dot,omitempty"`
	MaxPaths uint32 `json:"max_paths,omitempty"` // default 100,000; hard ceiling
}

// ChangedPath describes a single changed path streamed by GitData.ListChangedPaths.
type ChangedPath struct {
	OldPath    string `json:"old_path,omitempty"` // empty on add
	NewPath    string `json:"new_path,omitempty"` // empty on delete
	ChangeKind string `json:"change_kind"`        // "add" | "modify" | "delete" | "rename"
}

// GitDataChangedPathsStream is the server-side stream for ListChangedPaths responses.
type GitDataChangedPathsStream interface {
	Send(*ChangedPath) error
	Context() context.Context
}

// GitDataChangedPathsClientStream is the client-side stream for ListChangedPaths responses.
type GitDataChangedPathsClientStream interface {
	Recv() (*ChangedPath, error)
	Context() context.Context
}

// CommitFileChange describes a file addition, modification, or deletion in CreateCommitAndUpdateRef.
type CommitFileChange struct {
	Path    string `json:"path"`
	Content []byte `json:"content,omitempty"`
	Delete  bool   `json:"delete,omitempty"`
	Mode    string `json:"mode,omitempty"` // optional "100644" (default) or "100755"
}

// CreateCommitAndUpdateRefRequest creates a new commit on top of an existing ref
// (or as a new branch) and atomically advances the ref via Ref-CAS.
type CreateCommitAndUpdateRefRequest struct {
	TenantID       string             `json:"tenant_id"`
	RepoID         string             `json:"repo_id"`
	RefName        string             `json:"ref_name"`
	ExpectedOldOID string             `json:"expected_old_oid,omitempty"`
	AuthorName     string             `json:"author_name,omitempty"`
	AuthorEmail    string             `json:"author_email,omitempty"`
	CommitterName  string             `json:"committer_name,omitempty"`
	CommitterEmail string             `json:"committer_email,omitempty"`
	CommitMessage  string             `json:"commit_message"`
	Files          []CommitFileChange `json:"files"`
}

// CreateCommitAndUpdateRefResponse returns the created commit OID, tree OID, and updated ref.
type CreateCommitAndUpdateRefResponse struct {
	RefName        string `json:"ref_name"`
	CommitOID      string `json:"commit_oid"`
	TreeOID        string `json:"tree_oid"`
	PreviousOldOID string `json:"previous_old_oid"`
}

// BatchGetBlobsRequest requests raw bytes for multiple blob OIDs in a single RPC.
type BatchGetBlobsRequest struct {
	TenantID      string   `json:"tenant_id"`
	RepoID        string   `json:"repo_id"`
	BlobOIDs      []string `json:"blob_oids"`
	MaxTotalBytes uint64   `json:"max_total_bytes,omitempty"`
}

// BatchBlobEntry holds the resolved blob payload or miss/type error for a single requested OID.
type BatchBlobEntry struct {
	OID       string `json:"oid"`
	Found     bool   `json:"found"`
	SizeBytes uint64 `json:"size_bytes,omitempty"`
	Data      []byte `json:"data,omitempty"`
	Error     string `json:"error,omitempty"` // "not_found" | "not_a_blob"
}

// BatchGetBlobsResponse returns resolved blobs in request order with total payload byte count.
type BatchGetBlobsResponse struct {
	Blobs      []BatchBlobEntry `json:"blobs"`
	TotalBytes uint64           `json:"total_bytes"`
}

// BatchGetTreesRequest requests parsed tree entries for multiple tree OIDs in a single RPC.
type BatchGetTreesRequest struct {
	TenantID      string   `json:"tenant_id"`
	RepoID        string   `json:"repo_id"`
	TreeOIDs      []string `json:"tree_oids"`
	MaxTotalBytes uint64   `json:"max_total_bytes,omitempty"`
}

// BatchTreeEntry holds the resolved tree entries or miss/type error for a single requested OID.
type BatchTreeEntry struct {
	OID     string      `json:"oid"`
	Found   bool        `json:"found"`
	Entries []TreeEntry `json:"entries,omitempty"`
	Error   string      `json:"error,omitempty"` // "not_found" | "not_a_tree"
}

// BatchGetTreesResponse returns resolved trees in request order with total accounted byte count.
type BatchGetTreesResponse struct {
	Trees      []BatchTreeEntry `json:"trees"`
	TotalBytes uint64           `json:"total_bytes"`
}

// BatchStatRequest requests existence, type, and uncompressed size for multiple object OIDs.
type BatchStatRequest struct {
	TenantID string   `json:"tenant_id"`
	RepoID   string   `json:"repo_id"`
	OIDs     []string `json:"oids"`
}

// BatchStatEntry holds metadata for a single requested OID.
type BatchStatEntry struct {
	OID       string `json:"oid"`
	Found     bool   `json:"found"`
	Type      string `json:"type,omitempty"` // "blob" | "tree" | "commit" | "tag"
	SizeBytes uint64 `json:"size_bytes,omitempty"`
}

// BatchStatResponse returns object metadata in request order.
type BatchStatResponse struct {
	Entries []BatchStatEntry `json:"entries"`
}

// GitDataBlobStream is the server-side stream for GetBlob responses.
type GitDataBlobStream interface {
	Send(*BlobChunk) error
	Context() context.Context
}

// GitDataBlobClientStream is the client-side stream for GetBlob responses.
type GitDataBlobClientStream interface {
	Recv() (*BlobChunk, error)
	Context() context.Context
}

// GitDataHandler handles incoming GitData RPCs on stravin-node.
type GitDataHandler interface {
	GetDiff(ctx context.Context, req *GetDiffRequest) (*GetDiffResponse, error)
	GetBlob(ctx context.Context, req *GetBlobRequest, stream GitDataBlobStream) error
	ListTree(ctx context.Context, req *ListTreeRequest) (*ListTreeResponse, error)
	ListRefs(ctx context.Context, req *ListRefsRequest) (*ListRefsResponse, error)
	GetCommitLog(ctx context.Context, req *GetCommitLogRequest) (*GetCommitLogResponse, error)
	InitRepo(ctx context.Context, req *InitRepoRequest) (*InitRepoResponse, error)
	MergeRefs(ctx context.Context, req *MergeRefsRequest) (*MergeRefsResponse, error)
	DeleteRef(ctx context.Context, req *DeleteRefRequest) (*DeleteRefResponse, error)
	ListChangedPaths(ctx context.Context, req *ListChangedPathsRequest, stream GitDataChangedPathsStream) error
	CreateCommitAndUpdateRef(ctx context.Context, req *CreateCommitAndUpdateRefRequest) (*CreateCommitAndUpdateRefResponse, error)
	BatchGetBlobs(ctx context.Context, req *BatchGetBlobsRequest) (*BatchGetBlobsResponse, error)
	BatchGetTrees(ctx context.Context, req *BatchGetTreesRequest) (*BatchGetTreesResponse, error)
	BatchStat(ctx context.Context, req *BatchStatRequest) (*BatchStatResponse, error)
}

// GitDataClient invokes GitData RPCs on stravin-node.
type GitDataClient interface {
	GetDiff(ctx context.Context, req *GetDiffRequest, opts ...grpc.CallOption) (*GetDiffResponse, error)
	GetBlob(ctx context.Context, req *GetBlobRequest, opts ...grpc.CallOption) (GitDataBlobClientStream, error)
	ListTree(ctx context.Context, req *ListTreeRequest, opts ...grpc.CallOption) (*ListTreeResponse, error)
	ListRefs(ctx context.Context, req *ListRefsRequest, opts ...grpc.CallOption) (*ListRefsResponse, error)
	GetCommitLog(ctx context.Context, req *GetCommitLogRequest, opts ...grpc.CallOption) (*GetCommitLogResponse, error)
	InitRepo(ctx context.Context, req *InitRepoRequest, opts ...grpc.CallOption) (*InitRepoResponse, error)
	MergeRefs(ctx context.Context, req *MergeRefsRequest, opts ...grpc.CallOption) (*MergeRefsResponse, error)
	DeleteRef(ctx context.Context, req *DeleteRefRequest, opts ...grpc.CallOption) (*DeleteRefResponse, error)
	ListChangedPaths(ctx context.Context, req *ListChangedPathsRequest, opts ...grpc.CallOption) (GitDataChangedPathsClientStream, error)
	CreateCommitAndUpdateRef(ctx context.Context, req *CreateCommitAndUpdateRefRequest, opts ...grpc.CallOption) (*CreateCommitAndUpdateRefResponse, error)
	BatchGetBlobs(ctx context.Context, req *BatchGetBlobsRequest, opts ...grpc.CallOption) (*BatchGetBlobsResponse, error)
	BatchGetTrees(ctx context.Context, req *BatchGetTreesRequest, opts ...grpc.CallOption) (*BatchGetTreesResponse, error)
	BatchStat(ctx context.Context, req *BatchStatRequest, opts ...grpc.CallOption) (*BatchStatResponse, error)
}

// ActorIDFromContext returns the trimmed x-stravin-actor-id incoming metadata header, if present.
func ActorIDFromContext(ctx context.Context) string {
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return ""
	}
	return strings.TrimSpace(firstValue(md, HeaderActorID))
}

// ScopedTokenFromContext returns the Auth-signed <=60s scoped Core token from
// x-stravin-scoped-token (or a Bearer compact JWS in authorization if present).
func ScopedTokenFromContext(ctx context.Context) string {
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return ""
	}
	if tok := strings.TrimSpace(firstValue(md, HeaderScopedToken)); tok != "" {
		return tok
	}
	authz := strings.TrimSpace(firstValue(md, HeaderAuthorization))
	if len(authz) > 7 && strings.EqualFold(authz[:7], "bearer ") {
		candidate := strings.TrimSpace(authz[7:])
		if strings.Count(candidate, ".") == 2 {
			return candidate
		}
	}
	return ""
}

// InjectGitDataMetadata validates tenantID and repoID and attaches routing headers
// to outgoing gRPC metadata on ctx if not already present.
func InjectGitDataMetadata(ctx context.Context, tenantID, repoID string) (context.Context, error) {
	rk, err := tenant.NewRepoKey(tenantID, repoID)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	return metadata.AppendToOutgoingContext(ctx,
		HeaderTenantID, string(rk.TenantID),
		HeaderRepoID, string(rk.RepoID),
	), nil
}

// AuthorizeGitDataContext enforces strict tenant_id and repo_id isolation at the
// gRPC boundary by validating the request identity, verifying mandatory incoming
// metadata headers in constant time, and attaching the validated RepoKey to ctx.
func AuthorizeGitDataContext(ctx context.Context, reqTenantID, reqRepoID string) (context.Context, tenant.RepoKey, error) {
	rk, err := tenant.NewRepoKey(reqTenantID, reqRepoID)
	if err != nil {
		return nil, tenant.RepoKey{}, status.Error(codes.InvalidArgument, err.Error())
	}
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return nil, tenant.RepoKey{}, status.Error(codes.InvalidArgument, "rpc: missing incoming tenant/repo metadata")
	}
	mdTenant := firstValue(md, HeaderTenantID)
	mdRepo := firstValue(md, HeaderRepoID)
	if mdTenant == "" || mdRepo == "" {
		return nil, tenant.RepoKey{}, status.Error(codes.InvalidArgument, "rpc: missing x-stravin-tenant-id or x-stravin-repo-id metadata")
	}
	if subtle.ConstantTimeCompare([]byte(mdTenant), []byte(rk.TenantID)) != 1 {
		return nil, tenant.RepoKey{}, status.Error(codes.PermissionDenied, "rpc: tenant_id metadata does not match request")
	}
	if subtle.ConstantTimeCompare([]byte(mdRepo), []byte(rk.RepoID)) != 1 {
		return nil, tenant.RepoKey{}, status.Error(codes.PermissionDenied, "rpc: repo_id metadata does not match request")
	}
	authedCtx, err := tenant.WithRepoKey(ctx, rk)
	if err != nil {
		return nil, tenant.RepoKey{}, status.Error(codes.InvalidArgument, err.Error())
	}
	return authedCtx, rk, nil
}

type gitDataBlobServerStreamAdapter struct {
	ctx    context.Context
	stream grpc.ServerStream
}

func (a gitDataBlobServerStreamAdapter) Send(c *BlobChunk) error  { return a.stream.SendMsg(c) }
func (a gitDataBlobServerStreamAdapter) Context() context.Context { return a.ctx }

type gitDataBlobClientStreamAdapter struct {
	stream grpc.ClientStream
}

func (a gitDataBlobClientStreamAdapter) Recv() (*BlobChunk, error) {
	c := new(BlobChunk)
	return c, a.stream.RecvMsg(c)
}

func (a gitDataBlobClientStreamAdapter) Context() context.Context { return a.stream.Context() }

type gitDataChangedPathsServerStreamAdapter struct {
	ctx    context.Context
	stream grpc.ServerStream
}

func (a gitDataChangedPathsServerStreamAdapter) Send(p *ChangedPath) error {
	return a.stream.SendMsg(p)
}
func (a gitDataChangedPathsServerStreamAdapter) Context() context.Context { return a.ctx }

type gitDataChangedPathsClientStreamAdapter struct {
	stream grpc.ClientStream
}

func (a gitDataChangedPathsClientStreamAdapter) Recv() (*ChangedPath, error) {
	p := new(ChangedPath)
	return p, a.stream.RecvMsg(p)
}

func (a gitDataChangedPathsClientStreamAdapter) Context() context.Context { return a.stream.Context() }

// RegisterGitDataServer registers handler on s under GitDataServiceName.
func RegisterGitDataServer(s grpc.ServiceRegistrar, h GitDataHandler) {
	s.RegisterService(&grpc.ServiceDesc{
		ServiceName: GitDataServiceName,
		HandlerType: (*GitDataHandler)(nil),
		Methods: []grpc.MethodDesc{
			{
				MethodName: "GetDiff",
				Handler:    gitDataGetDiffHandler,
			},
			{
				MethodName: "ListTree",
				Handler:    gitDataListTreeHandler,
			},
			{
				MethodName: "ListRefs",
				Handler:    gitDataListRefsHandler,
			},
			{
				MethodName: "GetCommitLog",
				Handler:    gitDataGetCommitLogHandler,
			},
			{
				MethodName: "InitRepo",
				Handler:    gitDataInitRepoHandler,
			},
			{
				MethodName: "MergeRefs",
				Handler:    gitDataMergeRefsHandler,
			},
			{
				MethodName: "DeleteRef",
				Handler:    gitDataDeleteRefHandler,
			},
			{
				MethodName: "CreateCommitAndUpdateRef",
				Handler:    gitDataCreateCommitAndUpdateRefHandler,
			},
			{
				MethodName: "BatchGetBlobs",
				Handler:    gitDataBatchGetBlobsHandler,
			},
			{
				MethodName: "BatchGetTrees",
				Handler:    gitDataBatchGetTreesHandler,
			},
			{
				MethodName: "BatchStat",
				Handler:    gitDataBatchStatHandler,
			},
		},
		Streams: []grpc.StreamDesc{
			{
				StreamName:    "GetBlob",
				ServerStreams: true,
				ClientStreams: false,
				Handler:       gitDataGetBlobHandler,
			},
			{
				StreamName:    "ListChangedPaths",
				ServerStreams: true,
				ClientStreams: false,
				Handler:       gitDataListChangedPathsHandler,
			},
		},
	}, h)
}

func gitDataGetDiffHandler(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
	in := new(GetDiffRequest)
	if err := dec(in); err != nil {
		return nil, err
	}
	invoke := func(callCtx context.Context, req any) (any, error) {
		r := req.(*GetDiffRequest)
		authedCtx, _, err := AuthorizeGitDataContext(callCtx, r.TenantID, r.RepoID)
		if err != nil {
			return nil, err
		}
		return srv.(GitDataHandler).GetDiff(authedCtx, r)
	}
	if interceptor == nil {
		return invoke(ctx, in)
	}
	info := &grpc.UnaryServerInfo{
		Server:     srv,
		FullMethod: GitDataGetDiffMethod,
	}
	return interceptor(ctx, in, info, invoke)
}

func gitDataListTreeHandler(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
	in := new(ListTreeRequest)
	if err := dec(in); err != nil {
		return nil, err
	}
	invoke := func(callCtx context.Context, req any) (any, error) {
		r := req.(*ListTreeRequest)
		authedCtx, _, err := AuthorizeGitDataContext(callCtx, r.TenantID, r.RepoID)
		if err != nil {
			return nil, err
		}
		return srv.(GitDataHandler).ListTree(authedCtx, r)
	}
	if interceptor == nil {
		return invoke(ctx, in)
	}
	info := &grpc.UnaryServerInfo{
		Server:     srv,
		FullMethod: GitDataListTreeMethod,
	}
	return interceptor(ctx, in, info, invoke)
}

func gitDataListRefsHandler(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
	in := new(ListRefsRequest)
	if err := dec(in); err != nil {
		return nil, err
	}
	invoke := func(callCtx context.Context, req any) (any, error) {
		r := req.(*ListRefsRequest)
		authedCtx, _, err := AuthorizeGitDataContext(callCtx, r.TenantID, r.RepoID)
		if err != nil {
			return nil, err
		}
		return srv.(GitDataHandler).ListRefs(authedCtx, r)
	}
	if interceptor == nil {
		return invoke(ctx, in)
	}
	info := &grpc.UnaryServerInfo{
		Server:     srv,
		FullMethod: GitDataListRefsMethod,
	}
	return interceptor(ctx, in, info, invoke)
}

func gitDataGetCommitLogHandler(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
	in := new(GetCommitLogRequest)
	if err := dec(in); err != nil {
		return nil, err
	}
	invoke := func(callCtx context.Context, req any) (any, error) {
		r := req.(*GetCommitLogRequest)
		authedCtx, _, err := AuthorizeGitDataContext(callCtx, r.TenantID, r.RepoID)
		if err != nil {
			return nil, err
		}
		return srv.(GitDataHandler).GetCommitLog(authedCtx, r)
	}
	if interceptor == nil {
		return invoke(ctx, in)
	}
	info := &grpc.UnaryServerInfo{
		Server:     srv,
		FullMethod: GitDataGetCommitLogMethod,
	}
	return interceptor(ctx, in, info, invoke)
}

func gitDataInitRepoHandler(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
	in := new(InitRepoRequest)
	if err := dec(in); err != nil {
		return nil, err
	}
	invoke := func(callCtx context.Context, req any) (any, error) {
		r := req.(*InitRepoRequest)
		authedCtx, _, err := AuthorizeGitDataContext(callCtx, r.TenantID, r.RepoID)
		if err != nil {
			return nil, err
		}
		return srv.(GitDataHandler).InitRepo(authedCtx, r)
	}
	if interceptor == nil {
		return invoke(ctx, in)
	}
	info := &grpc.UnaryServerInfo{
		Server:     srv,
		FullMethod: GitDataInitRepoMethod,
	}
	return interceptor(ctx, in, info, invoke)
}

func gitDataMergeRefsHandler(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
	in := new(MergeRefsRequest)
	if err := dec(in); err != nil {
		return nil, err
	}
	invoke := func(callCtx context.Context, req any) (any, error) {
		r := req.(*MergeRefsRequest)
		authedCtx, _, err := AuthorizeGitDataContext(callCtx, r.TenantID, r.RepoID)
		if err != nil {
			return nil, err
		}
		return srv.(GitDataHandler).MergeRefs(authedCtx, r)
	}
	if interceptor == nil {
		return invoke(ctx, in)
	}
	info := &grpc.UnaryServerInfo{
		Server:     srv,
		FullMethod: GitDataMergeRefsMethod,
	}
	return interceptor(ctx, in, info, invoke)
}

func gitDataDeleteRefHandler(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
	in := new(DeleteRefRequest)
	if err := dec(in); err != nil {
		return nil, err
	}
	invoke := func(callCtx context.Context, req any) (any, error) {
		r := req.(*DeleteRefRequest)
		authedCtx, _, err := AuthorizeGitDataContext(callCtx, r.TenantID, r.RepoID)
		if err != nil {
			return nil, err
		}
		return srv.(GitDataHandler).DeleteRef(authedCtx, r)
	}
	if interceptor == nil {
		return invoke(ctx, in)
	}
	info := &grpc.UnaryServerInfo{
		Server:     srv,
		FullMethod: GitDataDeleteRefMethod,
	}
	return interceptor(ctx, in, info, invoke)
}

func gitDataCreateCommitAndUpdateRefHandler(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
	in := new(CreateCommitAndUpdateRefRequest)
	if err := dec(in); err != nil {
		return nil, err
	}
	invoke := func(callCtx context.Context, req any) (any, error) {
		r := req.(*CreateCommitAndUpdateRefRequest)
		authedCtx, _, err := AuthorizeGitDataContext(callCtx, r.TenantID, r.RepoID)
		if err != nil {
			return nil, err
		}
		return srv.(GitDataHandler).CreateCommitAndUpdateRef(authedCtx, r)
	}
	if interceptor == nil {
		return invoke(ctx, in)
	}
	info := &grpc.UnaryServerInfo{
		Server:     srv,
		FullMethod: GitDataCreateCommitAndUpdateRefMethod,
	}
	return interceptor(ctx, in, info, invoke)
}

func gitDataBatchGetBlobsHandler(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
	in := new(BatchGetBlobsRequest)
	if err := dec(in); err != nil {
		return nil, err
	}
	invoke := func(callCtx context.Context, req any) (any, error) {
		r := req.(*BatchGetBlobsRequest)
		authedCtx, _, err := AuthorizeGitDataContext(callCtx, r.TenantID, r.RepoID)
		if err != nil {
			return nil, err
		}
		return srv.(GitDataHandler).BatchGetBlobs(authedCtx, r)
	}
	if interceptor == nil {
		return invoke(ctx, in)
	}
	info := &grpc.UnaryServerInfo{
		Server:     srv,
		FullMethod: GitDataBatchGetBlobsMethod,
	}
	return interceptor(ctx, in, info, invoke)
}

func gitDataBatchGetTreesHandler(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
	in := new(BatchGetTreesRequest)
	if err := dec(in); err != nil {
		return nil, err
	}
	invoke := func(callCtx context.Context, req any) (any, error) {
		r := req.(*BatchGetTreesRequest)
		authedCtx, _, err := AuthorizeGitDataContext(callCtx, r.TenantID, r.RepoID)
		if err != nil {
			return nil, err
		}
		return srv.(GitDataHandler).BatchGetTrees(authedCtx, r)
	}
	if interceptor == nil {
		return invoke(ctx, in)
	}
	info := &grpc.UnaryServerInfo{
		Server:     srv,
		FullMethod: GitDataBatchGetTreesMethod,
	}
	return interceptor(ctx, in, info, invoke)
}

func gitDataBatchStatHandler(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
	in := new(BatchStatRequest)
	if err := dec(in); err != nil {
		return nil, err
	}
	invoke := func(callCtx context.Context, req any) (any, error) {
		r := req.(*BatchStatRequest)
		authedCtx, _, err := AuthorizeGitDataContext(callCtx, r.TenantID, r.RepoID)
		if err != nil {
			return nil, err
		}
		return srv.(GitDataHandler).BatchStat(authedCtx, r)
	}
	if interceptor == nil {
		return invoke(ctx, in)
	}
	info := &grpc.UnaryServerInfo{
		Server:     srv,
		FullMethod: GitDataBatchStatMethod,
	}
	return interceptor(ctx, in, info, invoke)
}

func gitDataGetBlobHandler(srv any, stream grpc.ServerStream) error {
	in := new(GetBlobRequest)
	if err := stream.RecvMsg(in); err != nil {
		return err
	}
	authedCtx, _, err := AuthorizeGitDataContext(stream.Context(), in.TenantID, in.RepoID)
	if err != nil {
		return err
	}
	return srv.(GitDataHandler).GetBlob(authedCtx, in, gitDataBlobServerStreamAdapter{
		ctx:    authedCtx,
		stream: stream,
	})
}

func gitDataListChangedPathsHandler(srv any, stream grpc.ServerStream) error {
	in := new(ListChangedPathsRequest)
	if err := stream.RecvMsg(in); err != nil {
		return err
	}
	authedCtx, _, err := AuthorizeGitDataContext(stream.Context(), in.TenantID, in.RepoID)
	if err != nil {
		return err
	}
	return srv.(GitDataHandler).ListChangedPaths(authedCtx, in, gitDataChangedPathsServerStreamAdapter{
		ctx:    authedCtx,
		stream: stream,
	})
}

type grpcGitDataClient struct {
	cc grpc.ClientConnInterface
}

// NewGRPCGitDataClient returns a GitDataClient backed by a gRPC ClientConnInterface.
func NewGRPCGitDataClient(cc grpc.ClientConnInterface) GitDataClient {
	return &grpcGitDataClient{cc: cc}
}

func (c *grpcGitDataClient) GetDiff(ctx context.Context, req *GetDiffRequest, opts ...grpc.CallOption) (*GetDiffResponse, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "rpc: GetDiff request is nil")
	}
	outCtx, err := ensureGitDataOutgoingMetadata(ctx, req.TenantID, req.RepoID)
	if err != nil {
		return nil, err
	}
	out := new(GetDiffResponse)
	callOpts := append([]grpc.CallOption{grpc.ForceCodec(GitDataCodec())}, opts...)
	if err := c.cc.Invoke(outCtx, GitDataGetDiffMethod, req, out, callOpts...); err != nil {
		return nil, err
	}
	return out, nil
}

func (c *grpcGitDataClient) GetBlob(ctx context.Context, req *GetBlobRequest, opts ...grpc.CallOption) (GitDataBlobClientStream, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "rpc: GetBlob request is nil")
	}
	outCtx, err := ensureGitDataOutgoingMetadata(ctx, req.TenantID, req.RepoID)
	if err != nil {
		return nil, err
	}
	desc := &grpc.StreamDesc{
		StreamName:    "GetBlob",
		ServerStreams: true,
		ClientStreams: false,
	}
	callOpts := append([]grpc.CallOption{grpc.ForceCodec(GitDataCodec())}, opts...)
	cs, err := c.cc.NewStream(outCtx, desc, GitDataGetBlobMethod, callOpts...)
	if err != nil {
		return nil, err
	}
	if err := cs.SendMsg(req); err != nil {
		return nil, err
	}
	if err := cs.CloseSend(); err != nil {
		return nil, err
	}
	return gitDataBlobClientStreamAdapter{stream: cs}, nil
}

func (c *grpcGitDataClient) ListTree(ctx context.Context, req *ListTreeRequest, opts ...grpc.CallOption) (*ListTreeResponse, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "rpc: ListTree request is nil")
	}
	outCtx, err := ensureGitDataOutgoingMetadata(ctx, req.TenantID, req.RepoID)
	if err != nil {
		return nil, err
	}
	out := new(ListTreeResponse)
	callOpts := append([]grpc.CallOption{grpc.ForceCodec(GitDataCodec())}, opts...)
	if err := c.cc.Invoke(outCtx, GitDataListTreeMethod, req, out, callOpts...); err != nil {
		return nil, err
	}
	return out, nil
}

func (c *grpcGitDataClient) ListRefs(ctx context.Context, req *ListRefsRequest, opts ...grpc.CallOption) (*ListRefsResponse, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "rpc: ListRefs request is nil")
	}
	outCtx, err := ensureGitDataOutgoingMetadata(ctx, req.TenantID, req.RepoID)
	if err != nil {
		return nil, err
	}
	out := new(ListRefsResponse)
	callOpts := append([]grpc.CallOption{grpc.ForceCodec(GitDataCodec())}, opts...)
	if err := c.cc.Invoke(outCtx, GitDataListRefsMethod, req, out, callOpts...); err != nil {
		return nil, err
	}
	return out, nil
}

func (c *grpcGitDataClient) GetCommitLog(ctx context.Context, req *GetCommitLogRequest, opts ...grpc.CallOption) (*GetCommitLogResponse, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "rpc: GetCommitLog request is nil")
	}
	outCtx, err := ensureGitDataOutgoingMetadata(ctx, req.TenantID, req.RepoID)
	if err != nil {
		return nil, err
	}
	out := new(GetCommitLogResponse)
	callOpts := append([]grpc.CallOption{grpc.ForceCodec(GitDataCodec())}, opts...)
	if err := c.cc.Invoke(outCtx, GitDataGetCommitLogMethod, req, out, callOpts...); err != nil {
		return nil, err
	}
	return out, nil
}

func (c *grpcGitDataClient) InitRepo(ctx context.Context, req *InitRepoRequest, opts ...grpc.CallOption) (*InitRepoResponse, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "rpc: InitRepo request is nil")
	}
	outCtx, err := ensureGitDataOutgoingMetadata(ctx, req.TenantID, req.RepoID)
	if err != nil {
		return nil, err
	}
	out := new(InitRepoResponse)
	callOpts := append([]grpc.CallOption{grpc.ForceCodec(GitDataCodec())}, opts...)
	if err := c.cc.Invoke(outCtx, GitDataInitRepoMethod, req, out, callOpts...); err != nil {
		return nil, err
	}
	return out, nil
}

func (c *grpcGitDataClient) MergeRefs(ctx context.Context, req *MergeRefsRequest, opts ...grpc.CallOption) (*MergeRefsResponse, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "rpc: MergeRefs request is nil")
	}
	outCtx, err := ensureGitDataOutgoingMetadata(ctx, req.TenantID, req.RepoID)
	if err != nil {
		return nil, err
	}
	out := new(MergeRefsResponse)
	callOpts := append([]grpc.CallOption{grpc.ForceCodec(GitDataCodec())}, opts...)
	if err := c.cc.Invoke(outCtx, GitDataMergeRefsMethod, req, out, callOpts...); err != nil {
		return nil, err
	}
	return out, nil
}

func (c *grpcGitDataClient) DeleteRef(ctx context.Context, req *DeleteRefRequest, opts ...grpc.CallOption) (*DeleteRefResponse, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "rpc: DeleteRef request is nil")
	}
	outCtx, err := ensureGitDataOutgoingMetadata(ctx, req.TenantID, req.RepoID)
	if err != nil {
		return nil, err
	}
	out := new(DeleteRefResponse)
	callOpts := append([]grpc.CallOption{grpc.ForceCodec(GitDataCodec())}, opts...)
	if err := c.cc.Invoke(outCtx, GitDataDeleteRefMethod, req, out, callOpts...); err != nil {
		return nil, err
	}
	return out, nil
}

func (c *grpcGitDataClient) ListChangedPaths(ctx context.Context, req *ListChangedPathsRequest, opts ...grpc.CallOption) (GitDataChangedPathsClientStream, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "rpc: ListChangedPaths request is nil")
	}
	outCtx, err := ensureGitDataOutgoingMetadata(ctx, req.TenantID, req.RepoID)
	if err != nil {
		return nil, err
	}
	desc := &grpc.StreamDesc{
		StreamName:    "ListChangedPaths",
		ServerStreams: true,
		ClientStreams: false,
	}
	callOpts := append([]grpc.CallOption{grpc.ForceCodec(GitDataCodec())}, opts...)
	cs, err := c.cc.NewStream(outCtx, desc, GitDataListChangedPathsMethod, callOpts...)
	if err != nil {
		return nil, err
	}
	if err := cs.SendMsg(req); err != nil {
		return nil, err
	}
	if err := cs.CloseSend(); err != nil {
		return nil, err
	}
	return gitDataChangedPathsClientStreamAdapter{stream: cs}, nil
}

func (c *grpcGitDataClient) CreateCommitAndUpdateRef(ctx context.Context, req *CreateCommitAndUpdateRefRequest, opts ...grpc.CallOption) (*CreateCommitAndUpdateRefResponse, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "rpc: CreateCommitAndUpdateRef request is nil")
	}
	outCtx, err := ensureGitDataOutgoingMetadata(ctx, req.TenantID, req.RepoID)
	if err != nil {
		return nil, err
	}
	out := new(CreateCommitAndUpdateRefResponse)
	callOpts := append([]grpc.CallOption{grpc.ForceCodec(GitDataCodec())}, opts...)
	if err := c.cc.Invoke(outCtx, GitDataCreateCommitAndUpdateRefMethod, req, out, callOpts...); err != nil {
		return nil, err
	}
	return out, nil
}

func (c *grpcGitDataClient) BatchGetBlobs(ctx context.Context, req *BatchGetBlobsRequest, opts ...grpc.CallOption) (*BatchGetBlobsResponse, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "rpc: BatchGetBlobs request is nil")
	}
	outCtx, err := ensureGitDataOutgoingMetadata(ctx, req.TenantID, req.RepoID)
	if err != nil {
		return nil, err
	}
	out := new(BatchGetBlobsResponse)
	callOpts := append([]grpc.CallOption{grpc.ForceCodec(GitDataCodec())}, opts...)
	if err := c.cc.Invoke(outCtx, GitDataBatchGetBlobsMethod, req, out, callOpts...); err != nil {
		return nil, err
	}
	return out, nil
}

func (c *grpcGitDataClient) BatchGetTrees(ctx context.Context, req *BatchGetTreesRequest, opts ...grpc.CallOption) (*BatchGetTreesResponse, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "rpc: BatchGetTrees request is nil")
	}
	outCtx, err := ensureGitDataOutgoingMetadata(ctx, req.TenantID, req.RepoID)
	if err != nil {
		return nil, err
	}
	out := new(BatchGetTreesResponse)
	callOpts := append([]grpc.CallOption{grpc.ForceCodec(GitDataCodec())}, opts...)
	if err := c.cc.Invoke(outCtx, GitDataBatchGetTreesMethod, req, out, callOpts...); err != nil {
		return nil, err
	}
	return out, nil
}

func (c *grpcGitDataClient) BatchStat(ctx context.Context, req *BatchStatRequest, opts ...grpc.CallOption) (*BatchStatResponse, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "rpc: BatchStat request is nil")
	}
	outCtx, err := ensureGitDataOutgoingMetadata(ctx, req.TenantID, req.RepoID)
	if err != nil {
		return nil, err
	}
	out := new(BatchStatResponse)
	callOpts := append([]grpc.CallOption{grpc.ForceCodec(GitDataCodec())}, opts...)
	if err := c.cc.Invoke(outCtx, GitDataBatchStatMethod, req, out, callOpts...); err != nil {
		return nil, err
	}
	return out, nil
}

func ensureGitDataOutgoingMetadata(ctx context.Context, tenantID, repoID string) (context.Context, error) {
	if md, ok := metadata.FromOutgoingContext(ctx); ok {
		if len(md.Get(HeaderTenantID)) > 0 || len(md.Get(HeaderRepoID)) > 0 {
			return ctx, nil
		}
	}
	return InjectGitDataMetadata(ctx, tenantID, repoID)
}
