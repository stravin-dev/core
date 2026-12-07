package pack

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
)

const (
	// DefaultListNewObjectsLimit is the default page size for ListNewObjects.
	DefaultListNewObjectsLimit = 1000
	// MaxListNewObjectsLimit is the upper bound per page for ListNewObjects.
	MaxListNewObjectsLimit = 10_000
	// DefaultCommitPageLimit is the default page size for ListNewCommitsPaged.
	DefaultCommitPageLimit = 1000
	// MaxCommitPageLimit is the upper bound per page for ListNewCommitsPaged.
	MaxCommitPageLimit = 5000
)

// ErrStopWalk is a sentinel error callers can return from WalkNewObjects callbacks to stop early.
var ErrStopWalk = errors.New("pack: stop walk")

// ObjectSizeResolver is an optional extension of BaseResolver that resolves an object's
// type and uncompressed byte size from index metadata without reading blob bytes.
type ObjectSizeResolver interface {
	ResolveSize(oid OID) (ObjectType, int64, error)
}

// NewObjectEntry describes a Git blob or tree newly introduced in the incoming pack,
// attributed to its path within the repository tree.
type NewObjectEntry struct {
	OID       OID
	Path      string
	Type      ObjectType
	Mode      uint32
	SizeBytes int64
}

// NewObjectPage holds a cursor-paged slice of newly introduced objects.
type NewObjectPage struct {
	Objects    []NewObjectEntry
	NextCursor string
	HasMore    bool
}

// CommitPage holds a cursor-paged slice of new commits.
type CommitPage struct {
	Commits    []CommitMeta
	NextCursor string
	HasMore    bool
}

type commitWalkKey struct {
	oldOID OID
	newOID OID
}

type commitWalkState struct {
	stopSet map[OID]struct{}
	visited map[OID]struct{}
	queue   []OID
	yielded int
	done    bool
}

// WalkNewObjects streams blobs newly introduced in r.pack with path attribution, mode,
// and size_bytes (from pack index metadata, never reading fallback blobs).
//
// Path attribution walks new tree objects rooted at new commits using a visited-tree-OID
// memo set, skipping any tree already in the repository (not in r.pack.Objects) or
// already visited in this push. On branch creation or multi-commit pushes in large repos,
// work is O(new tree entries), never scanning existing repository trees.
func (r *PackReader) WalkNewObjects(ctx context.Context, fn func(NewObjectEntry) error) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if r.pack == nil || len(r.pack.Objects) == 0 {
		return nil
	}

	commitOIDs := make([]OID, 0)
	for oid, obj := range r.pack.Objects {
		if obj != nil && obj.Type == ObjCommit {
			commitOIDs = append(commitOIDs, oid)
		}
	}
	sort.Slice(commitOIDs, func(i, j int) bool {
		return commitOIDs[i].Compare(commitOIDs[j]) < 0
	})

	visitedTrees := make(map[OID]struct{}, len(commitOIDs)*2)
	for _, cid := range commitOIDs {
		if err := ctx.Err(); err != nil {
			return err
		}
		obj := r.pack.Objects[cid]
		meta, err := ParseCommit(cid, obj.Data)
		if err != nil {
			return err
		}
		if err := r.walkNewTree(ctx, "", meta.TreeOID, 0, visitedTrees, fn); err != nil {
			if errors.Is(err, ErrStopWalk) {
				return nil
			}
			return err
		}
	}

	// Fallback: if a pack contains standalone new trees not referenced by any commit in the pack,
	// attribute their new blobs from root.
	if len(commitOIDs) == 0 {
		treeOIDs := make([]OID, 0)
		for oid, obj := range r.pack.Objects {
			if obj != nil && obj.Type == ObjTree {
				treeOIDs = append(treeOIDs, oid)
			}
		}
		sort.Slice(treeOIDs, func(i, j int) bool {
			return treeOIDs[i].Compare(treeOIDs[j]) < 0
		})
		for _, tid := range treeOIDs {
			if err := r.walkNewTree(ctx, "", tid, 0, visitedTrees, fn); err != nil {
				if errors.Is(err, ErrStopWalk) {
					return nil
				}
				return err
			}
		}
	}

	return nil
}

func (r *PackReader) walkNewTree(
	ctx context.Context,
	prefix string,
	treeOID OID,
	depth int,
	visitedTrees map[OID]struct{},
	fn func(NewObjectEntry) error,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if treeOID.IsZero() {
		return nil
	}
	if depth > MaxTreeDepth {
		return fmt.Errorf("tree depth %d exceeds max %d: %w", depth, MaxTreeDepth, ErrMaxTreeDepthExceeded)
	}
	if _, seen := visitedTrees[treeOID]; seen {
		return nil
	}
	// Only inspect trees that are new to the repository (present in the incoming pack).
	// Subtrees already in the repository are skipped in O(1) without touching fallback storage.
	treeObj, isNewTree := r.pack.Objects[treeOID]
	if !isNewTree || treeObj == nil || treeObj.Type != ObjTree {
		return nil
	}
	visitedTrees[treeOID] = struct{}{}

	// Scan raw Git tree entries directly without materializing []TreeEntry or
	// allocating path strings for existing repository objects that will be skipped.
	raw := treeObj.Data
	oidSize := DefaultHashAlgorithm(treeOID.Algorithm()).Size()
	pos := 0
	for pos < len(raw) {
		if err := ctx.Err(); err != nil {
			return err
		}
		space := bytes.IndexByte(raw[pos:], ' ')
		if space <= 0 {
			return fmt.Errorf("tree entry missing mode separator: %w", ErrCorruptEntry)
		}
		mode, ok := parseOctalModeBytes(raw[pos : pos+space])
		if !ok {
			return fmt.Errorf("tree entry invalid mode: %w", ErrCorruptEntry)
		}
		pos += space + 1

		nul := bytes.IndexByte(raw[pos:], 0)
		if nul <= 0 {
			return fmt.Errorf("tree entry missing name terminator: %w", ErrCorruptEntry)
		}
		nameBytes := raw[pos : pos+nul]
		pos += nul + 1

		if pos+oidSize > len(raw) {
			return fmt.Errorf("tree entry truncated OID: %w", ErrCorruptEntry)
		}
		oid, err := OIDFromBytes(raw[pos : pos+oidSize])
		if err != nil {
			return fmt.Errorf("tree entry invalid OID: %w", ErrCorruptEntry)
		}
		pos += oidSize

		obj, isNew := r.pack.Objects[oid]
		if !isNew || obj == nil {
			continue
		}
		if mode == 0o040000 {
			if _, seen := visitedTrees[oid]; seen {
				continue
			}
			fullPath := joinTreePath(prefix, string(nameBytes))
			if err := r.walkNewTree(ctx, fullPath, oid, depth+1, visitedTrees, fn); err != nil {
				return err
			}
			continue
		}
		fullPath := joinTreePath(prefix, string(nameBytes))
		sz := r.newObjectSize(oid, obj)
		if err := fn(NewObjectEntry{
			OID:       oid,
			Path:      fullPath,
			Type:      obj.Type,
			Mode:      mode,
			SizeBytes: sz,
		}); err != nil {
			return err
		}
	}
	return nil
}

func parseOctalModeBytes(b []byte) (uint32, bool) {
	if len(b) == 0 || len(b) > 10 {
		return 0, false
	}
	var v uint32
	for _, c := range b {
		if c < '0' || c > '7' {
			return 0, false
		}
		v = (v << 3) | uint32(c-'0')
	}
	return v, true
}

func (r *PackReader) newObjectSize(oid OID, obj *Object) int64 {
	if r.entrySizes != nil {
		if sz, ok := r.entrySizes[oid]; ok {
			return sz
		}
	}
	return int64(len(obj.Data))
}

// ListNewObjects returns a cursor-paged list of new objects in the incoming pack.
func (r *PackReader) ListNewObjects(ctx context.Context, cursor string, limit uint32) (NewObjectPage, error) {
	offset, err := parseDecimalCursor(cursor)
	if err != nil {
		return NewObjectPage{}, err
	}
	pageLimit := clampLimit(limit, DefaultListNewObjectsLimit, MaxListNewObjectsLimit)

	out := make([]NewObjectEntry, 0, min(pageLimit, 64))
	idx := 0
	hasMore := false

	err = r.WalkNewObjects(ctx, func(entry NewObjectEntry) error {
		if idx < offset {
			idx++
			return nil
		}
		if len(out) >= pageLimit {
			hasMore = true
			return ErrStopWalk
		}
		out = append(out, entry)
		idx++
		return nil
	})
	if err != nil {
		return NewObjectPage{}, err
	}

	nextCursor := ""
	if hasMore {
		nextCursor = strconv.Itoa(offset + len(out))
	}
	return NewObjectPage{
		Objects:    out,
		NextCursor: nextCursor,
		HasMore:    hasMore,
	}, nil
}

// ListNewCommitsPaged walks commits reachable from newOID but not oldOID across pages
// without a hard total commit cap, bounded by ctx deadline.
func (r *PackReader) ListNewCommitsPaged(ctx context.Context, oldOID, newOID OID, cursor string, limit uint32) (CommitPage, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return CommitPage{}, err
	}
	if newOID.IsZero() || oldOID == newOID {
		return CommitPage{}, nil
	}

	offset, err := parseDecimalCursor(cursor)
	if err != nil {
		return CommitPage{}, err
	}
	pageLimit := clampLimit(limit, DefaultCommitPageLimit, MaxCommitPageLimit)

	r.walkMu.Lock()
	defer r.walkMu.Unlock()

	state := r.getOrResetCommitWalkState(oldOID, newOID, offset)
	if state.done {
		return CommitPage{}, nil
	}

	// Advance past offset if resuming from a fresh state.
	for state.yielded < offset && len(state.queue) > 0 {
		if err := ctx.Err(); err != nil {
			return CommitPage{}, err
		}
		_, ok, stepErr := r.stepCommitWalk(state, newOID)
		if stepErr != nil {
			return CommitPage{}, stepErr
		}
		if ok {
			state.yielded++
		}
	}

	out := make([]CommitMeta, 0, min(pageLimit, 64))
	for len(out) < pageLimit && len(state.queue) > 0 {
		if err := ctx.Err(); err != nil {
			return CommitPage{}, err
		}
		meta, ok, stepErr := r.stepCommitWalk(state, newOID)
		if stepErr != nil {
			return CommitPage{}, stepErr
		}
		if ok {
			out = append(out, meta)
			state.yielded++
		}
	}

	hasMore := r.peekHasMoreCommits(state)
	if !hasMore {
		state.done = true
	}
	nextCursor := ""
	if hasMore {
		nextCursor = strconv.Itoa(state.yielded)
	}
	return CommitPage{
		Commits:    out,
		NextCursor: nextCursor,
		HasMore:    hasMore,
	}, nil
}

func (r *PackReader) getOrResetCommitWalkState(oldOID, newOID OID, offset int) *commitWalkState {
	if r.commitWalks == nil {
		r.commitWalks = make(map[commitWalkKey]*commitWalkState)
	}
	key := commitWalkKey{oldOID: oldOID, newOID: newOID}
	if st, ok := r.commitWalks[key]; ok && st.yielded == offset {
		return st
	}

	stopSet := make(map[OID]struct{})
	if !oldOID.IsZero() {
		stopSet[oldOID] = struct{}{}
		r.collectAncestors(oldOID, stopSet, maxAncestorScanLimit)
	}
	st := &commitWalkState{
		stopSet: stopSet,
		visited: make(map[OID]struct{}),
		queue:   []OID{newOID},
	}
	r.commitWalks[key] = st
	return st
}

func (r *PackReader) stepCommitWalk(state *commitWalkState, tipOID OID) (CommitMeta, bool, error) {
	curr := state.queue[0]
	state.queue = state.queue[1:]

	if curr.IsZero() {
		return CommitMeta{}, false, nil
	}
	if _, stop := state.stopSet[curr]; stop {
		return CommitMeta{}, false, nil
	}
	if _, seen := state.visited[curr]; seen {
		return CommitMeta{}, false, nil
	}
	state.visited[curr] = struct{}{}

	typ, raw, err := r.ReadObject(curr)
	if err != nil {
		if state.yielded > 0 && curr != tipOID {
			return CommitMeta{}, false, nil
		}
		return CommitMeta{}, false, fmt.Errorf("read commit %s: %w", curr, err)
	}
	if typ != ObjCommit {
		return CommitMeta{}, false, fmt.Errorf("object %s is %s, want commit: %w", curr, typ, ErrInvalidObjectType)
	}
	meta, err := ParseCommit(curr, raw)
	if err != nil {
		return CommitMeta{}, false, err
	}
	state.queue = append(state.queue, meta.Parents...)
	return meta, true, nil
}

func (r *PackReader) peekHasMoreCommits(state *commitWalkState) bool {
	for _, curr := range state.queue {
		if curr.IsZero() {
			continue
		}
		if _, stop := state.stopSet[curr]; stop {
			continue
		}
		if _, seen := state.visited[curr]; seen {
			continue
		}
		if _, err := r.readCommitExists(curr); err == nil {
			return true
		}
	}
	return false
}

func (r *PackReader) readCommitExists(oid OID) (bool, error) {
	if r.pack != nil {
		if obj, ok := r.pack.Objects[oid]; ok {
			return obj.Type == ObjCommit, nil
		}
	}
	if r.fallback != nil {
		typ, _, err := r.fallback.ResolveBase(oid)
		if err != nil {
			return false, err
		}
		return typ == ObjCommit, nil
	}
	return false, ErrObjectNotFound
}

func parseDecimalCursor(cursor string) (int, error) {
	if cursor == "" {
		return 0, nil
	}
	v, err := strconv.Atoi(cursor)
	if err != nil || v < 0 {
		return 0, fmt.Errorf("invalid cursor %q: %w", cursor, ErrCorruptEntry)
	}
	return v, nil
}

func clampLimit(limit uint32, def, maxVal int) int {
	if limit == 0 {
		return def
	}
	if int(limit) > maxVal {
		return maxVal
	}
	return int(limit)
}
