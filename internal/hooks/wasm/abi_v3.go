package wasm

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/tetratelabs/wazero/api"
)

const (
	maxCursorBytes     = 256
	maxDescriptorBytes = 256 << 10 // 256 KiB
)

type wireTreeChangeV3 struct {
	Path         string     `json:"path"`
	Kind         ChangeKind `json:"kind"`
	OldMode      uint32     `json:"old_mode,omitempty"`
	NewMode      uint32     `json:"new_mode,omitempty"`
	OldOID       string     `json:"old_oid,omitempty"`
	NewOID       string     `json:"new_oid,omitempty"`
	SizeBytes    int64      `json:"size_bytes"`
	OldSizeBytes int64      `json:"old_size_bytes,omitempty"`
	NewSizeBytes int64      `json:"new_size_bytes,omitempty"`
}

type wireCommitPageV3 struct {
	Commits    []wireCommitMeta `json:"commits"`
	NextCursor string           `json:"next_cursor,omitempty"`
	HasMore    bool             `json:"has_more"`
}

func readGuestString(mem api.Memory, ptr, length, maxLen uint32) (string, bool) {
	if length == 0 {
		return "", true
	}
	if mem == nil || length > maxLen {
		return "", false
	}
	raw, ok := mem.Read(ptr, length)
	if !ok {
		return "", false
	}
	return string(raw), true
}

func marshalTreeChangesWireV3(changes []TreeChange) ([]byte, error) {
	wire := make([]wireTreeChangeV3, 0, len(changes))
	for _, ch := range changes {
		sz := ch.NewSize
		if ch.Kind == ChangeDelete {
			sz = ch.OldSize
		}
		wire = append(wire, wireTreeChangeV3{
			Path:         ch.Path,
			Kind:         ch.Kind,
			OldMode:      ch.OldMode,
			NewMode:      ch.NewMode,
			OldOID:       ch.EffectiveOldOIDHex(),
			NewOID:       ch.EffectiveNewOIDHex(),
			SizeBytes:    sz,
			OldSizeBytes: ch.OldSize,
			NewSizeBytes: ch.NewSize,
		})
	}
	return json.Marshal(wire)
}

func marshalCommitPageWireV3(page CommitPage) ([]byte, error) {
	commits := make([]wireCommitMeta, 0, len(page.Commits))
	for _, c := range page.Commits {
		commits = append(commits, wireCommitMeta{
			OID:       c.EffectiveOIDHex(),
			TreeOID:   c.EffectiveTreeOIDHex(),
			Parents:   c.EffectiveParentHexes(),
			Author:    c.Author,
			Committer: c.Committer,
			Message:   c.Message,
		})
	}
	return json.Marshal(wireCommitPageV3{
		Commits:    commits,
		NextCursor: page.NextCursor,
		HasMore:    page.HasMore,
	})
}

// hostListNewObjectsV3 implements stravin.list_new_objects_v3(cursorPtr, cursorLen, limit, outPtr, outCap).
func hostListNewObjectsV3(ctx context.Context, mod api.Module, cursorPtr, cursorLen, limit, outPtr, outCap uint32) int32 {
	st, ok := stateFromContext(ctx)
	if !ok {
		return abiErrGeneric
	}
	if err := st.reader.chargeHostCall(); err != nil {
		return abiErrBudgetExceeded
	}
	mem := mod.Memory()
	cursor, ok := readGuestString(mem, cursorPtr, cursorLen, maxCursorBytes)
	if !ok {
		return abiErrGeneric
	}
	objReader, ok := st.reader.inner.(NewObjectReader)
	if !ok {
		return abiErrNotSupported
	}
	page, err := objReader.ListNewObjects(ctx, cursor, limit)
	if err != nil {
		if errors.Is(err, ErrBudgetExceeded) || errors.Is(err, context.DeadlineExceeded) {
			return abiErrBudgetExceeded
		}
		return abiErrGeneric
	}
	raw, err := json.Marshal(page)
	if err != nil {
		return abiErrGeneric
	}
	return writeGuestBytes(mem, outPtr, outCap, raw)
}

// hostEvaluateContentRulesV3 implements stravin.evaluate_content_rules_v3(descPtr, descLen, outPtr, outCap).
func hostEvaluateContentRulesV3(ctx context.Context, mod api.Module, descPtr, descLen, outPtr, outCap uint32) int32 {
	st, ok := stateFromContext(ctx)
	if !ok {
		return abiErrGeneric
	}
	if err := st.reader.chargeHostCall(); err != nil {
		return abiErrBudgetExceeded
	}
	mem := mod.Memory()
	if mem == nil || descLen == 0 || descLen > maxDescriptorBytes {
		return abiErrGeneric
	}
	descBytes, ok := mem.Read(descPtr, descLen)
	if !ok {
		return abiErrGeneric
	}
	var desc ContentRuleDescriptor
	if err := json.Unmarshal(descBytes, &desc); err != nil {
		return abiErrGeneric
	}
	compiled, err := CompileContentRules(desc)
	if err != nil {
		return abiErrGeneric
	}
	objReader, ok := st.reader.inner.(NewObjectReader)
	if !ok {
		return abiErrNotSupported
	}
	pool := st.contentPool
	if pool == nil {
		pool = NewContentPool(ContentPoolConfig{})
	}
	var budget time.Duration
	if desc.BudgetMS > 0 {
		budget = time.Duration(desc.BudgetMS) * time.Millisecond
	}
	res, err := pool.RunContentPass(ctx, budget, desc.IsProtectedRef, compiled.RuleIDs(), func(runCtx context.Context) (ContentEvalResult, error) {
		return compiled.EvaluateStream(runCtx, objReader.WalkNewObjects)
	})
	if err != nil {
		if errors.Is(err, ErrInlineEvaluationBudgetExceeded) || errors.Is(err, context.DeadlineExceeded) {
			return abiErrBudgetExceeded
		}
		return abiErrGeneric
	}
	raw, err := json.Marshal(res)
	if err != nil {
		return abiErrGeneric
	}
	return writeGuestBytes(mem, outPtr, outCap, raw)
}

// hostDiffTreeV3 implements stravin.diff_tree_v3(oldTreePtr, oldTreeLen, newTreePtr, newTreeLen, limit, outPtr, outCap).
func hostDiffTreeV3(ctx context.Context, mod api.Module, oldTreePtr, oldTreeLen, newTreePtr, newTreeLen, limit, outPtr, outCap uint32) int32 {
	st, ok := stateFromContext(ctx)
	if !ok {
		return abiErrGeneric
	}
	mem := mod.Memory()
	objFmt := st.pushCtx.EffectiveObjectFormat()
	oldHex, ok := readFlexOID(mem, oldTreePtr, oldTreeLen, objFmt)
	if !ok {
		return abiErrGeneric
	}
	newHex, ok := readFlexOID(mem, newTreePtr, newTreeLen, objFmt)
	if !ok {
		return abiErrGeneric
	}
	changes, err := st.reader.DiffTreeByHex(ctx, oldHex, newHex, limit)
	if err != nil {
		if errors.Is(err, ErrBudgetExceeded) || errors.Is(err, context.DeadlineExceeded) {
			return abiErrBudgetExceeded
		}
		return abiErrGeneric
	}
	raw, err := marshalTreeChangesWireV3(changes)
	if err != nil {
		return abiErrGeneric
	}
	return writeGuestBytes(mem, outPtr, outCap, raw)
}

// hostListNewCommitsV3 implements stravin.list_new_commits_v3(oldOIDPtr, oldOIDLen, newOIDPtr, newOIDLen, cursorPtr, cursorLen, limit, outPtr, outCap).
func hostListNewCommitsV3(ctx context.Context, mod api.Module, oldOIDPtr, oldOIDLen, newOIDPtr, newOIDLen, cursorPtr, cursorLen, limit, outPtr, outCap uint32) int32 {
	st, ok := stateFromContext(ctx)
	if !ok {
		return abiErrGeneric
	}
	if err := st.reader.chargeHostCall(); err != nil {
		return abiErrBudgetExceeded
	}
	mem := mod.Memory()
	objFmt := st.pushCtx.EffectiveObjectFormat()
	oldHex, ok := readFlexOID(mem, oldOIDPtr, oldOIDLen, objFmt)
	if !ok {
		return abiErrGeneric
	}
	newHex, ok := readFlexOID(mem, newOIDPtr, newOIDLen, objFmt)
	if !ok {
		return abiErrGeneric
	}
	cursor, ok := readGuestString(mem, cursorPtr, cursorLen, maxCursorBytes)
	if !ok {
		return abiErrGeneric
	}
	pagedReader, ok := st.reader.inner.(PagedCommitReader)
	if !ok {
		return abiErrNotSupported
	}
	page, err := pagedReader.ListNewCommitsPaged(ctx, oldHex, newHex, cursor, limit)
	if err != nil {
		if errors.Is(err, ErrBudgetExceeded) || errors.Is(err, context.DeadlineExceeded) {
			return abiErrBudgetExceeded
		}
		return abiErrGeneric
	}
	raw, err := marshalCommitPageWireV3(page)
	if err != nil {
		return abiErrGeneric
	}
	return writeGuestBytes(mem, outPtr, outCap, raw)
}

// hostGetSignatureStatusV3 implements stravin.get_signature_status_v3(commitOIDPtr, commitOIDLen, outPtr, outCap).
func hostGetSignatureStatusV3(ctx context.Context, mod api.Module, commitOIDPtr, commitOIDLen, outPtr, outCap uint32) int32 {
	st, ok := stateFromContext(ctx)
	if !ok {
		return abiErrGeneric
	}
	if err := st.reader.chargeHostCall(); err != nil {
		return abiErrBudgetExceeded
	}
	mem := mod.Memory()
	commitHex, ok := readFlexOID(mem, commitOIDPtr, commitOIDLen, st.pushCtx.EffectiveObjectFormat())
	if !ok {
		return abiErrGeneric
	}
	sigReader, ok := st.reader.inner.(SignatureStatusReader)
	if !ok {
		return abiErrNotSupported
	}
	pool := st.contentPool
	if pool == nil {
		pool = NewContentPool(ContentPoolConfig{})
	}
	if err := pool.Acquire(ctx); err != nil {
		res := SignatureResult{CommitOID: commitHex, Status: SignatureUnknown, Reason: "content pool busy or budget exceeded"}
		raw, _ := json.Marshal(res)
		return writeGuestBytes(mem, outPtr, outCap, raw)
	}
	defer pool.Release()

	res, err := sigReader.GetSignatureStatus(ctx, commitHex)
	if err != nil {
		res = SignatureResult{CommitOID: commitHex, Status: SignatureUnknown, Reason: err.Error()}
	}
	raw, err := json.Marshal(res)
	if err != nil {
		return abiErrGeneric
	}
	return writeGuestBytes(mem, outPtr, outCap, raw)
}
