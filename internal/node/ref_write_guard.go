package node

import (
	"context"
	"fmt"
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"stravin.dev/core/internal/hooks/wasm"
	"stravin.dev/core/internal/pack"
	"stravin.dev/core/internal/storage/ddb"
	"stravin.dev/core/internal/tenant"
)

const (
	// GateRefPrefix is the speculative merge ref namespace restricted exclusively to svc:stravin-gate.
	GateRefPrefix = "refs/stravin/gate/"
	// ServiceActorGate is the Stravin Gate service principal identity.
	ServiceActorGate = "svc:stravin-gate"
	// ServiceActorReview is the Stravin Review service principal identity.
	ServiceActorReview = "svc:stravin-review"
)

// validateGateRefWriteAuthorization enforces ADR-0007 §0.1: speculative refs under
// refs/stravin/gate/* are writable exclusively by svc:stravin-gate.
func validateGateRefWriteAuthorization(cmds []ddb.RefUpdate, actorID string) error {
	actor := strings.TrimSpace(actorID)
	for _, c := range cmds {
		if strings.HasPrefix(c.RefName, GateRefPrefix) && actor != ServiceActorGate {
			return fmt.Errorf("refs/stravin/gate/* writes are restricted to %s (got %q for %s)", ServiceActorGate, actor, c.RefName)
		}
	}
	return nil
}

type pushContextOptions struct {
	Repo              tenant.RepoKey
	Meta              ddb.RepoMeta
	ActorID           string
	Principal         *wasm.PrincipalClaims
	PushOptions       []string
	Operation         string
	GateAuthorization *wasm.GateAuthorization
	Updates           []ddb.RefUpdate
}

func buildWasmPushContextWithOptions(opts pushContextOptions) wasm.PushContext {
	updates := make([]wasm.RefUpdate, 0, len(opts.Updates))
	for _, c := range opts.Updates {
		oldOID, _ := pack.ParseOID(c.OldOID)
		newOID, _ := pack.ParseOID(c.NewOID)
		oldRaw, _ := oldOID.SHA1Bytes()
		newRaw, _ := newOID.SHA1Bytes()
		updates = append(updates, wasm.RefUpdate{
			Ref:       c.RefName,
			OldOID:    oldRaw,
			NewOID:    newRaw,
			OldOIDHex: c.OldOID,
			NewOIDHex: c.NewOID,
		})
	}

	ancestors := append([]string(nil), opts.Meta.AncestorOrgIDs...)
	directOrg := ""
	if len(ancestors) > 0 {
		directOrg = ancestors[len(ancestors)-1]
	}

	principal := opts.Principal.Clone()
	actorID := strings.TrimSpace(opts.ActorID)
	if actorID == "" && principal != nil {
		actorID = strings.TrimSpace(principal.ActorID)
	}

	var pushOpts []string
	if len(opts.PushOptions) > 0 {
		pushOpts = append([]string(nil), opts.PushOptions...)
	}

	return wasm.PushContext{
		TenantID:          string(opts.Repo.TenantID),
		RepoID:            string(opts.Repo.RepoID),
		OrgID:             directOrg,
		AncestorOrgIDs:    ancestors,
		DefaultBranch:     strings.TrimSpace(opts.Meta.DefaultBranch),
		ActorID:           actorID,
		Principal:         principal,
		PushOptions:       pushOpts,
		Operation:         opts.Operation,
		ObjectFormat:      string(opts.Meta.EffectiveObjectFormat()),
		GateAuthorization: opts.GateAuthorization,
		Updates:           updates,
	}
}

// evaluateRefWriteHooks runs the synchronous hook chain for gRPC ref-write paths
// (MergeRefs, DeleteRef, CreateCommitAndUpdateRef, AtomicRefCAS), records any
// rejection to the verdict outbox, and fails closed on any evaluation error or REJECT verdict.
func evaluateRefWriteHooks(
	ctx context.Context,
	engine HookEvaluator,
	outbox *VerdictOutbox,
	repo tenant.RepoKey,
	meta ddb.RepoMeta,
	traceParent string,
	pushCtx wasm.PushContext,
	reader wasm.ObjectReader,
) (wasm.PipelineResult, error) {
	if engine == nil || len(pushCtx.Updates) == 0 {
		return wasm.PipelineResult{Allowed: true}, nil
	}
	res, err := engine.EvaluatePush(ctx, pushCtx, reader)
	if err != nil {
		if outbox != nil {
			outbox.RecordRejection(ctx, repo, meta.RefShards, traceParent, pushCtx, res, fmt.Sprintf("hook error: %v", err))
		}
		return res, status.Errorf(codes.FailedPrecondition, "hook error: %v", err)
	}
	if !res.Allowed {
		rejectMsg := strings.TrimSpace(res.Message)
		if rejectMsg == "" {
			rejectMsg = fmt.Sprintf("rejected by hook %s", res.RejectedBy)
		}
		if outbox != nil {
			outbox.RecordRejection(ctx, repo, meta.RefShards, traceParent, pushCtx, res, rejectMsg)
		}
		return res, status.Errorf(codes.FailedPrecondition, "hook rejected (%s): %s", pushCtx.Operation, rejectMsg)
	}
	return res, nil
}
