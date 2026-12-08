package cache

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"stravin.dev/core/internal/pack"
)

const (
	looseHeaderMaxBytes = 64
	defaultMaxRefDepth  = 50
)

type batchPackSlot struct {
	packID    string
	idxLoaded bool
	idx       *pack.Idx
	file      *os.File
	pf        *pack.PackFile
}

// ObjectBatchReader performs batched, pure-Go random-access object stat and read
// operations against a single pinned RepoHandle without spawning git subprocesses.
// Parsed .idx indexes are reused from Cache's idxCache, and .pack files are opened
// lazily at most once per batch. Callers must call Close when finished.
// ObjectBatchReader is not safe for concurrent use by multiple goroutines.
type ObjectBatchReader struct {
	handle  *RepoHandle
	packDir string
	algo    pack.HashAlgorithm
	limits  pack.Limits
	slots   []batchPackSlot
}

// NewObjectBatchReader creates a batch object reader bound to this pinned RepoHandle.
// The caller must keep the RepoHandle pinned until Close is called.
func (h *RepoHandle) NewObjectBatchReader(algo pack.HashAlgorithm) *ObjectBatchReader {
	algo = pack.DefaultHashAlgorithm(algo)
	packIDs := h.cache.CachedPackIDs(h.repo)
	slots := make([]batchPackSlot, len(packIDs))
	for i, id := range packIDs {
		slots[i] = batchPackSlot{packID: id}
	}
	return &ObjectBatchReader{
		handle:  h,
		packDir: filepath.Join(h.path, "objects", "pack"),
		algo:    algo,
		limits:  h.cache.packLimits,
		slots:   slots,
	}
}

// Close closes any packfile descriptors opened during the batch.
func (r *ObjectBatchReader) Close() error {
	var firstErr error
	for i := range r.slots {
		if r.slots[i].file != nil {
			if err := r.slots[i].file.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
			r.slots[i].file = nil
			r.slots[i].pf = nil
		}
	}
	return firstErr
}

// Stat returns the Git object type and uncompressed byte size for oid without
// decompressing base object payloads.
func (r *ObjectBatchReader) Stat(oid pack.OID) (pack.ObjectType, int64, error) {
	return r.statDepth(oid, 0)
}

func (r *ObjectBatchReader) statDepth(oid pack.OID, depth int) (pack.ObjectType, int64, error) {
	maxDepth := r.limits.MaxDeltaDepth
	if maxDepth <= 0 {
		maxDepth = defaultMaxRefDepth
	}
	if depth > maxDepth {
		return 0, 0, fmt.Errorf("cross-pack delta depth %d exceeds max %d: %w", depth, maxDepth, pack.ErrDeltaBomb)
	}
	for i := range r.slots {
		idx := r.loadSlotIdx(&r.slots[i])
		if idx == nil {
			continue
		}
		off, _, ok := idx.Lookup(oid)
		if !ok {
			continue
		}
		pf, err := r.openSlotPack(&r.slots[i])
		if err != nil {
			return 0, 0, err
		}
		return pf.StatAt(off, func(baseOID pack.OID) (pack.ObjectType, int64, error) {
			return r.statDepth(baseOID, depth+1)
		})
	}
	return statLooseObject(r.handle.path, oid)
}

// Read returns the Git object type and uncompressed payload for oid.
// If maxBytes > 0 and the object's size exceeds maxBytes, Read returns pack.ErrLimitExceeded
// before allocating or decompressing the full object payload.
func (r *ObjectBatchReader) Read(oid pack.OID, maxBytes int64) (pack.ObjectType, []byte, error) {
	return r.readDepth(oid, maxBytes, 0)
}

func (r *ObjectBatchReader) readDepth(oid pack.OID, maxBytes int64, depth int) (pack.ObjectType, []byte, error) {
	maxDepth := r.limits.MaxDeltaDepth
	if maxDepth <= 0 {
		maxDepth = defaultMaxRefDepth
	}
	if depth > maxDepth {
		return 0, nil, fmt.Errorf("cross-pack delta depth %d exceeds max %d: %w", depth, maxDepth, pack.ErrDeltaBomb)
	}
	for i := range r.slots {
		idx := r.loadSlotIdx(&r.slots[i])
		if idx == nil {
			continue
		}
		off, _, ok := idx.Lookup(oid)
		if !ok {
			continue
		}
		pf, err := r.openSlotPack(&r.slots[i])
		if err != nil {
			return 0, nil, err
		}
		return pf.ReadAt(off, maxBytes, func(baseOID pack.OID, baseMax int64) (pack.ObjectType, []byte, error) {
			return r.readDepth(baseOID, baseMax, depth+1)
		})
	}
	return readLooseObject(r.handle.path, oid, maxBytes)
}

func (r *ObjectBatchReader) loadSlotIdx(slot *batchPackSlot) *pack.Idx {
	if slot.idxLoaded {
		return slot.idx
	}
	slot.idxLoaded = true
	if cached, ok := r.handle.cache.getCachedIdx(r.handle.repo, slot.packID); ok && cached.Algorithm().Name() == r.algo.Name() {
		slot.idx = cached
		return cached
	}
	idxPath := filepath.Join(r.packDir, packFileBase(slot.packID)+".idx")
	data, err := os.ReadFile(idxPath) //nolint:gosec // path is derived from validated RepoKey and packID
	if err != nil {
		return nil
	}
	idx, err := pack.ParseIdxWithAlgorithm(data, r.algo)
	if err != nil {
		return nil
	}
	r.handle.cache.putCachedIdx(r.handle.repo, slot.packID, idx)
	slot.idx = idx
	return idx
}

func (r *ObjectBatchReader) openSlotPack(slot *batchPackSlot) (*pack.PackFile, error) {
	if slot.pf != nil {
		return slot.pf, nil
	}
	packPath := filepath.Join(r.packDir, packFileBase(slot.packID)+".pack")
	f, err := os.Open(packPath) //nolint:gosec // path is derived from validated RepoKey and packID
	if err != nil {
		return nil, fmt.Errorf("open pack %s: %w", slot.packID, err)
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("stat pack %s: %w", slot.packID, err)
	}
	slot.file = f
	slot.pf = pack.NewPackFile(f, fi.Size(), slot.idx, r.limits)
	return slot.pf, nil
}

func looseObjectPath(repoDir string, oid pack.OID) string {
	hexStr := oid.String()
	return filepath.Join(repoDir, "objects", hexStr[:2], hexStr[2:])
}

func statLooseObject(repoDir string, oid pack.OID) (pack.ObjectType, int64, error) {
	f, err := os.Open(looseObjectPath(repoDir, oid)) //nolint:gosec // path derived from validated RepoKey and hex OID
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, 0, fmt.Errorf("%s: %w", oid, pack.ErrObjectNotFound)
		}
		return 0, 0, err
	}
	defer func() { _ = f.Close() }()

	zr, err := zlib.NewReader(f)
	if err != nil {
		return 0, 0, fmt.Errorf("loose object %s zlib: %w", oid, pack.ErrCorruptEntry)
	}
	defer func() { _ = zr.Close() }()

	br := bufio.NewReaderSize(zr, looseHeaderMaxBytes)
	typ, size, err := parseLooseHeader(br)
	if err != nil {
		return 0, 0, fmt.Errorf("loose object %s: %w", oid, err)
	}
	return typ, size, nil
}

func readLooseObject(repoDir string, oid pack.OID, maxBytes int64) (pack.ObjectType, []byte, error) {
	f, err := os.Open(looseObjectPath(repoDir, oid)) //nolint:gosec // path derived from validated RepoKey and hex OID
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil, fmt.Errorf("%s: %w", oid, pack.ErrObjectNotFound)
		}
		return 0, nil, err
	}
	defer func() { _ = f.Close() }()

	zr, err := zlib.NewReader(f)
	if err != nil {
		return 0, nil, fmt.Errorf("loose object %s zlib: %w", oid, pack.ErrCorruptEntry)
	}
	defer func() { _ = zr.Close() }()

	br := bufio.NewReaderSize(zr, 4096)
	typ, size, err := parseLooseHeader(br)
	if err != nil {
		return 0, nil, fmt.Errorf("loose object %s: %w", oid, err)
	}
	if maxBytes > 0 && size > maxBytes {
		return 0, nil, fmt.Errorf("loose object %s size %d exceeds max %d: %w", oid, size, maxBytes, pack.ErrLimitExceeded)
	}
	data := make([]byte, size)
	if _, err := io.ReadFull(br, data); err != nil {
		return 0, nil, fmt.Errorf("loose object %s body: %w", oid, pack.ErrCorruptEntry)
	}
	return typ, data, nil
}

func parseLooseHeader(br *bufio.Reader) (pack.ObjectType, int64, error) {
	hdr, err := br.ReadBytes(0)
	if err != nil || len(hdr) > looseHeaderMaxBytes {
		return 0, 0, pack.ErrCorruptEntry
	}
	hdr = bytes.TrimSuffix(hdr, []byte{0})
	typeStr, sizeStr, ok := strings.Cut(string(hdr), " ")
	if !ok {
		return 0, 0, pack.ErrCorruptEntry
	}
	size, err := strconv.ParseInt(sizeStr, 10, 64)
	if err != nil || size < 0 {
		return 0, 0, pack.ErrCorruptEntry
	}
	switch typeStr {
	case "blob":
		return pack.ObjBlob, size, nil
	case "tree":
		return pack.ObjTree, size, nil
	case "commit":
		return pack.ObjCommit, size, nil
	case "tag":
		return pack.ObjTag, size, nil
	default:
		return 0, 0, pack.ErrInvalidObjectType
	}
}
