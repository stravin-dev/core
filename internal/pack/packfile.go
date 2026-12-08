package pack

import (
	"bufio"
	"compress/zlib"
	"errors"
	"fmt"
	"io"
)

const (
	packFileStatBufSize   = 256
	packFileReadBufSize   = 4096
	deltaHeaderMaxVarints = 20 // two 64-bit varints at most 10 bytes each
	maxBaseCacheEntries   = 64
	maxBaseCacheBytes     = 4 << 20 // 4 MiB
)

// PackFile provides O(log N) random-access object stat and read operations over a
// single Git packfile v2 backed by an io.ReaderAt and its parsed .idx v2 index.
// It resolves OFS_DELTA chains directly by offset and delegates cross-pack REF_DELTA
// lookups to optional callbacks without scanning unrelated pack entries.
// PackFile is not safe for concurrent use by multiple goroutines.
type PackFile struct {
	r              io.ReaderAt
	size           int64
	idx            *Idx
	algo           HashAlgorithm
	limits         Limits
	baseCache      map[uint64]*Object
	baseCacheBytes int64
}

// NewPackFile creates a random-access PackFile reader over r (of byte length size)
// indexed by idx.
func NewPackFile(r io.ReaderAt, size int64, idx *Idx, limits Limits) *PackFile {
	return &PackFile{
		r:      r,
		size:   size,
		idx:    idx,
		algo:   idx.Algorithm(),
		limits: limits.withDefaults(),
	}
}

// Lookup returns the byte offset of oid in this packfile, if present in the index.
func (p *PackFile) Lookup(oid OID) (uint64, bool) {
	off, _, ok := p.idx.Lookup(oid)
	return off, ok
}

// StatAt returns the resolved Git object type and uncompressed byte size for the entry
// at offset without decompressing full base object payloads. For delta entries, only the
// delta header varints are inflated to read the target size, and base headers are walked
// without decompression to determine the underlying object type.
func (p *PackFile) StatAt(offset uint64, refStat func(OID) (ObjectType, int64, error)) (ObjectType, int64, error) {
	return p.statAtDepth(offset, 0, refStat)
}

func (p *PackFile) statAtDepth(offset uint64, depth int, refStat func(OID) (ObjectType, int64, error)) (ObjectType, int64, error) {
	if depth > p.limits.MaxDeltaDepth {
		return 0, 0, fmt.Errorf("delta depth %d exceeds max %d: %w", depth, p.limits.MaxDeltaDepth, ErrDeltaBomb)
	}
	br, err := p.readerAtOffset(offset, packFileStatBufSize)
	if err != nil {
		return 0, 0, err
	}
	typ, declaredSz, err := readEntryHeader(br)
	if err != nil {
		return 0, 0, fmt.Errorf("stat entry at %d: %w", offset, err)
	}
	if typ.IsBase() {
		return typ, declaredSz, nil
	}

	switch typ {
	case ObjOFSDelta:
		dist, err := readOFSDeltaDistance(br)
		if err != nil {
			return 0, 0, fmt.Errorf("stat ofs_delta at %d: %w", offset, err)
		}
		if dist == 0 || dist >= offset || offset-dist < packHeaderSize {
			return 0, 0, fmt.Errorf("invalid ofs_delta distance %d at %d: %w", dist, offset, ErrCorruptEntry)
		}
		targetSz, err := readZlibDeltaTargetSize(br)
		if err != nil {
			return 0, 0, fmt.Errorf("stat ofs_delta header at %d: %w", offset, err)
		}
		baseTyp, _, err := p.statAtDepth(offset-dist, depth+1, refStat)
		if err != nil {
			return 0, 0, err
		}
		return baseTyp, int64(targetSz), nil

	case ObjRefDelta:
		oidBuf := make([]byte, p.algo.Size())
		if _, err := io.ReadFull(br, oidBuf); err != nil {
			return 0, 0, fmt.Errorf("stat ref_delta base oid at %d: %w", offset, ErrCorruptEntry)
		}
		baseOID, err := OIDFromBytes(oidBuf)
		if err != nil {
			return 0, 0, fmt.Errorf("stat ref_delta base oid at %d: %w", offset, err)
		}
		targetSz, err := readZlibDeltaTargetSize(br)
		if err != nil {
			return 0, 0, fmt.Errorf("stat ref_delta header at %d: %w", offset, err)
		}
		if baseOff, _, ok := p.idx.Lookup(baseOID); ok {
			baseTyp, _, err := p.statAtDepth(baseOff, depth+1, refStat)
			if err != nil {
				return 0, 0, err
			}
			return baseTyp, int64(targetSz), nil
		}
		if refStat == nil {
			return 0, 0, fmt.Errorf("ref_delta base %s: %w", baseOID, ErrMissingBase)
		}
		baseTyp, _, err := refStat(baseOID)
		if err != nil {
			return 0, 0, err
		}
		return baseTyp, int64(targetSz), nil

	default:
		return 0, 0, fmt.Errorf("entry at %d type %d: %w", offset, typ, ErrInvalidObjectType)
	}
}

// ReadAt reads and reconstructs the Git object at offset. If maxBytes > 0 and the object's
// uncompressed size exceeds maxBytes, ReadAt returns ErrLimitExceeded before allocating or
// decompressing the full object payload.
func (p *PackFile) ReadAt(offset uint64, maxBytes int64, refRead func(OID, int64) (ObjectType, []byte, error)) (ObjectType, []byte, error) {
	return p.readAtDepth(offset, maxBytes, 0, refRead)
}

func (p *PackFile) readAtDepth(offset uint64, maxBytes int64, depth int, refRead func(OID, int64) (ObjectType, []byte, error)) (ObjectType, []byte, error) {
	if obj, ok := p.baseCache[offset]; ok {
		if maxBytes > 0 && int64(len(obj.Data)) > maxBytes {
			return 0, nil, fmt.Errorf("object size %d exceeds max %d: %w", len(obj.Data), maxBytes, ErrLimitExceeded)
		}
		return obj.Type, obj.Data, nil
	}
	if depth > p.limits.MaxDeltaDepth {
		return 0, nil, fmt.Errorf("delta depth %d exceeds max %d: %w", depth, p.limits.MaxDeltaDepth, ErrDeltaBomb)
	}

	effMax := p.limits.MaxObjectSize
	if maxBytes > 0 && maxBytes < effMax {
		effMax = maxBytes
	}

	br, err := p.readerAtOffset(offset, packFileReadBufSize)
	if err != nil {
		return 0, nil, err
	}
	typ, declaredSz, err := readEntryHeader(br)
	if err != nil {
		return 0, nil, fmt.Errorf("read entry at %d: %w", offset, err)
	}

	if typ.IsBase() {
		if declaredSz > effMax {
			return 0, nil, fmt.Errorf("object size %d exceeds max %d: %w", declaredSz, effMax, ErrLimitExceeded)
		}
		data, err := readZlibExact(br, declaredSz, effMax)
		if err != nil {
			return 0, nil, fmt.Errorf("inflate entry at %d: %w", offset, err)
		}
		if depth > 0 {
			p.cacheBase(offset, typ, data)
		}
		return typ, data, nil
	}

	switch typ {
	case ObjOFSDelta:
		dist, err := readOFSDeltaDistance(br)
		if err != nil {
			return 0, nil, fmt.Errorf("read ofs_delta at %d: %w", offset, err)
		}
		if dist == 0 || dist >= offset || offset-dist < packHeaderSize {
			return 0, nil, fmt.Errorf("invalid ofs_delta distance %d at %d: %w", dist, offset, ErrCorruptEntry)
		}
		delta, err := readZlibExact(br, declaredSz, p.limits.MaxObjectSize)
		if err != nil {
			return 0, nil, fmt.Errorf("inflate ofs_delta at %d: %w", offset, err)
		}
		targetSz, err := deltaTargetSize(delta)
		if err != nil {
			return 0, nil, err
		}
		if targetSz > uint64(effMax) {
			return 0, nil, fmt.Errorf("delta target size %d exceeds max %d: %w", targetSz, effMax, ErrLimitExceeded)
		}
		baseTyp, baseData, err := p.readAtDepth(offset-dist, p.limits.MaxObjectSize, depth+1, refRead)
		if err != nil {
			return 0, nil, err
		}
		out, err := ApplyDelta(baseData, delta, effMax)
		if err != nil {
			return 0, nil, err
		}
		if depth > 0 {
			p.cacheBase(offset, baseTyp, out)
		}
		return baseTyp, out, nil

	case ObjRefDelta:
		oidBuf := make([]byte, p.algo.Size())
		if _, err := io.ReadFull(br, oidBuf); err != nil {
			return 0, nil, fmt.Errorf("read ref_delta base oid at %d: %w", offset, ErrCorruptEntry)
		}
		baseOID, err := OIDFromBytes(oidBuf)
		if err != nil {
			return 0, nil, fmt.Errorf("read ref_delta base oid at %d: %w", offset, err)
		}
		delta, err := readZlibExact(br, declaredSz, p.limits.MaxObjectSize)
		if err != nil {
			return 0, nil, fmt.Errorf("inflate ref_delta at %d: %w", offset, err)
		}
		targetSz, err := deltaTargetSize(delta)
		if err != nil {
			return 0, nil, err
		}
		if targetSz > uint64(effMax) {
			return 0, nil, fmt.Errorf("delta target size %d exceeds max %d: %w", targetSz, effMax, ErrLimitExceeded)
		}
		var (
			baseTyp  ObjectType
			baseData []byte
		)
		if baseOff, _, ok := p.idx.Lookup(baseOID); ok {
			baseTyp, baseData, err = p.readAtDepth(baseOff, p.limits.MaxObjectSize, depth+1, refRead)
		} else if refRead != nil {
			baseTyp, baseData, err = refRead(baseOID, p.limits.MaxObjectSize)
		} else {
			err = fmt.Errorf("ref_delta base %s: %w", baseOID, ErrMissingBase)
		}
		if err != nil {
			return 0, nil, err
		}
		out, err := ApplyDelta(baseData, delta, effMax)
		if err != nil {
			return 0, nil, err
		}
		if depth > 0 {
			p.cacheBase(offset, baseTyp, out)
		}
		return baseTyp, out, nil

	default:
		return 0, nil, fmt.Errorf("entry at %d type %d: %w", offset, typ, ErrInvalidObjectType)
	}
}

func (p *PackFile) readerAtOffset(offset uint64, bufSize int) (*bufio.Reader, error) {
	if offset < packHeaderSize || int64(offset) >= p.size {
		return nil, fmt.Errorf("pack offset %d out of range (size %d): %w", offset, p.size, ErrCorruptEntry)
	}
	sr := io.NewSectionReader(p.r, int64(offset), p.size-int64(offset))
	return bufio.NewReaderSize(sr, bufSize), nil
}

func (p *PackFile) cacheBase(offset uint64, typ ObjectType, data []byte) {
	if len(p.baseCache) >= maxBaseCacheEntries || p.baseCacheBytes+int64(len(data)) > maxBaseCacheBytes {
		return
	}
	if p.baseCache == nil {
		p.baseCache = make(map[uint64]*Object)
	}
	p.baseCache[offset] = &Object{Type: typ, Data: data}
	p.baseCacheBytes += int64(len(data))
}

func readZlibExact(r io.Reader, declaredSz, maxObjSz int64) ([]byte, error) {
	if declaredSz < 0 {
		return nil, fmt.Errorf("negative object size %d: %w", declaredSz, ErrCorruptEntry)
	}
	if maxObjSz > 0 && declaredSz > maxObjSz {
		return nil, fmt.Errorf("object size %d exceeds max %d: %w", declaredSz, maxObjSz, ErrLimitExceeded)
	}
	zr, err := zlib.NewReader(r)
	if err != nil {
		return nil, fmt.Errorf("zlib open: %w", ErrCorruptEntry)
	}
	defer func() {
		_ = zr.Close()
	}()

	data := make([]byte, declaredSz)
	if _, err := io.ReadFull(zr, data); err != nil {
		return nil, fmt.Errorf("zlib inflate: %w", ErrCorruptEntry)
	}
	var extra [1]byte
	if n, err := zr.Read(extra[:]); n > 0 || (err != nil && !errors.Is(err, io.EOF)) {
		return nil, fmt.Errorf("zlib inflated length mismatch: %w", ErrCorruptEntry)
	}
	return data, nil
}

func readZlibDeltaTargetSize(r io.Reader) (uint64, error) {
	zr, err := zlib.NewReader(r)
	if err != nil {
		return 0, fmt.Errorf("zlib open delta header: %w", ErrCorruptEntry)
	}
	defer func() {
		_ = zr.Close()
	}()

	var hdr [deltaHeaderMaxVarints]byte
	n, err := io.ReadFull(zr, hdr[:])
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return 0, fmt.Errorf("zlib read delta header: %w", ErrCorruptEntry)
	}
	return deltaTargetSize(hdr[:n])
}

func deltaTargetSize(delta []byte) (uint64, error) {
	_, n, err := readDeltaVarint(delta)
	if err != nil {
		return 0, fmt.Errorf("delta source size: %w", err)
	}
	targetSz, _, err := readDeltaVarint(delta[n:])
	if err != nil {
		return 0, fmt.Errorf("delta target size: %w", err)
	}
	return targetSz, nil
}
