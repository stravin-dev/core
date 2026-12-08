package pack

import (
	"bytes"
	"errors"
	"testing"
)

func TestPackFileStatAndReadBaseAndDeltas(t *testing.T) {
	baseBlob := bytes.Repeat([]byte("hello world line\n"), 64)
	tail := []byte("appended tail\n")
	targetBlob := append(append([]byte(nil), baseBlob...), tail...)
	deltaBytes := buildDeltaCopyInsert(len(baseBlob), len(baseBlob), tail)

	baseOID := ComputeOID(ObjBlob, baseBlob)
	targetOID := ComputeOID(ObjBlob, targetBlob)

	// Measure exact byte length of entry 0 so ofsDist points back to entry 0.
	baseOnlyPack := buildRawPack(t, 2, []rawPackEntry{{typ: ObjBlob, data: baseBlob}})
	entry0Len := uint64(len(baseOnlyPack) - packHeaderSize - SHA1Size)

	// Pack 1: base blob + OFS_DELTA target blob
	pack1Bytes := buildRawPack(t, 2, []rawPackEntry{
		{typ: ObjBlob, data: baseBlob},
		{typ: ObjOFSDelta, ofsDist: entry0Len, data: deltaBytes},
	})
	parsed1, err := Parse(bytes.NewReader(pack1Bytes), ParseOptions{})
	if err != nil {
		t.Fatalf("Parse pack1: %v", err)
	}
	idx1Bytes, err := BuildIdx(parsed1)
	if err != nil {
		t.Fatalf("BuildIdx pack1: %v", err)
	}
	idx1, err := ParseIdx(idx1Bytes)
	if err != nil {
		t.Fatalf("ParseIdx pack1: %v", err)
	}

	pf1 := NewPackFile(bytes.NewReader(pack1Bytes), int64(len(pack1Bytes)), idx1, Limits{})

	// Stat & Read base blob
	baseOff, ok := pf1.Lookup(baseOID)
	if !ok {
		t.Fatalf("Lookup(baseOID) not found")
	}
	typ, sz, err := pf1.StatAt(baseOff, nil)
	if err != nil {
		t.Fatalf("StatAt(base): %v", err)
	}
	if typ != ObjBlob || sz != int64(len(baseBlob)) {
		t.Fatalf("StatAt(base) = (%v, %d), want (blob, %d)", typ, sz, len(baseBlob))
	}
	gotTyp, gotData, err := pf1.ReadAt(baseOff, 0, nil)
	if err != nil {
		t.Fatalf("ReadAt(base): %v", err)
	}
	if gotTyp != ObjBlob || !bytes.Equal(gotData, baseBlob) {
		t.Fatalf("ReadAt(base) mismatch: typ=%v len=%d", gotTyp, len(gotData))
	}

	// Stat & Read OFS_DELTA target blob
	targetOff, ok := pf1.Lookup(targetOID)
	if !ok {
		t.Fatalf("Lookup(targetOID) not found")
	}
	typ, sz, err = pf1.StatAt(targetOff, nil)
	if err != nil {
		t.Fatalf("StatAt(ofs_delta): %v", err)
	}
	if typ != ObjBlob || sz != int64(len(targetBlob)) {
		t.Fatalf("StatAt(ofs_delta) = (%v, %d), want (blob, %d)", typ, sz, len(targetBlob))
	}
	gotTyp, gotData, err = pf1.ReadAt(targetOff, 0, nil)
	if err != nil {
		t.Fatalf("ReadAt(ofs_delta): %v", err)
	}
	if gotTyp != ObjBlob || !bytes.Equal(gotData, targetBlob) {
		t.Fatalf("ReadAt(ofs_delta) mismatch: typ=%v len=%d", gotTyp, len(gotData))
	}

	// maxBytes cap on both base and delta returns ErrLimitExceeded
	if _, _, err := pf1.ReadAt(baseOff, int64(len(baseBlob)-1), nil); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("ReadAt(base, cap) err = %v, want ErrLimitExceeded", err)
	}
	if _, _, err := pf1.ReadAt(targetOff, int64(len(targetBlob)-1), nil); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("ReadAt(ofs_delta, cap) err = %v, want ErrLimitExceeded", err)
	}

	// Pack 2: thin REF_DELTA referencing baseOID in pack1
	pack2Bytes := buildRawPack(t, 2, []rawPackEntry{
		{typ: ObjRefDelta, refBase: baseOID, data: deltaBytes},
	})
	parsed2, err := Parse(bytes.NewReader(pack2Bytes), ParseOptions{
		BaseResolver: MapBaseResolver{baseOID: {OID: baseOID, Type: ObjBlob, Data: baseBlob}},
	})
	if err != nil {
		t.Fatalf("Parse pack2: %v", err)
	}
	idx2Bytes, err := BuildIdx(parsed2)
	if err != nil {
		t.Fatalf("BuildIdx pack2: %v", err)
	}
	idx2, err := ParseIdx(idx2Bytes)
	if err != nil {
		t.Fatalf("ParseIdx pack2: %v", err)
	}
	pf2 := NewPackFile(bytes.NewReader(pack2Bytes), int64(len(pack2Bytes)), idx2, Limits{})

	refOff, ok := pf2.Lookup(targetOID)
	if !ok {
		t.Fatalf("Lookup(ref_delta target) not found")
	}
	refStat := func(oid OID) (ObjectType, int64, error) {
		off, found := pf1.Lookup(oid)
		if !found {
			return 0, 0, ErrObjectNotFound
		}
		return pf1.StatAt(off, nil)
	}
	refRead := func(oid OID, maxBytes int64) (ObjectType, []byte, error) {
		off, found := pf1.Lookup(oid)
		if !found {
			return 0, nil, ErrObjectNotFound
		}
		return pf1.ReadAt(off, maxBytes, nil)
	}
	typ, sz, err = pf2.StatAt(refOff, refStat)
	if err != nil {
		t.Fatalf("StatAt(ref_delta): %v", err)
	}
	if typ != ObjBlob || sz != int64(len(targetBlob)) {
		t.Fatalf("StatAt(ref_delta) = (%v, %d), want (blob, %d)", typ, sz, len(targetBlob))
	}
	gotTyp, gotData, err = pf2.ReadAt(refOff, 0, refRead)
	if err != nil {
		t.Fatalf("ReadAt(ref_delta): %v", err)
	}
	if gotTyp != ObjBlob || !bytes.Equal(gotData, targetBlob) {
		t.Fatalf("ReadAt(ref_delta) mismatch: typ=%v len=%d", gotTyp, len(gotData))
	}
}
