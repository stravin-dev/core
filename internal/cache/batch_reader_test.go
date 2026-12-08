package cache_test

import (
	"bytes"
	"errors"
	"testing"

	"stravin.dev/core/internal/cache"
	"stravin.dev/core/internal/pack"
)

func TestObjectBatchReaderStatAndRead(t *testing.T) {
	c, err := cache.New(cache.Config{Root: t.TempDir()})
	if err != nil {
		t.Fatalf("cache.New: %v", err)
	}
	repo := mustRepoKey(t, "acme", "batch-reader-repo")

	blobA := []byte("alpha content")
	blobB := []byte("beta content longer payload")
	packBytes, idxBytes, parsed := buildTestPackAndIdx(t, []testPackEntry{
		{typ: pack.ObjBlob, data: blobA},
		{typ: pack.ObjBlob, data: blobB},
	})
	oidA := parsed.Entries[0].OID
	oidB := parsed.Entries[1].OID

	if err := c.InstallPack(repo, "pack01", packBytes, idxBytes); err != nil {
		t.Fatalf("InstallPack: %v", err)
	}

	handle, err := c.Pin(repo)
	if err != nil {
		t.Fatalf("Pin: %v", err)
	}
	defer handle.Release()

	br := handle.NewObjectBatchReader(pack.SHA1)
	defer func() {
		if err := br.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
	}()

	// Stat hits
	typ, sz, err := br.Stat(oidA)
	if err != nil || typ != pack.ObjBlob || sz != int64(len(blobA)) {
		t.Fatalf("Stat(oidA) = (%v, %d, %v), want (blob, %d, nil)", typ, sz, err, len(blobA))
	}

	// Read hits
	typ, data, err := br.Read(oidB, 0)
	if err != nil || typ != pack.ObjBlob || !bytes.Equal(data, blobB) {
		t.Fatalf("Read(oidB) = (%v, %q, %v), want (blob, %q, nil)", typ, data, err, blobB)
	}

	// Read maxBytes cap
	if _, _, err := br.Read(oidB, int64(len(blobB)-1)); !errors.Is(err, pack.ErrLimitExceeded) {
		t.Fatalf("Read(cap) err = %v, want ErrLimitExceeded", err)
	}

	// Miss
	missing := pack.ComputeOID(pack.ObjBlob, []byte("missing"))
	if _, _, err := br.Stat(missing); !errors.Is(err, pack.ErrObjectNotFound) {
		t.Fatalf("Stat(missing) err = %v, want ErrObjectNotFound", err)
	}
	if _, _, err := br.Read(missing, 0); !errors.Is(err, pack.ErrObjectNotFound) {
		t.Fatalf("Read(missing) err = %v, want ErrObjectNotFound", err)
	}
}
