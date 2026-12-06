package s3

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	awss3 "github.com/aws/aws-sdk-go-v2/service/s3"
)

type memPolicyS3API struct {
	objects   map[string][]byte
	lastCType string
}

func (m *memPolicyS3API) PutObject(_ context.Context, in *awss3.PutObjectInput, _ ...func(*awss3.Options)) (*awss3.PutObjectOutput, error) {
	data, err := io.ReadAll(in.Body)
	if err != nil {
		return nil, err
	}
	m.objects[*in.Key] = data
	m.lastCType = *in.ContentType
	return &awss3.PutObjectOutput{}, nil
}

func (m *memPolicyS3API) GetObject(_ context.Context, in *awss3.GetObjectInput, _ ...func(*awss3.Options)) (*awss3.GetObjectOutput, error) {
	data, ok := m.objects[*in.Key]
	if !ok {
		return nil, ErrNotFound
	}
	return &awss3.GetObjectOutput{Body: io.NopCloser(bytes.NewReader(data))}, nil
}

func (m *memPolicyS3API) HeadObject(_ context.Context, _ *awss3.HeadObjectInput, _ ...func(*awss3.Options)) (*awss3.HeadObjectOutput, error) {
	return &awss3.HeadObjectOutput{}, nil
}

func (m *memPolicyS3API) DeleteObject(_ context.Context, _ *awss3.DeleteObjectInput, _ ...func(*awss3.Options)) (*awss3.DeleteObjectOutput, error) {
	return &awss3.DeleteObjectOutput{}, nil
}

func (m *memPolicyS3API) ListObjectsV2(_ context.Context, _ *awss3.ListObjectsV2Input, _ ...func(*awss3.Options)) (*awss3.ListObjectsV2Output, error) {
	return &awss3.ListObjectsV2Output{}, nil
}

func TestRulesetPolicyKeyAndStoreRoundTrip(t *testing.T) {
	gotKey, err := RulesetPolicyKey(strings.ToUpper(testWasmSHA))
	if err != nil {
		t.Fatalf("RulesetPolicyKey: %v", err)
	}
	wantKey := "policies/" + testWasmSHA + ".json"
	if gotKey != wantKey {
		t.Fatalf("RulesetPolicyKey = %q, want %q", gotKey, wantKey)
	}
	if _, err := RulesetPolicyKey("not-a-sha"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("RulesetPolicyKey(invalid) = %v, want ErrInvalidInput", err)
	}

	api := &memPolicyS3API{objects: make(map[string][]byte)}
	store, err := NewStore(api, "test-bucket")
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	payload := []byte(`{"envelope_version":1,"alg":"EdDSA"}`)
	if err := store.PutRulesetPolicy(context.Background(), testWasmSHA, payload); err != nil {
		t.Fatalf("PutRulesetPolicy: %v", err)
	}
	if api.lastCType != contentTypeJSON {
		t.Fatalf("ContentType = %q, want %q", api.lastCType, contentTypeJSON)
	}
	got, err := store.GetRulesetPolicy(context.Background(), testWasmSHA)
	if err != nil {
		t.Fatalf("GetRulesetPolicy: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("GetRulesetPolicy = %q, want %q", got, payload)
	}
}
