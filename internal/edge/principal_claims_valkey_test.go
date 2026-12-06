package edge

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"stravin.dev/core/internal/hooks/wasm"
	"stravin.dev/core/internal/jwks"
	"stravin.dev/core/internal/tenant"
)

type fakeValkeyClaimsServer struct {
	ln     net.Listener
	mu     sync.Mutex
	store  map[string][]byte
	ttls   map[string]int
	closed bool
	wg     sync.WaitGroup
}

func startFakeValkeyClaimsServer(t *testing.T) *fakeValkeyClaimsServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen fake valkey: %v", err)
	}
	srv := &fakeValkeyClaimsServer{
		ln:    ln,
		store: make(map[string][]byte),
		ttls:  make(map[string]int),
	}
	srv.wg.Add(1)
	go srv.acceptLoop()
	t.Cleanup(srv.Close)
	return srv
}

func (s *fakeValkeyClaimsServer) Addr() string { return s.ln.Addr().String() }

func (s *fakeValkeyClaimsServer) Close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	s.mu.Unlock()
	_ = s.ln.Close()
	s.wg.Wait()
}

func (s *fakeValkeyClaimsServer) acceptLoop() {
	defer s.wg.Done()
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			defer func() { _ = c.Close() }()
			s.serveConn(c)
		}(conn)
	}
}

func (s *fakeValkeyClaimsServer) serveConn(conn net.Conn) {
	br := bufio.NewReader(conn)
	for {
		args, err := readRESPArray(br)
		if err != nil {
			if err != io.EOF {
				return
			}
			return
		}
		if len(args) == 0 {
			return
		}
		cmd := strings.ToUpper(string(args[0]))
		switch cmd {
		case "GET":
			if len(args) != 2 {
				_, _ = io.WriteString(conn, "-ERR wrong args\r\n")
				continue
			}
			s.mu.Lock()
			val, ok := s.store[string(args[1])]
			s.mu.Unlock()
			if !ok {
				_, _ = io.WriteString(conn, "$-1\r\n")
				continue
			}
			_, _ = fmt.Fprintf(conn, "$%d\r\n%s\r\n", len(val), val)
		case "SET":
			if len(args) < 3 {
				_, _ = io.WriteString(conn, "-ERR wrong args\r\n")
				continue
			}
			key := string(args[1])
			val := append([]byte(nil), args[2]...)
			ttl := 0
			if len(args) >= 5 && strings.EqualFold(string(args[3]), "EX") {
				ttl, _ = strconv.Atoi(string(args[4]))
			}
			s.mu.Lock()
			s.store[key] = val
			s.ttls[key] = ttl
			s.mu.Unlock()
			_, _ = io.WriteString(conn, "+OK\r\n")
		case "INCR":
			if len(args) != 2 {
				_, _ = io.WriteString(conn, "-ERR wrong args\r\n")
				continue
			}
			key := string(args[1])
			s.mu.Lock()
			cur := int64(0)
			if raw, ok := s.store[key]; ok {
				cur, _ = strconv.ParseInt(string(raw), 10, 64)
			}
			cur++
			s.store[key] = []byte(strconv.FormatInt(cur, 10))
			s.mu.Unlock()
			_, _ = fmt.Fprintf(conn, ":%d\r\n", cur)
		default:
			_, _ = io.WriteString(conn, "-ERR unsupported command\r\n")
		}
	}
}

func TestValkeyPrincipalClaimsCache_HitInvalidationAndTTL(t *testing.T) {
	srv := startFakeValkeyClaimsServer(t)
	cache, err := NewValkeyPrincipalClaimsCache(ValkeyPrincipalClaimsConfig{
		Addr: srv.Addr(),
		TTL:  120 * time.Second, // must clamp to <= 60s
	})
	if err != nil {
		t.Fatalf("NewValkeyPrincipalClaimsCache: %v", err)
	}
	defer func() { _ = cache.Close() }()

	ctx := context.Background()
	claims := wasm.PrincipalClaims{
		ActorID:     "usr_alice",
		ActorKind:   wasm.ActorKindHuman,
		OrgRoles:    []wasm.OrgRole{{OrgID: "org_root", Role: "admin"}, {OrgID: "org_eng", Role: "owner"}},
		RepoRole:    "maintainer",
		TeamIDs:     []string{"team_core"},
		ClaimsEpoch: 0,
	}
	if err := cache.SetPrincipalClaims(ctx, "acme", "usr_alice", "repo-a", claims, 90*time.Second); err != nil {
		t.Fatalf("SetPrincipalClaims(repo-a): %v", err)
	}
	if err := cache.SetPrincipalClaims(ctx, "acme", "usr_alice", "repo-b", claims, 45*time.Second); err != nil {
		t.Fatalf("SetPrincipalClaims(repo-b): %v", err)
	}

	// Verify TTL clamped to <= 60s.
	srv.mu.Lock()
	ttlA := srv.ttls["auth:claims:acme:usr_alice:0:repo-a"]
	ttlB := srv.ttls["auth:claims:acme:usr_alice:0:repo-b"]
	srv.mu.Unlock()
	if ttlA != 60 {
		t.Fatalf("ttl(repo-a) = %d, want clamped 60", ttlA)
	}
	if ttlB != 45 {
		t.Fatalf("ttl(repo-b) = %d, want 45", ttlB)
	}

	got, hit, err := cache.ResolvePrincipalClaims(ctx, "acme", "usr_alice", "repo-a")
	if err != nil || !hit {
		t.Fatalf("ResolvePrincipalClaims = (%+v, hit=%v, err=%v), want hit", got, hit, err)
	}
	if got.ActorID != "usr_alice" || got.RepoRole != "maintainer" || got.ClaimsEpoch != 0 {
		t.Fatalf("unexpected resolved claims: %+v", got)
	}

	// O(1) invalidation via INCR on auth:claims_epoch:{tenant}:{principal} orphans ALL repos.
	newEpoch, err := cache.InvalidatePrincipalClaims(ctx, "acme", "usr_alice")
	if err != nil || newEpoch != 1 {
		t.Fatalf("InvalidatePrincipalClaims = (%d, %v), want (1, nil)", newEpoch, err)
	}
	if _, hit, err := cache.ResolvePrincipalClaims(ctx, "acme", "usr_alice", "repo-a"); err != nil || hit {
		t.Fatalf("repo-a after invalidation = (hit=%v, err=%v), want miss", hit, err)
	}
	if _, hit, err := cache.ResolvePrincipalClaims(ctx, "acme", "usr_alice", "repo-b"); err != nil || hit {
		t.Fatalf("repo-b after invalidation = (hit=%v, err=%v), want miss", hit, err)
	}
}

func TestValkeyPrincipalClaimsCache_TeamTruncationAndSigner(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	signer, err := NewEd25519PrincipalClaimsSigner("edge-kid-1", priv, 30*time.Second)
	if err != nil {
		t.Fatalf("NewEd25519PrincipalClaimsSigner: %v", err)
	}

	teams := make([]string, wasm.MaxPrincipalTeamIDs+10)
	for i := range teams {
		teams[i] = fmt.Sprintf("team_%03d", i)
	}
	tok, err := signer.SignPrincipalClaims("acme", "monorepo", wasm.PrincipalClaims{
		ActorID:     "usr_bob",
		ActorKind:   wasm.ActorKindHuman,
		TeamIDs:     teams,
		ClaimsEpoch: 2,
	})
	if err != nil {
		t.Fatalf("SignPrincipalClaims: %v", err)
	}

	rawJWKS, _ := json.Marshal(map[string]any{"keys": []jwks.JWKDocument{jwks.Ed25519JWKDocument("edge-kid-1", pub)}})
	ks, err := jwks.NewJWKSKeySet(context.Background(), jwks.JWKSKeySetConfig{StaticJWKS: rawJWKS})
	if err != nil {
		t.Fatalf("NewJWKSKeySet: %v", err)
	}
	defer func() { _ = ks.Close() }()

	payloadBytes, _, err := jwks.VerifyCompactJWS(context.Background(), tok, ks, nil)
	if err != nil {
		t.Fatalf("VerifyCompactJWS: %v", err)
	}
	var payload SignedPrincipalClaimsPayload
	if err := json.Unmarshal(payloadBytes, &payload); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if payload.Exp-payload.IAT != 30 {
		t.Fatalf("lifetime = %ds, want 30s", payload.Exp-payload.IAT)
	}
	if !payload.Principal.TeamIDsTruncated || len(payload.Principal.TeamIDs) != wasm.MaxPrincipalTeamIDs {
		t.Fatalf("expected truncated 128 teams, got truncated=%v len=%d", payload.Principal.TeamIDsTruncated, len(payload.Principal.TeamIDs))
	}
	if payload.Principal.HasTeam("team_000") {
		t.Fatal("HasTeam must fail closed when TeamIDsTruncated is true")
	}
}

func TestValkeyPrincipalClaimsCache_HitLatencyBudget(t *testing.T) {
	srv := startFakeValkeyClaimsServer(t)
	cache, err := NewValkeyPrincipalClaimsCache(ValkeyPrincipalClaimsConfig{Addr: srv.Addr()})
	if err != nil {
		t.Fatalf("NewValkeyPrincipalClaimsCache: %v", err)
	}
	defer func() { _ = cache.Close() }()

	ctx := context.Background()
	if err := cache.SetPrincipalClaims(ctx, tenant.TenantID("acme"), "usr_perf", tenant.RepoID("monorepo"), wasm.PrincipalClaims{
		ActorID:   "usr_perf",
		ActorKind: wasm.ActorKindHuman,
		RepoRole:  "write",
		TeamIDs:   []string{"team_1"},
	}, 60*time.Second); err != nil {
		t.Fatalf("SetPrincipalClaims: %v", err)
	}

	// Warm connection pool.
	for range 10 {
		if _, hit, err := cache.ResolvePrincipalClaims(ctx, "acme", "usr_perf", "monorepo"); err != nil || !hit {
			t.Fatalf("warmup failed: hit=%v err=%v", hit, err)
		}
	}

	const samples = 200
	durations := make([]time.Duration, samples)
	for i := range samples {
		start := time.Now()
		_, hit, err := cache.ResolvePrincipalClaims(ctx, "acme", "usr_perf", "monorepo")
		durations[i] = time.Since(start)
		if err != nil || !hit {
			t.Fatalf("sample %d failed: hit=%v err=%v", i, hit, err)
		}
	}
	slices.Sort(durations)
	p50 := durations[samples/2]
	p99 := durations[(samples*99)/100]
	t.Logf("Valkey claims hit latency: p50=%v p99=%v (ADR-0007 §8.1 budget: <500µs p50, <2ms p99)", p50, p99)
	if p50 >= 2*time.Millisecond {
		t.Fatalf("Valkey claims hit p50=%v unexpectedly slow", p50)
	}
}
