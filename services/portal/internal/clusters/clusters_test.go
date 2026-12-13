package clusters

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"vulnmanager/services/portal/internal/auth"
)

type fakeStore struct {
	cluster    Cluster
	found      bool
	members    []Member
	err        error
	memberErr  error
	gotAfter   uuid.UUID
	gotLimit   int
	gotProduct string
}

func (f *fakeStore) GetCluster(_ context.Context, _, productID string, _ uuid.UUID) (Cluster, bool, error) {
	f.gotProduct = productID
	return f.cluster, f.found, f.err
}

func (f *fakeStore) ListClusterMembers(_ context.Context, _, _ string, _ uuid.UUID, after uuid.UUID, limit int) ([]Member, error) {
	f.gotAfter = after
	f.gotLimit = limit
	return f.members, f.memberErr
}

func session() auth.Session {
	return auth.Session{TenantID: "acme", UserID: uuid.New()}
}

func member(id uuid.UUID) Member {
	return Member{FindingID: id, Confidence: 0.9, DecidedBy: "algo", DecidedAt: time.Now()}
}

func TestGetReturnsClusterWithMembers(t *testing.T) {
	id := uuid.New()
	first := uuid.New()
	store := &fakeStore{
		found:   true,
		cluster: Cluster{ID: id, AlgoVersion: "v1", CreatedAt: time.Now()},
		members: []Member{member(first)},
	}

	cluster, err := New(store).Get(context.Background(), session(), "shop", id, "", 10)
	if err != nil {
		t.Fatal(err)
	}
	if cluster.ID != id || len(cluster.Members) != 1 || cluster.Members[0].FindingID != first {
		t.Fatalf("cluster = %+v", cluster)
	}
	if store.gotLimit != 11 {
		t.Fatalf("store limit = %d, want limit+1", store.gotLimit)
	}
	if cluster.NextCursor != "" {
		t.Fatalf("cursor must be empty on the last page")
	}
}

func TestGetPaginatesMembers(t *testing.T) {
	first := member(uuid.New())
	second := member(uuid.New())
	third := member(uuid.New())
	store := &fakeStore{found: true, cluster: Cluster{ID: uuid.New()}, members: []Member{first, second, third}}

	cluster, err := New(store).Get(context.Background(), session(), "shop", uuid.New(), "", 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(cluster.Members) != 2 || cluster.NextCursor == "" {
		t.Fatalf("cluster = %+v", cluster)
	}

	after, err := decodeCursor(cluster.NextCursor)
	if err != nil {
		t.Fatal(err)
	}
	if after != second.FindingID {
		t.Fatalf("cursor = %v, want %v", after, second.FindingID)
	}

	if _, err := New(&fakeStore{found: true, members: nil}).Get(context.Background(), session(), "shop", uuid.New(), cluster.NextCursor, 2); err != nil {
		t.Fatal(err)
	}
}

func TestGetRejectsBrokenCursor(t *testing.T) {
	store := &fakeStore{found: true}

	_, err := New(store).Get(context.Background(), session(), "shop", uuid.New(), "!!", 10)

	if !errors.Is(err, ErrInvalidCursor) {
		t.Fatalf("error = %v, want ErrInvalidCursor", err)
	}
}

func TestGetReturnsNotFound(t *testing.T) {
	_, err := New(&fakeStore{found: false}).Get(context.Background(), session(), "shop", uuid.New(), "", 10)

	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("error = %v, want ErrNotFound", err)
	}
}

func TestGetPropagatesStorageErrors(t *testing.T) {
	boom := errors.New("db down")
	_, err := New(&fakeStore{found: true, memberErr: boom}).Get(context.Background(), session(), "shop", uuid.New(), "", 10)
	if !errors.Is(err, boom) {
		t.Fatalf("error = %v", err)
	}

	_, err = New(&fakeStore{err: boom}).Get(context.Background(), session(), "shop", uuid.New(), "", 10)
	if !errors.Is(err, boom) {
		t.Fatalf("error = %v", err)
	}
}

func TestGetClampsLimit(t *testing.T) {
	store := &fakeStore{found: true}
	if _, err := New(store).Get(context.Background(), session(), "shop", uuid.New(), "", 0); err != nil {
		t.Fatal(err)
	}
	if store.gotLimit != defaultPageLimit+1 {
		t.Fatalf("default limit = %d", store.gotLimit-1)
	}

	store = &fakeStore{found: true}
	if _, err := New(store).Get(context.Background(), session(), "shop", uuid.New(), "", 5000); err != nil {
		t.Fatal(err)
	}
	if store.gotLimit != maxPageLimit+1 {
		t.Fatalf("clamped limit = %d", store.gotLimit-1)
	}
}

func TestGetPassesProduct(t *testing.T) {
	store := &fakeStore{found: true}

	if _, err := New(store).Get(context.Background(), session(), "shop", uuid.New(), "", 10); err != nil {
		t.Fatal(err)
	}
	if store.gotProduct != "shop" {
		t.Fatalf("product = %q", store.gotProduct)
	}
}
