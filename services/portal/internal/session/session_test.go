package session

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/google/uuid"

	"vulnmanager/services/portal/internal/auth"
	"vulnmanager/services/portal/internal/store"
)

var (
	tenant  = "acme"
	fakeNow = time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
)

type fakeStore struct {
	users     map[string]auth.User
	sessions  map[string]auth.Session
	flows     map[string]store.LoginFlow
	inserts   int
	conflicts int
	revoked   []string
	profile   []auth.Identity
}

func newFakeStore() *fakeStore {
	return &fakeStore{
		users:    map[string]auth.User{},
		sessions: map[string]auth.Session{},
		flows:    map[string]store.LoginFlow{},
	}
}

func key(identity auth.Identity) string { return identity.Issuer + "|" + identity.Subject }

func (f *fakeStore) UserByIdentity(_ context.Context, _ string, identity auth.Identity) (auth.User, bool, error) {
	user, ok := f.users[key(identity)]
	return user, ok, nil
}

func (f *fakeStore) CreateUser(_ context.Context, _ string, identity auth.Identity) (auth.User, error) {
	if f.conflicts > 0 {
		f.conflicts--
		return auth.User{}, auth.ErrIdentityConflict
	}
	user := auth.User{ID: uuid.New(), DisplayName: identity.DisplayName, Email: identity.Email}
	f.users[key(identity)] = user
	f.inserts++
	return user, nil
}

func (f *fakeStore) UpdateUserProfile(_ context.Context, _ string, id uuid.UUID, displayName, email string) error {
	f.profile = append(f.profile, auth.Identity{DisplayName: displayName, Email: email})
	for k, user := range f.users {
		if user.ID == id {
			user.DisplayName = displayName
			user.Email = email
			f.users[k] = user
		}
	}
	return nil
}

func (f *fakeStore) SaveLoginFlow(_ context.Context, state, verifier, nonce, binding string) error {
	f.flows[state] = store.LoginFlow{CodeVerifier: verifier, Nonce: nonce, Binding: binding, CreatedAt: fakeNow}
	return nil
}

func (f *fakeStore) TakeLoginFlow(_ context.Context, state, binding string, createdAfter time.Time) (store.LoginFlow, error) {
	flow, ok := f.flows[state]
	if !ok || binding == "" || flow.Binding == "" || flow.Binding != binding || flow.CreatedAt.Before(createdAfter) {
		return store.LoginFlow{}, store.ErrLoginFlowGone
	}
	delete(f.flows, state)
	return flow, nil
}

func (f *fakeStore) DeleteExpiredLoginFlows(context.Context, time.Time) error { return nil }

func (f *fakeStore) InsertSession(_ context.Context, _ string, userID uuid.UUID, tokenHash, csrf string, expiresAt time.Time) error {
	f.sessions[tokenHash] = auth.Session{UserID: userID, CSRFToken: csrf, ExpiresAt: expiresAt}
	return nil
}

func (f *fakeStore) SessionByTokenHash(_ context.Context, tokenHash string) (auth.Session, error) {
	sess, ok := f.sessions[tokenHash]
	if !ok {
		return auth.Session{}, store.ErrSessionNotFound
	}
	return sess, nil
}

func (f *fakeStore) RevokeSession(_ context.Context, tokenHash string) error {
	f.revoked = append(f.revoked, tokenHash)
	delete(f.sessions, tokenHash)
	return nil
}

type fakeProvider struct {
	identity  auth.Identity
	err       error
	lastNonce string
}

func (p *fakeProvider) AuthCodeURL(state, nonce, challenge string) string {
	p.lastNonce = nonce
	return "https://id.example/auth?state=" + state + "&nonce=" + nonce + "&code_challenge=" + challenge
}

func (p *fakeProvider) Exchange(_ context.Context, _, _, nonce string) (auth.Identity, error) {
	if p.err != nil {
		return auth.Identity{}, p.err
	}
	if nonce != p.lastNonce {
		return auth.Identity{}, errors.New("nonce mismatch")
	}
	return p.identity, nil
}

func newService(st *fakeStore, p *fakeProvider) *Service {
	return New(st, p, Config{Tenant: tenant, SessionTTL: time.Hour, FlowTTL: 10 * time.Minute, Now: func() time.Time { return fakeNow }}, slog.New(slog.NewTextHandler(io.Discard, nil)))
}

func identity() auth.Identity {
	return auth.Identity{Issuer: "https://id.example", Subject: "subject-1", DisplayName: "Alice", Email: "alice@example.test"}
}

func TestCompleteCreatesUserOnFirstLogin(t *testing.T) {
	st := newFakeStore()
	p := &fakeProvider{identity: identity()}
	svc := newService(st, p)

	start, err := svc.Begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	result, err := svc.Complete(context.Background(), "code", start.State, start.Binding)
	if err != nil {
		t.Fatal(err)
	}

	if st.inserts != 1 {
		t.Fatalf("user created %d times, want 1", st.inserts)
	}
	if result.Session.UserID != st.users[key(identity())].ID {
		t.Fatalf("session bound to unexpected user")
	}
	if result.Session.CSRFToken == "" || result.Token == "" {
		t.Fatalf("session is missing tokens: %+v", result.Session)
	}
}

func TestCompleteReusesUserWithSameIdentity(t *testing.T) {
	st := newFakeStore()
	p := &fakeProvider{identity: identity()}
	svc := newService(st, p)

	for range 2 {
		start, err := svc.Begin(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := svc.Complete(context.Background(), "code", start.State, start.Binding); err != nil {
			t.Fatal(err)
		}
	}

	if st.inserts != 1 {
		t.Fatalf("user created %d times, want 1", st.inserts)
	}
	if len(st.profile) != 1 {
		t.Fatalf("profile refreshed %d times, want 1", len(st.profile))
	}
}

func TestCompleteRejectsUnknownState(t *testing.T) {
	svc := newService(newFakeStore(), &fakeProvider{identity: identity()})

	if _, err := svc.Complete(context.Background(), "code", "unknown", "binding"); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("error = %v, want ErrInvalidState", err)
	}
}

func TestCompleteRejectsExpiredFlow(t *testing.T) {
	st := newFakeStore()
	p := &fakeProvider{identity: identity()}
	svc := New(st, p, Config{Tenant: tenant, SessionTTL: time.Hour, FlowTTL: time.Minute, Now: func() time.Time { return fakeNow.Add(5 * time.Minute) }}, slog.New(slog.NewTextHandler(io.Discard, nil)))

	if err := st.SaveLoginFlow(context.Background(), "s", "v", "n", "b"); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Complete(context.Background(), "code", "s", "b"); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("error = %v, want ErrInvalidState", err)
	}
}

func TestAuthenticateReturnsActiveSession(t *testing.T) {
	st := newFakeStore()
	svc := newService(st, &fakeProvider{identity: identity()})

	start, err := svc.Begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	result, err := svc.Complete(context.Background(), "code", start.State, start.Binding)
	if err != nil {
		t.Fatal(err)
	}

	sess, err := svc.Authenticate(context.Background(), result.Token)
	if err != nil {
		t.Fatal(err)
	}
	if sess.UserID != result.Session.UserID {
		t.Fatalf("authenticated wrong user")
	}
}

func TestAuthenticateRejectsUnknownAndEmptyToken(t *testing.T) {
	svc := newService(newFakeStore(), &fakeProvider{identity: identity()})

	if _, err := svc.Authenticate(context.Background(), "nope"); !errors.Is(err, ErrNoSession) {
		t.Fatalf("unknown token = %v, want ErrNoSession", err)
	}
	if _, err := svc.Authenticate(context.Background(), ""); !errors.Is(err, ErrNoSession) {
		t.Fatalf("empty token = %v, want ErrNoSession", err)
	}
}

func TestAuthenticateRejectsExpiredSession(t *testing.T) {
	st := newFakeStore()
	svc := newService(st, &fakeProvider{identity: identity()})

	start, err := svc.Begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	result, err := svc.Complete(context.Background(), "code", start.State, start.Binding)
	if err != nil {
		t.Fatal(err)
	}

	expired := New(st, &fakeProvider{identity: identity()}, Config{Tenant: tenant, SessionTTL: time.Hour, FlowTTL: time.Minute, Now: func() time.Time { return fakeNow.Add(2 * time.Hour) }}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if _, err := expired.Authenticate(context.Background(), result.Token); !errors.Is(err, ErrNoSession) {
		t.Fatalf("expired session = %v, want ErrNoSession", err)
	}
}

func TestLogoutRevokesSession(t *testing.T) {
	st := newFakeStore()
	svc := newService(st, &fakeProvider{identity: identity()})

	start, err := svc.Begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	result, err := svc.Complete(context.Background(), "code", start.State, start.Binding)
	if err != nil {
		t.Fatal(err)
	}

	if err := svc.Logout(context.Background(), result.Token); err != nil {
		t.Fatal(err)
	}
	if len(st.revoked) != 1 {
		t.Fatalf("revoked %d sessions, want 1", len(st.revoked))
	}
	if _, err := svc.Authenticate(context.Background(), result.Token); !errors.Is(err, ErrNoSession) {
		t.Fatalf("session still active after logout")
	}
}

func TestCompleteRejectsForeignBinding(t *testing.T) {
	st := newFakeStore()
	svc := newService(st, &fakeProvider{identity: identity()})
	start, err := svc.Begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	if _, err := svc.Complete(context.Background(), "code", start.State, "another-browser"); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("error = %v, want ErrInvalidState", err)
	}
	if len(st.sessions) != 0 {
		t.Fatalf("session must not be created")
	}
	if len(st.sessions) != 0 {
		t.Fatalf("session must not be created")
	}
}

func TestCompleteRejectsMissingFlowBinding(t *testing.T) {
	st := newFakeStore()
	svc := newService(st, &fakeProvider{identity: identity()})
	start, err := svc.Begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	flow := st.flows[start.State]
	flow.Binding = ""
	st.flows[start.State] = flow

	if _, err := svc.Complete(context.Background(), "code", start.State, ""); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("error = %v, want ErrInvalidState", err)
	}
}

func TestBeginReturnsBinding(t *testing.T) {
	st := newFakeStore()
	svc := newService(st, &fakeProvider{identity: identity()})

	start, err := svc.Begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if start.Binding == "" {
		t.Fatalf("binding must not be empty")
	}
	if st.flows[start.State].Binding != start.Binding {
		t.Fatalf("store binding = %q, start binding = %q", st.flows[start.State].Binding, start.Binding)
	}
}
