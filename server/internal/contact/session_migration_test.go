package contact

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestSQLiteStoreMigratesV1ToV3WithoutLosingM2Identity(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "kenato-v1.db")

	db, err := sql.Open("sqlite", sqliteDSN(path))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, sqliteSchema); err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, "PRAGMA user_version = 1"); err != nil {
		_ = db.Close()
		t.Fatal(err)
	}

	bundle, _ := newSignedBundle(t, 0)
	encoded, err := EncodePublicIdentityBundle(bundle)
	if err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	payload, err := PublicationPayload(bundle)
	if err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	digest := sha256.Sum256(payload)
	if _, err := db.ExecContext(ctx, `
INSERT INTO identities(identity_id, publication_revision, payload_hash, bundle)
VALUES(?, ?, ?, ?)`, bundle.IdentityID, int64(bundle.PublicationRevision), digest[:], encoded); err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	store, err := OpenSQLiteStore(ctx, path)
	if err != nil {
		t.Fatalf("migrate v1 store: %v", err)
	}
	defer store.Close()

	var version int
	if err := store.db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		t.Fatal(err)
	}
	if version != sqliteSchemaVersion {
		t.Fatalf("schema version=%d, want %d", version, sqliteSchemaVersion)
	}

	var floor int64
	if err := store.db.QueryRowContext(ctx, "SELECT invite_creation_revision FROM identities WHERE identity_id = ?", bundle.IdentityID).Scan(&floor); err != nil || floor != int64(bundle.PublicationRevision) {
		t.Fatalf("migrated creation revision=%d err=%v", floor, err)
	}
	stored, err := store.GetIdentity(ctx, bundle.IdentityID)
	if err != nil {
		t.Fatalf("read preserved M2 identity: %v", err)
	}
	if !bytes.Equal(stored.EncodedBundle, encoded) {
		t.Fatal("M2 identity changed during migration")
	}

	for _, table := range []string{"session_bootstraps", "session_one_time_prekeys", "session_reservations", "session_inits"} {
		var name string
		if err := store.db.QueryRowContext(ctx, "SELECT name FROM sqlite_master WHERE type='table' AND name=?", table).Scan(&name); err != nil {
			t.Fatalf("M3 table %s missing after migration: %v", table, err)
		}
		if name != table {
			t.Fatalf("M3 table=%q, want %q", name, table)
		}
	}
}

func openLegacyV2Store(t *testing.T, ctx context.Context, path string) *SQLiteStore {
	t.Helper()
	db, err := sql.Open("sqlite", sqliteDSN(path))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	// These base definitions deliberately precede the v3 ALTER statements.
	for _, statement := range []string{sqliteSchema, sessionSQLiteSchema, "PRAGMA user_version = 2"} {
		if _, err := db.ExecContext(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	return &SQLiteStore{db: db}
}

func TestSQLiteStoreMigratesV2WithLiveSessionAndPendingInvite(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "kenato-v2.db")
	legacy := openLegacyV2Store(t, ctx, path)
	now := time.Unix(2_100_000_000, 0).UTC()
	contacts := newServiceWithClock(legacy, func() time.Time { return now })
	sessions := newSessionServiceWithClock(legacy, legacy, func() int64 { return now.Unix() })
	creator, creatorKey := newSignedBundle(t, 0)
	redeemer, redeemerKey := newSignedBundle(t, 0)
	mustPublish(t, ctx, contacts, creator)
	mustPublish(t, ctx, contacts, redeemer)
	creatorSession := newSignedSessionBundle(t, creator.IdentityID, creatorKey, 1, 1, 2)
	redeemerSession := newSignedSessionBundle(t, redeemer.IdentityID, redeemerKey, 1, 1, 2)
	mustPublishSession(t, ctx, sessions, creatorSession)
	mustPublishSession(t, ctx, sessions, redeemerSession)

	// Legacy creation is represented by the original v2 INSERT. All later
	// operations use the existing services against the original schema.
	invite := signedInvite(t, creator, creatorKey, deterministicToken(0x71))
	pending := signedInvite(t, creator, creatorKey, deterministicToken(0x72))
	for _, descriptor := range []InviteDescriptor{invite, pending} {
		hash, err := InviteTokenHash(descriptor.InviteToken)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := legacy.db.ExecContext(ctx, `
INSERT INTO invites(token_hash, creator_identity_id, created_at, expires_at) VALUES(?, ?, ?, ?)`,
			hash[:], creator.IdentityID, now.Unix(), now.Add(InviteLifetime).Unix()); err != nil {
			t.Fatal(err)
		}
	}
	proof := signedRedemption(t, creator.IdentityID, redeemer, redeemerKey, invite.InviteToken)
	if _, _, err := contacts.RedeemInvite(ctx, RedeemInviteRequest{
		ProtocolVersion: ProtocolVersion, Invite: invite, RedeemerBundle: redeemer, RedemptionSignature: proof,
	}); err != nil {
		t.Fatal(err)
	}
	reserved := reserveSessionForInvite(t, ctx, sessions, creator, redeemer, redeemerKey, invite.InviteToken)
	submit := SubmitSessionInitRequest{
		ProtocolVersion: SessionProtocolVersion, CreatorIdentityID: creator.IdentityID,
		RedeemerIdentityID: redeemer.IdentityID, InviteToken: invite.InviteToken,
		CreatorAccountGeneration:  reserved.CreatorBundle.AccountGeneration,
		CreatorOneTimePreKeyID:    reserved.CreatorOneTimeKey.ID,
		RedeemerAccountGeneration: redeemerSession.AccountGeneration,
		OlmMessageType:            OlmMessageTypePreKey, OlmMessage: []byte("opaque-legacy-session-init"),
	}
	payload, err := SessionSubmitPayload(submit)
	if err != nil {
		t.Fatal(err)
	}
	submit.SubmitSignature = signPayload(t, redeemerKey, payload)
	if err := sessions.SubmitSessionInit(ctx, submit); err != nil {
		t.Fatal(err)
	}
	assertSessionTemporaryRows(t, legacy, 1, 1)
	if err := legacy.Close(); err != nil {
		t.Fatal(err)
	}

	store := openTestSQLiteStore(t, ctx, path)
	defer store.Close()
	contacts = newServiceWithClock(store, func() time.Time { return now })
	sessions = newSessionServiceWithClock(store, store, func() int64 { return now.Unix() })
	assertSessionTemporaryRows(t, store, 1, 1)
	var version, floor int64
	if err := store.db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil || version != 3 {
		t.Fatalf("migrated version=%d err=%v", version, err)
	}
	if err := store.db.QueryRowContext(ctx, "SELECT invite_creation_revision FROM identities WHERE identity_id = ?", creator.IdentityID).Scan(&floor); err != nil || floor != int64(creator.PublicationRevision) {
		t.Fatalf("migrated identity revision=%d err=%v", floor, err)
	}
	claim := ClaimSessionInitRequest{ProtocolVersion: SessionProtocolVersion, CreatorIdentityID: creator.IdentityID, InviteToken: invite.InviteToken}
	payload, err = SessionClaimPayload(claim.CreatorIdentityID, claim.InviteToken)
	if err != nil {
		t.Fatal(err)
	}
	claim.ClaimSignature = signPayload(t, creatorKey, payload)
	result, err := sessions.ClaimSessionInit(ctx, claim)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(result.OlmMessage, submit.OlmMessage) || !bytes.Equal(result.SubmitSignature, submit.SubmitSignature) ||
		!bytes.Equal(result.RedemptionSignature, proof) || result.CreatorOneTimeKey.ID != reserved.CreatorOneTimeKey.ID {
		t.Fatal("legacy session changed during migration")
	}
	assertSessionTemporaryRows(t, store, 0, 0)
	if _, err := contacts.CreateInvite(ctx, signedCreationRequest(t, creator, creatorKey, invite)); !errors.Is(err, ErrInvalidInvite) {
		t.Fatalf("legacy revision accepted for new creation: %v", err)
	}
	pendingProof := signedRedemption(t, creator.IdentityID, redeemer, redeemerKey, pending.InviteToken)
	if _, _, err := contacts.RedeemInvite(ctx, RedeemInviteRequest{
		ProtocolVersion: ProtocolVersion, Invite: pending, RedeemerBundle: redeemer, RedemptionSignature: pendingProof,
	}); err != nil {
		t.Fatalf("pending legacy invite lost during migration: %v", err)
	}
	fresh := signedInvite(t, creator, creatorKey, deterministicToken(0x73))
	if _, err := contacts.CreateInvite(ctx, nextCreationRequest(t, ctx, contacts, creator, creatorKey, fresh)); err != nil {
		t.Fatalf("new invitation after migration: %v", err)
	}
}

func TestSQLiteStoreFailedV2MigrationRollsBack(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "kenato-v2-partial.db")
	legacy := openLegacyV2Store(t, ctx, path)
	// A malformed partial migration must fail closed, not advance the version
	// or leave a new column behind when the second ALTER fails.
	if _, err := legacy.db.ExecContext(ctx, "ALTER TABLE invites ADD COLUMN creation_revision INTEGER NOT NULL DEFAULT 0"); err != nil {
		t.Fatal(err)
	}
	if err := legacy.Close(); err != nil {
		t.Fatal(err)
	}
	if store, err := OpenSQLiteStore(ctx, path); err == nil {
		_ = store.Close()
		t.Fatal("partial legacy migration unexpectedly accepted")
	}
	db, err := sql.Open("sqlite", sqliteDSN(path))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var version, columns int
	if err := db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil || version != 2 {
		t.Fatalf("failed migration version=%d err=%v", version, err)
	}
	if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM pragma_table_info('identities') WHERE name = 'invite_creation_revision'").Scan(&columns); err != nil || columns != 0 {
		t.Fatalf("failed migration left identity column count=%d err=%v", columns, err)
	}
}
