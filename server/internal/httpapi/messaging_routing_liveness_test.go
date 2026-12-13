package httpapi

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"testing"
	"time"

	"github.com/StanleyLl0yd/kenato/server/internal/messaging"
)

func TestMessagingMailboxStoreWakesCurrentRecipientPeer(t *testing.T) {
	mailbox := newFakeMessagingMailbox()
	s := NewMessagingWebSocketServer(fakeMessagingAuthenticator{}, mailbox)
	senderID := testIdentity(0x71)
	recipientID := testIdentity(0x72)
	peer := &messagingPeer{
		identityID: recipientID,
		done:       make(chan struct{}),
		wakeDrain:  make(chan struct{}, 1),
	}
	s.peers[string(recipientID)] = peer

	envelope := testEnvelope(senderID, recipientID, 0x73)
	if err := s.storeMailbox(envelope); err != nil {
		t.Fatalf("storeMailbox: %v", err)
	}
	select {
	case <-peer.wakeDrain:
	default:
		t.Fatal("successful mailbox fallback did not wake the current recipient peer")
	}
}

func TestMessagingMailboxStoreFailureDoesNotWakeRecipientPeer(t *testing.T) {
	mailbox := newFakeMessagingMailbox()
	mailbox.storeErr = errors.New("store failed")
	s := NewMessagingWebSocketServer(fakeMessagingAuthenticator{}, mailbox)
	senderID := testIdentity(0x81)
	recipientID := testIdentity(0x82)
	peer := &messagingPeer{
		identityID: recipientID,
		done:       make(chan struct{}),
		wakeDrain:  make(chan struct{}, 1),
	}
	s.peers[string(recipientID)] = peer

	envelope := messaging.Envelope(testEnvelope(senderID, recipientID, 0x83))
	if err := s.storeMailbox(envelope); err == nil {
		t.Fatal("storeMailbox unexpectedly succeeded")
	}
	select {
	case <-peer.wakeDrain:
		t.Fatal("failed mailbox fallback woke recipient peer without durable custody")
	default:
	}
}

func TestMailboxInflightExpiresWithoutAckOnLongLivedPeer(t *testing.T) {
	mailbox := newFakeMessagingMailbox()
	senderID, recipientID := testIdentity(0x71), testIdentity(0x72)
	now := time.Unix(1_800_000_000, 0)
	s := NewMessagingWebSocketServer(fakeMessagingAuthenticator{}, mailbox)
	s.clock = func() time.Time { return now }
	peer := newMessagingPeer(nil, recipientID)
	defer peer.cancel()
	for i := 1; i <= messaging.MaxMailboxMessagesPerRecipient+1; i++ {
		envelope := testEnvelope(senderID, recipientID, 0x73)
		binary.BigEndian.PutUint64(envelope.MessageID, uint64(i))
		envelope.ExpiresAtUnixSeconds = now.Unix() + 1
		encoded, err := messaging.EncodeEnvelope(envelope)
		if err != nil {
			t.Fatal(err)
		}
		mailbox.deliveries[string(recipientID)] = []messaging.MailboxDelivery{{
			SenderIdentityID: senderID, RecipientIdentityID: recipientID,
			MessageID: envelope.MessageID, ExpiresAtUnixSeconds: envelope.ExpiresAtUnixSeconds,
			EncodedEnvelope: encoded,
		}}
		if err := s.drainMailboxOnce(peer); err != nil {
			t.Fatal(err)
		}
		select {
		case <-peer.outbound:
		default:
			t.Fatal("current retained message was not queued")
		}
		if err := s.drainMailboxOnce(peer); err != nil || len(peer.outbound) != 0 {
			t.Fatal("unexpired in-flight message was queued again")
		}
		if got := len(peer.mailboxInflight); got != 1 {
			t.Fatalf("retained in-flight entries = %d, want 1", got)
		}
		now = now.Add(time.Second)
	}
	// The same expired row can remain in a stale delivery snapshot; never enqueue it.
	if err := s.drainMailboxOnce(peer); err != nil || len(peer.outbound) != 0 || len(peer.mailboxInflight) != 0 {
		t.Fatal("expired delivery was retained or queued")
	}
}

func TestMailboxHeartbeatWakesNextPageAfterUnacknowledgedExpiry(t *testing.T) {
	mailbox := newFakeMessagingMailbox()
	senderID, recipientID := testIdentity(0x71), testIdentity(0x72)
	now := time.Unix(1_800_000_000, 0)
	s := NewMessagingWebSocketServer(fakeMessagingAuthenticator{}, mailbox)
	s.clock = func() time.Time { return now }
	peer := newMessagingPeer(nil, recipientID)
	defer peer.cancel()

	rows := make([]messaging.MailboxDelivery, 0, messaging.MaxMailboxDeliveryPage+1)
	for i := 1; i <= messaging.MaxMailboxDeliveryPage+1; i++ {
		envelope := testEnvelope(senderID, recipientID, 0x73)
		binary.BigEndian.PutUint64(envelope.MessageID, uint64(i))
		envelope.ExpiresAtUnixSeconds = now.Unix() + 1
		if i > messaging.MaxMailboxDeliveryPage {
			envelope.ExpiresAtUnixSeconds = now.Unix() + 60
		} else if !peer.markMailboxInflight(senderID, envelope.MessageID, envelope.ExpiresAtUnixSeconds) {
			t.Fatal("prepare in-flight page")
		}
		encoded, err := messaging.EncodeEnvelope(envelope)
		if err != nil {
			t.Fatal(err)
		}
		rows = append(rows, messaging.MailboxDelivery{
			SenderIdentityID: senderID, RecipientIdentityID: recipientID,
			MessageID: envelope.MessageID, ExpiresAtUnixSeconds: envelope.ExpiresAtUnixSeconds,
			EncodedEnvelope: encoded,
		})
	}
	mailbox.deliveries[string(recipientID)] = rows
	if err := s.drainMailboxOnce(peer); err != nil || len(peer.outbound) != 0 {
		t.Fatal("in-flight first page must not be duplicated")
	}
	peer.wakeExpiredMailboxInflight(now.Unix())
	select {
	case <-peer.wakeDrain:
		t.Fatal("unexpired in-flight page triggered unnecessary read")
	default:
	}

	now = now.Add(time.Second)
	// Model the production SQL expiry filter without any ACK or new store event.
	mailbox.deliveries[string(recipientID)] = rows[messaging.MaxMailboxDeliveryPage:]
	peer.wakeExpiredMailboxInflight(now.Unix())
	select {
	case <-peer.wakeDrain:
	default:
		t.Fatal("heartbeat did not wake delivery after expiry")
	}
	if err := s.drainMailboxOnce(peer); err != nil {
		t.Fatal(err)
	}
	select {
	case frame := <-peer.outbound:
		delivery, err := messaging.DecodeServerFrame(frame)
		if err != nil || delivery.Delivery == nil || !bytes.Equal(delivery.Delivery.MessageID, rows[len(rows)-1].MessageID) {
			t.Fatalf("unexpected next page delivery: %v", err)
		}
	default:
		t.Fatal("next page was not delivered")
	}
	if len(peer.mailboxInflight) != 1 {
		t.Fatal("expired entries were not pruned")
	}
	peer.wakeExpiredMailboxInflight(now.Unix())
	select {
	case <-peer.wakeDrain:
		t.Fatal("fresh next page triggered unnecessary read")
	default:
	}
}

func TestMailboxInflightHasHardCapacity(t *testing.T) {
	peer := newMessagingPeer(nil, testIdentity(0x72))
	defer peer.cancel()
	senderID := testIdentity(0x71)
	messageID := make([]byte, messaging.MessageIDBytes)
	for i := 1; i <= messaging.MaxMailboxMessagesPerRecipient; i++ {
		binary.BigEndian.PutUint64(messageID, uint64(i))
		if !peer.markMailboxInflight(senderID, messageID, 2_000) {
			t.Fatal("in-flight capacity exhausted prematurely")
		}
	}
	binary.BigEndian.PutUint64(messageID, uint64(messaging.MaxMailboxMessagesPerRecipient+1))
	if peer.markMailboxInflight(senderID, messageID, 2_000) || len(peer.mailboxInflight) != messaging.MaxMailboxMessagesPerRecipient {
		t.Fatal("in-flight capacity exceeded")
	}
	peer.pruneMailboxInflight(2_000)
	if !peer.markMailboxInflight(senderID, messageID, 2_001) || len(peer.mailboxInflight) != 1 {
		t.Fatal("expired entries did not release in-flight capacity")
	}
}

type transientDrainMailbox struct {
	*fakeMessagingMailbox
	attempts int
}

func (m *transientDrainMailbox) Deliveries(ctx context.Context, recipient []byte, limit int) ([]messaging.MailboxDelivery, error) {
	m.attempts++
	if m.attempts == 1 {
		return nil, errors.New("temporary read failure")
	}
	return m.fakeMessagingMailbox.Deliveries(ctx, recipient, limit)
}

func TestMessagingMailboxDrainRecoversWithoutAnotherWake(t *testing.T) {
	mailbox := &transientDrainMailbox{fakeMessagingMailbox: newFakeMessagingMailbox()}
	senderID, recipientID := testIdentity(0x71), testIdentity(0x72)
	envelope := testEnvelope(senderID, recipientID, 0x73)
	encoded, err := messaging.EncodeEnvelope(envelope)
	if err != nil {
		t.Fatal(err)
	}
	mailbox.deliveries[string(recipientID)] = []messaging.MailboxDelivery{{
		SenderIdentityID: senderID, RecipientIdentityID: recipientID,
		MessageID: envelope.MessageID, ExpiresAtUnixSeconds: envelope.ExpiresAtUnixSeconds,
		EncodedEnvelope: encoded,
	}}
	s := NewMessagingWebSocketServer(fakeMessagingAuthenticator{}, mailbox)
	peer := newMessagingPeer(nil, recipientID)
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		s.runMailboxDrain(peer, 10*time.Millisecond)
	}()
	defer func() {
		peer.cancel()
		close(peer.done)
		select {
		case <-finished:
		case <-time.After(time.Second):
			t.Error("mailbox worker did not stop")
		}
	}()
	peer.signalDrain()
	select {
	case frame := <-peer.outbound:
		delivery, err := messaging.DecodeServerFrame(frame)
		if err != nil || delivery.Delivery == nil || !bytes.Equal(delivery.Delivery.MessageID, envelope.MessageID) {
			t.Fatalf("unexpected recovered delivery: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("retained message was stranded after a temporary read failure")
	}
}
