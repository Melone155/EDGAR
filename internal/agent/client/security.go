package client

import (
	"context"

	"github.com/Melone155/EDGAR/internal/agentproto"
)

// SecurityState meldet den Sicherheitsstatus; die Antwort nennt bereits hinterlegte Wiederherstellungs-IDs.
func (c *Client) SecurityState(ctx context.Context, st agentproto.SecurityState) (*agentproto.SecurityStateAck, error) {
	hc := c.currentHC()
	if hc == nil {
		return nil, ErrOffline
	}
	var ack agentproto.SecurityStateAck
	if err := c.postJSON(ctx, hc, agentproto.PathSecurityState, st, &ack); err != nil {
		return nil, err
	}
	return &ack, nil
}

// SecurityEscrow hinterlegt ein BitLocker-Wiederherstellungskennwort (nur über die mTLS-Verbindung).
func (c *Client) SecurityEscrow(ctx context.Context, k agentproto.EscrowKey) (*agentproto.EscrowAck, error) {
	hc := c.currentHC()
	if hc == nil {
		return nil, ErrOffline
	}
	var ack agentproto.EscrowAck
	if err := c.postJSON(ctx, hc, agentproto.PathSecurityEscrow, k, &ack); err != nil {
		return nil, err
	}
	return &ack, nil
}
