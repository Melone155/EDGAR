package agentapi

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"github.com/Melone155/EDGAR/internal/agentproto"
	"github.com/Melone155/EDGAR/internal/server/pki"
)

// handleConnect: dauerhafter Kanal. Ablauf:
//  1. Agent sendet "hello" (innerhalb von 10 s)
//  2. Server antwortet "welcome" (Heartbeat-Intervall, ggf. Erneuerungshinweis)
//  3. Agent sendet regelmäßig "heartbeat"; Server kann jederzeit Nachrichten schicken
func (s *Server) handleConnect(w http.ResponseWriter, r *http.Request) {
	leaf := leafCert(r)
	id := leaf.Subject.CommonName
	ip := clientIP(r)

	conn, err := websocket.Accept(w, r, nil)
	if err != nil {
		return // Accept hat bereits geantwortet
	}
	conn.SetReadLimit(maxMessage)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	defer conn.CloseNow()

	// 1. hello
	hctx, hcancel := context.WithTimeout(ctx, helloTimeout)
	var env agentproto.Envelope
	err = wsjson.Read(hctx, conn, &env)
	hcancel()
	if err != nil || env.Type != agentproto.TypeHello {
		conn.Close(websocket.StatusPolicyViolation, "hello erwartet")
		return
	}
	var hello agentproto.Hello
	if json.Unmarshal(env.Data, &hello) != nil || hello.ProtocolVersion != agentproto.Version {
		e, _ := agentproto.Marshal(agentproto.TypeError, "", agentproto.ErrorData{Code: "version", Message: "Protokollversion wird nicht unterstützt"})
		_ = wsjson.Write(ctx, conn, e)
		conn.Close(websocket.StatusPolicyViolation, "version")
		return
	}
	if err := s.Devices.Touch(ctx, id, ip, &hello.Device); err != nil {
		s.Log.Error("Gerätedaten aktualisieren fehlgeschlagen", "geraet", id, "fehler", err)
	}

	// 2. welcome
	renew := time.Until(leaf.NotAfter) < pki.RenewBefore
	w2 := agentproto.Welcome{ServerTime: time.Now().Unix(), HeartbeatSec: heartbeatSec, RenewCert: renew}
	if s.Jobs != nil {
		w2.JobKey = s.Jobs.PublicKeyB64()
	}
	welcome, _ := agentproto.Marshal(agentproto.TypeWelcome, "", w2)
	if err := wsjson.Write(ctx, conn, welcome); err != nil {
		return
	}

	ac := &agentConn{send: make(chan agentproto.Envelope, sendQueueDepth), close: cancel}
	s.Hub.register(id, ac)
	defer s.Hub.unregister(id, ac)
	s.Log.Info("Agent verbunden", "geraet", id, "hostname", hello.Device.Hostname, "ip", ip, "version", hello.Device.AgentVersion)
	defer s.Log.Info("Agent getrennt", "geraet", id)

	// Steht ein Update an? Dann direkt nach dem Verbindungsaufbau anbieten.
	if e, err := s.offerFor(ctx, id); err != nil {
		s.Log.Warn("Update-Angebot fehlgeschlagen", "geraet", id, "fehler", err)
	} else if e != nil {
		ac.send <- *e
	}
	// Offene Aufträge zustellen (z. B. angelegt, während das Gerät offline war).
	go s.pushJobs(ctx, id, nil)

	// Schreiber: Nachrichten aus der Warteschlange + regelmäßige Pings.
	go func() {
		t := time.NewTicker(pingInterval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case e := <-ac.send:
				wctx, c := context.WithTimeout(ctx, 10*time.Second)
				err := wsjson.Write(wctx, conn, e)
				c()
				if err != nil {
					cancel()
					return
				}
			case <-t.C:
				pctx, c := context.WithTimeout(ctx, 10*time.Second)
				err := conn.Ping(pctx)
				c()
				if err != nil {
					cancel()
					return
				}
			}
		}
	}()

	// 3. Leser
	for {
		var in agentproto.Envelope
		if err := wsjson.Read(ctx, conn, &in); err != nil {
			return
		}
		switch in.Type {
		case agentproto.TypeHeartbeat:
			if err := s.Devices.Touch(ctx, id, ip, nil); err != nil && ctx.Err() == nil {
				s.Log.Warn("Heartbeat speichern fehlgeschlagen", "geraet", id, "fehler", err)
			}
		case agentproto.TypeUpdateResult:
			s.handleUpdateResult(ctx, id, ip, in.Data)
		case agentproto.TypeJobAck, agentproto.TypeJobStart, agentproto.TypeJobLog, agentproto.TypeJobDone:
			s.handleJobMessage(ctx, id, in)
		default:
			s.Log.Debug("unbekannte Nachricht vom Agenten ignoriert", "geraet", id, "typ", in.Type)
		}
	}
}
