package usp

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/netip"
	"strings"
	"sync"
)

type mqttInboundMeta struct {
	Payload       []byte
	Topic         string
	ResponseTopic string
	Peer          string
	ProtoLevel    byte
}

// mqttTransport unifies the built-in local MQTT 3.1.1/5.0 broker and optional external broker client mode.
type mqttTransport struct {
	bindIP      netip.Addr
	port        int
	useExternal bool
	extAddr     string
	ctrlEID     string
	ctrlTopic   string
	agentPrefix string
	authUser    string
	authPass    string
	tlsCfg      *tls.Config

	broker *mqttBroker
	extCli *MQTTClient

	mu        sync.RWMutex
	targets   map[string]mqttReplyTarget // agentEID -> reply topic + proto level
	onRecord  func(meta mqttInboundMeta)
	onOffline func(clientID string)
}

type mqttReplyTarget struct {
	topic      string
	protoLevel byte
}

func newMQTTTransport(bindIP netip.Addr, port int, useExternal bool, extAddr, ctrlEID, ctrlTopic, agentPrefix, authUser, authPass string, tlsCfg *tls.Config,
	onRecord func(meta mqttInboundMeta), onOffline func(clientID string)) *mqttTransport {
	return &mqttTransport{
		bindIP:      bindIP,
		port:        port,
		useExternal: useExternal,
		extAddr:     strings.TrimSpace(extAddr),
		ctrlEID:     ctrlEID,
		ctrlTopic:   strings.TrimRight(strings.TrimSpace(ctrlTopic), "/"),
		agentPrefix: agentPrefix,
		authUser:    authUser,
		authPass:    authPass,
		tlsCfg:      tlsCfg,
		targets:     make(map[string]mqttReplyTarget),
		onRecord:    onRecord,
		onOffline:   onOffline,
	}
}

func (m *mqttTransport) start(ctx context.Context) (string, error) {
	if m.useExternal {
		var cliTLS *tls.Config
		if m.tlsCfg != nil {
			cliTLS = &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}
		}
		cli, err := DialMQTT(ctx, m.extAddr, m.ctrlEID, m.authUser, m.authPass, 5, cliTLS, func(topic string, payload []byte, respTopic string) {
			if m.onRecord != nil {
				m.onRecord(mqttInboundMeta{
					Payload:       payload,
					Topic:         topic,
					ResponseTopic: respTopic,
					Peer:          m.extAddr,
					ProtoLevel:    5,
				})
			}
		})
		if err != nil {
			return "", fmt.Errorf("connect external MQTT broker %s: %w", m.extAddr, err)
		}
		if err := cli.Subscribe(m.ctrlTopic); err != nil {
			_ = cli.Close()
			return "", fmt.Errorf("subscribe controller topic %q: %w", m.ctrlTopic, err)
		}
		_ = cli.Subscribe(m.ctrlTopic + "/#")
		m.extCli = cli
		return m.extAddr + " (external)", nil
	}

	subs := []string{
		m.ctrlTopic,
		m.ctrlTopic + "/#",
	}
	b := newMQTTBroker(m.bindIP, m.port, m.authUser, m.authPass, m.tlsCfg, subs, func(msg mqttPublishedMsg) {
		if m.onRecord != nil {
			m.onRecord(mqttInboundMeta{
				Payload:       msg.Payload,
				Topic:         msg.Topic,
				ResponseTopic: msg.ResponseTopic,
				Peer:          msg.Peer,
				ProtoLevel:    msg.ProtoLevel,
			})
		}
	}, func(clientID string) {
		if m.onOffline != nil {
			m.onOffline(clientID)
		}
	})
	addr, err := b.start(ctx)
	if err != nil {
		return "", err
	}
	m.broker = b
	return addr, nil
}

func (m *mqttTransport) stop() {
	if m.broker != nil {
		m.broker.stop()
		m.broker = nil
	}
	if m.extCli != nil {
		_ = m.extCli.Close()
		m.extCli = nil
	}
}

func (m *mqttTransport) rememberReply(eid, replyTopic string, protoLevel byte) {
	eid = strings.TrimSpace(eid)
	replyTopic = strings.TrimSpace(replyTopic)
	if eid == "" {
		return
	}
	m.mu.Lock()
	cur := m.targets[eid]
	if replyTopic != "" {
		cur.topic = replyTopic
	}
	if protoLevel != 0 {
		cur.protoLevel = protoLevel
	}
	if cur.topic == "" {
		cur.topic = strings.TrimRight(m.agentPrefix, "/") + "/" + eid
	}
	m.targets[eid] = cur
	m.mu.Unlock()
}

func (m *mqttTransport) sendTo(eid string, payload []byte) error {
	m.mu.RLock()
	tgt, ok := m.targets[eid]
	m.mu.RUnlock()
	topic := strings.TrimSpace(tgt.topic)
	if !ok || topic == "" {
		topic = strings.TrimRight(m.agentPrefix, "/") + "/" + eid
	}
	if m.extCli != nil {
		return m.extCli.Publish(topic, payload, m.ctrlTopic)
	}
	if m.broker != nil {
		preferV5 := tgt.protoLevel == 0 || tgt.protoLevel == 5
		return m.broker.publishFromController(topic, payload, m.ctrlTopic, preferV5)
	}
	return fmt.Errorf("MQTT transport not started")
}
