package usp

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"miniacs/internal/cwmp"
	"miniacs/internal/device"
	"miniacs/internal/logging"
)

// Options configures the TR-369 USP Controller service and its MTP transports.
type Options struct {
	BindIP                netip.Addr
	ControllerEndpointID  string
	WSEnabled             bool
	WSPort                int
	WSPath                string
	WSAuthUser            string
	WSAuthPass            string
	MQTTEnabled           bool
	MQTTPort              int
	MQTTUseExternal       bool
	MQTTExternalAddr      string
	MQTTControllerTopic   string
	MQTTAgentTopicPrefix  string
	MQTTAuthUser          string
	MQTTAuthPass          string
	STOMPEnabled          bool
	STOMPPort             int
	STOMPControllerDest   string
	STOMPAgentDestPrefix  string
	STOMPAuthUser         string
	STOMPAuthPass         string
	TLS                   TLSOptions
	AutoDiscoverOnConnect bool
	RequestTimeout        time.Duration

	Registry  *device.Registry
	Inspector *cwmp.Inspector
	Logger    *logging.Logger
}

// AgentSession summarizes a currently connected (or recently seen) USP Agent session.
type AgentSession struct {
	EndpointID   string    `json:"endpoint_id"`
	Protocol     string    `json:"protocol"`
	RemoteAddr   string    `json:"remote_addr"`
	ReplyTarget  string    `json:"reply_target"`
	USPVersion   string    `json:"usp_version"`
	ConnectedAt  time.Time `json:"connected_at"`
	LastActivity time.Time `json:"last_activity"`
}

// StatusSnapshot captures live USP Controller state for the Dashboard & USP tab.
type StatusSnapshot struct {
	Running    bool
	EndpointID string
	WSAddr     string
	MQTTAddr   string
	STOMPAddr  string
	TLSEnabled bool
	TLSInfo    CertInfo
	Agents     []AgentSession
	LastError  string
}

// OperateResultSummary captures the result of executing a USP Operate RPC.
type OperateResultSummary struct {
	Command    string
	CommandKey string
	AsyncPath  string
	OutputArgs map[string]string
}

// TR469CheckItem represents a single check inside the TR-469 Quick Check report.
type TR469CheckItem struct {
	ID       string
	Name     string
	Status   string // "PASS", "FAIL", "SKIP"
	Detail   string
	Duration time.Duration
}

// TR469Report aggregates results from an interactive TR-469 Quick Check run.
type TR469Report struct {
	EndpointID string
	Protocol   string
	StartedAt  time.Time
	FinishedAt time.Time
	Passed     int
	Failed     int
	Skipped    int
	Items      []TR469CheckItem
}

type agentBinding struct {
	sess      AgentSession
	wsConn    *wsClientConn
	stompConn *stompConn
}

// Controller manages TR-369 USP sessions, MTP transports, protobuf dispatch, and TR-469 diagnostics.
type Controller struct {
	opts Options

	mu       sync.RWMutex
	running  bool
	tlsCfg   *tls.Config
	certInfo CertInfo
	wsSrv    *wsServer
	mqttMTP  *mqttTransport
	stompSrv *stompServer
	wsAddr   string
	mqttAddr string
	stompAdr string
	lastErr  string

	agents  map[string]*agentBinding
	pending map[string]chan *Msg
	cancel  context.CancelFunc
}

// NewController constructs a TR-369 USP Controller ready to be started on BindIP.
func NewController(opts Options) *Controller {
	if strings.TrimSpace(opts.ControllerEndpointID) == "" {
		opts.ControllerEndpointID = "proto::miniacs-controller"
	}
	if opts.WSPath == "" {
		opts.WSPath = "/usp"
	}
	if opts.MQTTControllerTopic == "" {
		opts.MQTTControllerTopic = "usp/controller/miniacs"
	}
	if opts.MQTTAgentTopicPrefix == "" {
		opts.MQTTAgentTopicPrefix = "usp/agent/"
	}
	if opts.STOMPControllerDest == "" {
		opts.STOMPControllerDest = "/queue/usp/controller/miniacs"
	}
	if opts.STOMPAgentDestPrefix == "" {
		opts.STOMPAgentDestPrefix = "/queue/usp/agent/"
	}
	if opts.RequestTimeout <= 0 {
		opts.RequestTimeout = 15 * time.Second
	}
	return &Controller{
		opts:    opts,
		agents:  make(map[string]*agentBinding),
		pending: make(map[string]chan *Msg),
	}
}

// Start binds enabled USP MTPs (WebSocket, MQTT, STOMP 1.2) strictly to BindIP.
func (c *Controller) Start(ctx context.Context) error {
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return errors.New("USP controller is already running")
	}
	if !c.opts.BindIP.Is4() || c.opts.BindIP.IsUnspecified() {
		err := errors.New("USP controller refuses to bind to 0.0.0.0 or invalid address")
		c.lastErr = err.Error()
		c.mu.Unlock()
		return err
	}
	if !c.opts.WSEnabled && !c.opts.MQTTEnabled && !c.opts.STOMPEnabled {
		err := errors.New("enable at least one USP MTP (WebSocket, MQTT, or STOMP)")
		c.lastErr = err.Error()
		c.mu.Unlock()
		return err
	}

	tlsOpts := c.opts.TLS
	if tlsOpts.LocalIP == "" {
		tlsOpts.LocalIP = c.opts.BindIP.String()
	}
	tlsCfg, certInfo, err := LoadOrGenerateTLSConfig(tlsOpts)
	if err != nil {
		c.lastErr = err.Error()
		c.mu.Unlock()
		return err
	}
	c.tlsCfg = tlsCfg
	c.certInfo = certInfo

	runCtx, cancel := context.WithCancel(ctx)
	c.cancel = cancel
	c.lastErr = ""
	c.mu.Unlock()

	cleanup := func() {
		cancel()
		c.mu.Lock()
		if c.wsSrv != nil {
			c.wsSrv.stop()
			c.wsSrv = nil
		}
		if c.mqttMTP != nil {
			c.mqttMTP.stop()
			c.mqttMTP = nil
		}
		if c.stompSrv != nil {
			c.stompSrv.stop()
			c.stompSrv = nil
		}
		c.running = false
		c.wsAddr = ""
		c.mqttAddr = ""
		c.stompAdr = ""
		c.mu.Unlock()
	}

	var wsAddr, mqttAddr, stompAddr string
	var wsSrv *wsServer
	var mqttMTP *mqttTransport
	var stompSrv *stompServer

	if c.opts.WSEnabled {
		wsSrv = newWSServer(
			c.opts.BindIP, c.opts.WSPort, c.opts.WSPath, c.opts.ControllerEndpointID,
			c.opts.WSAuthUser, c.opts.WSAuthPass, tlsCfg,
			func(raw []byte, peer string, conn *wsClientConn, hintEID string) {
				c.handleInboundWS(raw, peer, conn, hintEID)
			},
			func(eid string, conn *wsClientConn) {
				c.handleDisconnect(eid, device.ProtoUSPWS, conn, nil)
			},
		)
		wsAddr, err = wsSrv.start(runCtx)
		if err != nil {
			c.mu.Lock()
			c.lastErr = err.Error()
			c.mu.Unlock()
			cleanup()
			return err
		}
	}

	if c.opts.MQTTEnabled {
		mqttMTP = newMQTTTransport(
			c.opts.BindIP, c.opts.MQTTPort, c.opts.MQTTUseExternal, c.opts.MQTTExternalAddr,
			c.opts.ControllerEndpointID, c.opts.MQTTControllerTopic, c.opts.MQTTAgentTopicPrefix,
			c.opts.MQTTAuthUser, c.opts.MQTTAuthPass, tlsCfg,
			func(meta mqttInboundMeta) {
				c.handleInboundMQTT(meta)
			},
			func(clientID string) {
				// Client disconnect is best-effort mapped when clientID matches EndpointID.
				if clientID != "" {
					c.handleDisconnect(clientID, device.ProtoUSPMQTT, nil, nil)
				}
			},
		)
		mqttAddr, err = mqttMTP.start(runCtx)
		if err != nil {
			if wsSrv != nil {
				wsSrv.stop()
			}
			c.mu.Lock()
			c.lastErr = err.Error()
			c.mu.Unlock()
			cleanup()
			return err
		}
	}

	if c.opts.STOMPEnabled {
		stompSrv = newSTOMPServer(
			c.opts.BindIP, c.opts.STOMPPort, c.opts.ControllerEndpointID, c.opts.STOMPControllerDest,
			c.opts.STOMPAuthUser, c.opts.STOMPAuthPass, tlsCfg,
			func(raw []byte, peer string, conn *stompConn, replyDest string, hintEID string) {
				c.handleInboundSTOMP(raw, peer, conn, replyDest, hintEID)
			},
			func(eid string) {
				c.handleDisconnect(eid, device.ProtoUSPSTOMP, nil, nil)
			},
		)
		stompAddr, err = stompSrv.start(runCtx)
		if err != nil {
			if wsSrv != nil {
				wsSrv.stop()
			}
			if mqttMTP != nil {
				mqttMTP.stop()
			}
			c.mu.Lock()
			c.lastErr = err.Error()
			c.mu.Unlock()
			cleanup()
			return err
		}
	}

	c.mu.Lock()
	c.wsSrv = wsSrv
	c.mqttMTP = mqttMTP
	c.stompSrv = stompSrv
	c.wsAddr = wsAddr
	c.mqttAddr = mqttAddr
	c.stompAdr = stompAddr
	c.running = true
	c.mu.Unlock()

	if c.opts.Logger != nil {
		c.opts.Logger.Info("USP Controller started", "eid", c.opts.ControllerEndpointID, "ws", wsAddr, "mqtt", mqttAddr, "stomp", stompAddr, "tls", c.opts.TLS.Enabled)
	}
	return nil
}

// Stop gracefully closes all USP MTP listeners and active sessions.
func (c *Controller) Stop(ctx context.Context) error {
	c.mu.Lock()
	if !c.running {
		c.mu.Unlock()
		return nil
	}
	cancel := c.cancel
	wsSrv := c.wsSrv
	mqttMTP := c.mqttMTP
	stompSrv := c.stompSrv
	c.cancel = nil
	c.wsSrv = nil
	c.mqttMTP = nil
	c.stompSrv = nil
	c.wsAddr = ""
	c.mqttAddr = ""
	c.stompAdr = ""
	c.running = false

	eids := make([]string, 0, len(c.agents))
	for eid := range c.agents {
		eids = append(eids, eid)
	}
	c.agents = make(map[string]*agentBinding)
	for id, ch := range c.pending {
		close(ch)
		delete(c.pending, id)
	}
	c.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if wsSrv != nil {
		wsSrv.stop()
	}
	if mqttMTP != nil {
		mqttMTP.stop()
	}
	if stompSrv != nil {
		stompSrv.stop()
	}
	if c.opts.Registry != nil {
		for _, eid := range eids {
			c.opts.Registry.SetUSPOnline(eid, false, "USP service stopped")
		}
	}
	if c.opts.Logger != nil {
		c.opts.Logger.Info("USP Controller stopped")
	}
	return nil
}

// Status returns a snapshot of USP Controller listeners and connected agents.
func (c *Controller) Status() StatusSnapshot {
	c.mu.RLock()
	defer c.mu.RUnlock()
	agents := make([]AgentSession, 0, len(c.agents))
	for _, b := range c.agents {
		agents = append(agents, b.sess)
	}
	sort.Slice(agents, func(i, j int) bool {
		return agents[i].EndpointID < agents[j].EndpointID
	})
	return StatusSnapshot{
		Running:    c.running,
		EndpointID: c.opts.ControllerEndpointID,
		WSAddr:     c.wsAddr,
		MQTTAddr:   c.mqttAddr,
		STOMPAddr:  c.stompAdr,
		TLSEnabled: c.opts.TLS.Enabled,
		TLSInfo:    c.certInfo,
		Agents:     agents,
		LastError:  c.lastErr,
	}
}

// ExportCACert copies the active Lab CA PEM certificate (or custom CA/cert PEM) to destPath.
func (c *Controller) ExportCACert(destPath string) error {
	c.mu.RLock()
	caPath := c.certInfo.CAPEMPath
	if caPath == "" {
		caPath = c.certInfo.CertPEMPath
	}
	c.mu.RUnlock()
	if caPath == "" {
		// Try generating/loading using options even if service is currently stopped.
		tlsOpts := c.opts.TLS
		tlsOpts.Enabled = true
		_, info, err := LoadOrGenerateTLSConfig(tlsOpts)
		if err != nil {
			return err
		}
		caPath = info.CAPEMPath
		if caPath == "" {
			caPath = info.CertPEMPath
		}
	}
	if caPath == "" {
		return errors.New("no CA or server certificate file available to export")
	}
	data, err := os.ReadFile(caPath)
	if err != nil {
		return fmt.Errorf("read certificate %s: %w", caPath, err)
	}
	if err := os.WriteFile(destPath, data, 0o644); err != nil {
		return fmt.Errorf("write certificate %s: %w", destPath, err)
	}
	return nil
}

func (c *Controller) handleInboundWS(raw []byte, peer string, conn *wsClientConn, hintEID string) {
	rec, err := UnmarshalRecord(raw)
	if err != nil {
		if c.opts.Logger != nil {
			c.opts.Logger.Warn("Invalid USP WebSocket record", "peer", peer, "error", err)
		}
		return
	}
	eid := strings.TrimSpace(rec.FromID)
	if eid == "" {
		eid = hintEID
	}
	if eid != "" && c.wsSrv != nil {
		c.wsSrv.setEID(conn, eid)
	}
	c.processInboundRecord(rec, device.ProtoUSPWS, peer, peer, conn, nil)
}

func (c *Controller) handleInboundMQTT(meta mqttInboundMeta) {
	rec, err := UnmarshalRecord(meta.Payload)
	if err != nil {
		if c.opts.Logger != nil {
			c.opts.Logger.Warn("Invalid USP MQTT record", "peer", meta.Peer, "topic", meta.Topic, "error", err)
		}
		return
	}
	eid := strings.TrimSpace(rec.FromID)
	replyTopic := meta.ResponseTopic
	var protoLevel byte = meta.ProtoLevel
	if rec.MQTTConnect != nil {
		if rec.MQTTConnect.SubscribedTopic != "" {
			replyTopic = rec.MQTTConnect.SubscribedTopic
		}
		if rec.MQTTConnect.Version == MQTTVersion311 {
			protoLevel = 4
		} else if rec.MQTTConnect.Version == MQTTVersion5 {
			protoLevel = 5
		}
	}
	if eid != "" && c.mqttMTP != nil {
		c.mqttMTP.rememberReply(eid, replyTopic, protoLevel)
	}
	detail := replyTopic
	if detail == "" {
		detail = meta.Topic
	}
	c.processInboundRecord(rec, device.ProtoUSPMQTT, meta.Peer, detail, nil, nil)
}

func (c *Controller) handleInboundSTOMP(raw []byte, peer string, conn *stompConn, replyDest string, hintEID string) {
	rec, err := UnmarshalRecord(raw)
	if err != nil {
		if c.opts.Logger != nil {
			c.opts.Logger.Warn("Invalid USP STOMP record", "peer", peer, "error", err)
		}
		return
	}
	eid := strings.TrimSpace(rec.FromID)
	if eid == "" {
		eid = hintEID
	}
	if rec.STOMPConnect != nil && rec.STOMPConnect.SubscribedDestination != "" {
		replyDest = rec.STOMPConnect.SubscribedDestination
	}
	if replyDest == "" && eid != "" {
		replyDest = strings.TrimRight(c.opts.STOMPAgentDestPrefix, "/") + "/" + eid
	}
	if eid != "" && c.stompSrv != nil {
		c.stompSrv.setEID(conn, eid)
	}
	c.processInboundRecord(rec, device.ProtoUSPSTOMP, peer, replyDest, nil, conn)
}

func (c *Controller) handleDisconnect(eid, proto string, wsConn *wsClientConn, sc *stompConn) {
	eid = strings.TrimSpace(eid)
	if eid == "" {
		return
	}
	c.mu.Lock()
	b, ok := c.agents[eid]
	if ok && ((wsConn != nil && b.wsConn == wsConn) || (sc != nil && b.stompConn == sc) || (wsConn == nil && sc == nil && b.sess.Protocol == proto)) {
		delete(c.agents, eid)
		ok = true
	} else {
		ok = false
	}
	c.mu.Unlock()
	if ok && c.opts.Registry != nil {
		c.opts.Registry.SetUSPOnline(eid, false, proto+" disconnected")
	}
}

func (c *Controller) processInboundRecord(rec *Record, proto, peer, replyTarget string, wsConn *wsClientConn, sc *stompConn) {
	eid := strings.TrimSpace(rec.FromID)
	if eid == "" {
		return
	}
	now := time.Now()
	isNewSession := false

	c.mu.Lock()
	existing, exists := c.agents[eid]
	if !exists || existing.sess.Protocol != proto || (wsConn != nil && existing.wsConn != wsConn) {
		isNewSession = true
	}
	if !exists {
		existing = &agentBinding{
			sess: AgentSession{
				EndpointID:  eid,
				Protocol:    proto,
				RemoteAddr:  peer,
				ReplyTarget: replyTarget,
				USPVersion:  rec.Version,
				ConnectedAt: now,
			},
		}
		c.agents[eid] = existing
	}
	existing.sess.Protocol = proto
	if peer != "" {
		existing.sess.RemoteAddr = peer
	}
	if replyTarget != "" {
		existing.sess.ReplyTarget = replyTarget
	}
	if rec.Version != "" {
		existing.sess.USPVersion = rec.Version
	}
	existing.sess.LastActivity = now
	if wsConn != nil {
		existing.wsConn = wsConn
	}
	if sc != nil {
		existing.stompConn = sc
	}
	c.mu.Unlock()

	if rec.Disconnect != nil {
		c.recordInspector(proto, eid, "Agent -> Controller", "DISCONNECT", "", peer, rec, nil)
		c.handleDisconnect(eid, proto, wsConn, sc)
		return
	}

	if rec.WebSocketConnect != nil || rec.MQTTConnect != nil || rec.STOMPConnect != nil {
		kind := "CONNECT_RECORD"
		if rec.WebSocketConnect != nil {
			kind = "WS_CONNECT"
		} else if rec.MQTTConnect != nil {
			kind = "MQTT_CONNECT"
		} else if rec.STOMPConnect != nil {
			kind = "STOMP_CONNECT"
		}
		c.recordInspector(proto, eid, "Agent -> Controller", kind, "", peer, rec, nil)
		if c.opts.Registry != nil {
			c.opts.Registry.UpsertUSPAgent(device.USPAgentInfo{
				EndpointID: eid,
				Protocol:   proto,
				USPVersion: rec.Version,
				MTPDetails: replyTarget,
				Online:     true,
				IPAddress:  extractPeerIP(peer),
				Now:        now,
			})
		}
		if c.opts.AutoDiscoverOnConnect && isNewSession {
			go c.autoDiscoverSafe(eid)
		}
		return
	}

	// Unwrap Msg payload from NoSessionContext or SessionContext.
	var payloads [][]byte
	if rec.NoSessionContext != nil && len(rec.NoSessionContext.Payload) > 0 {
		payloads = [][]byte{rec.NoSessionContext.Payload}
	} else if rec.SessionContext != nil && len(rec.SessionContext.Payload) > 0 {
		payloads = rec.SessionContext.Payload
	}

	if c.opts.Registry != nil {
		c.opts.Registry.UpsertUSPAgent(device.USPAgentInfo{
			EndpointID: eid,
			Protocol:   proto,
			USPVersion: rec.Version,
			MTPDetails: replyTarget,
			Online:     true,
			IPAddress:  extractPeerIP(peer),
			Now:        now,
		})
	}

	for _, p := range payloads {
		msg, err := UnmarshalMsg(p)
		if err != nil {
			if c.opts.Logger != nil {
				c.opts.Logger.Warn("Invalid USP Msg protobuf", "eid", eid, "error", err)
			}
			continue
		}
		c.recordInspector(proto, eid, "Agent -> Controller", msg.Header.MsgType.String(), msg.Header.MsgID, peer, rec, msg)
		c.dispatchInboundMsg(eid, proto, rec.Version, peer, msg)
	}

	if c.opts.AutoDiscoverOnConnect && isNewSession {
		go c.autoDiscoverSafe(eid)
	}
}

func (c *Controller) dispatchInboundMsg(eid, proto, uspVer, peer string, msg *Msg) {
	if msg.Body.Request != nil && msg.Body.Request.Notify != nil {
		c.handleNotify(eid, proto, uspVer, peer, msg)
		return
	}
	if msg.Header.MsgID != "" {
		c.mu.Lock()
		ch, ok := c.pending[msg.Header.MsgID]
		if ok {
			delete(c.pending, msg.Header.MsgID)
		}
		c.mu.Unlock()
		if ok {
			select {
			case ch <- msg:
			default:
			}
			return
		}
	}
}

func (c *Controller) handleNotify(eid, proto, uspVer, peer string, msg *Msg) {
	n := msg.Body.Request.Notify
	var events []string
	var params []device.ParamUpdate
	var oui, pc, sn string

	switch {
	case n.OnBoardReq != nil:
		events = append(events, "OnBoardRequest")
		oui = n.OnBoardReq.OUI
		pc = n.OnBoardReq.ProductClass
		sn = n.OnBoardReq.SerialNumber
	case n.Event != nil:
		evLabel := n.Event.EventName
		if n.Event.ObjPath != "" {
			evLabel = n.Event.ObjPath + n.Event.EventName
		}
		events = append(events, evLabel)
		for k, v := range n.Event.Params {
			if k == "ParameterUpdated" || strings.HasPrefix(k, "Device.") {
				params = append(params, device.ParamUpdate{Name: k, Value: v})
			}
		}
	case n.ValueChange != nil:
		events = append(events, "ValueChange:"+n.ValueChange.ParamPath)
		params = append(params, device.ParamUpdate{Name: n.ValueChange.ParamPath, Value: n.ValueChange.ParamValue})
	case n.ObjCreation != nil:
		events = append(events, "ObjectCreation:"+n.ObjCreation.ObjPath)
	case n.ObjDeletion != nil:
		events = append(events, "ObjectDeletion:"+n.ObjDeletion.ObjPath)
		if c.opts.Registry != nil {
			c.opts.Registry.DeletePrefix(eid, n.ObjDeletion.ObjPath)
		}
	case n.OperComplete != nil:
		events = append(events, "OperationComplete:"+n.OperComplete.CommandName)
		if c.opts.Logger != nil {
			c.opts.Logger.Info("USP async operation complete", "eid", eid, "command", n.OperComplete.CommandName, "key", n.OperComplete.CommandKey)
		}
	default:
		events = append(events, "Notify")
	}

	if c.opts.Registry != nil {
		c.opts.Registry.UpsertUSPAgent(device.USPAgentInfo{
			EndpointID:   eid,
			Protocol:     proto,
			USPVersion:   uspVer,
			Online:       true,
			IPAddress:    extractPeerIP(peer),
			OUI:          oui,
			ProductClass: pc,
			SerialNumber: sn,
			Events:       events,
			Params:       params,
			Now:          time.Now(),
		})
	}

	if c.opts.Logger != nil {
		c.opts.Logger.Info("USP Notify received", "eid", eid, "events", strings.Join(events, ","), "sub_id", n.SubscriptionID)
	}

	if n.SendResp {
		ack := &Msg{
			Header: Header{
				MsgID:   msg.Header.MsgID,
				MsgType: MsgTypeNotifyResp,
			},
			Body: Body{
				Response: &Response{
					NotifyResp: &NotifyResp{
						SubscriptionID: n.SubscriptionID,
					},
				},
			},
		}
		_ = c.sendOneWay(eid, ack)
	}
}

func (c *Controller) autoDiscoverSafe(eid string) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_, _ = c.DiscoverAgent(ctx, eid, "Device.")
}

func (c *Controller) sendOneWay(eid string, msg *Msg) error {
	c.mu.RLock()
	b, ok := c.agents[eid]
	var sess AgentSession
	if ok {
		sess = b.sess
	}
	wsSrv := c.wsSrv
	mqttMTP := c.mqttMTP
	stompSrv := c.stompSrv
	c.mu.RUnlock()
	if !ok {
		return fmt.Errorf("USP agent %q is not connected", eid)
	}

	payload := msg.Marshal()
	rec := &Record{
		Version:         "1.3",
		ToID:            eid,
		FromID:          c.opts.ControllerEndpointID,
		PayloadSecurity: PayloadSecurityPlaintext,
		NoSessionContext: &NoSessionContextRecord{
			Payload: payload,
		},
	}
	rawRec := rec.Marshal()
	c.recordInspector(sess.Protocol, eid, "Controller -> Agent", msg.Header.MsgType.String(), msg.Header.MsgID, sess.RemoteAddr, rec, msg)

	switch sess.Protocol {
	case device.ProtoUSPWS:
		if wsSrv == nil {
			return errors.New("USP WebSocket transport stopped")
		}
		return wsSrv.sendTo(eid, rawRec)
	case device.ProtoUSPMQTT:
		if mqttMTP == nil {
			return errors.New("USP MQTT transport stopped")
		}
		return mqttMTP.sendTo(eid, rawRec)
	case device.ProtoUSPSTOMP:
		if stompSrv == nil {
			return errors.New("USP STOMP transport stopped")
		}
		return stompSrv.sendTo(eid, sess.ReplyTarget, rawRec)
	default:
		return fmt.Errorf("unsupported USP protocol %q", sess.Protocol)
	}
}

// SendRequest transmits a USP Request to agentEID and waits for the correlated Response or Error.
func (c *Controller) SendRequest(ctx context.Context, agentEID string, msg *Msg) (*Msg, error) {
	if msg == nil {
		return nil, errors.New("nil USP message")
	}
	if msg.Header.MsgID == "" {
		msg.Header.MsgID = newUSPMsgID()
	}

	ch := make(chan *Msg, 1)
	c.mu.Lock()
	c.pending[msg.Header.MsgID] = ch
	c.mu.Unlock()

	defer func() {
		c.mu.Lock()
		delete(c.pending, msg.Header.MsgID)
		c.mu.Unlock()
	}()

	if err := c.sendOneWay(agentEID, msg); err != nil {
		return nil, err
	}

	timeout := c.opts.RequestTimeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	tctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	select {
	case resp, ok := <-ch:
		if !ok || resp == nil {
			return nil, errors.New("USP controller stopped while waiting for response")
		}
		if resp.Body.Error != nil {
			return resp, fmt.Errorf("USP error %d: %s", resp.Body.Error.ErrCode, resp.Body.Error.ErrMsg)
		}
		return resp, nil
	case <-tctx.Done():
		return nil, fmt.Errorf("USP request %s timed out: %w", msg.Header.MsgType.String(), tctx.Err())
	}
}

// GetSupportedProtocol queries the Agent's supported USP specification versions.
func (c *Controller) GetSupportedProtocol(ctx context.Context, eid string) (string, error) {
	resp, err := c.SendRequest(ctx, eid, &Msg{
		Header: Header{MsgType: MsgTypeGetSupportedProto},
		Body: Body{
			Request: &Request{
				GetSupportedProtocol: &GetSupportedProtocol{
					ControllerSupportedProtocolVersions: "1.0,1.1,1.2,1.3",
				},
			},
		},
	})
	if err != nil {
		return "", err
	}
	if resp.Body.Response == nil || resp.Body.Response.GetSupportedProtocolResp == nil {
		return "", errors.New("missing GetSupportedProtocolResp")
	}
	vers := resp.Body.Response.GetSupportedProtocolResp.AgentSupportedProtocolVersions
	return vers, nil
}

// GetSupportedDM discovers supported objects, parameter writability/types, and commands under paths.
func (c *Controller) GetSupportedDM(ctx context.Context, eid string, paths []string, firstLevelOnly bool) (*GetSupportedDMResp, error) {
	if len(paths) == 0 {
		paths = []string{"Device."}
	}
	resp, err := c.SendRequest(ctx, eid, &Msg{
		Header: Header{MsgType: MsgTypeGetSupportedDM},
		Body: Body{
			Request: &Request{
				GetSupportedDM: &GetSupportedDM{
					ObjPaths:       paths,
					FirstLevelOnly: firstLevelOnly,
					ReturnCommands: true,
					ReturnEvents:   true,
					ReturnParams:   true,
				},
			},
		},
	})
	if err != nil {
		return nil, err
	}
	if resp.Body.Response == nil || resp.Body.Response.GetSupportedDMResp == nil {
		return nil, errors.New("missing GetSupportedDMResp")
	}
	dm := resp.Body.Response.GetSupportedDMResp
	if c.opts.Registry != nil {
		var metas []device.ParamMeta
		var placeholders []device.ParamUpdate
		var cmds []string
		for _, ror := range dm.ReqObjResults {
			for _, obj := range ror.SupportedObjs {
				for _, cmd := range obj.SupportedCommands {
					cmds = append(cmds, obj.SupportedObjPath+cmd.CommandName)
				}
				// Skip multi-instance templates containing {i} for leaf cache, or keep writable hints on concrete paths.
				if strings.Contains(obj.SupportedObjPath, "{i}") {
					continue
				}
				for _, p := range obj.SupportedParams {
					full := obj.SupportedObjPath + p.ParamName
					writable := p.Access == 1 || p.Access == 2 // READ_WRITE or WRITE_ONLY
					metas = append(metas, device.ParamMeta{Name: full, Writable: writable})
					if typ := ParamTypeName(p.ValueType); typ != "" {
						placeholders = append(placeholders, device.ParamUpdate{Name: full, Type: typ})
					}
				}
			}
		}
		if len(metas) > 0 {
			c.opts.Registry.UpdateWritable(eid, metas, time.Now())
		}
		if len(cmds) > 0 {
			c.opts.Registry.UpdateUSPCommands(eid, cmds)
		}
		// Preserve types on parameters already present without clobbering values.
		if len(placeholders) > 0 {
			c.applyParamTypes(eid, placeholders)
		}
	}
	return dm, nil
}

func (c *Controller) applyParamTypes(eid string, types []device.ParamUpdate) {
	dev, ok := c.opts.Registry.Get(eid)
	if !ok {
		return
	}
	var updates []device.ParamUpdate
	for _, tp := range types {
		if cur, exists := dev.Params[tp.Name]; exists && cur.Type == "" {
			updates = append(updates, device.ParamUpdate{
				Name:  tp.Name,
				Value: cur.RawValue,
				Type:  tp.Type,
			})
		}
	}
	if len(updates) > 0 {
		c.opts.Registry.UpdateParams(eid, updates, time.Now())
	}
}

// Get retrieves parameter values from a USP Agent and updates the Device Registry.
func (c *Controller) Get(ctx context.Context, eid string, paths []string) (map[string]string, error) {
	if len(paths) == 0 {
		paths = []string{"Device."}
	}
	resp, err := c.SendRequest(ctx, eid, &Msg{
		Header: Header{MsgType: MsgTypeGet},
		Body: Body{
			Request: &Request{
				Get: &Get{ParamPaths: paths},
			},
		},
	})
	if err != nil {
		return nil, err
	}
	if resp.Body.Response == nil || resp.Body.Response.GetResp == nil {
		return nil, errors.New("missing GetResp")
	}
	out := make(map[string]string)
	var updates []device.ParamUpdate
	var firstErr error
	for _, rpr := range resp.Body.Response.GetResp.ReqPathResults {
		if rpr.ErrCode != 0 && firstErr == nil {
			firstErr = fmt.Errorf("%s: USP %d (%s)", rpr.RequestedPath, rpr.ErrCode, rpr.ErrMsg)
		}
		for _, res := range rpr.ResolvedPathResults {
			for k, v := range res.ResultParams {
				full := res.ResolvedPath + k
				out[full] = v
				updates = append(updates, device.ParamUpdate{Name: full, Value: v})
			}
		}
	}
	if len(updates) > 0 && c.opts.Registry != nil {
		c.opts.Registry.UpdateParams(eid, updates, time.Now())
	}
	if len(updates) == 0 && firstErr != nil {
		return out, firstErr
	}
	return out, nil
}

// GetInstances enumerates concrete object instances under objPaths.
func (c *Controller) GetInstances(ctx context.Context, eid string, objPaths []string, firstLevelOnly bool) ([]CurrInstance, error) {
	if len(objPaths) == 0 {
		objPaths = []string{"Device."}
	}
	resp, err := c.SendRequest(ctx, eid, &Msg{
		Header: Header{MsgType: MsgTypeGetInstances},
		Body: Body{
			Request: &Request{
				GetInstances: &GetInstances{
					ObjPaths:       objPaths,
					FirstLevelOnly: firstLevelOnly,
				},
			},
		},
	})
	if err != nil {
		return nil, err
	}
	if resp.Body.Response == nil || resp.Body.Response.GetInstancesResp == nil {
		return nil, errors.New("missing GetInstancesResp")
	}
	var insts []CurrInstance
	for _, rpr := range resp.Body.Response.GetInstancesResp.ReqPathResults {
		if rpr.ErrCode != 0 && len(rpr.CurrInsts) == 0 {
			return nil, fmt.Errorf("%s: USP %d (%s)", rpr.RequestedPath, rpr.ErrCode, rpr.ErrMsg)
		}
		insts = append(insts, rpr.CurrInsts...)
	}
	return insts, nil
}

// Set modifies parameters on an Agent object and refreshes the local Device Registry.
func (c *Controller) Set(ctx context.Context, eid, objPath string, params map[string]string, allowPartial bool) error {
	if len(params) == 0 {
		return errors.New("no parameters provided for USP Set")
	}
	// Group full parameter paths cleanly by parent object path if caller passed full leaf names or empty objPath.
	grouped := make(map[string][]UpdateParamSetting)
	for name, val := range params {
		pObj := strings.TrimSpace(objPath)
		leaf := name
		if idx := strings.LastIndex(name, "."); idx >= 0 && (pObj == "" || !strings.HasPrefix(name, pObj)) {
			pObj = name[:idx+1]
			leaf = name[idx+1:]
		} else if pObj != "" && strings.HasPrefix(name, pObj) {
			leaf = strings.TrimPrefix(name, pObj)
		}
		grouped[pObj] = append(grouped[pObj], UpdateParamSetting{Param: leaf, Value: val, Required: true})
	}
	var uos []UpdateObject
	for pObj, settings := range grouped {
		sort.Slice(settings, func(i, j int) bool { return settings[i].Param < settings[j].Param })
		uos = append(uos, UpdateObject{ObjPath: pObj, ParamSettings: settings})
	}
	sort.Slice(uos, func(i, j int) bool { return uos[i].ObjPath < uos[j].ObjPath })

	resp, err := c.SendRequest(ctx, eid, &Msg{
		Header: Header{MsgType: MsgTypeSet},
		Body: Body{
			Request: &Request{
				Set: &Set{
					AllowPartial: allowPartial,
					UpdateObjs:   uos,
				},
			},
		},
	})
	if err != nil {
		return err
	}
	if resp.Body.Response == nil || resp.Body.Response.SetResp == nil {
		return errors.New("missing SetResp")
	}
	for _, uor := range resp.Body.Response.SetResp.UpdatedObjResults {
		if uor.Failure != nil {
			return fmt.Errorf("USP Set %s failed (%d): %s", uor.RequestedPath, uor.Failure.ErrCode, uor.Failure.ErrMsg)
		}
		if uor.Success != nil {
			for _, uir := range uor.Success.UpdatedInstResults {
				if len(uir.ParamErrs) > 0 {
					return fmt.Errorf("USP Set %s%s failed (%d): %s", uir.AffectedPath, uir.ParamErrs[0].Param, uir.ParamErrs[0].ErrCode, uir.ParamErrs[0].ErrMsg)
				}
			}
		}
	}
	if c.opts.Registry != nil {
		for _, uo := range uos {
			for _, ps := range uo.ParamSettings {
				c.opts.Registry.SetRawParam(eid, uo.ObjPath+ps.Param, ps.Value, "")
			}
		}
		c.opts.Registry.SetProvisionStatus(eid, device.ProvApplied, "USP Set applied")
	}
	return nil
}

// Add instantiates a multi-instance object on the Agent and discovers its parameters.
func (c *Controller) Add(ctx context.Context, eid, objPath string, params map[string]string) (string, error) {
	var settings []UpdateParamSetting
	for k, v := range params {
		settings = append(settings, UpdateParamSetting{Param: k, Value: v, Required: true})
	}
	resp, err := c.SendRequest(ctx, eid, &Msg{
		Header: Header{MsgType: MsgTypeAdd},
		Body: Body{
			Request: &Request{
				Add: &Add{
					CreateObjs: []CreateObject{{
						ObjPath:       objPath,
						ParamSettings: settings,
					}},
				},
			},
		},
	})
	if err != nil {
		return "", err
	}
	if resp.Body.Response == nil || resp.Body.Response.AddResp == nil || len(resp.Body.Response.AddResp.CreatedObjResults) == 0 {
		return "", errors.New("missing AddResp results")
	}
	cor := resp.Body.Response.AddResp.CreatedObjResults[0]
	if cor.Failure != nil {
		return "", fmt.Errorf("USP Add failed (%d): %s", cor.Failure.ErrCode, cor.Failure.ErrMsg)
	}
	inst := ""
	if cor.Success != nil {
		inst = cor.Success.InstantiatedPath
	}
	if inst != "" {
		_, _ = c.GetSupportedDM(ctx, eid, []string{inst}, false)
		_, _ = c.Get(ctx, eid, []string{inst})
	}
	return inst, nil
}

// Delete removes one or more object instances from the Agent and prunes local Registry cache.
func (c *Controller) Delete(ctx context.Context, eid string, objPaths []string) ([]string, error) {
	resp, err := c.SendRequest(ctx, eid, &Msg{
		Header: Header{MsgType: MsgTypeDelete},
		Body: Body{
			Request: &Request{
				Delete: &Delete{ObjPaths: objPaths},
			},
		},
	})
	if err != nil {
		return nil, err
	}
	if resp.Body.Response == nil || resp.Body.Response.DeleteResp == nil {
		return nil, errors.New("missing DeleteResp")
	}
	var affected []string
	for _, dor := range resp.Body.Response.DeleteResp.DeletedObjResults {
		if dor.Failure != nil {
			return affected, fmt.Errorf("USP Delete %s failed (%d): %s", dor.RequestedPath, dor.Failure.ErrCode, dor.Failure.ErrMsg)
		}
		if dor.Success != nil {
			affected = append(affected, dor.Success.AffectedPaths...)
			if len(dor.Success.UnaffectedPathErrs) > 0 {
				ue := dor.Success.UnaffectedPathErrs[0]
				return affected, fmt.Errorf("USP Delete %s unaffected (%d): %s", ue.UnaffectedPath, ue.ErrCode, ue.ErrMsg)
			}
		}
	}
	if c.opts.Registry != nil {
		for _, p := range affected {
			c.opts.Registry.DeletePrefix(eid, p)
		}
		for _, p := range objPaths {
			c.opts.Registry.DeletePrefix(eid, p)
		}
	}
	return affected, nil
}

// Operate invokes a TR-369 command (e.g. "Device.Reboot()", "Device.FactoryReset()") on the Agent.
func (c *Controller) Operate(ctx context.Context, eid, command string, inputArgs map[string]string) (*OperateResultSummary, error) {
	cmdKey := "cmd-" + newUSPMsgID()
	resp, err := c.SendRequest(ctx, eid, &Msg{
		Header: Header{MsgType: MsgTypeOperate},
		Body: Body{
			Request: &Request{
				Operate: &Operate{
					Command:    command,
					CommandKey: cmdKey,
					SendResp:   true,
					InputArgs:  inputArgs,
				},
			},
		},
	})
	if err != nil {
		return nil, err
	}
	if resp.Body.Response == nil || resp.Body.Response.OperateResp == nil || len(resp.Body.Response.OperateResp.OperationResults) == 0 {
		return nil, errors.New("missing OperateResp results")
	}
	res := resp.Body.Response.OperateResp.OperationResults[0]
	if res.CmdFailure != nil {
		return nil, fmt.Errorf("USP Operate %s failed (%d): %s", command, res.CmdFailure.ErrCode, res.CmdFailure.ErrMsg)
	}
	return &OperateResultSummary{
		Command:    res.ExecutedCommand,
		CommandKey: cmdKey,
		AsyncPath:  res.ReqObjPath,
		OutputArgs: res.ReqOutputArgs,
	}, nil
}

// DiscoverAgent queries GetSupportedDM and Get for path (default "Device.").
func (c *Controller) DiscoverAgent(ctx context.Context, eid, path string) (int, error) {
	if strings.TrimSpace(path) == "" {
		path = "Device."
	}
	if _, err := c.GetSupportedProtocol(ctx, eid); err != nil && c.opts.Logger != nil {
		c.opts.Logger.Debug("USP GetSupportedProtocol failed", "eid", eid, "error", err)
	}
	if _, err := c.GetSupportedDM(ctx, eid, []string{path}, false); err != nil && c.opts.Logger != nil {
		c.opts.Logger.Debug("USP GetSupportedDM failed", "eid", eid, "path", path, "error", err)
	}
	vals, err := c.Get(ctx, eid, []string{path})
	return len(vals), err
}

// RunTR469Check runs interactive TP-469-aligned compliance tests against a connected USP Agent.
func (c *Controller) RunTR469Check(ctx context.Context, eid string, allowWrites bool) (TR469Report, error) {
	c.mu.RLock()
	b, ok := c.agents[eid]
	c.mu.RUnlock()
	if !ok {
		return TR469Report{}, fmt.Errorf("USP agent %q is not connected", eid)
	}

	rep := TR469Report{
		EndpointID: eid,
		Protocol:   b.sess.Protocol,
		StartedAt:  time.Now(),
	}

	addItem := func(id, name, status, detail string, d time.Duration) {
		switch status {
		case "PASS":
			rep.Passed++
		case "FAIL":
			rep.Failed++
		case "SKIP":
			rep.Skipped++
		}
		rep.Items = append(rep.Items, TR469CheckItem{
			ID:       id,
			Name:     name,
			Status:   status,
			Detail:   detail,
			Duration: d,
		})
	}

	// 1.1 Protocol Version Negotiation
	t0 := time.Now()
	if vers, err := c.GetSupportedProtocol(ctx, eid); err != nil {
		addItem("TP-469 1.1", "GetSupportedProtocol", "FAIL", err.Error(), time.Since(t0))
	} else if strings.TrimSpace(vers) == "" {
		addItem("TP-469 1.1", "GetSupportedProtocol", "FAIL", "agent returned empty protocol version string", time.Since(t0))
	} else {
		addItem("TP-469 1.1", "GetSupportedProtocol", "PASS", "Supported versions: "+vers, time.Since(t0))
	}

	// 1.2 Supported Data Model Discovery (Device.DeviceInfo.)
	t0 = time.Now()
	if dm, err := c.GetSupportedDM(ctx, eid, []string{"Device.DeviceInfo."}, false); err != nil {
		addItem("TP-469 1.2", "GetSupportedDM (Device.DeviceInfo.)", "FAIL", err.Error(), time.Since(t0))
	} else {
		objs, params := 0, 0
		for _, r := range dm.ReqObjResults {
			objs += len(r.SupportedObjs)
			for _, o := range r.SupportedObjs {
				params += len(o.SupportedParams)
			}
		}
		if objs == 0 {
			addItem("TP-469 1.2", "GetSupportedDM (Device.DeviceInfo.)", "FAIL", "no supported objects returned", time.Since(t0))
		} else {
			addItem("TP-469 1.2", "GetSupportedDM (Device.DeviceInfo.)", "PASS", fmt.Sprintf("%d object(s), %d param metadata entries", objs, params), time.Since(t0))
		}
	}

	// 1.3 Parameter Retrieval (Device.DeviceInfo.)
	t0 = time.Now()
	if vals, err := c.Get(ctx, eid, []string{"Device.DeviceInfo."}); err != nil {
		addItem("TP-469 1.3", "Get (Device.DeviceInfo.)", "FAIL", err.Error(), time.Since(t0))
	} else {
		addItem("TP-469 1.3", "Get (Device.DeviceInfo.)", "PASS", fmt.Sprintf("Retrieved %d parameter value(s)", len(vals)), time.Since(t0))
	}

	// 1.4 Multi-Instance Enumeration (Device.LocalAgent.Controller.)
	t0 = time.Now()
	if insts, err := c.GetInstances(ctx, eid, []string{"Device.LocalAgent.Controller."}, true); err != nil {
		addItem("TP-469 1.4", "GetInstances (Device.LocalAgent.Controller.)", "FAIL", err.Error(), time.Since(t0))
	} else {
		addItem("TP-469 1.4", "GetInstances (Device.LocalAgent.Controller.)", "PASS", fmt.Sprintf("%d controller instance(s) reported", len(insts)), time.Since(t0))
	}

	// 1.5 Negative Path Error Handling
	t0 = time.Now()
	badResp, badErr := c.SendRequest(ctx, eid, &Msg{
		Header: Header{MsgType: MsgTypeGet},
		Body: Body{
			Request: &Request{
				Get: &Get{ParamPaths: []string{"Device.X_MINIACSTEST_NONEXISTENT."}},
			},
		},
	})
	switch {
	case badErr != nil && strings.Contains(badErr.Error(), "USP error"):
		addItem("TP-469 1.5", "Invalid Path Error Handling", "PASS", "Returned top-level "+badErr.Error(), time.Since(t0))
	case badErr != nil:
		addItem("TP-469 1.5", "Invalid Path Error Handling", "FAIL", badErr.Error(), time.Since(t0))
	case badResp.Body.Response != nil && badResp.Body.Response.GetResp != nil && len(badResp.Body.Response.GetResp.ReqPathResults) > 0:
		rpr := badResp.Body.Response.GetResp.ReqPathResults[0]
		if rpr.ErrCode >= 7000 {
			addItem("TP-469 1.5", "Invalid Path Error Handling", "PASS", fmt.Sprintf("Returned path error %d (%s)", rpr.ErrCode, rpr.ErrMsg), time.Since(t0))
		} else {
			addItem("TP-469 1.5", "Invalid Path Error Handling", "FAIL", fmt.Sprintf("expected USP error >= 7000, got err_code=%d", rpr.ErrCode), time.Since(t0))
		}
	default:
		addItem("TP-469 1.5", "Invalid Path Error Handling", "FAIL", "unexpected response without USP error code", time.Since(t0))
	}

	// 1.6 Non-destructive Write/Readback (only in Provisioning Mode)
	t0 = time.Now()
	if !allowWrites {
		addItem("TP-469 1.6", "Non-destructive Set / Readback", "SKIP", "Monitor Mode active (switch to Provisioning Mode to run write checks)", 0)
	} else {
		aliasVals, gErr := c.Get(ctx, eid, []string{"Device.DeviceInfo.FriendlyName"})
		if gErr != nil {
			addItem("TP-469 1.6", "Non-destructive Set / Readback", "SKIP", "Device.DeviceInfo.FriendlyName not supported on Agent", time.Since(t0))
		} else {
			curVal := aliasVals["Device.DeviceInfo.FriendlyName"]
			if sErr := c.Set(ctx, eid, "Device.DeviceInfo.", map[string]string{"FriendlyName": curVal}, false); sErr != nil {
				addItem("TP-469 1.6", "Non-destructive Set / Readback", "FAIL", sErr.Error(), time.Since(t0))
			} else {
				addItem("TP-469 1.6", "Non-destructive Set / Readback", "PASS", "Idempotent Set+Readback succeeded on Device.DeviceInfo.FriendlyName", time.Since(t0))
			}
		}
	}

	rep.FinishedAt = time.Now()
	return rep, nil
}

func (c *Controller) recordInspector(proto, eid, dir, method, msgID, peer string, rec *Record, msg *Msg) {
	if c.opts.Inspector == nil {
		return
	}
	rawJSON := FormatRecordJSON(rec, msg)
	c.opts.Inspector.RecordProtocol(proto, eid, dir, 0, method, msgID, peer, rawJSON)
}

func newUSPMsgID() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return "usp-" + hex.EncodeToString(b[:])
}

func extractPeerIP(peer string) string {
	peer = strings.TrimSpace(peer)
	if idx := strings.LastIndex(peer, ":"); idx > 0 {
		return strings.Trim(peer[:idx], "[]")
	}
	return peer
}
