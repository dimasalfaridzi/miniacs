package uspsim

import (
	"context"
	"crypto/tls"
	"fmt"
	"sort"
	"strings"
	"sync"

	"miniacs/internal/usp"
)

// ParamMeta describes a simulated TR-181 parameter for GetSupportedDM / Get / Set.
type ParamMeta struct {
	Value     string
	Writable  bool
	WriteOnly bool
	ValueType int32
}

// Agent simulates a Broadband Forum OB-USP-Agent / TR-369 endpoint over WS, MQTT 3.1.1/5.0, or STOMP 1.2.
type Agent struct {
	EndpointID       string
	ControllerEID    string
	OUI              string
	ProductClass     string
	SerialNumber     string
	SupportedVersion string

	mu        sync.RWMutex
	params    map[string]ParamMeta
	instances map[string][]string // table prefix -> instance paths
	nextInst  map[string]int
	Reboots   int
	Resets    int
	LastCmd   string

	ws     *usp.WSClient
	mqtt   *usp.MQTTClient
	stomp  *usp.STOMPClient
	cancel context.CancelFunc
}

// NewAgent constructs a synthetic USP Agent pre-populated with realistic TR-181 Device:2 parameters.
func NewAgent(endpointID, controllerEID string) *Agent {
	if endpointID == "" {
		endpointID = "os::10E840-USPSIM001"
	}
	if controllerEID == "" {
		controllerEID = "proto::miniacs-controller"
	}
	return &Agent{
		EndpointID:       endpointID,
		ControllerEID:    controllerEID,
		OUI:              "10E840",
		ProductClass:     "USP-5G-SIM",
		SerialNumber:     "USPSIM001",
		SupportedVersion: "1.0,1.1,1.2,1.3",
		params: map[string]ParamMeta{
			"Device.DeviceInfo.Manufacturer":                   {Value: "MiniACS-Sim", Writable: false, ValueType: 8},
			"Device.DeviceInfo.ModelName":                      {Value: "USP-5G-SIM", Writable: false, ValueType: 8},
			"Device.DeviceInfo.OUI":                            {Value: "10E840", Writable: false, ValueType: 8},
			"Device.DeviceInfo.ProductClass":                   {Value: "USP-5G-SIM", Writable: false, ValueType: 8},
			"Device.DeviceInfo.SerialNumber":                   {Value: "USPSIM001", Writable: false, ValueType: 8},
			"Device.DeviceInfo.SoftwareVersion":                {Value: "3.69.1-sim", Writable: false, ValueType: 8},
			"Device.DeviceInfo.HardwareVersion":                {Value: "HW-3.0", Writable: false, ValueType: 8},
			"Device.DeviceInfo.FriendlyName":                   {Value: "Bench Router", Writable: true, ValueType: 8},
			"Device.LocalAgent.EndpointID":                     {Value: endpointID, Writable: false, ValueType: 8},
			"Device.LocalAgent.Password":                       {Value: "AgentSuperSecret99", Writable: true, ValueType: 8},
			"Device.LocalAgent.Controller.1.EndpointID":        {Value: controllerEID, Writable: false, ValueType: 8},
			"Device.LocalAgent.Controller.1.Alias":             {Value: "miniacs", Writable: true, ValueType: 8},
			"Device.WiFi.SSID.1.SSID":                          {Value: "Lab-USP-WiFi", Writable: true, ValueType: 8},
			"Device.WiFi.SSID.1.Enable":                        {Value: "true", Writable: true, ValueType: 2},
			"Device.WiFi.AccessPoint.1.Security.KeyPassphrase": {Value: "WifiPass123!", Writable: true, WriteOnly: true, ValueType: 8},
		},
		instances: map[string][]string{
			"Device.LocalAgent.Controller.": {"Device.LocalAgent.Controller.1."},
			"Device.WiFi.SSID.":             {"Device.WiFi.SSID.1."},
		},
		nextInst: map[string]int{
			"Device.LocalAgent.Controller.": 2,
			"Device.WiFi.SSID.":             2,
		},
	}
}

// ConnectWS connects to a USP Controller over ws:// or wss://, sends WebSocketConnectRecord + Boot Notify, and serves requests.
func (a *Agent) ConnectWS(ctx context.Context, addr, path, user, pass string, tlsCfg *tls.Config) error {
	cli, err := usp.DialWebSocket(ctx, addr, path, a.EndpointID, user, pass, tlsCfg)
	if err != nil {
		return err
	}
	a.ws = cli
	runCtx, cancel := context.WithCancel(ctx)
	a.cancel = cancel

	sendRec := func(r *usp.Record) error {
		return cli.SendBinary(r.Marshal())
	}

	if err := sendRec(&usp.Record{
		Version:          "1.3",
		ToID:             a.ControllerEID,
		FromID:           a.EndpointID,
		WebSocketConnect: &usp.WebSocketConnectRecord{},
	}); err != nil {
		_ = cli.Close()
		return err
	}
	if err := sendRec(a.makeBootNotifyRecord()); err != nil {
		_ = cli.Close()
		return err
	}

	go func() {
		for {
			select {
			case <-runCtx.Done():
				return
			default:
			}
			raw, err := cli.ReadBinary()
			if err != nil {
				return
			}
			a.handleInboundWire(raw, sendRec)
		}
	}()
	return nil
}

// ConnectMQTT connects over MQTT 3.1.1 (protoLevel=4) or MQTT 5.0 (protoLevel=5), sends MQTTConnectRecord + Boot Notify, and serves requests.
func (a *Agent) ConnectMQTT(ctx context.Context, addr, ctrlTopic, agentTopic, user, pass string, protoLevel byte, tlsCfg *tls.Config) error {
	var cli *usp.MQTTClient
	sendRec := func(r *usp.Record) error {
		return cli.Publish(ctrlTopic, r.Marshal(), agentTopic)
	}
	var err error
	cli, err = usp.DialMQTT(ctx, addr, a.EndpointID, user, pass, protoLevel, tlsCfg, func(topic string, payload []byte, respTopic string) {
		a.handleInboundWire(payload, func(resp *usp.Record) error {
			dst := ctrlTopic
			if respTopic != "" {
				dst = respTopic
			}
			return cli.Publish(dst, resp.Marshal(), agentTopic)
		})
	})
	if err != nil {
		return err
	}
	if err := cli.Subscribe(agentTopic); err != nil {
		_ = cli.Close()
		return err
	}
	a.mqtt = cli

	mv := usp.MQTTVersion5
	if protoLevel == 4 {
		mv = usp.MQTTVersion311
	}
	if err := sendRec(&usp.Record{
		Version: "1.3",
		ToID:    a.ControllerEID,
		FromID:  a.EndpointID,
		MQTTConnect: &usp.MQTTConnectRecord{
			Version:         mv,
			SubscribedTopic: agentTopic,
		},
	}); err != nil {
		_ = cli.Close()
		return err
	}
	return sendRec(a.makeBootNotifyRecord())
}

// ConnectSTOMP connects over STOMP 1.2, subscribes to agentDest, sends STOMPConnectRecord + Boot Notify, and serves requests.
func (a *Agent) ConnectSTOMP(ctx context.Context, addr, host, ctrlDest, agentDest, login, passcode string, tlsCfg *tls.Config) error {
	cli, err := usp.DialSTOMP(ctx, addr, host, a.EndpointID, login, passcode, tlsCfg)
	if err != nil {
		return err
	}
	if err := cli.Subscribe("sub-0", agentDest); err != nil {
		_ = cli.Close()
		return err
	}
	a.stomp = cli
	runCtx, cancel := context.WithCancel(ctx)
	a.cancel = cancel

	sendRec := func(r *usp.Record) error {
		return cli.Send(ctrlDest, agentDest, a.EndpointID, r.Marshal())
	}
	if err := sendRec(&usp.Record{
		Version: "1.3",
		ToID:    a.ControllerEID,
		FromID:  a.EndpointID,
		STOMPConnect: &usp.STOMPConnectRecord{
			Version:               0,
			SubscribedDestination: agentDest,
		},
	}); err != nil {
		_ = cli.Close()
		return err
	}
	if err := sendRec(a.makeBootNotifyRecord()); err != nil {
		_ = cli.Close()
		return err
	}

	go func() {
		for {
			select {
			case <-runCtx.Done():
				return
			default:
			}
			body, replyDest, err := cli.ReadMessage()
			if err != nil {
				return
			}
			a.handleInboundWire(body, func(resp *usp.Record) error {
				dst := ctrlDest
				if replyDest != "" {
					dst = replyDest
				}
				return cli.Send(dst, agentDest, a.EndpointID, resp.Marshal())
			})
		}
	}()
	return nil
}

// Close terminates active simulator transport connections.
func (a *Agent) Close() {
	if a.cancel != nil {
		a.cancel()
	}
	if a.ws != nil {
		_ = a.ws.Close()
	}
	if a.mqtt != nil {
		_ = a.mqtt.Close()
	}
	if a.stomp != nil {
		_ = a.stomp.Close()
	}
}

func (a *Agent) makeBootNotifyRecord() *usp.Record {
	m := &usp.Msg{
		Header: usp.Header{
			MsgID:   "boot-notify-1",
			MsgType: usp.MsgTypeNotify,
		},
		Body: usp.Body{
			Request: &usp.Request{
				Notify: &usp.Notify{
					SubscriptionID: "boot-sub",
					SendResp:       true,
					OnBoardReq: &usp.NotifyOnBoardReq{
						OUI:                            a.OUI,
						ProductClass:                   a.ProductClass,
						SerialNumber:                   a.SerialNumber,
						AgentSupportedProtocolVersions: a.SupportedVersion,
					},
				},
			},
		},
	}
	return &usp.Record{
		Version: "1.3",
		ToID:    a.ControllerEID,
		FromID:  a.EndpointID,
		NoSessionContext: &usp.NoSessionContextRecord{
			Payload: m.Marshal(),
		},
	}
}

func (a *Agent) handleInboundWire(raw []byte, send func(*usp.Record) error) {
	rec, err := usp.UnmarshalRecord(raw)
	if err != nil || rec.NoSessionContext == nil {
		return
	}
	msg, err := usp.UnmarshalMsg(rec.NoSessionContext.Payload)
	if err != nil || msg.Body.Request == nil {
		return
	}
	respMsg := a.handleRequest(msg)
	if respMsg == nil {
		return
	}
	_ = send(&usp.Record{
		Version: "1.3",
		ToID:    rec.FromID,
		FromID:  a.EndpointID,
		NoSessionContext: &usp.NoSessionContextRecord{
			Payload: respMsg.Marshal(),
		},
	})
}

func (a *Agent) handleRequest(msg *usp.Msg) *usp.Msg {
	req := msg.Body.Request
	id := msg.Header.MsgID

	switch {
	case req.GetSupportedProtocol != nil:
		return &usp.Msg{
			Header: usp.Header{MsgID: id, MsgType: usp.MsgTypeGetSupportedProtoResp},
			Body: BodyResp(&usp.Response{
				GetSupportedProtocolResp: &usp.GetSupportedProtocolResp{
					AgentSupportedProtocolVersions: a.SupportedVersion,
				},
			}),
		}

	case req.Get != nil:
		a.mu.RLock()
		var results []usp.GetReqPathResult
		for _, path := range req.Get.ParamPaths {
			matched := make(map[string]map[string]string)
			for full, meta := range a.params {
				if path == "Device." || strings.HasPrefix(full, path) || full == path {
					dot := strings.LastIndex(full, ".")
					if dot < 0 {
						continue
					}
					obj := full[:dot+1]
					leaf := full[dot+1:]
					if matched[obj] == nil {
						matched[obj] = make(map[string]string)
					}
					val := meta.Value
					if meta.WriteOnly {
						val = ""
					}
					matched[obj][leaf] = val
				}
			}
			if len(matched) == 0 {
				results = append(results, usp.GetReqPathResult{
					RequestedPath: path,
					ErrCode:       7026,
					ErrMsg:        "Invalid Path: " + path,
				})
				continue
			}
			var rprs []usp.GetResolvedPathResult
			for obj, kvs := range matched {
				rprs = append(rprs, usp.GetResolvedPathResult{
					ResolvedPath: obj,
					ResultParams: kvs,
				})
			}
			sort.Slice(rprs, func(i, j int) bool { return rprs[i].ResolvedPath < rprs[j].ResolvedPath })
			results = append(results, usp.GetReqPathResult{
				RequestedPath:       path,
				ResolvedPathResults: rprs,
			})
		}
		a.mu.RUnlock()
		return &usp.Msg{
			Header: usp.Header{MsgID: id, MsgType: usp.MsgTypeGetResp},
			Body:   BodyResp(&usp.Response{GetResp: &usp.GetResp{ReqPathResults: results}}),
		}

	case req.GetSupportedDM != nil:
		a.mu.RLock()
		var rors []usp.GetSupportedDMReqObjResult
		for _, p := range req.GetSupportedDM.ObjPaths {
			byObj := make(map[string][]usp.SupportedParamResult)
			for full, meta := range a.params {
				if p != "Device." && !strings.HasPrefix(full, p) {
					continue
				}
				dot := strings.LastIndex(full, ".")
				if dot < 0 {
					continue
				}
				obj := full[:dot+1]
				leaf := full[dot+1:]
				acc := int32(0)
				if meta.WriteOnly {
					acc = 2
				} else if meta.Writable {
					acc = 1
				}
				byObj[obj] = append(byObj[obj], usp.SupportedParamResult{
					ParamName: leaf,
					Access:    acc,
					ValueType: meta.ValueType,
				})
			}
			var objs []usp.SupportedObjectResult
			for objPath, ps := range byObj {
				sort.Slice(ps, func(i, j int) bool { return ps[i].ParamName < ps[j].ParamName })
				so := usp.SupportedObjectResult{
					SupportedObjPath: objPath,
					SupportedParams:  ps,
				}
				if objPath == "Device.DeviceInfo." || p == "Device." {
					if objPath == "Device.DeviceInfo." {
						so.SupportedCommands = []usp.SupportedCommandResult{
							{CommandName: "X_PingTest()", InputArgNames: []string{"Host"}, OutputArgNames: []string{"Status"}, CommandType: 1},
						}
					}
				}
				objs = append(objs, so)
			}
			if p == "Device." || p == "Device.LocalAgent." {
				objs = append(objs, usp.SupportedObjectResult{
					SupportedObjPath: "Device.",
					SupportedCommands: []usp.SupportedCommandResult{
						{CommandName: "Reboot()", CommandType: 2},
						{CommandName: "FactoryReset()", CommandType: 2},
					},
				})
			}
			sort.Slice(objs, func(i, j int) bool { return objs[i].SupportedObjPath < objs[j].SupportedObjPath })
			rors = append(rors, usp.GetSupportedDMReqObjResult{
				ReqObjPath:    p,
				SupportedObjs: objs,
			})
		}
		a.mu.RUnlock()
		return &usp.Msg{
			Header: usp.Header{MsgID: id, MsgType: usp.MsgTypeGetSupportedDMResp},
			Body:   BodyResp(&usp.Response{GetSupportedDMResp: &usp.GetSupportedDMResp{ReqObjResults: rors}}),
		}

	case req.GetInstances != nil:
		a.mu.RLock()
		var res []usp.GetInstancesReqPathResult
		for _, p := range req.GetInstances.ObjPaths {
			insts := a.instances[p]
			var curr []usp.CurrInstance
			for _, ip := range insts {
				curr = append(curr, usp.CurrInstance{
					InstantiatedObjPath: ip,
					UniqueKeys:          map[string]string{"Alias": "inst"},
				})
			}
			res = append(res, usp.GetInstancesReqPathResult{
				RequestedPath: p,
				CurrInsts:     curr,
			})
		}
		a.mu.RUnlock()
		return &usp.Msg{
			Header: usp.Header{MsgID: id, MsgType: usp.MsgTypeGetInstancesResp},
			Body:   BodyResp(&usp.Response{GetInstancesResp: &usp.GetInstancesResp{ReqPathResults: res}}),
		}

	case req.Set != nil:
		a.mu.Lock()
		var res []usp.UpdatedObjectResult
		for _, uo := range req.Set.UpdateObjs {
			updated := make(map[string]string)
			for _, ps := range uo.ParamSettings {
				full := uo.ObjPath + ps.Param
				cur, exists := a.params[full]
				if !exists {
					cur = ParamMeta{Writable: true, ValueType: 8}
				}
				cur.Value = ps.Value
				a.params[full] = cur
				updated[ps.Param] = ps.Value
			}
			res = append(res, usp.UpdatedObjectResult{
				RequestedPath: uo.ObjPath,
				Success: &usp.SetOpSuccess{
					UpdatedInstResults: []usp.UpdatedInstanceResult{{
						AffectedPath:  uo.ObjPath,
						UpdatedParams: updated,
					}},
				},
			})
		}
		a.mu.Unlock()
		return &usp.Msg{
			Header: usp.Header{MsgID: id, MsgType: usp.MsgTypeSetResp},
			Body:   BodyResp(&usp.Response{SetResp: &usp.SetResp{UpdatedObjResults: res}}),
		}

	case req.Add != nil:
		a.mu.Lock()
		var res []usp.CreatedObjectResult
		for _, co := range req.Add.CreateObjs {
			n := a.nextInst[co.ObjPath]
			if n == 0 {
				n = 2
			}
			a.nextInst[co.ObjPath] = n + 1
			instPath := fmt.Sprintf("%s%d.", co.ObjPath, n)
			a.instances[co.ObjPath] = append(a.instances[co.ObjPath], instPath)
			a.params[instPath+"Enable"] = ParamMeta{Value: "false", Writable: true, ValueType: 2}
			a.params[instPath+"SSID"] = ParamMeta{Value: fmt.Sprintf("Lab-SSID-%d", n), Writable: true, ValueType: 8}
			for _, ps := range co.ParamSettings {
				a.params[instPath+ps.Param] = ParamMeta{Value: ps.Value, Writable: true, ValueType: 8}
			}
			res = append(res, usp.CreatedObjectResult{
				RequestedPath: co.ObjPath,
				Success: &usp.AddOpSuccess{
					InstantiatedPath: instPath,
					UniqueKeys:       map[string]string{"Alias": fmt.Sprintf("cpe-%d", n)},
				},
			})
		}
		a.mu.Unlock()
		return &usp.Msg{
			Header: usp.Header{MsgID: id, MsgType: usp.MsgTypeAddResp},
			Body:   BodyResp(&usp.Response{AddResp: &usp.AddResp{CreatedObjResults: res}}),
		}

	case req.Delete != nil:
		a.mu.Lock()
		var res []usp.DeletedObjectResult
		for _, p := range req.Delete.ObjPaths {
			for full := range a.params {
				if strings.HasPrefix(full, p) {
					delete(a.params, full)
				}
			}
			res = append(res, usp.DeletedObjectResult{
				RequestedPath: p,
				Success:       &usp.DeleteOpSuccess{AffectedPaths: []string{p}},
			})
		}
		a.mu.Unlock()
		return &usp.Msg{
			Header: usp.Header{MsgID: id, MsgType: usp.MsgTypeDeleteResp},
			Body:   BodyResp(&usp.Response{DeleteResp: &usp.DeleteResp{DeletedObjResults: res}}),
		}

	case req.Operate != nil:
		a.mu.Lock()
		a.LastCmd = req.Operate.Command
		switch req.Operate.Command {
		case "Device.Reboot()":
			a.Reboots++
		case "Device.FactoryReset()":
			a.Resets++
		}
		a.mu.Unlock()
		if !req.Operate.SendResp {
			return nil
		}
		return &usp.Msg{
			Header: usp.Header{MsgID: id, MsgType: usp.MsgTypeOperateResp},
			Body: BodyResp(&usp.Response{
				OperateResp: &usp.OperateResp{
					OperationResults: []usp.OperationResult{{
						ExecutedCommand: req.Operate.Command,
						ReqOutputArgs: map[string]string{
							"Status": "OK",
							"Echo":   req.Operate.InputArgs["Host"],
						},
					}},
				},
			}),
		}
	}
	return nil
}

func BodyResp(r *usp.Response) usp.Body {
	return usp.Body{Response: r}
}
