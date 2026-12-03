package simulator

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"sort"
	"strings"
	"sync"
	"time"

	"miniacs/internal/cwmp"
)

// ParamEntry holds a simulated CPE parameter value and writability.
type ParamEntry struct {
	Value    string
	Writable bool
}

// Options configures a synthetic TR-069 CPE simulator.
type Options struct {
	URL                   string
	Model                 string // "tr098" or "tr181"
	CWMPNamespace         string // e.g. "urn:dslforum-org:cwmp-1-2"
	Manufacturer          string
	OUI                   string
	ProductClass          string
	SerialNumber          string
	Events                []string
	ReadOnlyURL           bool
	SPVStatus             int // 0 = applied, 1 = pending reboot/apply
	InjectFaultCode       int
	InjectFaultString     string
	DropAfter             int // if > 0, abort session after N HTTP round-trips
	NoCookies             bool
	IncludeInformPassword bool
	AuthHeader            string
	Timeout               time.Duration
	ConnReqUser           string
	ConnReqPass           string
}

// SessionResult summarizes one completed or interrupted simulated CWMP session.
type SessionResult struct {
	Exchanges  int
	RPCsSeen   []string
	Terminated bool // true if ACS ended session cleanly with HTTP 204
	Dropped    bool // true if DropAfter aborted session early
	LastStatus int
}

// CPE simulates a TR-069 client device in memory.
type CPE struct {
	mu             sync.RWMutex
	opts           Options
	root           string
	params         map[string]ParamEntry
	lastInstance   map[string]uint32
	DownloadedData []byte
	RebootCount    int
	ResetCount     int
	client         *http.Client
}

// New creates a synthetic CPE pre-populated with TR-098 or TR-181 parameters.
func New(opts Options) *CPE {
	if opts.Model == "" {
		opts.Model = "tr181"
	}
	if opts.CWMPNamespace == "" {
		opts.CWMPNamespace = "urn:dslforum-org:cwmp-1-2"
	}
	if opts.Manufacturer == "" {
		opts.Manufacturer = "SimVendor"
	}
	if opts.OUI == "" {
		opts.OUI = "001122"
	}
	if opts.ProductClass == "" {
		opts.ProductClass = "SimGateway"
	}
	if opts.SerialNumber == "" {
		opts.SerialNumber = "SIM0001"
	}
	if len(opts.Events) == 0 {
		opts.Events = []string{"0 BOOTSTRAP", "1 BOOT"}
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 10 * time.Second
	}

	root := "Device."
	if strings.EqualFold(opts.Model, "tr098") {
		root = "InternetGatewayDevice."
	}

	p := make(map[string]ParamEntry)
	p[root+"DeviceInfo.HardwareVersion"] = ParamEntry{Value: "SIM-HW-1.0", Writable: false}
	p[root+"DeviceInfo.SoftwareVersion"] = ParamEntry{Value: "SIM-SW-2.4.1", Writable: false}
	p[root+"DeviceInfo.ProvisioningCode"] = ParamEntry{Value: "LAB-INIT", Writable: true}
	p[root+"ManagementServer.URL"] = ParamEntry{Value: opts.URL, Writable: !opts.ReadOnlyURL}
	p[root+"ManagementServer.Username"] = ParamEntry{Value: "sim-cpe", Writable: true}
	p[root+"ManagementServer.Password"] = ParamEntry{Value: "example-sim-pw", Writable: true}
	p[root+"ManagementServer.PeriodicInformEnable"] = ParamEntry{Value: "1", Writable: true}
	p[root+"ManagementServer.PeriodicInformInterval"] = ParamEntry{Value: "300", Writable: true}
	p[root+"ManagementServer.ConnectionRequestURL"] = ParamEntry{Value: "http://192.168.77.100:7547/cr", Writable: false}
	if opts.ConnReqUser != "" {
		p[root+"ManagementServer.ConnectionRequestUsername"] = ParamEntry{Value: opts.ConnReqUser, Writable: true}
		p[root+"ManagementServer.ConnectionRequestPassword"] = ParamEntry{Value: opts.ConnReqPass, Writable: true}
	}
	p[root+"ManagementServer.ParameterKey"] = ParamEntry{Value: "", Writable: false}
	if !strings.EqualFold(opts.Model, "tr098") {
		p[root+"Cellular.Interface.1.X_NRCellLocked."] = ParamEntry{Value: "", Writable: true}
	}

	cli := &http.Client{Timeout: opts.Timeout}
	if !opts.NoCookies {
		jar, _ := cookiejar.New(nil)
		cli.Jar = jar
	}

	return &CPE{
		opts:         opts,
		root:         root,
		params:       p,
		lastInstance: make(map[string]uint32),
		client:       cli,
	}
}

// Param returns the current simulated value of a parameter.
func (c *CPE) Param(name string) (ParamEntry, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	e, ok := c.params[name]
	return e, ok
}

// SetEvents updates the event codes sent on the next Inform.
func (c *CPE) SetEvents(events []string) {
	c.mu.Lock()
	c.opts.Events = append([]string(nil), events...)
	c.mu.Unlock()
}

// SetDropAfter updates DropAfter for multi-session tests.
func (c *CPE) SetDropAfter(n int) {
	c.mu.Lock()
	c.opts.DropAfter = n
	c.mu.Unlock()
}

// StartConnReqListener starts an HTTP Connection Request endpoint on 127.0.0.1:0,
// updates ManagementServer.ConnectionRequestURL, and triggers a "6 CONNECTION REQUEST"
// Inform session when summoned (with HTTP Digest MD5 authentication if configured).
func (c *CPE) StartConnReqListener(ctx context.Context, onTriggered func(*SessionResult, error)) (string, func(), error) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return "", nil, err
	}
	crURL := fmt.Sprintf("http://%s/cr", ln.Addr().String())
	c.mu.Lock()
	c.params[c.root+"ManagementServer.ConnectionRequestURL"] = ParamEntry{Value: crURL, Writable: false}
	c.mu.Unlock()

	const realm = "SimCPE"
	const nonce = "simnonce123456"
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			c.mu.RLock()
			u := c.opts.ConnReqUser
			p := c.opts.ConnReqPass
			c.mu.RUnlock()
			if u != "" {
				auth := r.Header.Get("Authorization")
				if !verifyDigestMD5(auth, r.Method, r.URL.RequestURI(), u, p, realm, nonce) {
					w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Digest realm="%s", qop="auth", nonce="%s", algorithm=MD5`, realm, nonce))
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
			}
			w.WriteHeader(http.StatusOK)
			go func() {
				c.SetEvents([]string{"6 CONNECTION REQUEST"})
				res, err := c.RunSession(ctx)
				if onTriggered != nil {
					onTriggered(res, err)
				}
			}()
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	stop := func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}
	return crURL, stop, nil
}

func verifyDigestMD5(authHeader, method, uri, user, pass, realm, nonce string) bool {
	if !strings.HasPrefix(authHeader, "Digest ") {
		return false
	}
	kv := make(map[string]string)
	for _, part := range strings.Split(authHeader[len("Digest "):], ",") {
		eq := strings.IndexByte(part, '=')
		if eq < 0 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(part[:eq]))
		v := strings.Trim(strings.TrimSpace(part[eq+1:]), `"`)
		kv[k] = v
	}
	if kv["username"] != user || kv["nonce"] != nonce {
		return false
	}
	h := func(s string) string {
		sum := md5.Sum([]byte(s))
		return hex.EncodeToString(sum[:])
	}
	ha1 := h(fmt.Sprintf("%s:%s:%s", user, realm, pass))
	ha2 := h(fmt.Sprintf("%s:%s", method, uri))
	expected := h(fmt.Sprintf("%s:%s:%s:%s:%s:%s", ha1, nonce, kv["nc"], kv["cnonce"], kv["qop"], ha2))
	return kv["response"] == expected
}

// RunSession executes one CWMP session starting with Inform and ending on HTTP 204 or DropAfter.
func (c *CPE) RunSession(ctx context.Context) (*SessionResult, error) {
	res := &SessionResult{}
	informBody := c.buildInform("inform-1")

	status, respBody, err := c.post(ctx, informBody)
	res.Exchanges++
	res.LastStatus = status
	if err != nil {
		return res, err
	}
	if status == http.StatusForbidden {
		return res, fmt.Errorf("ACS rejected CPE with HTTP 403 Forbidden")
	}
	if status != http.StatusOK {
		return res, fmt.Errorf("unexpected HTTP status %d after Inform", status)
	}
	env, err := cwmp.ParseSOAP(respBody)
	if err != nil || env.Method != "InformResponse" {
		return res, fmt.Errorf("expected InformResponse, got method=%v err=%v", env, err)
	}

	var nextBody []byte
	for {
		c.mu.RLock()
		dropAfter := c.opts.DropAfter
		c.mu.RUnlock()
		if dropAfter > 0 && res.Exchanges >= dropAfter {
			res.Dropped = true
			return res, nil
		}

		status, respBody, err = c.post(ctx, nextBody)
		res.Exchanges++
		res.LastStatus = status
		if err != nil {
			return res, err
		}
		if status == http.StatusNoContent || len(bytes.TrimSpace(respBody)) == 0 {
			res.Terminated = true
			return res, nil
		}

		acsEnv, err := cwmp.ParseSOAP(respBody)
		if err != nil {
			return res, fmt.Errorf("parse ACS RPC: %w", err)
		}
		res.RPCsSeen = append(res.RPCsSeen, acsEnv.Method)
		nextBody = c.handleACSRPC(acsEnv)
	}
}

func (c *CPE) post(ctx context.Context, body []byte) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.opts.URL, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	if len(body) > 0 {
		req.Header.Set("Content-Type", "text/xml; charset=utf-8")
	}
	if c.opts.AuthHeader != "" {
		req.Header.Set("Authorization", c.opts.AuthHeader)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	rb, err := io.ReadAll(resp.Body)
	if err != nil {
		return resp.StatusCode, nil, err
	}
	return resp.StatusCode, rb, nil
}

func (c *CPE) buildInform(id string) []byte {
	c.mu.RLock()
	defer c.mu.RUnlock()

	var evXML strings.Builder
	for _, ev := range c.opts.Events {
		evXML.WriteString(`<EventStruct><EventCode>`)
		evXML.WriteString(ev)
		evXML.WriteString(`</EventCode><CommandKey/></EventStruct>`)
	}

	informParams := []string{
		c.root + "DeviceInfo.HardwareVersion",
		c.root + "DeviceInfo.SoftwareVersion",
		c.root + "DeviceInfo.ProvisioningCode",
		c.root + "ManagementServer.ConnectionRequestURL",
		c.root + "ManagementServer.ParameterKey",
	}
	if c.opts.IncludeInformPassword {
		informParams = append(informParams, c.root+"ManagementServer.Password")
	}
	var pXML strings.Builder
	for _, name := range informParams {
		val := c.params[name].Value
		pXML.WriteString(fmt.Sprintf(`<ParameterValueStruct><Name>%s</Name><Value>%s</Value></ParameterValueStruct>`, name, val))
	}

	return []byte(fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<soap-env:Envelope xmlns:soap-env="http://schemas.xmlsoap.org/soap/envelope/" xmlns:cwmp="%s">
  <soap-env:Header><cwmp:ID soap-env:mustUnderstand="1">%s</cwmp:ID></soap-env:Header>
  <soap-env:Body>
    <cwmp:Inform>
      <DeviceId>
        <Manufacturer>%s</Manufacturer>
        <OUI>%s</OUI>
        <ProductClass>%s</ProductClass>
        <SerialNumber>%s</SerialNumber>
      </DeviceId>
      <Event>%s</Event>
      <MaxEnvelopes>1</MaxEnvelopes>
      <CurrentTime>%s</CurrentTime>
      <RetryCount>0</RetryCount>
      <ParameterList>%s</ParameterList>
    </cwmp:Inform>
  </soap-env:Body>
</soap-env:Envelope>`,
		c.opts.CWMPNamespace, id,
		c.opts.Manufacturer, c.opts.OUI, c.opts.ProductClass, c.opts.SerialNumber,
		evXML.String(), time.Now().UTC().Format(time.RFC3339), pXML.String()))
}

func (c *CPE) handleACSRPC(env *cwmp.ParsedEnvelope) []byte {
	c.mu.Lock()
	defer c.mu.Unlock()

	ns := c.opts.CWMPNamespace
	id := env.HeaderID

	if c.opts.InjectFaultCode > 0 && env.Method == "SetParameterValues" {
		msg := c.opts.InjectFaultString
		if msg == "" {
			msg = "Injected simulator fault"
		}
		return cwmp.BuildFault(ns, id, "Client", "CWMP Fault", c.opts.InjectFaultCode, msg)
	}

	switch env.Method {
	case "GetRPCMethods":
		return []byte(fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<soap-env:Envelope xmlns:soap-env="http://schemas.xmlsoap.org/soap/envelope/" xmlns:soap-enc="http://schemas.xmlsoap.org/soap/encoding/" xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:cwmp="%s">
  <soap-env:Header><cwmp:ID soap-env:mustUnderstand="1">%s</cwmp:ID></soap-env:Header>
  <soap-env:Body>
    <cwmp:GetRPCMethodsResponse>
      <MethodList soap-enc:arrayType="xsd:string[4]">
        <string>GetRPCMethods</string>
        <string>GetParameterNames</string>
        <string>GetParameterValues</string>
        <string>SetParameterValues</string>
      </MethodList>
    </cwmp:GetRPCMethodsResponse>
  </soap-env:Body>
</soap-env:Envelope>`, ns, id))

	case "GetParameterNames":
		pathPrefix := ""
		if env.GetParameterNamesReq != nil {
			pathPrefix = env.GetParameterNamesReq.ParameterPath
		}
		var names []string
		for k := range c.params {
			if pathPrefix == "" || strings.HasPrefix(k, pathPrefix) {
				names = append(names, k)
			}
		}
		sort.Strings(names)
		var items strings.Builder
		for _, k := range names {
			w := "0"
			if c.params[k].Writable {
				w = "1"
			}
			items.WriteString(fmt.Sprintf(`<ParameterInfoStruct><Name>%s</Name><Writable>%s</Writable></ParameterInfoStruct>`, k, w))
		}
		return []byte(fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<soap-env:Envelope xmlns:soap-env="http://schemas.xmlsoap.org/soap/envelope/" xmlns:cwmp="%s">
  <soap-env:Header><cwmp:ID soap-env:mustUnderstand="1">%s</cwmp:ID></soap-env:Header>
  <soap-env:Body><cwmp:GetParameterNamesResponse><ParameterList>%s</ParameterList></cwmp:GetParameterNamesResponse></soap-env:Body>
</soap-env:Envelope>`, ns, id, items.String()))

	case "GetParameterValues":
		var reqNames []string
		if env.GetParameterValuesReq != nil {
			reqNames = env.GetParameterValuesReq.ParameterNames
		}
		var keys []string
		for k := range c.params {
			if len(reqNames) == 0 {
				keys = append(keys, k)
				continue
			}
			for _, rn := range reqNames {
				if k == rn || (strings.HasSuffix(rn, ".") && strings.HasPrefix(k, rn)) {
					keys = append(keys, k)
					break
				}
			}
		}
		sort.Strings(keys)
		var items strings.Builder
		for _, k := range keys {
			items.WriteString(fmt.Sprintf(`<ParameterValueStruct><Name>%s</Name><Value>%s</Value></ParameterValueStruct>`, k, c.params[k].Value))
		}
		return []byte(fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<soap-env:Envelope xmlns:soap-env="http://schemas.xmlsoap.org/soap/envelope/" xmlns:cwmp="%s">
  <soap-env:Header><cwmp:ID soap-env:mustUnderstand="1">%s</cwmp:ID></soap-env:Header>
  <soap-env:Body><cwmp:GetParameterValuesResponse><ParameterList>%s</ParameterList></cwmp:GetParameterValuesResponse></soap-env:Body>
</soap-env:Envelope>`, ns, id, items.String()))

	case "SetParameterValues":
		if env.SetParameterValuesReq == nil {
			return cwmp.BuildFault(ns, id, "Client", "CWMP Fault", 9003, "Invalid arguments")
		}
		for _, pv := range env.SetParameterValuesReq.ParameterList {
			cur, ok := c.params[pv.Name]
			if !ok {
				return cwmp.BuildFault(ns, id, "Client", "CWMP Fault", 9005, "Invalid parameter name: "+pv.Name)
			}
			if !cur.Writable {
				return cwmp.BuildFault(ns, id, "Client", "CWMP Fault", 9008, "Attempt to set a non-writable parameter: "+pv.Name)
			}
		}
		for _, pv := range env.SetParameterValuesReq.ParameterList {
			cur := c.params[pv.Name]
			cur.Value = pv.Value
			c.params[pv.Name] = cur
		}
		if pk, ok := c.params[c.root+"ManagementServer.ParameterKey"]; ok {
			pk.Value = env.SetParameterValuesReq.ParameterKey
			c.params[c.root+"ManagementServer.ParameterKey"] = pk
		}
		return []byte(fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<soap-env:Envelope xmlns:soap-env="http://schemas.xmlsoap.org/soap/envelope/" xmlns:cwmp="%s">
  <soap-env:Header><cwmp:ID soap-env:mustUnderstand="1">%s</cwmp:ID></soap-env:Header>
  <soap-env:Body><cwmp:SetParameterValuesResponse><Status>%d</Status></cwmp:SetParameterValuesResponse></soap-env:Body>
</soap-env:Envelope>`, ns, id, c.opts.SPVStatus))

	case "AddObject":
		if env.AddObjectReq == nil {
			return cwmp.BuildFault(ns, id, "Client", "CWMP Fault", 9003, "Invalid arguments")
		}
		parent := env.AddObjectReq.ObjectName
		parentEntry, ok := c.params[parent]
		if !ok || !parentEntry.Writable {
			return cwmp.BuildFault(ns, id, "Client", "CWMP Fault", 9005, "Invalid or non-writable object: "+parent)
		}
		c.lastInstance[parent]++
		inst := c.lastInstance[parent]
		instPrefix := fmt.Sprintf("%s%d.", parent, inst)
		c.params[instPrefix] = ParamEntry{Value: "", Writable: true}
		c.params[instPrefix+"CellID"] = ParamEntry{Value: "", Writable: true}
		c.params[instPrefix+"PCI"] = ParamEntry{Value: "0", Writable: true}
		return []byte(fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<soap-env:Envelope xmlns:soap-env="http://schemas.xmlsoap.org/soap/envelope/" xmlns:cwmp="%s">
  <soap-env:Header><cwmp:ID soap-env:mustUnderstand="1">%s</cwmp:ID></soap-env:Header>
  <soap-env:Body><cwmp:AddObjectResponse><InstanceNumber>%d</InstanceNumber><Status>0</Status></cwmp:AddObjectResponse></soap-env:Body>
</soap-env:Envelope>`, ns, id, inst))

	case "DeleteObject":
		if env.DeleteObjectReq == nil {
			return cwmp.BuildFault(ns, id, "Client", "CWMP Fault", 9003, "Invalid arguments")
		}
		prefix := env.DeleteObjectReq.ObjectName
		found := false
		for k := range c.params {
			if strings.HasPrefix(k, prefix) {
				delete(c.params, k)
				found = true
			}
		}
		if !found {
			return cwmp.BuildFault(ns, id, "Client", "CWMP Fault", 9005, "Invalid object instance: "+prefix)
		}
		return []byte(fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<soap-env:Envelope xmlns:soap-env="http://schemas.xmlsoap.org/soap/envelope/" xmlns:cwmp="%s">
  <soap-env:Header><cwmp:ID soap-env:mustUnderstand="1">%s</cwmp:ID></soap-env:Header>
  <soap-env:Body><cwmp:DeleteObjectResponse><Status>0</Status></cwmp:DeleteObjectResponse></soap-env:Body>
</soap-env:Envelope>`, ns, id))

	case "Reboot":
		c.RebootCount++
		return []byte(fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<soap-env:Envelope xmlns:soap-env="http://schemas.xmlsoap.org/soap/envelope/" xmlns:cwmp="%s">
  <soap-env:Header><cwmp:ID soap-env:mustUnderstand="1">%s</cwmp:ID></soap-env:Header>
  <soap-env:Body><cwmp:RebootResponse/></soap-env:Body>
</soap-env:Envelope>`, ns, id))

	case "FactoryReset":
		c.ResetCount++
		return []byte(fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<soap-env:Envelope xmlns:soap-env="http://schemas.xmlsoap.org/soap/envelope/" xmlns:cwmp="%s">
  <soap-env:Header><cwmp:ID soap-env:mustUnderstand="1">%s</cwmp:ID></soap-env:Header>
  <soap-env:Body><cwmp:FactoryResetResponse/></soap-env:Body>
</soap-env:Envelope>`, ns, id))

	case "Download":
		if env.DownloadReq == nil || env.DownloadReq.URL == "" {
			return cwmp.BuildFault(ns, id, "Client", "CWMP Fault", 9003, "Invalid Download URL")
		}
		resp, err := c.client.Get(env.DownloadReq.URL)
		if err != nil {
			return cwmp.BuildFault(ns, id, "Client", "CWMP Fault", 9010, err.Error())
		}
		data, rErr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if rErr != nil || resp.StatusCode != http.StatusOK {
			return cwmp.BuildFault(ns, id, "Client", "CWMP Fault", 9010, fmt.Sprintf("HTTP %d", resp.StatusCode))
		}
		c.DownloadedData = data
		nowStr := time.Now().UTC().Format(time.RFC3339)
		return []byte(fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<soap-env:Envelope xmlns:soap-env="http://schemas.xmlsoap.org/soap/envelope/" xmlns:cwmp="%s">
  <soap-env:Header><cwmp:ID soap-env:mustUnderstand="1">%s</cwmp:ID></soap-env:Header>
  <soap-env:Body><cwmp:DownloadResponse><Status>0</Status><StartTime>%s</StartTime><CompleteTime>%s</CompleteTime></cwmp:DownloadResponse></soap-env:Body>
</soap-env:Envelope>`, ns, id, nowStr, nowStr))

	default:
		return cwmp.BuildFault(ns, id, "Client", "Method not supported", 9000, "Method not supported")
	}
}
