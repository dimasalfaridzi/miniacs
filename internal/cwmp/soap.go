package cwmp

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

const (
	DefaultSOAPEnvNS = "http://schemas.xmlsoap.org/soap/envelope/"
	DefaultSOAPEncNS = "http://schemas.xmlsoap.org/soap/encoding/"
	DefaultCWMPNS    = "urn:dslforum-org:cwmp-1-0"
	cwmpNSPrefix     = "urn:dslforum-org:cwmp-"
	maxXMLDepth      = 64
	maxXMLTokens     = 1000000
)

var (
	ErrDirectiveForbidden = errors.New("XML DOCTYPE/directive is forbidden")
	ErrXMLTooDeep         = errors.New("XML nesting depth exceeds limit")
	ErrXMLTooManyTokens   = errors.New("XML token count exceeds limit")
	ErrInvalidSOAP        = errors.New("invalid SOAP envelope")
)

// DeviceID identifies a CPE inside a CWMP Inform.
type DeviceID struct {
	Manufacturer string `xml:"Manufacturer"`
	OUI          string `xml:"OUI"`
	ProductClass string `xml:"ProductClass"`
	SerialNumber string `xml:"SerialNumber"`
}

// EventStruct represents a single CWMP event code in an Inform.
type EventStruct struct {
	EventCode  string `xml:"EventCode"`
	CommandKey string `xml:"CommandKey"`
}

// ParameterValueStruct represents a CWMP parameter name/value pair and optional XSD type.
type ParameterValueStruct struct {
	Name  string `xml:"Name"`
	Value string `xml:"Value"`
	Type  string `xml:"-"`
}

// UnmarshalXML decodes Name, Value, and any xsi:type attribute on the <Value> element.
func (p *ParameterValueStruct) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	for {
		tok, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "Name":
				var s string
				if err := d.DecodeElement(&s, &t); err != nil {
					return err
				}
				p.Name = s
			case "Value":
				for _, attr := range t.Attr {
					if attr.Name.Local == "type" && attr.Value != "" {
						p.Type = attr.Value
					}
				}
				var s string
				if err := d.DecodeElement(&s, &t); err != nil {
					return err
				}
				p.Value = s
			default:
				if err := d.Skip(); err != nil {
					return err
				}
			}
		case xml.EndElement:
			if t.Name == start.Name {
				return nil
			}
		}
	}
	return nil
}

// ParameterInfoStruct represents a TR-069 GetParameterNames entry.
type ParameterInfoStruct struct {
	Name        string `xml:"Name"`
	WritableRaw string `xml:"Writable"`
}

// Writable parses TR-069 boolean representations ("1", "true", "0", "false").
func (p ParameterInfoStruct) Writable() bool {
	s := strings.ToLower(strings.TrimSpace(p.WritableRaw))
	return s == "1" || s == "true"
}

// InformRequest holds decoded fields from a CPE's cwmp:Inform RPC.
type InformRequest struct {
	DeviceId      DeviceID               `xml:"DeviceId"`
	Event         []EventStruct          `xml:"Event>EventStruct"`
	MaxEnvelopes  int                    `xml:"MaxEnvelopes"`
	CurrentTime   string                 `xml:"CurrentTime"`
	RetryCount    int                    `xml:"RetryCount"`
	ParameterList []ParameterValueStruct `xml:"ParameterList>ParameterValueStruct"`
}

// GetRPCMethodsResponse holds decoded RPC method names.
type GetRPCMethodsResponse struct {
	MethodList []string `xml:"MethodList>string"`
}

// GetParameterNamesResponse holds decoded parameter metadata.
type GetParameterNamesResponse struct {
	ParameterList []ParameterInfoStruct `xml:"ParameterList>ParameterInfoStruct"`
}

// GetParameterValuesResponse holds decoded parameter values.
type GetParameterValuesResponse struct {
	ParameterList []ParameterValueStruct `xml:"ParameterList>ParameterValueStruct"`
}

// SetParameterValuesResponse holds the CWMP SPV status (0=applied, 1=committed pending application).
type SetParameterValuesResponse struct {
	Status int `xml:"Status"`
}

// TransferCompleteRequest holds decoded fields from a CPE's TransferComplete RPC.
type TransferCompleteRequest struct {
	CommandKey   string `xml:"CommandKey"`
	FaultCode    int    `xml:"FaultStruct>FaultCode"`
	FaultString  string `xml:"FaultStruct>FaultString"`
	StartTime    string `xml:"StartTime"`
	CompleteTime string `xml:"CompleteTime"`
}

// GetParameterNamesRequest holds decoded fields from an ACS GetParameterNames RPC.
type GetParameterNamesRequest struct {
	ParameterPath string `xml:"ParameterPath"`
	NextLevel     string `xml:"NextLevel"`
}

// GetParameterValuesRequest holds decoded fields from an ACS GetParameterValues RPC.
type GetParameterValuesRequest struct {
	ParameterNames []string `xml:"ParameterNames>string"`
}

// SetParameterValuesRequest holds decoded fields from an ACS SetParameterValues RPC.
type SetParameterValuesRequest struct {
	ParameterList []ParameterValueStruct `xml:"ParameterList>ParameterValueStruct"`
	ParameterKey  string                 `xml:"ParameterKey"`
}

// AddObjectRequest holds decoded fields from an ACS AddObject RPC.
type AddObjectRequest struct {
	ObjectName   string `xml:"ObjectName"`
	ParameterKey string `xml:"ParameterKey"`
}

// AddObjectResponse holds the CPE's response to AddObject.
type AddObjectResponse struct {
	InstanceNumber uint32 `xml:"InstanceNumber"`
	Status         int    `xml:"Status"`
}

// DeleteObjectRequest holds decoded fields from an ACS DeleteObject RPC.
type DeleteObjectRequest struct {
	ObjectName   string `xml:"ObjectName"`
	ParameterKey string `xml:"ParameterKey"`
}

// DeleteObjectResponse holds the CPE's response to DeleteObject.
type DeleteObjectResponse struct {
	Status int `xml:"Status"`
}

// RebootRequest holds decoded fields from an ACS Reboot RPC.
type RebootRequest struct {
	CommandKey string `xml:"CommandKey"`
}

// RebootResponse represents a CPE's RebootResponse.
type RebootResponse struct{}

// FactoryResetResponse represents a CPE's FactoryResetResponse.
type FactoryResetResponse struct{}

// DownloadRequest holds decoded fields from an ACS Download RPC.
type DownloadRequest struct {
	CommandKey     string `xml:"CommandKey"`
	FileType       string `xml:"FileType"`
	URL            string `xml:"URL"`
	Username       string `xml:"Username"`
	Password       string `xml:"Password"`
	FileSize       int64  `xml:"FileSize"`
	TargetFileName string `xml:"TargetFileName"`
	DelaySeconds   int    `xml:"DelaySeconds"`
}

// DownloadResponse holds the CPE's response to Download.
type DownloadResponse struct {
	Status       int    `xml:"Status"`
	StartTime    string `xml:"StartTime"`
	CompleteTime string `xml:"CompleteTime"`
}

// SetParamFault captures a per-parameter fault inside a CWMP Fault detail.
type SetParamFault struct {
	ParameterName string `xml:"ParameterName"`
	FaultCode     int    `xml:"FaultCode"`
	FaultString   string `xml:"FaultString"`
}

// SOAPFault represents a SOAP Fault wrapping a CWMP Fault.
type SOAPFault struct {
	FaultCode                string          `xml:"faultcode"`
	FaultString              string          `xml:"faultstring"`
	CWMPFaultCode            int             `xml:"detail>Fault>FaultCode"`
	CWMPFaultString          string          `xml:"detail>Fault>FaultString"`
	SetParameterValuesFaults []SetParamFault `xml:"detail>Fault>SetParameterValuesFault"`
}

// ParsedEnvelope contains detected namespaces, CWMP header ID, method name, and decoded payload.
type ParsedEnvelope struct {
	SOAPEnvNS              string
	CWMPNS                 string
	CWMPVersion            string
	HeaderID               string
	HoldRequests           bool
	Method                 string
	Inform                 *InformRequest
	GetRPCMethodsResp      *GetRPCMethodsResponse
	GetParameterNamesReq   *GetParameterNamesRequest
	GetParameterNamesResp  *GetParameterNamesResponse
	GetParameterValuesReq  *GetParameterValuesRequest
	GetParameterValuesResp *GetParameterValuesResponse
	SetParameterValuesReq  *SetParameterValuesRequest
	SetParameterValuesResp *SetParameterValuesResponse
	AddObjectReq           *AddObjectRequest
	AddObjectResp          *AddObjectResponse
	DeleteObjectReq        *DeleteObjectRequest
	DeleteObjectResp       *DeleteObjectResponse
	RebootReq              *RebootRequest
	RebootResp             *RebootResponse
	FactoryResetResp       *FactoryResetResponse
	DownloadReq            *DownloadRequest
	DownloadResp           *DownloadResponse
	TransferComplete       *TransferCompleteRequest
	Fault                  *SOAPFault
}

// SetParam describes a parameter write for SetParameterValues.
type SetParam struct {
	Name  string
	Value string
	Type  string // e.g., xsd:string, xsd:boolean, xsd:unsignedInt
}

// ParseSOAP validates XML safety limits, detects namespaces/CWMP version, and decodes the body RPC.
func ParseSOAP(raw []byte) (*ParsedEnvelope, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, ErrInvalidSOAP
	}

	dec := xml.NewDecoder(bytes.NewReader(raw))
	env := &ParsedEnvelope{
		SOAPEnvNS:   DefaultSOAPEnvNS,
		CWMPNS:      DefaultCWMPNS,
		CWMPVersion: "1.0",
	}

	var depth, tokens int
	var inHeader, inBody, sawEnvelope bool
	var bodyElementRaw []byte
	var bodyMethod string

	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("xml decode: %w", err)
		}
		tokens++
		if tokens > maxXMLTokens {
			return nil, ErrXMLTooManyTokens
		}

		switch t := tok.(type) {
		case xml.Directive:
			return nil, ErrDirectiveForbidden
		case xml.StartElement:
			depth++
			if depth > maxXMLDepth {
				return nil, ErrXMLTooDeep
			}
			for _, attr := range t.Attr {
				if attr.Name.Space == "xmlns" || (attr.Name.Space == "" && attr.Name.Local == "xmlns") {
					detectNamespace(attr.Value, env)
				}
			}
			detectNamespace(t.Name.Space, env)

			if depth == 1 && t.Name.Local == "Envelope" {
				sawEnvelope = true
				if t.Name.Space != "" {
					env.SOAPEnvNS = t.Name.Space
				}
				continue
			}
			if depth == 2 && sawEnvelope {
				switch t.Name.Local {
				case "Header":
					inHeader = true
				case "Body":
					inBody = true
				}
				continue
			}
			if inHeader && depth == 3 {
				switch t.Name.Local {
				case "ID":
					var id string
					if err := dec.DecodeElement(&id, &t); err != nil {
						return nil, fmt.Errorf("decode cwmp:ID: %w", err)
					}
					env.HeaderID = strings.TrimSpace(id)
					depth--
				case "HoldRequests":
					var hr string
					if err := dec.DecodeElement(&hr, &t); err != nil {
						return nil, fmt.Errorf("decode cwmp:HoldRequests: %w", err)
					}
					hr = strings.ToLower(strings.TrimSpace(hr))
					env.HoldRequests = hr == "1" || hr == "true"
					depth--
				}
				continue
			}
			if inBody && depth == 3 && bodyMethod == "" {
				bodyMethod = t.Name.Local
				env.Method = bodyMethod
				// Re-encode this element subtree so we can decode cleanly into typed structs.
				var buf bytes.Buffer
				if err := captureElement(dec, t, &buf, &depth, &tokens, env); err != nil {
					return nil, err
				}
				bodyElementRaw = buf.Bytes()
				continue
			}
		case xml.EndElement:
			if depth == 2 && sawEnvelope {
				if t.Name.Local == "Header" {
					inHeader = false
				} else if t.Name.Local == "Body" {
					inBody = false
				}
			}
			depth--
		}
	}

	if !sawEnvelope {
		return nil, ErrInvalidSOAP
	}

	if bodyMethod != "" && len(bodyElementRaw) > 0 {
		if err := decodeBodyMethod(env, bodyMethod, bodyElementRaw); err != nil {
			return nil, err
		}
	}

	return env, nil
}

func captureElement(dec *xml.Decoder, start xml.StartElement, out *bytes.Buffer, depth, tokens *int, env *ParsedEnvelope) error {
	enc := xml.NewEncoder(out)
	// Strip namespace prefixes when re-encoding locally so xml.Unmarshal matches by local name cleanly.
	cleanStart := xml.StartElement{Name: xml.Name{Local: start.Name.Local}}
	for _, a := range start.Attr {
		if a.Name.Space == "xmlns" || (a.Name.Space == "" && a.Name.Local == "xmlns") {
			detectNamespace(a.Value, env)
			continue
		}
		cleanStart.Attr = append(cleanStart.Attr, xml.Attr{Name: xml.Name{Local: a.Name.Local}, Value: a.Value})
	}
	if err := enc.EncodeToken(cleanStart); err != nil {
		return err
	}

	localDepth := 1
	for localDepth > 0 {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		*tokens++
		if *tokens > maxXMLTokens {
			return ErrXMLTooManyTokens
		}
		switch t := tok.(type) {
		case xml.Directive:
			return ErrDirectiveForbidden
		case xml.StartElement:
			*depth++
			if *depth > maxXMLDepth {
				return ErrXMLTooDeep
			}
			localDepth++
			detectNamespace(t.Name.Space, env)
			cs := xml.StartElement{Name: xml.Name{Local: t.Name.Local}}
			for _, a := range t.Attr {
				if a.Name.Space == "xmlns" || (a.Name.Space == "" && a.Name.Local == "xmlns") {
					detectNamespace(a.Value, env)
					continue
				}
				cs.Attr = append(cs.Attr, xml.Attr{Name: xml.Name{Local: a.Name.Local}, Value: a.Value})
			}
			if err := enc.EncodeToken(cs); err != nil {
				return err
			}
		case xml.EndElement:
			*depth--
			localDepth--
			if err := enc.EncodeToken(xml.EndElement{Name: xml.Name{Local: t.Name.Local}}); err != nil {
				return err
			}
		case xml.CharData:
			if err := enc.EncodeToken(t); err != nil {
				return err
			}
		}
	}
	return enc.Flush()
}

func decodeBodyMethod(env *ParsedEnvelope, method string, raw []byte) error {
	switch method {
	case "Inform":
		var v InformRequest
		if err := xml.Unmarshal(raw, &v); err != nil {
			return fmt.Errorf("decode Inform: %w", err)
		}
		env.Inform = &v
	case "GetRPCMethodsResponse":
		var v GetRPCMethodsResponse
		if err := xml.Unmarshal(raw, &v); err != nil {
			return fmt.Errorf("decode GetRPCMethodsResponse: %w", err)
		}
		env.GetRPCMethodsResp = &v
	case "GetParameterNames":
		var v GetParameterNamesRequest
		if err := xml.Unmarshal(raw, &v); err != nil {
			return fmt.Errorf("decode GetParameterNames: %w", err)
		}
		env.GetParameterNamesReq = &v
	case "GetParameterNamesResponse":
		var v GetParameterNamesResponse
		if err := xml.Unmarshal(raw, &v); err != nil {
			return fmt.Errorf("decode GetParameterNamesResponse: %w", err)
		}
		env.GetParameterNamesResp = &v
	case "GetParameterValues":
		var v GetParameterValuesRequest
		if err := xml.Unmarshal(raw, &v); err != nil {
			return fmt.Errorf("decode GetParameterValues: %w", err)
		}
		env.GetParameterValuesReq = &v
	case "GetParameterValuesResponse":
		var v GetParameterValuesResponse
		if err := xml.Unmarshal(raw, &v); err != nil {
			return fmt.Errorf("decode GetParameterValuesResponse: %w", err)
		}
		env.GetParameterValuesResp = &v
	case "SetParameterValues":
		var v SetParameterValuesRequest
		if err := xml.Unmarshal(raw, &v); err != nil {
			return fmt.Errorf("decode SetParameterValues: %w", err)
		}
		env.SetParameterValuesReq = &v
	case "SetParameterValuesResponse":
		var v SetParameterValuesResponse
		if err := xml.Unmarshal(raw, &v); err != nil {
			return fmt.Errorf("decode SetParameterValuesResponse: %w", err)
		}
		env.SetParameterValuesResp = &v
	case "AddObject":
		var v AddObjectRequest
		if err := xml.Unmarshal(raw, &v); err != nil {
			return fmt.Errorf("decode AddObject: %w", err)
		}
		env.AddObjectReq = &v
	case "AddObjectResponse":
		var v AddObjectResponse
		if err := xml.Unmarshal(raw, &v); err != nil {
			return fmt.Errorf("decode AddObjectResponse: %w", err)
		}
		env.AddObjectResp = &v
	case "DeleteObject":
		var v DeleteObjectRequest
		if err := xml.Unmarshal(raw, &v); err != nil {
			return fmt.Errorf("decode DeleteObject: %w", err)
		}
		env.DeleteObjectReq = &v
	case "DeleteObjectResponse":
		var v DeleteObjectResponse
		if err := xml.Unmarshal(raw, &v); err != nil {
			return fmt.Errorf("decode DeleteObjectResponse: %w", err)
		}
		env.DeleteObjectResp = &v
	case "Reboot":
		var v RebootRequest
		if err := xml.Unmarshal(raw, &v); err != nil {
			return fmt.Errorf("decode Reboot: %w", err)
		}
		env.RebootReq = &v
	case "RebootResponse":
		env.RebootResp = &RebootResponse{}
	case "FactoryResetResponse":
		env.FactoryResetResp = &FactoryResetResponse{}
	case "Download":
		var v DownloadRequest
		if err := xml.Unmarshal(raw, &v); err != nil {
			return fmt.Errorf("decode Download: %w", err)
		}
		env.DownloadReq = &v
	case "DownloadResponse":
		var v DownloadResponse
		if err := xml.Unmarshal(raw, &v); err != nil {
			return fmt.Errorf("decode DownloadResponse: %w", err)
		}
		env.DownloadResp = &v
	case "TransferComplete":
		var v TransferCompleteRequest
		if err := xml.Unmarshal(raw, &v); err != nil {
			return fmt.Errorf("decode TransferComplete: %w", err)
		}
		env.TransferComplete = &v
	case "Fault":
		var v SOAPFault
		if err := xml.Unmarshal(raw, &v); err != nil {
			return fmt.Errorf("decode Fault: %w", err)
		}
		env.Fault = &v
	}
	return nil
}

func detectNamespace(ns string, env *ParsedEnvelope) {
	if strings.HasPrefix(ns, cwmpNSPrefix) {
		env.CWMPNS = ns
		ver := strings.TrimPrefix(ns, cwmpNSPrefix)
		env.CWMPVersion = strings.ReplaceAll(ver, "-", ".")
	}
}

func xmlEscape(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

func wrapEnvelope(cwmpNS, id, body string) []byte {
	if cwmpNS == "" {
		cwmpNS = DefaultCWMPNS
	}
	var sb strings.Builder
	sb.WriteString(`<?xml version="1.0" encoding="UTF-8"?>`)
	sb.WriteString(`<soap-env:Envelope xmlns:soap-env="`)
	sb.WriteString(DefaultSOAPEnvNS)
	sb.WriteString(`" xmlns:soap-enc="`)
	sb.WriteString(DefaultSOAPEncNS)
	sb.WriteString(`" xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:cwmp="`)
	sb.WriteString(xmlEscape(cwmpNS))
	sb.WriteString(`">`)
	if id != "" {
		sb.WriteString(`<soap-env:Header><cwmp:ID soap-env:mustUnderstand="1">`)
		sb.WriteString(xmlEscape(id))
		sb.WriteString(`</cwmp:ID></soap-env:Header>`)
	} else {
		sb.WriteString(`<soap-env:Header/>`)
	}
	sb.WriteString(`<soap-env:Body>`)
	sb.WriteString(body)
	sb.WriteString(`</soap-env:Body></soap-env:Envelope>`)
	return []byte(sb.String())
}

// BuildInformResponse builds a cwmp:InformResponse envelope.
func BuildInformResponse(cwmpNS, id string, maxEnvelopes int) []byte {
	if maxEnvelopes <= 0 {
		maxEnvelopes = 1
	}
	body := fmt.Sprintf(`<cwmp:InformResponse><MaxEnvelopes>%d</MaxEnvelopes></cwmp:InformResponse>`, maxEnvelopes)
	return wrapEnvelope(cwmpNS, id, body)
}

// BuildGetRPCMethods builds a cwmp:GetRPCMethods request.
func BuildGetRPCMethods(cwmpNS, id string) []byte {
	return wrapEnvelope(cwmpNS, id, `<cwmp:GetRPCMethods/>`)
}

// BuildGetRPCMethodsResponse builds a cwmp:GetRPCMethodsResponse listing supported ACS methods.
func BuildGetRPCMethodsResponse(cwmpNS, id string, methods []string) []byte {
	var sb strings.Builder
	sb.WriteString(`<cwmp:GetRPCMethodsResponse><MethodList soap-enc:arrayType="xsd:string[`)
	sb.WriteString(strconv.Itoa(len(methods)))
	sb.WriteString(`]">`)
	for _, m := range methods {
		sb.WriteString(`<string>`)
		sb.WriteString(xmlEscape(m))
		sb.WriteString(`</string>`)
	}
	sb.WriteString(`</MethodList></cwmp:GetRPCMethodsResponse>`)
	return wrapEnvelope(cwmpNS, id, sb.String())
}

// BuildGetParameterNames builds a cwmp:GetParameterNames request.
func BuildGetParameterNames(cwmpNS, id, paramPath string, nextLevel bool) []byte {
	nl := "0"
	if nextLevel {
		nl = "1"
	}
	body := fmt.Sprintf(`<cwmp:GetParameterNames><ParameterPath>%s</ParameterPath><NextLevel>%s</NextLevel></cwmp:GetParameterNames>`,
		xmlEscape(paramPath), nl)
	return wrapEnvelope(cwmpNS, id, body)
}

// BuildGetParameterValues builds a cwmp:GetParameterValues request.
func BuildGetParameterValues(cwmpNS, id string, names []string) []byte {
	var sb strings.Builder
	sb.WriteString(`<cwmp:GetParameterValues><ParameterNames soap-enc:arrayType="xsd:string[`)
	sb.WriteString(strconv.Itoa(len(names)))
	sb.WriteString(`]">`)
	for _, n := range names {
		sb.WriteString(`<string>`)
		sb.WriteString(xmlEscape(n))
		sb.WriteString(`</string>`)
	}
	sb.WriteString(`</ParameterNames></cwmp:GetParameterValues>`)
	return wrapEnvelope(cwmpNS, id, sb.String())
}

// BuildSetParameterValues builds a cwmp:SetParameterValues request.
func BuildSetParameterValues(cwmpNS, id, paramKey string, params []SetParam) []byte {
	var sb strings.Builder
	sb.WriteString(`<cwmp:SetParameterValues><ParameterList soap-enc:arrayType="cwmp:ParameterValueStruct[`)
	sb.WriteString(strconv.Itoa(len(params)))
	sb.WriteString(`]">`)
	for _, p := range params {
		typ := p.Type
		if typ == "" {
			typ = "xsd:string"
		}
		sb.WriteString(`<ParameterValueStruct><Name>`)
		sb.WriteString(xmlEscape(p.Name))
		sb.WriteString(`</Name><Value xsi:type="`)
		sb.WriteString(xmlEscape(typ))
		sb.WriteString(`">`)
		sb.WriteString(xmlEscape(p.Value))
		sb.WriteString(`</Value></ParameterValueStruct>`)
	}
	sb.WriteString(`</ParameterList><ParameterKey>`)
	sb.WriteString(xmlEscape(paramKey))
	sb.WriteString(`</ParameterKey></cwmp:SetParameterValues>`)
	return wrapEnvelope(cwmpNS, id, sb.String())
}

// BuildTransferCompleteResponse builds a cwmp:TransferCompleteResponse envelope.
func BuildTransferCompleteResponse(cwmpNS, id string) []byte {
	return wrapEnvelope(cwmpNS, id, `<cwmp:TransferCompleteResponse/>`)
}

// BuildAddObject builds a cwmp:AddObject request for creating a new object instance.
func BuildAddObject(cwmpNS, id, objectName, paramKey string) []byte {
	body := fmt.Sprintf(`<cwmp:AddObject><ObjectName>%s</ObjectName><ParameterKey>%s</ParameterKey></cwmp:AddObject>`,
		xmlEscape(objectName), xmlEscape(paramKey))
	return wrapEnvelope(cwmpNS, id, body)
}

// BuildDeleteObject builds a cwmp:DeleteObject request for removing an object instance.
func BuildDeleteObject(cwmpNS, id, objectName, paramKey string) []byte {
	body := fmt.Sprintf(`<cwmp:DeleteObject><ObjectName>%s</ObjectName><ParameterKey>%s</ParameterKey></cwmp:DeleteObject>`,
		xmlEscape(objectName), xmlEscape(paramKey))
	return wrapEnvelope(cwmpNS, id, body)
}

// BuildReboot builds a cwmp:Reboot request.
func BuildReboot(cwmpNS, id, commandKey string) []byte {
	body := fmt.Sprintf(`<cwmp:Reboot><CommandKey>%s</CommandKey></cwmp:Reboot>`, xmlEscape(commandKey))
	return wrapEnvelope(cwmpNS, id, body)
}

// BuildFactoryReset builds a cwmp:FactoryReset request.
func BuildFactoryReset(cwmpNS, id string) []byte {
	return wrapEnvelope(cwmpNS, id, `<cwmp:FactoryReset/>`)
}

// BuildDownload builds a cwmp:Download request.
func BuildDownload(cwmpNS, id string, req DownloadRequest) []byte {
	body := fmt.Sprintf(`<cwmp:Download><CommandKey>%s</CommandKey><FileType>%s</FileType><URL>%s</URL><Username>%s</Username><Password>%s</Password><FileSize>%d</FileSize><TargetFileName>%s</TargetFileName><DelaySeconds>%d</DelaySeconds><SuccessURL/><FailureURL/></cwmp:Download>`,
		xmlEscape(req.CommandKey),
		xmlEscape(req.FileType),
		xmlEscape(req.URL),
		xmlEscape(req.Username),
		xmlEscape(req.Password),
		req.FileSize,
		xmlEscape(req.TargetFileName),
		req.DelaySeconds,
	)
	return wrapEnvelope(cwmpNS, id, body)
}

// BuildFault builds a SOAP Fault wrapping a CWMP Fault element.
func BuildFault(cwmpNS, id, soapFaultCode, soapFaultString string, cwmpCode int, cwmpMsg string) []byte {
	if soapFaultCode == "" {
		soapFaultCode = "Client"
	}
	if soapFaultString == "" {
		soapFaultString = "CWMP Fault"
	}
	body := fmt.Sprintf(`<soap-env:Fault><faultcode>%s</faultcode><faultstring>%s</faultstring><detail><cwmp:Fault><FaultCode>%d</FaultCode><FaultString>%s</FaultString></cwmp:Fault></detail></soap-env:Fault>`,
		xmlEscape(soapFaultCode), xmlEscape(soapFaultString), cwmpCode, xmlEscape(cwmpMsg))
	return wrapEnvelope(cwmpNS, id, body)
}

// DescribeEventCode returns a short human-readable description for standard TR-069 event codes.
func DescribeEventCode(code string) string {
	c := strings.TrimSpace(code)
	switch c {
	case "0 BOOTSTRAP":
		return "Initial contact / ACS URL change"
	case "1 BOOT":
		return "Device boot / power-up"
	case "2 PERIODIC":
		return "Periodic Inform interval"
	case "3 SCHEDULED":
		return "Scheduled Inform"
	case "4 VALUE CHANGE":
		return "Monitored parameter changed"
	case "5 KICKED":
		return "Kicked via HTTP redirect"
	case "6 CONNECTION REQUEST":
		return "ACS-triggered connection request"
	case "7 TRANSFER COMPLETE":
		return "File transfer completed"
	case "8 DIAGNOSTICS COMPLETE":
		return "Diagnostics completed"
	case "M Reboot":
		return "Method-triggered reboot"
	default:
		if strings.HasPrefix(c, "X ") {
			return "Vendor-specific event"
		}
		return "TR-069 event"
	}
}
