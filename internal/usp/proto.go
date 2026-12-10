package usp

import (
	"encoding/json"
	"fmt"
)

// MsgType matches usp-msg-1-3.proto Header.MsgType enum values.
type MsgType int32

const (
	MsgTypeError                 MsgType = 0
	MsgTypeGet                   MsgType = 1
	MsgTypeGetResp               MsgType = 2
	MsgTypeNotify                MsgType = 3
	MsgTypeSet                   MsgType = 4
	MsgTypeSetResp               MsgType = 5
	MsgTypeOperate               MsgType = 6
	MsgTypeOperateResp           MsgType = 7
	MsgTypeAdd                   MsgType = 8
	MsgTypeAddResp               MsgType = 9
	MsgTypeDelete                MsgType = 10
	MsgTypeDeleteResp            MsgType = 11
	MsgTypeGetSupportedDM        MsgType = 12
	MsgTypeGetSupportedDMResp    MsgType = 13
	MsgTypeGetInstances          MsgType = 14
	MsgTypeGetInstancesResp      MsgType = 15
	MsgTypeNotifyResp            MsgType = 16
	MsgTypeGetSupportedProto     MsgType = 17
	MsgTypeGetSupportedProtoResp MsgType = 18
)

// String returns the canonical USP Header MsgType name.
func (t MsgType) String() string {
	switch t {
	case MsgTypeError:
		return "ERROR"
	case MsgTypeGet:
		return "GET"
	case MsgTypeGetResp:
		return "GET_RESP"
	case MsgTypeNotify:
		return "NOTIFY"
	case MsgTypeSet:
		return "SET"
	case MsgTypeSetResp:
		return "SET_RESP"
	case MsgTypeOperate:
		return "OPERATE"
	case MsgTypeOperateResp:
		return "OPERATE_RESP"
	case MsgTypeAdd:
		return "ADD"
	case MsgTypeAddResp:
		return "ADD_RESP"
	case MsgTypeDelete:
		return "DELETE"
	case MsgTypeDeleteResp:
		return "DELETE_RESP"
	case MsgTypeGetSupportedDM:
		return "GET_SUPPORTED_DM"
	case MsgTypeGetSupportedDMResp:
		return "GET_SUPPORTED_DM_RESP"
	case MsgTypeGetInstances:
		return "GET_INSTANCES"
	case MsgTypeGetInstancesResp:
		return "GET_INSTANCES_RESP"
	case MsgTypeNotifyResp:
		return "NOTIFY_RESP"
	case MsgTypeGetSupportedProto:
		return "GET_SUPPORTED_PROTO"
	case MsgTypeGetSupportedProtoResp:
		return "GET_SUPPORTED_PROTO_RESP"
	default:
		return fmt.Sprintf("UNKNOWN(%d)", int32(t))
	}
}

// PayloadSecurity matches usp_record.Record.PayloadSecurity.
type PayloadSecurity int32

const (
	PayloadSecurityPlaintext PayloadSecurity = 0
	PayloadSecurityTLS12     PayloadSecurity = 1
)

// MQTTVersion matches usp_record.MQTTConnectRecord.MQTTVersion.
type MQTTVersion int32

const (
	MQTTVersion311 MQTTVersion = 0
	MQTTVersion5   MQTTVersion = 1
)

// Record represents usp_record.Record (usp-record-1-3.proto).
type Record struct {
	Version          string                  `json:"version"`
	ToID             string                  `json:"to_id"`
	FromID           string                  `json:"from_id"`
	PayloadSecurity  PayloadSecurity         `json:"payload_security,omitempty"`
	NoSessionContext *NoSessionContextRecord `json:"no_session_context,omitempty"`
	SessionContext   *SessionContextRecord   `json:"session_context,omitempty"`
	WebSocketConnect *WebSocketConnectRecord `json:"websocket_connect,omitempty"`
	MQTTConnect      *MQTTConnectRecord      `json:"mqtt_connect,omitempty"`
	STOMPConnect     *STOMPConnectRecord     `json:"stomp_connect,omitempty"`
	Disconnect       *DisconnectRecord       `json:"disconnect,omitempty"`
}

// NoSessionContextRecord wraps an encoded USP Msg payload (protobuf field tag 2).
type NoSessionContextRecord struct {
	Payload []byte `json:"payload,omitempty"`
}

// SessionContextRecord wraps E2E session metadata and payload chunks.
type SessionContextRecord struct {
	SessionID          uint64   `json:"session_id"`
	SequenceID         uint64   `json:"sequence_id"`
	ExpectedID         uint64   `json:"expected_id"`
	RetransmitID       uint64   `json:"retransmit_id,omitempty"`
	PayloadSARState    int32    `json:"payload_sar_state,omitempty"`
	PayloadRecSARState int32    `json:"payloadrec_sar_state,omitempty"`
	Payload            [][]byte `json:"payload,omitempty"`
}

type WebSocketConnectRecord struct{}

type MQTTConnectRecord struct {
	Version         MQTTVersion `json:"version"`
	SubscribedTopic string      `json:"subscribed_topic"`
}

type STOMPConnectRecord struct {
	Version               int32  `json:"version"`
	SubscribedDestination string `json:"subscribed_destination"`
}

type DisconnectRecord struct {
	Reason     string `json:"reason,omitempty"`
	ReasonCode uint32 `json:"reason_code,omitempty"`
}

// Marshal serializes Record into protobuf wire format.
func (r *Record) Marshal() []byte {
	var b []byte
	v := r.Version
	if v == "" {
		v = "1.3"
	}
	b = appendStringField(b, 1, v)
	b = appendStringField(b, 2, r.ToID)
	b = appendStringField(b, 3, r.FromID)
	b = appendEnumField(b, 4, int32(r.PayloadSecurity))
	if r.NoSessionContext != nil {
		var sub []byte
		sub = appendBytesField(sub, 2, r.NoSessionContext.Payload)
		b = appendMessageField(b, 7, sub, true)
	} else if r.SessionContext != nil {
		var sub []byte
		sub = appendUint64Field(sub, 1, r.SessionContext.SessionID)
		sub = appendUint64Field(sub, 2, r.SessionContext.SequenceID)
		sub = appendUint64Field(sub, 3, r.SessionContext.ExpectedID)
		sub = appendUint64Field(sub, 4, r.SessionContext.RetransmitID)
		sub = appendEnumField(sub, 5, r.SessionContext.PayloadSARState)
		sub = appendEnumField(sub, 6, r.SessionContext.PayloadRecSARState)
		for _, p := range r.SessionContext.Payload {
			sub = appendBytesField(sub, 7, p)
		}
		b = appendMessageField(b, 8, sub, true)
	} else if r.WebSocketConnect != nil {
		b = appendMessageField(b, 9, nil, true)
	} else if r.MQTTConnect != nil {
		var sub []byte
		sub = appendEnumField(sub, 1, int32(r.MQTTConnect.Version))
		sub = appendStringField(sub, 2, r.MQTTConnect.SubscribedTopic)
		b = appendMessageField(b, 10, sub, true)
	} else if r.STOMPConnect != nil {
		var sub []byte
		sub = appendEnumField(sub, 1, r.STOMPConnect.Version)
		sub = appendStringField(sub, 2, r.STOMPConnect.SubscribedDestination)
		b = appendMessageField(b, 11, sub, true)
	} else if r.Disconnect != nil {
		var sub []byte
		sub = appendStringField(sub, 1, r.Disconnect.Reason)
		sub = appendFixed32Field(sub, 2, r.Disconnect.ReasonCode)
		b = appendMessageField(b, 12, sub, true)
	}
	return b
}

// UnmarshalRecord decodes a protobuf-serialized usp_record.Record.
func UnmarshalRecord(b []byte) (*Record, error) {
	r := &Record{}
	for len(b) > 0 {
		num, wt, rest, vb, uv, err := consumeField(b)
		if err != nil {
			return nil, err
		}
		b = rest
		switch num {
		case 1:
			if wt == wireBytes {
				r.Version = string(vb)
			}
		case 2:
			if wt == wireBytes {
				r.ToID = string(vb)
			}
		case 3:
			if wt == wireBytes {
				r.FromID = string(vb)
			}
		case 4:
			if wt == wireVarint {
				r.PayloadSecurity = PayloadSecurity(int32(uv))
			}
		case 7:
			if wt == wireBytes {
				nsc, err := unmarshalNoSessionContext(vb)
				if err != nil {
					return nil, err
				}
				r.NoSessionContext = nsc
			}
		case 8:
			if wt == wireBytes {
				sc, err := unmarshalSessionContext(vb)
				if err != nil {
					return nil, err
				}
				r.SessionContext = sc
			}
		case 9:
			if wt == wireBytes {
				r.WebSocketConnect = &WebSocketConnectRecord{}
			}
		case 10:
			if wt == wireBytes {
				mc, err := unmarshalMQTTConnect(vb)
				if err != nil {
					return nil, err
				}
				r.MQTTConnect = mc
			}
		case 11:
			if wt == wireBytes {
				st, err := unmarshalSTOMPConnect(vb)
				if err != nil {
					return nil, err
				}
				r.STOMPConnect = st
			}
		case 12:
			if wt == wireBytes {
				dc, err := unmarshalDisconnect(vb)
				if err != nil {
					return nil, err
				}
				r.Disconnect = dc
			}
		}
	}
	return r, nil
}

func unmarshalNoSessionContext(b []byte) (*NoSessionContextRecord, error) {
	nsc := &NoSessionContextRecord{}
	for len(b) > 0 {
		num, wt, rest, vb, _, err := consumeField(b)
		if err != nil {
			return nil, err
		}
		b = rest
		if num == 2 && wt == wireBytes {
			nsc.Payload = append([]byte(nil), vb...)
		}
	}
	return nsc, nil
}

func unmarshalSessionContext(b []byte) (*SessionContextRecord, error) {
	sc := &SessionContextRecord{}
	for len(b) > 0 {
		num, wt, rest, vb, uv, err := consumeField(b)
		if err != nil {
			return nil, err
		}
		b = rest
		switch num {
		case 1:
			if wt == wireVarint {
				sc.SessionID = uv
			}
		case 2:
			if wt == wireVarint {
				sc.SequenceID = uv
			}
		case 3:
			if wt == wireVarint {
				sc.ExpectedID = uv
			}
		case 4:
			if wt == wireVarint {
				sc.RetransmitID = uv
			}
		case 5:
			if wt == wireVarint {
				sc.PayloadSARState = int32(uv)
			}
		case 6:
			if wt == wireVarint {
				sc.PayloadRecSARState = int32(uv)
			}
		case 7:
			if wt == wireBytes {
				sc.Payload = append(sc.Payload, append([]byte(nil), vb...))
			}
		}
	}
	return sc, nil
}

func unmarshalMQTTConnect(b []byte) (*MQTTConnectRecord, error) {
	mc := &MQTTConnectRecord{}
	for len(b) > 0 {
		num, wt, rest, vb, uv, err := consumeField(b)
		if err != nil {
			return nil, err
		}
		b = rest
		switch num {
		case 1:
			if wt == wireVarint {
				mc.Version = MQTTVersion(int32(uv))
			}
		case 2:
			if wt == wireBytes {
				mc.SubscribedTopic = string(vb)
			}
		}
	}
	return mc, nil
}

func unmarshalSTOMPConnect(b []byte) (*STOMPConnectRecord, error) {
	st := &STOMPConnectRecord{}
	for len(b) > 0 {
		num, wt, rest, vb, uv, err := consumeField(b)
		if err != nil {
			return nil, err
		}
		b = rest
		switch num {
		case 1:
			if wt == wireVarint {
				st.Version = int32(uv)
			}
		case 2:
			if wt == wireBytes {
				st.SubscribedDestination = string(vb)
			}
		}
	}
	return st, nil
}

func unmarshalDisconnect(b []byte) (*DisconnectRecord, error) {
	dc := &DisconnectRecord{}
	for len(b) > 0 {
		num, wt, rest, vb, uv, err := consumeField(b)
		if err != nil {
			return nil, err
		}
		b = rest
		switch num {
		case 1:
			if wt == wireBytes {
				dc.Reason = string(vb)
			}
		case 2:
			if wt == wireFixed32 {
				dc.ReasonCode = uint32(uv)
			}
		}
	}
	return dc, nil
}

// Msg represents usp.Msg (usp-msg-1-3.proto).
type Msg struct {
	Header Header `json:"header"`
	Body   Body   `json:"body"`
}

type Header struct {
	MsgID   string  `json:"msg_id"`
	MsgType MsgType `json:"msg_type"`
}

type Body struct {
	Request  *Request  `json:"request,omitempty"`
	Response *Response `json:"response,omitempty"`
	Error    *Error    `json:"error,omitempty"`
}

type Error struct {
	ErrCode   uint32       `json:"err_code"`
	ErrMsg    string       `json:"err_msg,omitempty"`
	ParamErrs []ParamError `json:"param_errs,omitempty"`
}

type ParamError struct {
	ParamPath string `json:"param_path"`
	ErrCode   uint32 `json:"err_code"`
	ErrMsg    string `json:"err_msg,omitempty"`
}

type Request struct {
	Get                  *Get                  `json:"get,omitempty"`
	GetSupportedDM       *GetSupportedDM       `json:"get_supported_dm,omitempty"`
	GetInstances         *GetInstances         `json:"get_instances,omitempty"`
	Set                  *Set                  `json:"set,omitempty"`
	Add                  *Add                  `json:"add,omitempty"`
	Delete               *Delete               `json:"delete,omitempty"`
	Operate              *Operate              `json:"operate,omitempty"`
	Notify               *Notify               `json:"notify,omitempty"`
	GetSupportedProtocol *GetSupportedProtocol `json:"get_supported_protocol,omitempty"`
}

type Response struct {
	GetResp                  *GetResp                  `json:"get_resp,omitempty"`
	GetSupportedDMResp       *GetSupportedDMResp       `json:"get_supported_dm_resp,omitempty"`
	GetInstancesResp         *GetInstancesResp         `json:"get_instances_resp,omitempty"`
	SetResp                  *SetResp                  `json:"set_resp,omitempty"`
	AddResp                  *AddResp                  `json:"add_resp,omitempty"`
	DeleteResp               *DeleteResp               `json:"delete_resp,omitempty"`
	OperateResp              *OperateResp              `json:"operate_resp,omitempty"`
	NotifyResp               *NotifyResp               `json:"notify_resp,omitempty"`
	GetSupportedProtocolResp *GetSupportedProtocolResp `json:"get_supported_protocol_resp,omitempty"`
}

type Get struct {
	ParamPaths []string `json:"param_paths"`
	MaxDepth   uint32   `json:"max_depth,omitempty"`
}

type GetResp struct {
	ReqPathResults []GetReqPathResult `json:"req_path_results,omitempty"`
}

type GetReqPathResult struct {
	RequestedPath       string                  `json:"requested_path"`
	ErrCode             uint32                  `json:"err_code,omitempty"`
	ErrMsg              string                  `json:"err_msg,omitempty"`
	ResolvedPathResults []GetResolvedPathResult `json:"resolved_path_results,omitempty"`
}

type GetResolvedPathResult struct {
	ResolvedPath string            `json:"resolved_path"`
	ResultParams map[string]string `json:"result_params,omitempty"`
}

type GetSupportedDM struct {
	ObjPaths       []string `json:"obj_paths"`
	FirstLevelOnly bool     `json:"first_level_only,omitempty"`
	ReturnCommands bool     `json:"return_commands,omitempty"`
	ReturnEvents   bool     `json:"return_events,omitempty"`
	ReturnParams   bool     `json:"return_params,omitempty"`
}

type GetSupportedDMResp struct {
	ReqObjResults []GetSupportedDMReqObjResult `json:"req_obj_results,omitempty"`
}

type GetSupportedDMReqObjResult struct {
	ReqObjPath       string                  `json:"req_obj_path"`
	ErrCode          uint32                  `json:"err_code,omitempty"`
	ErrMsg           string                  `json:"err_msg,omitempty"`
	DataModelInstURI string                  `json:"data_model_inst_uri,omitempty"`
	SupportedObjs    []SupportedObjectResult `json:"supported_objs,omitempty"`
}

type SupportedObjectResult struct {
	SupportedObjPath  string                   `json:"supported_obj_path"`
	Access            int32                    `json:"access,omitempty"`
	IsMultiInstance   bool                     `json:"is_multi_instance,omitempty"`
	SupportedCommands []SupportedCommandResult `json:"supported_commands,omitempty"`
	SupportedEvents   []SupportedEventResult   `json:"supported_events,omitempty"`
	SupportedParams   []SupportedParamResult   `json:"supported_params,omitempty"`
	DivergentPaths    []string                 `json:"divergent_paths,omitempty"`
}

type SupportedCommandResult struct {
	CommandName    string   `json:"command_name"`
	InputArgNames  []string `json:"input_arg_names,omitempty"`
	OutputArgNames []string `json:"output_arg_names,omitempty"`
	CommandType    int32    `json:"command_type,omitempty"`
}

type SupportedEventResult struct {
	EventName string   `json:"event_name"`
	ArgNames  []string `json:"arg_names,omitempty"`
}

type SupportedParamResult struct {
	ParamName   string `json:"param_name"`
	Access      int32  `json:"access,omitempty"`     // 0=PARAM_READ_ONLY, 1=PARAM_READ_WRITE, 2=PARAM_WRITE_ONLY
	ValueType   int32  `json:"value_type,omitempty"` // 0=UNKNOWN .. 10=UNSIGNED_LONG
	ValueChange int32  `json:"value_change,omitempty"`
}

// ParamTypeName converts TR-369 ParamValueType enum to readable type string.
func ParamTypeName(vt int32) string {
	switch vt {
	case 1:
		return "base64"
	case 2:
		return "boolean"
	case 3:
		return "dateTime"
	case 4:
		return "decimal"
	case 5:
		return "hexBinary"
	case 6:
		return "int"
	case 7:
		return "long"
	case 8:
		return "string"
	case 9:
		return "unsignedInt"
	case 10:
		return "unsignedLong"
	default:
		return ""
	}
}

type GetInstances struct {
	ObjPaths       []string `json:"obj_paths"`
	FirstLevelOnly bool     `json:"first_level_only,omitempty"`
}

type GetInstancesResp struct {
	ReqPathResults []GetInstancesReqPathResult `json:"req_path_results,omitempty"`
}

type GetInstancesReqPathResult struct {
	RequestedPath string         `json:"requested_path"`
	ErrCode       uint32         `json:"err_code,omitempty"`
	ErrMsg        string         `json:"err_msg,omitempty"`
	CurrInsts     []CurrInstance `json:"curr_insts,omitempty"`
}

type CurrInstance struct {
	InstantiatedObjPath string            `json:"instantiated_obj_path"`
	UniqueKeys          map[string]string `json:"unique_keys,omitempty"`
}

type Set struct {
	AllowPartial bool           `json:"allow_partial,omitempty"`
	UpdateObjs   []UpdateObject `json:"update_objs,omitempty"`
}

type UpdateObject struct {
	ObjPath       string               `json:"obj_path"`
	ParamSettings []UpdateParamSetting `json:"param_settings,omitempty"`
}

type UpdateParamSetting struct {
	Param    string `json:"param"`
	Value    string `json:"value"`
	Required bool   `json:"required,omitempty"`
}

type SetResp struct {
	UpdatedObjResults []UpdatedObjectResult `json:"updated_obj_results,omitempty"`
}

type UpdatedObjectResult struct {
	RequestedPath string        `json:"requested_path"`
	Failure       *SetOpFailure `json:"oper_failure,omitempty"`
	Success       *SetOpSuccess `json:"oper_success,omitempty"`
}

type SetOpFailure struct {
	ErrCode             uint32                   `json:"err_code"`
	ErrMsg              string                   `json:"err_msg,omitempty"`
	UpdatedInstFailures []UpdatedInstanceFailure `json:"updated_inst_failures,omitempty"`
}

type UpdatedInstanceFailure struct {
	AffectedPath string              `json:"affected_path"`
	ParamErrs    []SetParameterError `json:"param_errs,omitempty"`
}

type SetOpSuccess struct {
	UpdatedInstResults []UpdatedInstanceResult `json:"updated_inst_results,omitempty"`
}

type UpdatedInstanceResult struct {
	AffectedPath  string              `json:"affected_path"`
	ParamErrs     []SetParameterError `json:"param_errs,omitempty"`
	UpdatedParams map[string]string   `json:"updated_params,omitempty"`
}

type SetParameterError struct {
	Param   string `json:"param"`
	ErrCode uint32 `json:"err_code"`
	ErrMsg  string `json:"err_msg,omitempty"`
}

type Add struct {
	AllowPartial bool           `json:"allow_partial,omitempty"`
	CreateObjs   []CreateObject `json:"create_objs,omitempty"`
}

type CreateObject struct {
	ObjPath       string               `json:"obj_path"`
	ParamSettings []UpdateParamSetting `json:"param_settings,omitempty"`
}

type AddResp struct {
	CreatedObjResults []CreatedObjectResult `json:"created_obj_results,omitempty"`
}

type CreatedObjectResult struct {
	RequestedPath string        `json:"requested_path"`
	Failure       *OpFailure    `json:"oper_failure,omitempty"`
	Success       *AddOpSuccess `json:"oper_success,omitempty"`
}

type OpFailure struct {
	ErrCode uint32 `json:"err_code"`
	ErrMsg  string `json:"err_msg,omitempty"`
}

type AddOpSuccess struct {
	InstantiatedPath string              `json:"instantiated_path"`
	ParamErrs        []SetParameterError `json:"param_errs,omitempty"`
	UniqueKeys       map[string]string   `json:"unique_keys,omitempty"`
}

type Delete struct {
	AllowPartial bool     `json:"allow_partial,omitempty"`
	ObjPaths     []string `json:"obj_paths,omitempty"`
}

type DeleteResp struct {
	DeletedObjResults []DeletedObjectResult `json:"deleted_obj_results,omitempty"`
}

type DeletedObjectResult struct {
	RequestedPath string           `json:"requested_path"`
	Failure       *OpFailure       `json:"oper_failure,omitempty"`
	Success       *DeleteOpSuccess `json:"oper_success,omitempty"`
}

type DeleteOpSuccess struct {
	AffectedPaths      []string            `json:"affected_paths,omitempty"`
	UnaffectedPathErrs []UnaffectedPathErr `json:"unaffected_path_errs,omitempty"`
}

type UnaffectedPathErr struct {
	UnaffectedPath string `json:"unaffected_path"`
	ErrCode        uint32 `json:"err_code"`
	ErrMsg         string `json:"err_msg,omitempty"`
}

type Operate struct {
	Command    string            `json:"command"`
	CommandKey string            `json:"command_key,omitempty"`
	SendResp   bool              `json:"send_resp,omitempty"`
	InputArgs  map[string]string `json:"input_args,omitempty"`
}

type OperateResp struct {
	OperationResults []OperationResult `json:"operation_results,omitempty"`
}

type OperationResult struct {
	ExecutedCommand string            `json:"executed_command"`
	ReqObjPath      string            `json:"req_obj_path,omitempty"`
	ReqOutputArgs   map[string]string `json:"req_output_args,omitempty"`
	CmdFailure      *OpFailure        `json:"cmd_failure,omitempty"`
}

type Notify struct {
	SubscriptionID string             `json:"subscription_id,omitempty"`
	SendResp       bool               `json:"send_resp,omitempty"`
	Event          *NotifyEvent       `json:"event,omitempty"`
	ValueChange    *NotifyValueChange `json:"value_change,omitempty"`
	ObjCreation    *NotifyObjCreation `json:"obj_creation,omitempty"`
	ObjDeletion    *NotifyObjDeletion `json:"obj_deletion,omitempty"`
	OperComplete   *NotifyOperComp    `json:"oper_complete,omitempty"`
	OnBoardReq     *NotifyOnBoardReq  `json:"on_board_req,omitempty"`
}

type NotifyEvent struct {
	ObjPath   string            `json:"obj_path"`
	EventName string            `json:"event_name"`
	Params    map[string]string `json:"params,omitempty"`
}

type NotifyValueChange struct {
	ParamPath  string `json:"param_path"`
	ParamValue string `json:"param_value"`
}

type NotifyObjCreation struct {
	ObjPath    string            `json:"obj_path"`
	UniqueKeys map[string]string `json:"unique_keys,omitempty"`
}

type NotifyObjDeletion struct {
	ObjPath string `json:"obj_path"`
}

type NotifyOperComp struct {
	ObjPath     string            `json:"obj_path"`
	CommandName string            `json:"command_name"`
	CommandKey  string            `json:"command_key"`
	OutputArgs  map[string]string `json:"req_output_args,omitempty"`
	CmdFailure  *OpFailure        `json:"cmd_failure,omitempty"`
}

type NotifyOnBoardReq struct {
	OUI                            string `json:"oui"`
	ProductClass                   string `json:"product_class"`
	SerialNumber                   string `json:"serial_number"`
	AgentSupportedProtocolVersions string `json:"agent_supported_protocol_versions,omitempty"`
}

type NotifyResp struct {
	SubscriptionID string `json:"subscription_id"`
}

type GetSupportedProtocol struct {
	ControllerSupportedProtocolVersions string `json:"controller_supported_protocol_versions"`
}

type GetSupportedProtocolResp struct {
	AgentSupportedProtocolVersions string `json:"agent_supported_protocol_versions"`
}

// Marshal serializes Msg into protobuf wire format.
func (m *Msg) Marshal() []byte {
	var hdr []byte
	hdr = appendStringField(hdr, 1, m.Header.MsgID)
	hdr = appendEnumField(hdr, 2, int32(m.Header.MsgType))

	var body []byte
	if m.Body.Request != nil {
		body = appendMessageField(body, 1, m.Body.Request.marshal(), true)
	} else if m.Body.Response != nil {
		body = appendMessageField(body, 2, m.Body.Response.marshal(), true)
	} else if m.Body.Error != nil {
		var eb []byte
		eb = appendFixed32Field(eb, 1, m.Body.Error.ErrCode)
		eb = appendStringField(eb, 2, m.Body.Error.ErrMsg)
		for _, pe := range m.Body.Error.ParamErrs {
			var peb []byte
			peb = appendStringField(peb, 1, pe.ParamPath)
			peb = appendFixed32Field(peb, 2, pe.ErrCode)
			peb = appendStringField(peb, 3, pe.ErrMsg)
			eb = appendMessageField(eb, 3, peb, true)
		}
		body = appendMessageField(body, 3, eb, true)
	}

	var out []byte
	out = appendMessageField(out, 1, hdr, true)
	out = appendMessageField(out, 2, body, true)
	return out
}

func (r *Request) marshal() []byte {
	var b []byte
	switch {
	case r.Get != nil:
		var g []byte
		for _, p := range r.Get.ParamPaths {
			g = appendStringField(g, 1, p)
		}
		g = appendFixed32Field(g, 2, r.Get.MaxDepth)
		b = appendMessageField(b, 1, g, true)
	case r.GetSupportedDM != nil:
		var dm []byte
		for _, p := range r.GetSupportedDM.ObjPaths {
			dm = appendStringField(dm, 1, p)
		}
		dm = appendBoolField(dm, 2, r.GetSupportedDM.FirstLevelOnly)
		dm = appendBoolField(dm, 3, r.GetSupportedDM.ReturnCommands)
		dm = appendBoolField(dm, 4, r.GetSupportedDM.ReturnEvents)
		dm = appendBoolField(dm, 5, r.GetSupportedDM.ReturnParams)
		b = appendMessageField(b, 2, dm, true)
	case r.GetInstances != nil:
		var gi []byte
		for _, p := range r.GetInstances.ObjPaths {
			gi = appendStringField(gi, 1, p)
		}
		gi = appendBoolField(gi, 2, r.GetInstances.FirstLevelOnly)
		b = appendMessageField(b, 3, gi, true)
	case r.Set != nil:
		var s []byte
		s = appendBoolField(s, 1, r.Set.AllowPartial)
		for _, uo := range r.Set.UpdateObjs {
			var uob []byte
			uob = appendStringField(uob, 1, uo.ObjPath)
			for _, ps := range uo.ParamSettings {
				var psb []byte
				psb = appendStringField(psb, 1, ps.Param)
				psb = appendStringField(psb, 2, ps.Value)
				psb = appendBoolField(psb, 3, ps.Required)
				uob = appendMessageField(uob, 2, psb, true)
			}
			s = appendMessageField(s, 2, uob, true)
		}
		b = appendMessageField(b, 4, s, true)
	case r.Add != nil:
		var a []byte
		a = appendBoolField(a, 1, r.Add.AllowPartial)
		for _, co := range r.Add.CreateObjs {
			var cob []byte
			cob = appendStringField(cob, 1, co.ObjPath)
			for _, ps := range co.ParamSettings {
				var psb []byte
				psb = appendStringField(psb, 1, ps.Param)
				psb = appendStringField(psb, 2, ps.Value)
				psb = appendBoolField(psb, 3, ps.Required)
				cob = appendMessageField(cob, 2, psb, true)
			}
			a = appendMessageField(a, 2, cob, true)
		}
		b = appendMessageField(b, 5, a, true)
	case r.Delete != nil:
		var d []byte
		d = appendBoolField(d, 1, r.Delete.AllowPartial)
		for _, p := range r.Delete.ObjPaths {
			d = appendStringField(d, 2, p)
		}
		b = appendMessageField(b, 6, d, true)
	case r.Operate != nil:
		var o []byte
		o = appendStringField(o, 1, r.Operate.Command)
		o = appendStringField(o, 2, r.Operate.CommandKey)
		o = appendBoolField(o, 3, r.Operate.SendResp)
		o = appendMapStringString(o, 4, r.Operate.InputArgs)
		b = appendMessageField(b, 7, o, true)
	case r.Notify != nil:
		b = appendMessageField(b, 8, r.Notify.marshal(), true)
	case r.GetSupportedProtocol != nil:
		var gp []byte
		gp = appendStringField(gp, 1, r.GetSupportedProtocol.ControllerSupportedProtocolVersions)
		b = appendMessageField(b, 9, gp, true)
	}
	return b
}

func (n *Notify) marshal() []byte {
	var b []byte
	b = appendStringField(b, 1, n.SubscriptionID)
	b = appendBoolField(b, 2, n.SendResp)
	switch {
	case n.Event != nil:
		var e []byte
		e = appendStringField(e, 1, n.Event.ObjPath)
		e = appendStringField(e, 2, n.Event.EventName)
		e = appendMapStringString(e, 3, n.Event.Params)
		b = appendMessageField(b, 3, e, true)
	case n.ValueChange != nil:
		var v []byte
		v = appendStringField(v, 1, n.ValueChange.ParamPath)
		v = appendStringField(v, 2, n.ValueChange.ParamValue)
		b = appendMessageField(b, 4, v, true)
	case n.ObjCreation != nil:
		var oc []byte
		oc = appendStringField(oc, 1, n.ObjCreation.ObjPath)
		oc = appendMapStringString(oc, 2, n.ObjCreation.UniqueKeys)
		b = appendMessageField(b, 5, oc, true)
	case n.ObjDeletion != nil:
		var od []byte
		od = appendStringField(od, 1, n.ObjDeletion.ObjPath)
		b = appendMessageField(b, 6, od, true)
	case n.OperComplete != nil:
		var oc []byte
		oc = appendStringField(oc, 1, n.OperComplete.ObjPath)
		oc = appendStringField(oc, 2, n.OperComplete.CommandName)
		oc = appendStringField(oc, 3, n.OperComplete.CommandKey)
		if len(n.OperComplete.OutputArgs) > 0 {
			var oa []byte
			oa = appendMapStringString(oa, 1, n.OperComplete.OutputArgs)
			oc = appendMessageField(oc, 4, oa, true)
		} else if n.OperComplete.CmdFailure != nil {
			var cf []byte
			cf = appendFixed32Field(cf, 1, n.OperComplete.CmdFailure.ErrCode)
			cf = appendStringField(cf, 2, n.OperComplete.CmdFailure.ErrMsg)
			oc = appendMessageField(oc, 5, cf, true)
		}
		b = appendMessageField(b, 7, oc, true)
	case n.OnBoardReq != nil:
		var ob []byte
		ob = appendStringField(ob, 1, n.OnBoardReq.OUI)
		ob = appendStringField(ob, 2, n.OnBoardReq.ProductClass)
		ob = appendStringField(ob, 3, n.OnBoardReq.SerialNumber)
		ob = appendStringField(ob, 4, n.OnBoardReq.AgentSupportedProtocolVersions)
		b = appendMessageField(b, 8, ob, true)
	}
	return b
}

func (r *Response) marshal() []byte {
	var b []byte
	switch {
	case r.GetResp != nil:
		var gr []byte
		for _, rpr := range r.GetResp.ReqPathResults {
			var rp []byte
			rp = appendStringField(rp, 1, rpr.RequestedPath)
			rp = appendFixed32Field(rp, 2, rpr.ErrCode)
			rp = appendStringField(rp, 3, rpr.ErrMsg)
			for _, res := range rpr.ResolvedPathResults {
				var rsb []byte
				rsb = appendStringField(rsb, 1, res.ResolvedPath)
				rsb = appendMapStringString(rsb, 2, res.ResultParams)
				rp = appendMessageField(rp, 4, rsb, true)
			}
			gr = appendMessageField(gr, 1, rp, true)
		}
		b = appendMessageField(b, 1, gr, true)
	case r.GetSupportedDMResp != nil:
		var dm []byte
		for _, ror := range r.GetSupportedDMResp.ReqObjResults {
			var rob []byte
			rob = appendStringField(rob, 1, ror.ReqObjPath)
			rob = appendFixed32Field(rob, 2, ror.ErrCode)
			rob = appendStringField(rob, 3, ror.ErrMsg)
			rob = appendStringField(rob, 4, ror.DataModelInstURI)
			for _, so := range ror.SupportedObjs {
				var sob []byte
				sob = appendStringField(sob, 1, so.SupportedObjPath)
				sob = appendEnumField(sob, 2, so.Access)
				sob = appendBoolField(sob, 3, so.IsMultiInstance)
				for _, sc := range so.SupportedCommands {
					var scb []byte
					scb = appendStringField(scb, 1, sc.CommandName)
					for _, in := range sc.InputArgNames {
						scb = appendStringField(scb, 2, in)
					}
					for _, out := range sc.OutputArgNames {
						scb = appendStringField(scb, 3, out)
					}
					scb = appendEnumField(scb, 4, sc.CommandType)
					sob = appendMessageField(sob, 4, scb, true)
				}
				for _, se := range so.SupportedEvents {
					var seb []byte
					seb = appendStringField(seb, 1, se.EventName)
					for _, an := range se.ArgNames {
						seb = appendStringField(seb, 2, an)
					}
					sob = appendMessageField(sob, 5, seb, true)
				}
				for _, sp := range so.SupportedParams {
					var spb []byte
					spb = appendStringField(spb, 1, sp.ParamName)
					spb = appendEnumField(spb, 2, sp.Access)
					spb = appendEnumField(spb, 3, sp.ValueType)
					spb = appendEnumField(spb, 4, sp.ValueChange)
					sob = appendMessageField(sob, 6, spb, true)
				}
				for _, dp := range so.DivergentPaths {
					sob = appendStringField(sob, 7, dp)
				}
				rob = appendMessageField(rob, 5, sob, true)
			}
			dm = appendMessageField(dm, 1, rob, true)
		}
		b = appendMessageField(b, 2, dm, true)
	case r.GetInstancesResp != nil:
		var gi []byte
		for _, rpr := range r.GetInstancesResp.ReqPathResults {
			var rpb []byte
			rpb = appendStringField(rpb, 1, rpr.RequestedPath)
			rpb = appendFixed32Field(rpb, 2, rpr.ErrCode)
			rpb = appendStringField(rpb, 3, rpr.ErrMsg)
			for _, ci := range rpr.CurrInsts {
				var cib []byte
				cib = appendStringField(cib, 1, ci.InstantiatedObjPath)
				cib = appendMapStringString(cib, 2, ci.UniqueKeys)
				rpb = appendMessageField(rpb, 4, cib, true)
			}
			gi = appendMessageField(gi, 1, rpb, true)
		}
		b = appendMessageField(b, 3, gi, true)
	case r.SetResp != nil:
		b = appendMessageField(b, 4, r.SetResp.marshal(), true)
	case r.AddResp != nil:
		b = appendMessageField(b, 5, r.AddResp.marshal(), true)
	case r.DeleteResp != nil:
		b = appendMessageField(b, 6, r.DeleteResp.marshal(), true)
	case r.OperateResp != nil:
		b = appendMessageField(b, 7, r.OperateResp.marshal(), true)
	case r.NotifyResp != nil:
		var nr []byte
		nr = appendStringField(nr, 1, r.NotifyResp.SubscriptionID)
		b = appendMessageField(b, 8, nr, true)
	case r.GetSupportedProtocolResp != nil:
		var gp []byte
		gp = appendStringField(gp, 1, r.GetSupportedProtocolResp.AgentSupportedProtocolVersions)
		b = appendMessageField(b, 9, gp, true)
	}
	return b
}

func (sr *SetResp) marshal() []byte {
	var b []byte
	for _, uor := range sr.UpdatedObjResults {
		var uob []byte
		uob = appendStringField(uob, 1, uor.RequestedPath)
		var osb []byte
		if uor.Failure != nil {
			var fb []byte
			fb = appendFixed32Field(fb, 1, uor.Failure.ErrCode)
			fb = appendStringField(fb, 2, uor.Failure.ErrMsg)
			for _, f := range uor.Failure.UpdatedInstFailures {
				var fib []byte
				fib = appendStringField(fib, 1, f.AffectedPath)
				for _, pe := range f.ParamErrs {
					fib = appendMessageField(fib, 2, marshalSetParamErr(pe), true)
				}
				fb = appendMessageField(fb, 3, fib, true)
			}
			osb = appendMessageField(osb, 1, fb, true)
		} else if uor.Success != nil {
			var sb []byte
			for _, uir := range uor.Success.UpdatedInstResults {
				var uib []byte
				uib = appendStringField(uib, 1, uir.AffectedPath)
				for _, pe := range uir.ParamErrs {
					uib = appendMessageField(uib, 2, marshalSetParamErr(pe), true)
				}
				uib = appendMapStringString(uib, 3, uir.UpdatedParams)
				sb = appendMessageField(sb, 1, uib, true)
			}
			osb = appendMessageField(osb, 2, sb, true)
		}
		uob = appendMessageField(uob, 2, osb, true)
		b = appendMessageField(b, 1, uob, true)
	}
	return b
}

func (ar *AddResp) marshal() []byte {
	var b []byte
	for _, cor := range ar.CreatedObjResults {
		var cob []byte
		cob = appendStringField(cob, 1, cor.RequestedPath)
		var osb []byte
		if cor.Failure != nil {
			var fb []byte
			fb = appendFixed32Field(fb, 1, cor.Failure.ErrCode)
			fb = appendStringField(fb, 2, cor.Failure.ErrMsg)
			osb = appendMessageField(osb, 1, fb, true)
		} else if cor.Success != nil {
			var sb []byte
			sb = appendStringField(sb, 1, cor.Success.InstantiatedPath)
			for _, pe := range cor.Success.ParamErrs {
				sb = appendMessageField(sb, 2, marshalSetParamErr(pe), true)
			}
			sb = appendMapStringString(sb, 3, cor.Success.UniqueKeys)
			osb = appendMessageField(osb, 2, sb, true)
		}
		cob = appendMessageField(cob, 2, osb, true)
		b = appendMessageField(b, 1, cob, true)
	}
	return b
}

func (dr *DeleteResp) marshal() []byte {
	var b []byte
	for _, dor := range dr.DeletedObjResults {
		var dob []byte
		dob = appendStringField(dob, 1, dor.RequestedPath)
		var osb []byte
		if dor.Failure != nil {
			var fb []byte
			fb = appendFixed32Field(fb, 1, dor.Failure.ErrCode)
			fb = appendStringField(fb, 2, dor.Failure.ErrMsg)
			osb = appendMessageField(osb, 1, fb, true)
		} else if dor.Success != nil {
			var sb []byte
			for _, ap := range dor.Success.AffectedPaths {
				sb = appendStringField(sb, 1, ap)
			}
			for _, ue := range dor.Success.UnaffectedPathErrs {
				var ueb []byte
				ueb = appendStringField(ueb, 1, ue.UnaffectedPath)
				ueb = appendFixed32Field(ueb, 2, ue.ErrCode)
				ueb = appendStringField(ueb, 3, ue.ErrMsg)
				sb = appendMessageField(sb, 2, ueb, true)
			}
			osb = appendMessageField(osb, 2, sb, true)
		}
		dob = appendMessageField(dob, 2, osb, true)
		b = appendMessageField(b, 1, dob, true)
	}
	return b
}

func (or *OperateResp) marshal() []byte {
	var b []byte
	for _, op := range or.OperationResults {
		var ob []byte
		ob = appendStringField(ob, 1, op.ExecutedCommand)
		switch {
		case op.ReqObjPath != "":
			ob = appendStringField(ob, 2, op.ReqObjPath)
		case op.CmdFailure != nil:
			var fb []byte
			fb = appendFixed32Field(fb, 1, op.CmdFailure.ErrCode)
			fb = appendStringField(fb, 2, op.CmdFailure.ErrMsg)
			ob = appendMessageField(ob, 4, fb, true)
		default:
			var oa []byte
			oa = appendMapStringString(oa, 1, op.ReqOutputArgs)
			ob = appendMessageField(ob, 3, oa, true)
		}
		b = appendMessageField(b, 1, ob, true)
	}
	return b
}

func marshalSetParamErr(pe SetParameterError) []byte {
	var b []byte
	b = appendStringField(b, 1, pe.Param)
	b = appendFixed32Field(b, 2, pe.ErrCode)
	b = appendStringField(b, 3, pe.ErrMsg)
	return b
}

// UnmarshalMsg decodes a protobuf-serialized usp.Msg.
func UnmarshalMsg(b []byte) (*Msg, error) {
	m := &Msg{}
	for len(b) > 0 {
		num, wt, rest, vb, _, err := consumeField(b)
		if err != nil {
			return nil, err
		}
		b = rest
		if wt != wireBytes {
			continue
		}
		switch num {
		case 1:
			if err := unmarshalHeader(vb, &m.Header); err != nil {
				return nil, err
			}
		case 2:
			if err := unmarshalBody(vb, &m.Body); err != nil {
				return nil, err
			}
		}
	}
	return m, nil
}

func unmarshalHeader(b []byte, h *Header) error {
	for len(b) > 0 {
		num, wt, rest, vb, uv, err := consumeField(b)
		if err != nil {
			return err
		}
		b = rest
		switch num {
		case 1:
			if wt == wireBytes {
				h.MsgID = string(vb)
			}
		case 2:
			if wt == wireVarint {
				h.MsgType = MsgType(int32(uv))
			}
		}
	}
	return nil
}

func unmarshalBody(b []byte, body *Body) error {
	for len(b) > 0 {
		num, wt, rest, vb, _, err := consumeField(b)
		if err != nil {
			return err
		}
		b = rest
		if wt != wireBytes {
			continue
		}
		switch num {
		case 1:
			req, err := unmarshalRequest(vb)
			if err != nil {
				return err
			}
			body.Request = req
		case 2:
			resp, err := unmarshalResponse(vb)
			if err != nil {
				return err
			}
			body.Response = resp
		case 3:
			e, err := unmarshalError(vb)
			if err != nil {
				return err
			}
			body.Error = e
		}
	}
	return nil
}

func unmarshalError(b []byte) (*Error, error) {
	e := &Error{}
	for len(b) > 0 {
		num, wt, rest, vb, uv, err := consumeField(b)
		if err != nil {
			return nil, err
		}
		b = rest
		switch num {
		case 1:
			if wt == wireFixed32 {
				e.ErrCode = uint32(uv)
			}
		case 2:
			if wt == wireBytes {
				e.ErrMsg = string(vb)
			}
		case 3:
			if wt == wireBytes {
				pe, err := unmarshalParamErr(vb)
				if err != nil {
					return nil, err
				}
				e.ParamErrs = append(e.ParamErrs, pe)
			}
		}
	}
	return e, nil
}

func unmarshalParamErr(b []byte) (ParamError, error) {
	var pe ParamError
	for len(b) > 0 {
		num, wt, rest, vb, uv, err := consumeField(b)
		if err != nil {
			return pe, err
		}
		b = rest
		switch num {
		case 1:
			if wt == wireBytes {
				pe.ParamPath = string(vb)
			}
		case 2:
			if wt == wireFixed32 {
				pe.ErrCode = uint32(uv)
			}
		case 3:
			if wt == wireBytes {
				pe.ErrMsg = string(vb)
			}
		}
	}
	return pe, nil
}

func unmarshalRequest(b []byte) (*Request, error) {
	req := &Request{}
	for len(b) > 0 {
		num, wt, rest, vb, _, err := consumeField(b)
		if err != nil {
			return nil, err
		}
		b = rest
		if wt != wireBytes {
			continue
		}
		switch num {
		case 1:
			req.Get = unmarshalGet(vb)
		case 2:
			req.GetSupportedDM = unmarshalGetSupportedDM(vb)
		case 3:
			req.GetInstances = unmarshalGetInstances(vb)
		case 4:
			req.Set = unmarshalSet(vb)
		case 5:
			req.Add = unmarshalAdd(vb)
		case 6:
			req.Delete = unmarshalDelete(vb)
		case 7:
			req.Operate = unmarshalOperate(vb)
		case 8:
			req.Notify = unmarshalNotify(vb)
		case 9:
			req.GetSupportedProtocol = unmarshalGetSupportedProto(vb)
		}
	}
	return req, nil
}

func unmarshalResponse(b []byte) (*Response, error) {
	resp := &Response{}
	for len(b) > 0 {
		num, wt, rest, vb, _, err := consumeField(b)
		if err != nil {
			return nil, err
		}
		b = rest
		if wt != wireBytes {
			continue
		}
		switch num {
		case 1:
			resp.GetResp = unmarshalGetResp(vb)
		case 2:
			resp.GetSupportedDMResp = unmarshalGetSupportedDMResp(vb)
		case 3:
			resp.GetInstancesResp = unmarshalGetInstancesResp(vb)
		case 4:
			resp.SetResp = unmarshalSetResp(vb)
		case 5:
			resp.AddResp = unmarshalAddResp(vb)
		case 6:
			resp.DeleteResp = unmarshalDeleteResp(vb)
		case 7:
			resp.OperateResp = unmarshalOperateResp(vb)
		case 8:
			resp.NotifyResp = unmarshalNotifyResp(vb)
		case 9:
			resp.GetSupportedProtocolResp = unmarshalGetSupportedProtoResp(vb)
		}
	}
	return resp, nil
}

func unmarshalGet(b []byte) *Get {
	g := &Get{}
	for len(b) > 0 {
		num, wt, rest, vb, uv, err := consumeField(b)
		if err != nil {
			return g
		}
		b = rest
		if num == 1 && wt == wireBytes {
			g.ParamPaths = append(g.ParamPaths, string(vb))
		} else if num == 2 && wt == wireFixed32 {
			g.MaxDepth = uint32(uv)
		}
	}
	return g
}

func unmarshalGetSupportedDM(b []byte) *GetSupportedDM {
	g := &GetSupportedDM{}
	for len(b) > 0 {
		num, wt, rest, vb, uv, err := consumeField(b)
		if err != nil {
			return g
		}
		b = rest
		switch num {
		case 1:
			if wt == wireBytes {
				g.ObjPaths = append(g.ObjPaths, string(vb))
			}
		case 2:
			if wt == wireVarint {
				g.FirstLevelOnly = uv != 0
			}
		case 3:
			if wt == wireVarint {
				g.ReturnCommands = uv != 0
			}
		case 4:
			if wt == wireVarint {
				g.ReturnEvents = uv != 0
			}
		case 5:
			if wt == wireVarint {
				g.ReturnParams = uv != 0
			}
		}
	}
	return g
}

func unmarshalGetInstances(b []byte) *GetInstances {
	g := &GetInstances{}
	for len(b) > 0 {
		num, wt, rest, vb, uv, err := consumeField(b)
		if err != nil {
			return g
		}
		b = rest
		if num == 1 && wt == wireBytes {
			g.ObjPaths = append(g.ObjPaths, string(vb))
		} else if num == 2 && wt == wireVarint {
			g.FirstLevelOnly = uv != 0
		}
	}
	return g
}

func unmarshalParamSettings(b []byte) UpdateParamSetting {
	var ps UpdateParamSetting
	for len(b) > 0 {
		num, wt, rest, vb, uv, err := consumeField(b)
		if err != nil {
			return ps
		}
		b = rest
		switch num {
		case 1:
			if wt == wireBytes {
				ps.Param = string(vb)
			}
		case 2:
			if wt == wireBytes {
				ps.Value = string(vb)
			}
		case 3:
			if wt == wireVarint {
				ps.Required = uv != 0
			}
		}
	}
	return ps
}

func unmarshalSet(b []byte) *Set {
	s := &Set{}
	for len(b) > 0 {
		num, wt, rest, vb, uv, err := consumeField(b)
		if err != nil {
			return s
		}
		b = rest
		if num == 1 && wt == wireVarint {
			s.AllowPartial = uv != 0
		} else if num == 2 && wt == wireBytes {
			var uo UpdateObject
			ub := vb
			for len(ub) > 0 {
				un, uwt, urest, uvb, _, err := consumeField(ub)
				if err != nil {
					break
				}
				ub = urest
				if un == 1 && uwt == wireBytes {
					uo.ObjPath = string(uvb)
				} else if un == 2 && uwt == wireBytes {
					uo.ParamSettings = append(uo.ParamSettings, unmarshalParamSettings(uvb))
				}
			}
			s.UpdateObjs = append(s.UpdateObjs, uo)
		}
	}
	return s
}

func unmarshalAdd(b []byte) *Add {
	a := &Add{}
	for len(b) > 0 {
		num, wt, rest, vb, uv, err := consumeField(b)
		if err != nil {
			return a
		}
		b = rest
		if num == 1 && wt == wireVarint {
			a.AllowPartial = uv != 0
		} else if num == 2 && wt == wireBytes {
			var co CreateObject
			cb := vb
			for len(cb) > 0 {
				cn, cwt, crest, cvb, _, err := consumeField(cb)
				if err != nil {
					break
				}
				cb = crest
				if cn == 1 && cwt == wireBytes {
					co.ObjPath = string(cvb)
				} else if cn == 2 && cwt == wireBytes {
					co.ParamSettings = append(co.ParamSettings, unmarshalParamSettings(cvb))
				}
			}
			a.CreateObjs = append(a.CreateObjs, co)
		}
	}
	return a
}

func unmarshalDelete(b []byte) *Delete {
	d := &Delete{}
	for len(b) > 0 {
		num, wt, rest, vb, uv, err := consumeField(b)
		if err != nil {
			return d
		}
		b = rest
		if num == 1 && wt == wireVarint {
			d.AllowPartial = uv != 0
		} else if num == 2 && wt == wireBytes {
			d.ObjPaths = append(d.ObjPaths, string(vb))
		}
	}
	return d
}

func unmarshalOperate(b []byte) *Operate {
	o := &Operate{}
	for len(b) > 0 {
		num, wt, rest, vb, uv, err := consumeField(b)
		if err != nil {
			return o
		}
		b = rest
		switch num {
		case 1:
			if wt == wireBytes {
				o.Command = string(vb)
			}
		case 2:
			if wt == wireBytes {
				o.CommandKey = string(vb)
			}
		case 3:
			if wt == wireVarint {
				o.SendResp = uv != 0
			}
		case 4:
			if wt == wireBytes {
				if k, v, err := parseMapEntry(vb); err == nil {
					if o.InputArgs == nil {
						o.InputArgs = make(map[string]string)
					}
					o.InputArgs[k] = v
				}
			}
		}
	}
	return o
}

func unmarshalGetSupportedProto(b []byte) *GetSupportedProtocol {
	g := &GetSupportedProtocol{}
	for len(b) > 0 {
		num, wt, rest, vb, _, err := consumeField(b)
		if err != nil {
			return g
		}
		b = rest
		if num == 1 && wt == wireBytes {
			g.ControllerSupportedProtocolVersions = string(vb)
		}
	}
	return g
}

func unmarshalGetSupportedProtoResp(b []byte) *GetSupportedProtocolResp {
	g := &GetSupportedProtocolResp{}
	for len(b) > 0 {
		num, wt, rest, vb, _, err := consumeField(b)
		if err != nil {
			return g
		}
		b = rest
		if num == 1 && wt == wireBytes {
			g.AgentSupportedProtocolVersions = string(vb)
		}
	}
	return g
}

func unmarshalNotify(b []byte) *Notify {
	n := &Notify{}
	for len(b) > 0 {
		num, wt, rest, vb, uv, err := consumeField(b)
		if err != nil {
			return n
		}
		b = rest
		switch num {
		case 1:
			if wt == wireBytes {
				n.SubscriptionID = string(vb)
			}
		case 2:
			if wt == wireVarint {
				n.SendResp = uv != 0
			}
		case 3:
			if wt == wireBytes {
				ev := &NotifyEvent{}
				eb := vb
				for len(eb) > 0 {
					en, ewt, erest, evb, _, err := consumeField(eb)
					if err != nil {
						break
					}
					eb = erest
					switch en {
					case 1:
						if ewt == wireBytes {
							ev.ObjPath = string(evb)
						}
					case 2:
						if ewt == wireBytes {
							ev.EventName = string(evb)
						}
					case 3:
						if ewt == wireBytes {
							if k, v, err := parseMapEntry(evb); err == nil {
								if ev.Params == nil {
									ev.Params = make(map[string]string)
								}
								ev.Params[k] = v
							}
						}
					}
				}
				n.Event = ev
			}
		case 4:
			if wt == wireBytes {
				vc := &NotifyValueChange{}
				vb2 := vb
				for len(vb2) > 0 {
					vn, vwt, vrest, vvb, _, err := consumeField(vb2)
					if err != nil {
						break
					}
					vb2 = vrest
					if vn == 1 && vwt == wireBytes {
						vc.ParamPath = string(vvb)
					} else if vn == 2 && vwt == wireBytes {
						vc.ParamValue = string(vvb)
					}
				}
				n.ValueChange = vc
			}
		case 5:
			if wt == wireBytes {
				oc := &NotifyObjCreation{}
				ob := vb
				for len(ob) > 0 {
					on, owt, orest, ovb, _, err := consumeField(ob)
					if err != nil {
						break
					}
					ob = orest
					if on == 1 && owt == wireBytes {
						oc.ObjPath = string(ovb)
					} else if on == 2 && owt == wireBytes {
						if k, v, err := parseMapEntry(ovb); err == nil {
							if oc.UniqueKeys == nil {
								oc.UniqueKeys = make(map[string]string)
							}
							oc.UniqueKeys[k] = v
						}
					}
				}
				n.ObjCreation = oc
			}
		case 6:
			if wt == wireBytes {
				od := &NotifyObjDeletion{}
				ob := vb
				for len(ob) > 0 {
					on, owt, orest, ovb, _, err := consumeField(ob)
					if err != nil {
						break
					}
					ob = orest
					if on == 1 && owt == wireBytes {
						od.ObjPath = string(ovb)
					}
				}
				n.ObjDeletion = od
			}
		case 7:
			if wt == wireBytes {
				oc := &NotifyOperComp{}
				ob := vb
				for len(ob) > 0 {
					on, owt, orest, ovb, _, err := consumeField(ob)
					if err != nil {
						break
					}
					ob = orest
					switch on {
					case 1:
						if owt == wireBytes {
							oc.ObjPath = string(ovb)
						}
					case 2:
						if owt == wireBytes {
							oc.CommandName = string(ovb)
						}
					case 3:
						if owt == wireBytes {
							oc.CommandKey = string(ovb)
						}
					case 4:
						if owt == wireBytes {
							oc.OutputArgs = unmarshalOutputArgs(ovb)
						}
					case 5:
						if owt == wireBytes {
							oc.CmdFailure = unmarshalOpFailure(ovb)
						}
					}
				}
				n.OperComplete = oc
			}
		case 8:
			if wt == wireBytes {
				obr := &NotifyOnBoardReq{}
				ob := vb
				for len(ob) > 0 {
					on, owt, orest, ovb, _, err := consumeField(ob)
					if err != nil {
						break
					}
					ob = orest
					switch on {
					case 1:
						if owt == wireBytes {
							obr.OUI = string(ovb)
						}
					case 2:
						if owt == wireBytes {
							obr.ProductClass = string(ovb)
						}
					case 3:
						if owt == wireBytes {
							obr.SerialNumber = string(ovb)
						}
					case 4:
						if owt == wireBytes {
							obr.AgentSupportedProtocolVersions = string(ovb)
						}
					}
				}
				n.OnBoardReq = obr
			}
		}
	}
	return n
}

func unmarshalNotifyResp(b []byte) *NotifyResp {
	nr := &NotifyResp{}
	for len(b) > 0 {
		num, wt, rest, vb, _, err := consumeField(b)
		if err != nil {
			return nr
		}
		b = rest
		if num == 1 && wt == wireBytes {
			nr.SubscriptionID = string(vb)
		}
	}
	return nr
}

func unmarshalGetResp(b []byte) *GetResp {
	gr := &GetResp{}
	for len(b) > 0 {
		num, wt, rest, vb, _, err := consumeField(b)
		if err != nil {
			return gr
		}
		b = rest
		if num == 1 && wt == wireBytes {
			var rpr GetReqPathResult
			rb := vb
			for len(rb) > 0 {
				rn, rwt, rrest, rvb, ruv, err := consumeField(rb)
				if err != nil {
					break
				}
				rb = rrest
				switch rn {
				case 1:
					if rwt == wireBytes {
						rpr.RequestedPath = string(rvb)
					}
				case 2:
					if rwt == wireFixed32 {
						rpr.ErrCode = uint32(ruv)
					}
				case 3:
					if rwt == wireBytes {
						rpr.ErrMsg = string(rvb)
					}
				case 4:
					if rwt == wireBytes {
						var res GetResolvedPathResult
						rsb := rvb
						for len(rsb) > 0 {
							sn, swt, srest, svb, _, err := consumeField(rsb)
							if err != nil {
								break
							}
							rsb = srest
							if sn == 1 && swt == wireBytes {
								res.ResolvedPath = string(svb)
							} else if sn == 2 && swt == wireBytes {
								if k, v, err := parseMapEntry(svb); err == nil {
									if res.ResultParams == nil {
										res.ResultParams = make(map[string]string)
									}
									res.ResultParams[k] = v
								}
							}
						}
						rpr.ResolvedPathResults = append(rpr.ResolvedPathResults, res)
					}
				}
			}
			gr.ReqPathResults = append(gr.ReqPathResults, rpr)
		}
	}
	return gr
}

func unmarshalGetSupportedDMResp(b []byte) *GetSupportedDMResp {
	dm := &GetSupportedDMResp{}
	for len(b) > 0 {
		num, wt, rest, vb, _, err := consumeField(b)
		if err != nil {
			return dm
		}
		b = rest
		if num == 1 && wt == wireBytes {
			var ror GetSupportedDMReqObjResult
			rb := vb
			for len(rb) > 0 {
				rn, rwt, rrest, rvb, ruv, err := consumeField(rb)
				if err != nil {
					break
				}
				rb = rrest
				switch rn {
				case 1:
					if rwt == wireBytes {
						ror.ReqObjPath = string(rvb)
					}
				case 2:
					if rwt == wireFixed32 {
						ror.ErrCode = uint32(ruv)
					}
				case 3:
					if rwt == wireBytes {
						ror.ErrMsg = string(rvb)
					}
				case 4:
					if rwt == wireBytes {
						ror.DataModelInstURI = string(rvb)
					}
				case 5:
					if rwt == wireBytes {
						ror.SupportedObjs = append(ror.SupportedObjs, unmarshalSupportedObj(rvb))
					}
				}
			}
			dm.ReqObjResults = append(dm.ReqObjResults, ror)
		}
	}
	return dm
}

func unmarshalSupportedObj(b []byte) SupportedObjectResult {
	var so SupportedObjectResult
	for len(b) > 0 {
		num, wt, rest, vb, uv, err := consumeField(b)
		if err != nil {
			return so
		}
		b = rest
		switch num {
		case 1:
			if wt == wireBytes {
				so.SupportedObjPath = string(vb)
			}
		case 2:
			if wt == wireVarint {
				so.Access = int32(uv)
			}
		case 3:
			if wt == wireVarint {
				so.IsMultiInstance = uv != 0
			}
		case 4:
			if wt == wireBytes {
				var sc SupportedCommandResult
				sb := vb
				for len(sb) > 0 {
					sn, swt, srest, svb, suv, err := consumeField(sb)
					if err != nil {
						break
					}
					sb = srest
					switch sn {
					case 1:
						if swt == wireBytes {
							sc.CommandName = string(svb)
						}
					case 2:
						if swt == wireBytes {
							sc.InputArgNames = append(sc.InputArgNames, string(svb))
						}
					case 3:
						if swt == wireBytes {
							sc.OutputArgNames = append(sc.OutputArgNames, string(svb))
						}
					case 4:
						if swt == wireVarint {
							sc.CommandType = int32(suv)
						}
					}
				}
				so.SupportedCommands = append(so.SupportedCommands, sc)
			}
		case 5:
			if wt == wireBytes {
				var se SupportedEventResult
				sb := vb
				for len(sb) > 0 {
					sn, swt, srest, svb, _, err := consumeField(sb)
					if err != nil {
						break
					}
					sb = srest
					if sn == 1 && swt == wireBytes {
						se.EventName = string(svb)
					} else if sn == 2 && swt == wireBytes {
						se.ArgNames = append(se.ArgNames, string(svb))
					}
				}
				so.SupportedEvents = append(so.SupportedEvents, se)
			}
		case 6:
			if wt == wireBytes {
				var sp SupportedParamResult
				sb := vb
				for len(sb) > 0 {
					sn, swt, srest, svb, suv, err := consumeField(sb)
					if err != nil {
						break
					}
					sb = srest
					switch sn {
					case 1:
						if swt == wireBytes {
							sp.ParamName = string(svb)
						}
					case 2:
						if swt == wireVarint {
							sp.Access = int32(suv)
						}
					case 3:
						if swt == wireVarint {
							sp.ValueType = int32(suv)
						}
					case 4:
						if swt == wireVarint {
							sp.ValueChange = int32(suv)
						}
					}
				}
				so.SupportedParams = append(so.SupportedParams, sp)
			}
		case 7:
			if wt == wireBytes {
				so.DivergentPaths = append(so.DivergentPaths, string(vb))
			}
		}
	}
	return so
}

func unmarshalGetInstancesResp(b []byte) *GetInstancesResp {
	gi := &GetInstancesResp{}
	for len(b) > 0 {
		num, wt, rest, vb, _, err := consumeField(b)
		if err != nil {
			return gi
		}
		b = rest
		if num == 1 && wt == wireBytes {
			var rpr GetInstancesReqPathResult
			rb := vb
			for len(rb) > 0 {
				rn, rwt, rrest, rvb, ruv, err := consumeField(rb)
				if err != nil {
					break
				}
				rb = rrest
				switch rn {
				case 1:
					if rwt == wireBytes {
						rpr.RequestedPath = string(rvb)
					}
				case 2:
					if rwt == wireFixed32 {
						rpr.ErrCode = uint32(ruv)
					}
				case 3:
					if rwt == wireBytes {
						rpr.ErrMsg = string(rvb)
					}
				case 4:
					if rwt == wireBytes {
						var ci CurrInstance
						cb := rvb
						for len(cb) > 0 {
							cn, cwt, crest, cvb, _, err := consumeField(cb)
							if err != nil {
								break
							}
							cb = crest
							if cn == 1 && cwt == wireBytes {
								ci.InstantiatedObjPath = string(cvb)
							} else if cn == 2 && cwt == wireBytes {
								if k, v, err := parseMapEntry(cvb); err == nil {
									if ci.UniqueKeys == nil {
										ci.UniqueKeys = make(map[string]string)
									}
									ci.UniqueKeys[k] = v
								}
							}
						}
						rpr.CurrInsts = append(rpr.CurrInsts, ci)
					}
				}
			}
			gi.ReqPathResults = append(gi.ReqPathResults, rpr)
		}
	}
	return gi
}

func unmarshalSetParamErr(b []byte) SetParameterError {
	var pe SetParameterError
	for len(b) > 0 {
		num, wt, rest, vb, uv, err := consumeField(b)
		if err != nil {
			return pe
		}
		b = rest
		switch num {
		case 1:
			if wt == wireBytes {
				pe.Param = string(vb)
			}
		case 2:
			if wt == wireFixed32 {
				pe.ErrCode = uint32(uv)
			}
		case 3:
			if wt == wireBytes {
				pe.ErrMsg = string(vb)
			}
		}
	}
	return pe
}

func unmarshalOpFailure(b []byte) *OpFailure {
	f := &OpFailure{}
	for len(b) > 0 {
		num, wt, rest, vb, uv, err := consumeField(b)
		if err != nil {
			return f
		}
		b = rest
		if num == 1 && wt == wireFixed32 {
			f.ErrCode = uint32(uv)
		} else if num == 2 && wt == wireBytes {
			f.ErrMsg = string(vb)
		}
	}
	return f
}

func unmarshalSetResp(b []byte) *SetResp {
	sr := &SetResp{}
	for len(b) > 0 {
		num, wt, rest, vb, _, err := consumeField(b)
		if err != nil {
			return sr
		}
		b = rest
		if num == 1 && wt == wireBytes {
			var uor UpdatedObjectResult
			rb := vb
			for len(rb) > 0 {
				rn, rwt, rrest, rvb, _, err := consumeField(rb)
				if err != nil {
					break
				}
				rb = rrest
				if rn == 1 && rwt == wireBytes {
					uor.RequestedPath = string(rvb)
				} else if rn == 2 && rwt == wireBytes {
					ob := rvb
					for len(ob) > 0 {
						on, owt, orest, ovb, _, err := consumeField(ob)
						if err != nil {
							break
						}
						ob = orest
						if on == 1 && owt == wireBytes {
							uor.Failure = unmarshalSetOpFailure(ovb)
						} else if on == 2 && owt == wireBytes {
							uor.Success = unmarshalSetOpSuccess(ovb)
						}
					}
				}
			}
			sr.UpdatedObjResults = append(sr.UpdatedObjResults, uor)
		}
	}
	return sr
}

func unmarshalSetOpFailure(b []byte) *SetOpFailure {
	sf := &SetOpFailure{}
	for len(b) > 0 {
		num, wt, rest, vb, uv, err := consumeField(b)
		if err != nil {
			return sf
		}
		b = rest
		switch num {
		case 1:
			if wt == wireFixed32 {
				sf.ErrCode = uint32(uv)
			}
		case 2:
			if wt == wireBytes {
				sf.ErrMsg = string(vb)
			}
		case 3:
			if wt == wireBytes {
				var uif UpdatedInstanceFailure
				ib := vb
				for len(ib) > 0 {
					in, iwt, irest, ivb, _, err := consumeField(ib)
					if err != nil {
						break
					}
					ib = irest
					if in == 1 && iwt == wireBytes {
						uif.AffectedPath = string(ivb)
					} else if in == 2 && iwt == wireBytes {
						uif.ParamErrs = append(uif.ParamErrs, unmarshalSetParamErr(ivb))
					}
				}
				sf.UpdatedInstFailures = append(sf.UpdatedInstFailures, uif)
			}
		}
	}
	return sf
}

func unmarshalSetOpSuccess(b []byte) *SetOpSuccess {
	ss := &SetOpSuccess{}
	for len(b) > 0 {
		num, wt, rest, vb, _, err := consumeField(b)
		if err != nil {
			return ss
		}
		b = rest
		if num == 1 && wt == wireBytes {
			var uir UpdatedInstanceResult
			ib := vb
			for len(ib) > 0 {
				in, iwt, irest, ivb, _, err := consumeField(ib)
				if err != nil {
					break
				}
				ib = irest
				switch in {
				case 1:
					if iwt == wireBytes {
						uir.AffectedPath = string(ivb)
					}
				case 2:
					if iwt == wireBytes {
						uir.ParamErrs = append(uir.ParamErrs, unmarshalSetParamErr(ivb))
					}
				case 3:
					if iwt == wireBytes {
						if k, v, err := parseMapEntry(ivb); err == nil {
							if uir.UpdatedParams == nil {
								uir.UpdatedParams = make(map[string]string)
							}
							uir.UpdatedParams[k] = v
						}
					}
				}
			}
			ss.UpdatedInstResults = append(ss.UpdatedInstResults, uir)
		}
	}
	return ss
}

func unmarshalAddResp(b []byte) *AddResp {
	ar := &AddResp{}
	for len(b) > 0 {
		num, wt, rest, vb, _, err := consumeField(b)
		if err != nil {
			return ar
		}
		b = rest
		if num == 1 && wt == wireBytes {
			var cor CreatedObjectResult
			rb := vb
			for len(rb) > 0 {
				rn, rwt, rrest, rvb, _, err := consumeField(rb)
				if err != nil {
					break
				}
				rb = rrest
				if rn == 1 && rwt == wireBytes {
					cor.RequestedPath = string(rvb)
				} else if rn == 2 && rwt == wireBytes {
					ob := rvb
					for len(ob) > 0 {
						on, owt, orest, ovb, _, err := consumeField(ob)
						if err != nil {
							break
						}
						ob = orest
						if on == 1 && owt == wireBytes {
							cor.Failure = unmarshalOpFailure(ovb)
						} else if on == 2 && owt == wireBytes {
							as := &AddOpSuccess{}
							sb := ovb
							for len(sb) > 0 {
								sn, swt, srest, svb, _, err := consumeField(sb)
								if err != nil {
									break
								}
								sb = srest
								switch sn {
								case 1:
									if swt == wireBytes {
										as.InstantiatedPath = string(svb)
									}
								case 2:
									if swt == wireBytes {
										as.ParamErrs = append(as.ParamErrs, unmarshalSetParamErr(svb))
									}
								case 3:
									if swt == wireBytes {
										if k, v, err := parseMapEntry(svb); err == nil {
											if as.UniqueKeys == nil {
												as.UniqueKeys = make(map[string]string)
											}
											as.UniqueKeys[k] = v
										}
									}
								}
							}
							cor.Success = as
						}
					}
				}
			}
			ar.CreatedObjResults = append(ar.CreatedObjResults, cor)
		}
	}
	return ar
}

func unmarshalDeleteResp(b []byte) *DeleteResp {
	dr := &DeleteResp{}
	for len(b) > 0 {
		num, wt, rest, vb, _, err := consumeField(b)
		if err != nil {
			return dr
		}
		b = rest
		if num == 1 && wt == wireBytes {
			var dor DeletedObjectResult
			rb := vb
			for len(rb) > 0 {
				rn, rwt, rrest, rvb, _, err := consumeField(rb)
				if err != nil {
					break
				}
				rb = rrest
				if rn == 1 && rwt == wireBytes {
					dor.RequestedPath = string(rvb)
				} else if rn == 2 && rwt == wireBytes {
					ob := rvb
					for len(ob) > 0 {
						on, owt, orest, ovb, _, err := consumeField(ob)
						if err != nil {
							break
						}
						ob = orest
						if on == 1 && owt == wireBytes {
							dor.Failure = unmarshalOpFailure(ovb)
						} else if on == 2 && owt == wireBytes {
							ds := &DeleteOpSuccess{}
							sb := ovb
							for len(sb) > 0 {
								sn, swt, srest, svb, _, err := consumeField(sb)
								if err != nil {
									break
								}
								sb = srest
								if sn == 1 && swt == wireBytes {
									ds.AffectedPaths = append(ds.AffectedPaths, string(svb))
								} else if sn == 2 && swt == wireBytes {
									var ue UnaffectedPathErr
									ub := svb
									for len(ub) > 0 {
										un, uwt, urest, uvb, uuv, err := consumeField(ub)
										if err != nil {
											break
										}
										ub = urest
										switch un {
										case 1:
											if uwt == wireBytes {
												ue.UnaffectedPath = string(uvb)
											}
										case 2:
											if uwt == wireFixed32 {
												ue.ErrCode = uint32(uuv)
											}
										case 3:
											if uwt == wireBytes {
												ue.ErrMsg = string(uvb)
											}
										}
									}
									ds.UnaffectedPathErrs = append(ds.UnaffectedPathErrs, ue)
								}
							}
							dor.Success = ds
						}
					}
				}
			}
			dr.DeletedObjResults = append(dr.DeletedObjResults, dor)
		}
	}
	return dr
}

func unmarshalOutputArgs(b []byte) map[string]string {
	var out map[string]string
	for len(b) > 0 {
		num, wt, rest, vb, _, err := consumeField(b)
		if err != nil {
			return out
		}
		b = rest
		if num == 1 && wt == wireBytes {
			if k, v, err := parseMapEntry(vb); err == nil {
				if out == nil {
					out = make(map[string]string)
				}
				out[k] = v
			}
		}
	}
	return out
}

func unmarshalOperateResp(b []byte) *OperateResp {
	or := &OperateResp{}
	for len(b) > 0 {
		num, wt, rest, vb, _, err := consumeField(b)
		if err != nil {
			return or
		}
		b = rest
		if num == 1 && wt == wireBytes {
			var res OperationResult
			rb := vb
			for len(rb) > 0 {
				rn, rwt, rrest, rvb, _, err := consumeField(rb)
				if err != nil {
					break
				}
				rb = rrest
				switch rn {
				case 1:
					if rwt == wireBytes {
						res.ExecutedCommand = string(rvb)
					}
				case 2:
					if rwt == wireBytes {
						res.ReqObjPath = string(rvb)
					}
				case 3:
					if rwt == wireBytes {
						res.ReqOutputArgs = unmarshalOutputArgs(rvb)
					}
				case 4:
					if rwt == wireBytes {
						res.CmdFailure = unmarshalOpFailure(rvb)
					}
				}
			}
			or.OperationResults = append(or.OperationResults, res)
		}
	}
	return or
}

// FormatRecordJSON produces an indented JSON representation of a decoded USP Record and Msg for Inspector display.
func FormatRecordJSON(rec *Record, msg *Msg) []byte {
	type recordEnvelope struct {
		Version          string                  `json:"version"`
		ToID             string                  `json:"to_id"`
		FromID           string                  `json:"from_id"`
		PayloadSecurity  PayloadSecurity         `json:"payload_security,omitempty"`
		WebSocketConnect *WebSocketConnectRecord `json:"websocket_connect,omitempty"`
		MQTTConnect      *MQTTConnectRecord      `json:"mqtt_connect,omitempty"`
		STOMPConnect     *STOMPConnectRecord     `json:"stomp_connect,omitempty"`
		Disconnect       *DisconnectRecord       `json:"disconnect,omitempty"`
		Msg              *Msg                    `json:"msg,omitempty"`
	}
	env := recordEnvelope{Msg: msg}
	if rec != nil {
		env.Version = rec.Version
		env.ToID = rec.ToID
		env.FromID = rec.FromID
		env.PayloadSecurity = rec.PayloadSecurity
		env.WebSocketConnect = rec.WebSocketConnect
		env.MQTTConnect = rec.MQTTConnect
		env.STOMPConnect = rec.STOMPConnect
		env.Disconnect = rec.Disconnect
	}
	out, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return nil
	}
	return out
}
