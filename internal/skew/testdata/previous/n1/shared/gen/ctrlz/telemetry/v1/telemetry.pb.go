package telemetryv1

import (
	v1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	protoreflect "google.golang.org/protobuf/reflect/protoreflect"
	protoimpl "google.golang.org/protobuf/runtime/protoimpl"
	reflect "reflect"
	sync "sync"
	unsafe "unsafe"
)

const (
	_ = protoimpl.EnforceVersion(20 - protoimpl.MinVersion)

	_ = protoimpl.EnforceVersion(protoimpl.MaxVersion - 20)
)

type FreeOutcome int32

const (
	FreeOutcome_FREE_OUTCOME_UNSPECIFIED       FreeOutcome = 0
	FreeOutcome_FREE_OUTCOME_ANSWERED          FreeOutcome = 1
	FreeOutcome_FREE_OUTCOME_OFF               FreeOutcome = 2
	FreeOutcome_FREE_OUTCOME_HOP               FreeOutcome = 3
	FreeOutcome_FREE_OUTCOME_NOT_CAUGHT_UP     FreeOutcome = 4
	FreeOutcome_FREE_OUTCOME_RD0               FreeOutcome = 5
	FreeOutcome_FREE_OUTCOME_RATE_LIMITED      FreeOutcome = 6
	FreeOutcome_FREE_OUTCOME_PREFIX_SHARE      FreeOutcome = 7
	FreeOutcome_FREE_OUTCOME_UNVALIDATED_SHARE FreeOutcome = 8
	FreeOutcome_FREE_OUTCOME_VALIDATED_SHARE   FreeOutcome = 9
	FreeOutcome_FREE_OUTCOME_SOURCE_SHARE      FreeOutcome = 10
	FreeOutcome_FREE_OUTCOME_OVER_BUDGET       FreeOutcome = 11
	FreeOutcome_FREE_OUTCOME_ISOLATED          FreeOutcome = 12
	FreeOutcome_FREE_OUTCOME_OVER_MISS_CAP     FreeOutcome = 13
	FreeOutcome_FREE_OUTCOME_MYIP              FreeOutcome = 14
)

var (
	FreeOutcome_name = map[int32]string{
		0:  "FREE_OUTCOME_UNSPECIFIED",
		1:  "FREE_OUTCOME_ANSWERED",
		2:  "FREE_OUTCOME_OFF",
		3:  "FREE_OUTCOME_HOP",
		4:  "FREE_OUTCOME_NOT_CAUGHT_UP",
		5:  "FREE_OUTCOME_RD0",
		6:  "FREE_OUTCOME_RATE_LIMITED",
		7:  "FREE_OUTCOME_PREFIX_SHARE",
		8:  "FREE_OUTCOME_UNVALIDATED_SHARE",
		9:  "FREE_OUTCOME_VALIDATED_SHARE",
		10: "FREE_OUTCOME_SOURCE_SHARE",
		11: "FREE_OUTCOME_OVER_BUDGET",
		12: "FREE_OUTCOME_ISOLATED",
		13: "FREE_OUTCOME_OVER_MISS_CAP",
		14: "FREE_OUTCOME_MYIP",
	}
	FreeOutcome_value = map[string]int32{
		"FREE_OUTCOME_UNSPECIFIED":       0,
		"FREE_OUTCOME_ANSWERED":          1,
		"FREE_OUTCOME_OFF":               2,
		"FREE_OUTCOME_HOP":               3,
		"FREE_OUTCOME_NOT_CAUGHT_UP":     4,
		"FREE_OUTCOME_RD0":               5,
		"FREE_OUTCOME_RATE_LIMITED":      6,
		"FREE_OUTCOME_PREFIX_SHARE":      7,
		"FREE_OUTCOME_UNVALIDATED_SHARE": 8,
		"FREE_OUTCOME_VALIDATED_SHARE":   9,
		"FREE_OUTCOME_SOURCE_SHARE":      10,
		"FREE_OUTCOME_OVER_BUDGET":       11,
		"FREE_OUTCOME_ISOLATED":          12,
		"FREE_OUTCOME_OVER_MISS_CAP":     13,
		"FREE_OUTCOME_MYIP":              14,
	}
)

func (x FreeOutcome) Enum() *FreeOutcome {
	p := new(FreeOutcome)
	*p = x
	return p
}

func (x FreeOutcome) String() string {
	return protoimpl.X.EnumStringOf(x.Descriptor(), protoreflect.EnumNumber(x))
}

func (FreeOutcome) Descriptor() protoreflect.EnumDescriptor {
	return file_ctrlz_telemetry_v1_telemetry_proto_enumTypes[0].Descriptor()
}

func (FreeOutcome) Type() protoreflect.EnumType {
	return &file_ctrlz_telemetry_v1_telemetry_proto_enumTypes[0]
}

func (x FreeOutcome) Number() protoreflect.EnumNumber {
	return protoreflect.EnumNumber(x)
}

func (FreeOutcome) EnumDescriptor() ([]byte, []int) {
	return file_ctrlz_telemetry_v1_telemetry_proto_rawDescGZIP(), []int{0}
}

type RefusalReason int32

const (
	RefusalReason_REFUSAL_REASON_UNSPECIFIED    RefusalReason = 0
	RefusalReason_REFUSAL_REASON_HARD_DISABLED  RefusalReason = 1
	RefusalReason_REFUSAL_REASON_NOT_AUTHORIZED RefusalReason = 2
	RefusalReason_REFUSAL_REASON_REVOKED        RefusalReason = 3
)

var (
	RefusalReason_name = map[int32]string{
		0: "REFUSAL_REASON_UNSPECIFIED",
		1: "REFUSAL_REASON_HARD_DISABLED",
		2: "REFUSAL_REASON_NOT_AUTHORIZED",
		3: "REFUSAL_REASON_REVOKED",
	}
	RefusalReason_value = map[string]int32{
		"REFUSAL_REASON_UNSPECIFIED":    0,
		"REFUSAL_REASON_HARD_DISABLED":  1,
		"REFUSAL_REASON_NOT_AUTHORIZED": 2,
		"REFUSAL_REASON_REVOKED":        3,
	}
)

func (x RefusalReason) Enum() *RefusalReason {
	p := new(RefusalReason)
	*p = x
	return p
}

func (x RefusalReason) String() string {
	return protoimpl.X.EnumStringOf(x.Descriptor(), protoreflect.EnumNumber(x))
}

func (RefusalReason) Descriptor() protoreflect.EnumDescriptor {
	return file_ctrlz_telemetry_v1_telemetry_proto_enumTypes[1].Descriptor()
}

func (RefusalReason) Type() protoreflect.EnumType {
	return &file_ctrlz_telemetry_v1_telemetry_proto_enumTypes[1]
}

func (x RefusalReason) Number() protoreflect.EnumNumber {
	return protoreflect.EnumNumber(x)
}

func (RefusalReason) EnumDescriptor() ([]byte, []int) {
	return file_ctrlz_telemetry_v1_telemetry_proto_rawDescGZIP(), []int{1}
}

type AckRefusal int32

const (
	AckRefusal_ACK_REFUSAL_UNSPECIFIED AckRefusal = 0

	AckRefusal_ACK_REFUSAL_INVALID AckRefusal = 1

	AckRefusal_ACK_REFUSAL_FULL AckRefusal = 2

	AckRefusal_ACK_REFUSAL_RATE AckRefusal = 3
)

var (
	AckRefusal_name = map[int32]string{
		0: "ACK_REFUSAL_UNSPECIFIED",
		1: "ACK_REFUSAL_INVALID",
		2: "ACK_REFUSAL_FULL",
		3: "ACK_REFUSAL_RATE",
	}
	AckRefusal_value = map[string]int32{
		"ACK_REFUSAL_UNSPECIFIED": 0,
		"ACK_REFUSAL_INVALID":     1,
		"ACK_REFUSAL_FULL":        2,
		"ACK_REFUSAL_RATE":        3,
	}
)

func (x AckRefusal) Enum() *AckRefusal {
	p := new(AckRefusal)
	*p = x
	return p
}

func (x AckRefusal) String() string {
	return protoimpl.X.EnumStringOf(x.Descriptor(), protoreflect.EnumNumber(x))
}

func (AckRefusal) Descriptor() protoreflect.EnumDescriptor {
	return file_ctrlz_telemetry_v1_telemetry_proto_enumTypes[2].Descriptor()
}

func (AckRefusal) Type() protoreflect.EnumType {
	return &file_ctrlz_telemetry_v1_telemetry_proto_enumTypes[2]
}

func (x AckRefusal) Number() protoreflect.EnumNumber {
	return protoreflect.EnumNumber(x)
}

func (AckRefusal) EnumDescriptor() ([]byte, []int) {
	return file_ctrlz_telemetry_v1_telemetry_proto_rawDescGZIP(), []int{2}
}

type LogBatch struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	BatchId       uint64                 `protobuf:"varint,1,opt,name=batch_id,json=batchId,proto3" json:"batch_id,omitempty"`
	Count         uint32                 `protobuf:"varint,2,opt,name=count,proto3" json:"count,omitempty"`
	EphemeralPub  []byte                 `protobuf:"bytes,3,opt,name=ephemeral_pub,json=ephemeralPub,proto3" json:"ephemeral_pub,omitempty"`
	Nonce         []byte                 `protobuf:"bytes,4,opt,name=nonce,proto3" json:"nonce,omitempty"`
	Sealed        []byte                 `protobuf:"bytes,5,opt,name=sealed,proto3" json:"sealed,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *LogBatch) Reset() {
	*x = LogBatch{}
	mi := &file_ctrlz_telemetry_v1_telemetry_proto_msgTypes[0]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *LogBatch) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*LogBatch) ProtoMessage() {}

func (x *LogBatch) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_telemetry_v1_telemetry_proto_msgTypes[0]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*LogBatch) Descriptor() ([]byte, []int) {
	return file_ctrlz_telemetry_v1_telemetry_proto_rawDescGZIP(), []int{0}
}

func (x *LogBatch) GetBatchId() uint64 {
	if x != nil {
		return x.BatchId
	}
	return 0
}

func (x *LogBatch) GetCount() uint32 {
	if x != nil {
		return x.Count
	}
	return 0
}

func (x *LogBatch) GetEphemeralPub() []byte {
	if x != nil {
		return x.EphemeralPub
	}
	return nil
}

func (x *LogBatch) GetNonce() []byte {
	if x != nil {
		return x.Nonce
	}
	return nil
}

func (x *LogBatch) GetSealed() []byte {
	if x != nil {
		return x.Sealed
	}
	return nil
}

type LogRows struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	Rows          []*LogRow              `protobuf:"bytes,1,rep,name=rows,proto3" json:"rows,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *LogRows) Reset() {
	*x = LogRows{}
	mi := &file_ctrlz_telemetry_v1_telemetry_proto_msgTypes[1]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *LogRows) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*LogRows) ProtoMessage() {}

func (x *LogRows) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_telemetry_v1_telemetry_proto_msgTypes[1]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*LogRows) Descriptor() ([]byte, []int) {
	return file_ctrlz_telemetry_v1_telemetry_proto_rawDescGZIP(), []int{1}
}

func (x *LogRows) GetRows() []*LogRow {
	if x != nil {
		return x.Rows
	}
	return nil
}

type LogRow struct {
	state            protoimpl.MessageState `protogen:"open.v1"`
	Ts               int64                  `protobuf:"varint,1,opt,name=ts,proto3" json:"ts,omitempty"`
	RowId            uint64                 `protobuf:"varint,2,opt,name=row_id,json=rowId,proto3" json:"row_id,omitempty"`
	EndpointId       []byte                 `protobuf:"bytes,3,opt,name=endpoint_id,json=endpointId,proto3" json:"endpoint_id,omitempty"`
	ClientId         []byte                 `protobuf:"bytes,4,opt,name=client_id,json=clientId,proto3" json:"client_id,omitempty"`
	ProfileId        []byte                 `protobuf:"bytes,5,opt,name=profile_id,json=profileId,proto3" json:"profile_id,omitempty"`
	Profile2Id       []byte                 `protobuf:"bytes,6,opt,name=profile2_id,json=profile2Id,proto3" json:"profile2_id,omitempty"`
	ScheduleWindowId []byte                 `protobuf:"bytes,7,opt,name=schedule_window_id,json=scheduleWindowId,proto3" json:"schedule_window_id,omitempty"`
	QnameWire        []byte                 `protobuf:"bytes,8,opt,name=qname_wire,json=qnameWire,proto3" json:"qname_wire,omitempty"`
	Qtype            uint32                 `protobuf:"varint,9,opt,name=qtype,proto3" json:"qtype,omitempty"`
	Rcode            uint32                 `protobuf:"varint,10,opt,name=rcode,proto3" json:"rcode,omitempty"`
	Action           v1.Action              `protobuf:"varint,11,opt,name=action,proto3,enum=ctrlz.common.v1.Action" json:"action,omitempty"`
	DecisionStage    v1.Stage               `protobuf:"varint,12,opt,name=decision_stage,json=decisionStage,proto3,enum=ctrlz.common.v1.Stage" json:"decision_stage,omitempty"`
	DecisionRef      []byte                 `protobuf:"bytes,13,opt,name=decision_ref,json=decisionRef,proto3" json:"decision_ref,omitempty"`
	Location         uint32                 `protobuf:"varint,14,opt,name=location,proto3" json:"location,omitempty"`
	Protocol         v1.Protocol            `protobuf:"varint,15,opt,name=protocol,proto3,enum=ctrlz.common.v1.Protocol" json:"protocol,omitempty"`
	SourceIp         []byte                 `protobuf:"bytes,16,opt,name=source_ip,json=sourceIp,proto3" json:"source_ip,omitempty"`
	SourceCountry    string                 `protobuf:"bytes,17,opt,name=source_country,json=sourceCountry,proto3" json:"source_country,omitempty"`
	SourceAsn        uint32                 `protobuf:"varint,18,opt,name=source_asn,json=sourceAsn,proto3" json:"source_asn,omitempty"`
	AnswerCountry    string                 `protobuf:"bytes,19,opt,name=answer_country,json=answerCountry,proto3" json:"answer_country,omitempty"`
	Asn              uint32                 `protobuf:"varint,20,opt,name=asn,proto3" json:"asn,omitempty"`
	CnameChain       [][]byte               `protobuf:"bytes,21,rep,name=cname_chain,json=cnameChain,proto3" json:"cname_chain,omitempty"`
	ConfigSeq        uint64                 `protobuf:"varint,22,opt,name=config_seq,json=configSeq,proto3" json:"config_seq,omitempty"`
	CatalogVersion   uint64                 `protobuf:"varint,23,opt,name=catalog_version,json=catalogVersion,proto3" json:"catalog_version,omitempty"`
	TrafficCat       uint32                 `protobuf:"varint,24,opt,name=traffic_cat,json=trafficCat,proto3" json:"traffic_cat,omitempty"`
	LatencyUs        uint32                 `protobuf:"varint,25,opt,name=latency_us,json=latencyUs,proto3" json:"latency_us,omitempty"`
	unknownFields    protoimpl.UnknownFields
	sizeCache        protoimpl.SizeCache
}

func (x *LogRow) Reset() {
	*x = LogRow{}
	mi := &file_ctrlz_telemetry_v1_telemetry_proto_msgTypes[2]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *LogRow) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*LogRow) ProtoMessage() {}

func (x *LogRow) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_telemetry_v1_telemetry_proto_msgTypes[2]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*LogRow) Descriptor() ([]byte, []int) {
	return file_ctrlz_telemetry_v1_telemetry_proto_rawDescGZIP(), []int{2}
}

func (x *LogRow) GetTs() int64 {
	if x != nil {
		return x.Ts
	}
	return 0
}

func (x *LogRow) GetRowId() uint64 {
	if x != nil {
		return x.RowId
	}
	return 0
}

func (x *LogRow) GetEndpointId() []byte {
	if x != nil {
		return x.EndpointId
	}
	return nil
}

func (x *LogRow) GetClientId() []byte {
	if x != nil {
		return x.ClientId
	}
	return nil
}

func (x *LogRow) GetProfileId() []byte {
	if x != nil {
		return x.ProfileId
	}
	return nil
}

func (x *LogRow) GetProfile2Id() []byte {
	if x != nil {
		return x.Profile2Id
	}
	return nil
}

func (x *LogRow) GetScheduleWindowId() []byte {
	if x != nil {
		return x.ScheduleWindowId
	}
	return nil
}

func (x *LogRow) GetQnameWire() []byte {
	if x != nil {
		return x.QnameWire
	}
	return nil
}

func (x *LogRow) GetQtype() uint32 {
	if x != nil {
		return x.Qtype
	}
	return 0
}

func (x *LogRow) GetRcode() uint32 {
	if x != nil {
		return x.Rcode
	}
	return 0
}

func (x *LogRow) GetAction() v1.Action {
	if x != nil {
		return x.Action
	}
	return v1.Action(0)
}

func (x *LogRow) GetDecisionStage() v1.Stage {
	if x != nil {
		return x.DecisionStage
	}
	return v1.Stage(0)
}

func (x *LogRow) GetDecisionRef() []byte {
	if x != nil {
		return x.DecisionRef
	}
	return nil
}

func (x *LogRow) GetLocation() uint32 {
	if x != nil {
		return x.Location
	}
	return 0
}

func (x *LogRow) GetProtocol() v1.Protocol {
	if x != nil {
		return x.Protocol
	}
	return v1.Protocol(0)
}

func (x *LogRow) GetSourceIp() []byte {
	if x != nil {
		return x.SourceIp
	}
	return nil
}

func (x *LogRow) GetSourceCountry() string {
	if x != nil {
		return x.SourceCountry
	}
	return ""
}

func (x *LogRow) GetSourceAsn() uint32 {
	if x != nil {
		return x.SourceAsn
	}
	return 0
}

func (x *LogRow) GetAnswerCountry() string {
	if x != nil {
		return x.AnswerCountry
	}
	return ""
}

func (x *LogRow) GetAsn() uint32 {
	if x != nil {
		return x.Asn
	}
	return 0
}

func (x *LogRow) GetCnameChain() [][]byte {
	if x != nil {
		return x.CnameChain
	}
	return nil
}

func (x *LogRow) GetConfigSeq() uint64 {
	if x != nil {
		return x.ConfigSeq
	}
	return 0
}

func (x *LogRow) GetCatalogVersion() uint64 {
	if x != nil {
		return x.CatalogVersion
	}
	return 0
}

func (x *LogRow) GetTrafficCat() uint32 {
	if x != nil {
		return x.TrafficCat
	}
	return 0
}

func (x *LogRow) GetLatencyUs() uint32 {
	if x != nil {
		return x.LatencyUs
	}
	return 0
}

type CountersBatch struct {
	state       protoimpl.MessageState `protogen:"open.v1"`
	BatchId     uint64                 `protobuf:"varint,1,opt,name=batch_id,json=batchId,proto3" json:"batch_id,omitempty"`
	BucketStart int64                  `protobuf:"varint,2,opt,name=bucket_start,json=bucketStart,proto3" json:"bucket_start,omitempty"`

	Free []*FreeCounter `protobuf:"bytes,4,rep,name=free,proto3" json:"free,omitempty"`

	EphemeralPub []byte `protobuf:"bytes,5,opt,name=ephemeral_pub,json=ephemeralPub,proto3" json:"ephemeral_pub,omitempty"`

	Sealed []byte `protobuf:"bytes,6,opt,name=sealed,proto3" json:"sealed,omitempty"`

	Lost bool `protobuf:"varint,7,opt,name=lost,proto3" json:"lost,omitempty"`

	Window        uint32 `protobuf:"varint,8,opt,name=window,proto3" json:"window,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *CountersBatch) Reset() {
	*x = CountersBatch{}
	mi := &file_ctrlz_telemetry_v1_telemetry_proto_msgTypes[3]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *CountersBatch) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*CountersBatch) ProtoMessage() {}

func (x *CountersBatch) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_telemetry_v1_telemetry_proto_msgTypes[3]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*CountersBatch) Descriptor() ([]byte, []int) {
	return file_ctrlz_telemetry_v1_telemetry_proto_rawDescGZIP(), []int{3}
}

func (x *CountersBatch) GetBatchId() uint64 {
	if x != nil {
		return x.BatchId
	}
	return 0
}

func (x *CountersBatch) GetBucketStart() int64 {
	if x != nil {
		return x.BucketStart
	}
	return 0
}

func (x *CountersBatch) GetFree() []*FreeCounter {
	if x != nil {
		return x.Free
	}
	return nil
}

func (x *CountersBatch) GetEphemeralPub() []byte {
	if x != nil {
		return x.EphemeralPub
	}
	return nil
}

func (x *CountersBatch) GetSealed() []byte {
	if x != nil {
		return x.Sealed
	}
	return nil
}

func (x *CountersBatch) GetLost() bool {
	if x != nil {
		return x.Lost
	}
	return false
}

func (x *CountersBatch) GetWindow() uint32 {
	if x != nil {
		return x.Window
	}
	return 0
}

type FreeCounter struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	Protocol      v1.Protocol            `protobuf:"varint,1,opt,name=protocol,proto3,enum=ctrlz.common.v1.Protocol" json:"protocol,omitempty"`
	Outcome       FreeOutcome            `protobuf:"varint,2,opt,name=outcome,proto3,enum=ctrlz.telemetry.v1.FreeOutcome" json:"outcome,omitempty"`
	Rcode         uint32                 `protobuf:"varint,3,opt,name=rcode,proto3" json:"rcode,omitempty"`
	Count         uint64                 `protobuf:"varint,4,opt,name=count,proto3" json:"count,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *FreeCounter) Reset() {
	*x = FreeCounter{}
	mi := &file_ctrlz_telemetry_v1_telemetry_proto_msgTypes[4]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *FreeCounter) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*FreeCounter) ProtoMessage() {}

func (x *FreeCounter) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_telemetry_v1_telemetry_proto_msgTypes[4]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*FreeCounter) Descriptor() ([]byte, []int) {
	return file_ctrlz_telemetry_v1_telemetry_proto_rawDescGZIP(), []int{4}
}

func (x *FreeCounter) GetProtocol() v1.Protocol {
	if x != nil {
		return x.Protocol
	}
	return v1.Protocol(0)
}

func (x *FreeCounter) GetOutcome() FreeOutcome {
	if x != nil {
		return x.Outcome
	}
	return FreeOutcome_FREE_OUTCOME_UNSPECIFIED
}

func (x *FreeCounter) GetRcode() uint32 {
	if x != nil {
		return x.Rcode
	}
	return 0
}

func (x *FreeCounter) GetCount() uint64 {
	if x != nil {
		return x.Count
	}
	return 0
}

type Counter struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	EndpointId    []byte                 `protobuf:"bytes,1,opt,name=endpoint_id,json=endpointId,proto3" json:"endpoint_id,omitempty"`
	Protocol      v1.Protocol            `protobuf:"varint,2,opt,name=protocol,proto3,enum=ctrlz.common.v1.Protocol" json:"protocol,omitempty"`
	Action        v1.Action              `protobuf:"varint,3,opt,name=action,proto3,enum=ctrlz.common.v1.Action" json:"action,omitempty"`
	Count         uint64                 `protobuf:"varint,4,opt,name=count,proto3" json:"count,omitempty"`
	ClientId      []byte                 `protobuf:"bytes,5,opt,name=client_id,json=clientId,proto3" json:"client_id,omitempty"`
	ProfileId     []byte                 `protobuf:"bytes,6,opt,name=profile_id,json=profileId,proto3" json:"profile_id,omitempty"`
	Profile2Id    []byte                 `protobuf:"bytes,7,opt,name=profile2_id,json=profile2Id,proto3" json:"profile2_id,omitempty"`
	Refusal       RefusalReason          `protobuf:"varint,8,opt,name=refusal,proto3,enum=ctrlz.telemetry.v1.RefusalReason" json:"refusal,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *Counter) Reset() {
	*x = Counter{}
	mi := &file_ctrlz_telemetry_v1_telemetry_proto_msgTypes[5]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *Counter) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*Counter) ProtoMessage() {}

func (x *Counter) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_telemetry_v1_telemetry_proto_msgTypes[5]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*Counter) Descriptor() ([]byte, []int) {
	return file_ctrlz_telemetry_v1_telemetry_proto_rawDescGZIP(), []int{5}
}

func (x *Counter) GetEndpointId() []byte {
	if x != nil {
		return x.EndpointId
	}
	return nil
}

func (x *Counter) GetProtocol() v1.Protocol {
	if x != nil {
		return x.Protocol
	}
	return v1.Protocol(0)
}

func (x *Counter) GetAction() v1.Action {
	if x != nil {
		return x.Action
	}
	return v1.Action(0)
}

func (x *Counter) GetCount() uint64 {
	if x != nil {
		return x.Count
	}
	return 0
}

func (x *Counter) GetClientId() []byte {
	if x != nil {
		return x.ClientId
	}
	return nil
}

func (x *Counter) GetProfileId() []byte {
	if x != nil {
		return x.ProfileId
	}
	return nil
}

func (x *Counter) GetProfile2Id() []byte {
	if x != nil {
		return x.Profile2Id
	}
	return nil
}

func (x *Counter) GetRefusal() RefusalReason {
	if x != nil {
		return x.Refusal
	}
	return RefusalReason_REFUSAL_REASON_UNSPECIFIED
}

type CategoryCounter struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	EndpointId    []byte                 `protobuf:"bytes,1,opt,name=endpoint_id,json=endpointId,proto3" json:"endpoint_id,omitempty"`
	ProfileId     []byte                 `protobuf:"bytes,2,opt,name=profile_id,json=profileId,proto3" json:"profile_id,omitempty"`
	Profile2Id    []byte                 `protobuf:"bytes,3,opt,name=profile2_id,json=profile2Id,proto3" json:"profile2_id,omitempty"`
	Action        v1.Action              `protobuf:"varint,4,opt,name=action,proto3,enum=ctrlz.common.v1.Action" json:"action,omitempty"`
	TrafficCat    uint32                 `protobuf:"varint,5,opt,name=traffic_cat,json=trafficCat,proto3" json:"traffic_cat,omitempty"`
	Count         uint64                 `protobuf:"varint,6,opt,name=count,proto3" json:"count,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *CategoryCounter) Reset() {
	*x = CategoryCounter{}
	mi := &file_ctrlz_telemetry_v1_telemetry_proto_msgTypes[6]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *CategoryCounter) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*CategoryCounter) ProtoMessage() {}

func (x *CategoryCounter) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_telemetry_v1_telemetry_proto_msgTypes[6]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*CategoryCounter) Descriptor() ([]byte, []int) {
	return file_ctrlz_telemetry_v1_telemetry_proto_rawDescGZIP(), []int{6}
}

func (x *CategoryCounter) GetEndpointId() []byte {
	if x != nil {
		return x.EndpointId
	}
	return nil
}

func (x *CategoryCounter) GetProfileId() []byte {
	if x != nil {
		return x.ProfileId
	}
	return nil
}

func (x *CategoryCounter) GetProfile2Id() []byte {
	if x != nil {
		return x.Profile2Id
	}
	return nil
}

func (x *CategoryCounter) GetAction() v1.Action {
	if x != nil {
		return x.Action
	}
	return v1.Action(0)
}

func (x *CategoryCounter) GetTrafficCat() uint32 {
	if x != nil {
		return x.TrafficCat
	}
	return 0
}

func (x *CategoryCounter) GetCount() uint64 {
	if x != nil {
		return x.Count
	}
	return 0
}

type CounterRows struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	Counters      []*Counter             `protobuf:"bytes,1,rep,name=counters,proto3" json:"counters,omitempty"`
	Categories    []*CategoryCounter     `protobuf:"bytes,2,rep,name=categories,proto3" json:"categories,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *CounterRows) Reset() {
	*x = CounterRows{}
	mi := &file_ctrlz_telemetry_v1_telemetry_proto_msgTypes[7]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *CounterRows) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*CounterRows) ProtoMessage() {}

func (x *CounterRows) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_telemetry_v1_telemetry_proto_msgTypes[7]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*CounterRows) Descriptor() ([]byte, []int) {
	return file_ctrlz_telemetry_v1_telemetry_proto_rawDescGZIP(), []int{7}
}

func (x *CounterRows) GetCounters() []*Counter {
	if x != nil {
		return x.Counters
	}
	return nil
}

func (x *CounterRows) GetCategories() []*CategoryCounter {
	if x != nil {
		return x.Categories
	}
	return nil
}

type ActivityBatch struct {
	state   protoimpl.MessageState `protogen:"open.v1"`
	BatchId uint64                 `protobuf:"varint,1,opt,name=batch_id,json=batchId,proto3" json:"batch_id,omitempty"`
	Entries []*ActivityEntry       `protobuf:"bytes,2,rep,name=entries,proto3" json:"entries,omitempty"`

	DroppedEndpoints [][]byte `protobuf:"bytes,3,rep,name=dropped_endpoints,json=droppedEndpoints,proto3" json:"dropped_endpoints,omitempty"`
	DroppedMore      bool     `protobuf:"varint,4,opt,name=dropped_more,json=droppedMore,proto3" json:"dropped_more,omitempty"`
	unknownFields    protoimpl.UnknownFields
	sizeCache        protoimpl.SizeCache
}

func (x *ActivityBatch) Reset() {
	*x = ActivityBatch{}
	mi := &file_ctrlz_telemetry_v1_telemetry_proto_msgTypes[8]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *ActivityBatch) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*ActivityBatch) ProtoMessage() {}

func (x *ActivityBatch) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_telemetry_v1_telemetry_proto_msgTypes[8]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*ActivityBatch) Descriptor() ([]byte, []int) {
	return file_ctrlz_telemetry_v1_telemetry_proto_rawDescGZIP(), []int{8}
}

func (x *ActivityBatch) GetBatchId() uint64 {
	if x != nil {
		return x.BatchId
	}
	return 0
}

func (x *ActivityBatch) GetEntries() []*ActivityEntry {
	if x != nil {
		return x.Entries
	}
	return nil
}

func (x *ActivityBatch) GetDroppedEndpoints() [][]byte {
	if x != nil {
		return x.DroppedEndpoints
	}
	return nil
}

func (x *ActivityBatch) GetDroppedMore() bool {
	if x != nil {
		return x.DroppedMore
	}
	return false
}

type ActivityEntry struct {
	state           protoimpl.MessageState `protogen:"open.v1"`
	EndpointId      []byte                 `protobuf:"bytes,1,opt,name=endpoint_id,json=endpointId,proto3" json:"endpoint_id,omitempty"`
	ClientLabel     string                 `protobuf:"bytes,2,opt,name=client_label,json=clientLabel,proto3" json:"client_label,omitempty"`
	ClaimId         []byte                 `protobuf:"bytes,3,opt,name=claim_id,json=claimId,proto3" json:"claim_id,omitempty"`
	SourceIpHash    []byte                 `protobuf:"bytes,4,opt,name=source_ip_hash,json=sourceIpHash,proto3" json:"source_ip_hash,omitempty"`
	LastSeenBucket  int64                  `protobuf:"varint,5,opt,name=last_seen_bucket,json=lastSeenBucket,proto3" json:"last_seen_bucket,omitempty"`
	FirstSeenBucket int64                  `protobuf:"varint,6,opt,name=first_seen_bucket,json=firstSeenBucket,proto3" json:"first_seen_bucket,omitempty"`
	Protocol        v1.Protocol            `protobuf:"varint,7,opt,name=protocol,proto3,enum=ctrlz.common.v1.Protocol" json:"protocol,omitempty"`
	unknownFields   protoimpl.UnknownFields
	sizeCache       protoimpl.SizeCache
}

func (x *ActivityEntry) Reset() {
	*x = ActivityEntry{}
	mi := &file_ctrlz_telemetry_v1_telemetry_proto_msgTypes[9]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *ActivityEntry) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*ActivityEntry) ProtoMessage() {}

func (x *ActivityEntry) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_telemetry_v1_telemetry_proto_msgTypes[9]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*ActivityEntry) Descriptor() ([]byte, []int) {
	return file_ctrlz_telemetry_v1_telemetry_proto_rawDescGZIP(), []int{9}
}

func (x *ActivityEntry) GetEndpointId() []byte {
	if x != nil {
		return x.EndpointId
	}
	return nil
}

func (x *ActivityEntry) GetClientLabel() string {
	if x != nil {
		return x.ClientLabel
	}
	return ""
}

func (x *ActivityEntry) GetClaimId() []byte {
	if x != nil {
		return x.ClaimId
	}
	return nil
}

func (x *ActivityEntry) GetSourceIpHash() []byte {
	if x != nil {
		return x.SourceIpHash
	}
	return nil
}

func (x *ActivityEntry) GetLastSeenBucket() int64 {
	if x != nil {
		return x.LastSeenBucket
	}
	return 0
}

func (x *ActivityEntry) GetFirstSeenBucket() int64 {
	if x != nil {
		return x.FirstSeenBucket
	}
	return 0
}

func (x *ActivityEntry) GetProtocol() v1.Protocol {
	if x != nil {
		return x.Protocol
	}
	return v1.Protocol(0)
}

type Ack struct {
	state   protoimpl.MessageState `protogen:"open.v1"`
	BatchId uint64                 `protobuf:"varint,1,opt,name=batch_id,json=batchId,proto3" json:"batch_id,omitempty"`
	Durable bool                   `protobuf:"varint,2,opt,name=durable,proto3" json:"durable,omitempty"`

	Refused       AckRefusal `protobuf:"varint,3,opt,name=refused,proto3,enum=ctrlz.telemetry.v1.AckRefusal" json:"refused,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *Ack) Reset() {
	*x = Ack{}
	mi := &file_ctrlz_telemetry_v1_telemetry_proto_msgTypes[10]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *Ack) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*Ack) ProtoMessage() {}

func (x *Ack) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_telemetry_v1_telemetry_proto_msgTypes[10]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*Ack) Descriptor() ([]byte, []int) {
	return file_ctrlz_telemetry_v1_telemetry_proto_rawDescGZIP(), []int{10}
}

func (x *Ack) GetBatchId() uint64 {
	if x != nil {
		return x.BatchId
	}
	return 0
}

func (x *Ack) GetDurable() bool {
	if x != nil {
		return x.Durable
	}
	return false
}

func (x *Ack) GetRefused() AckRefusal {
	if x != nil {
		return x.Refused
	}
	return AckRefusal_ACK_REFUSAL_UNSPECIFIED
}

var File_ctrlz_telemetry_v1_telemetry_proto protoreflect.FileDescriptor

const file_ctrlz_telemetry_v1_telemetry_proto_rawDesc = "" +
	"\n" +
	"\"ctrlz/telemetry/v1/telemetry.proto\x12\x12ctrlz.telemetry.v1\x1a\x1cctrlz/common/v1/common.proto\"\x8e\x01\n" +
	"\bLogBatch\x12\x19\n" +
	"\bbatch_id\x18\x01 \x01(\x04R\abatchId\x12\x14\n" +
	"\x05count\x18\x02 \x01(\rR\x05count\x12#\n" +
	"\rephemeral_pub\x18\x03 \x01(\fR\fephemeralPub\x12\x14\n" +
	"\x05nonce\x18\x04 \x01(\fR\x05nonce\x12\x16\n" +
	"\x06sealed\x18\x05 \x01(\fR\x06sealed\"9\n" +
	"\aLogRows\x12.\n" +
	"\x04rows\x18\x01 \x03(\v2\x1a.ctrlz.telemetry.v1.LogRowR\x04rows\"\xd1\x06\n" +
	"\x06LogRow\x12\x0e\n" +
	"\x02ts\x18\x01 \x01(\x03R\x02ts\x12\x15\n" +
	"\x06row_id\x18\x02 \x01(\x04R\x05rowId\x12\x1f\n" +
	"\vendpoint_id\x18\x03 \x01(\fR\n" +
	"endpointId\x12\x1b\n" +
	"\tclient_id\x18\x04 \x01(\fR\bclientId\x12\x1d\n" +
	"\n" +
	"profile_id\x18\x05 \x01(\fR\tprofileId\x12\x1f\n" +
	"\vprofile2_id\x18\x06 \x01(\fR\n" +
	"profile2Id\x12,\n" +
	"\x12schedule_window_id\x18\a \x01(\fR\x10scheduleWindowId\x12\x1d\n" +
	"\n" +
	"qname_wire\x18\b \x01(\fR\tqnameWire\x12\x14\n" +
	"\x05qtype\x18\t \x01(\rR\x05qtype\x12\x14\n" +
	"\x05rcode\x18\n" +
	" \x01(\rR\x05rcode\x12/\n" +
	"\x06action\x18\v \x01(\x0e2\x17.ctrlz.common.v1.ActionR\x06action\x12=\n" +
	"\x0edecision_stage\x18\f \x01(\x0e2\x16.ctrlz.common.v1.StageR\rdecisionStage\x12!\n" +
	"\fdecision_ref\x18\r \x01(\fR\vdecisionRef\x12\x1a\n" +
	"\blocation\x18\x0e \x01(\rR\blocation\x125\n" +
	"\bprotocol\x18\x0f \x01(\x0e2\x19.ctrlz.common.v1.ProtocolR\bprotocol\x12\x1b\n" +
	"\tsource_ip\x18\x10 \x01(\fR\bsourceIp\x12%\n" +
	"\x0esource_country\x18\x11 \x01(\tR\rsourceCountry\x12\x1d\n" +
	"\n" +
	"source_asn\x18\x12 \x01(\rR\tsourceAsn\x12%\n" +
	"\x0eanswer_country\x18\x13 \x01(\tR\ranswerCountry\x12\x10\n" +
	"\x03asn\x18\x14 \x01(\rR\x03asn\x12\x1f\n" +
	"\vcname_chain\x18\x15 \x03(\fR\n" +
	"cnameChain\x12\x1d\n" +
	"\n" +
	"config_seq\x18\x16 \x01(\x04R\tconfigSeq\x12'\n" +
	"\x0fcatalog_version\x18\x17 \x01(\x04R\x0ecatalogVersion\x12\x1f\n" +
	"\vtraffic_cat\x18\x18 \x01(\rR\n" +
	"trafficCat\x12\x1d\n" +
	"\n" +
	"latency_us\x18\x19 \x01(\rR\tlatencyUs\"\xfb\x01\n" +
	"\rCountersBatch\x12\x19\n" +
	"\bbatch_id\x18\x01 \x01(\x04R\abatchId\x12!\n" +
	"\fbucket_start\x18\x02 \x01(\x03R\vbucketStart\x123\n" +
	"\x04free\x18\x04 \x03(\v2\x1f.ctrlz.telemetry.v1.FreeCounterR\x04free\x12#\n" +
	"\rephemeral_pub\x18\x05 \x01(\fR\fephemeralPub\x12\x16\n" +
	"\x06sealed\x18\x06 \x01(\fR\x06sealed\x12\x12\n" +
	"\x04lost\x18\a \x01(\bR\x04lost\x12\x16\n" +
	"\x06window\x18\b \x01(\rR\x06windowJ\x04\b\x03\x10\x04R\bcounters\"\xab\x01\n" +
	"\vFreeCounter\x125\n" +
	"\bprotocol\x18\x01 \x01(\x0e2\x19.ctrlz.common.v1.ProtocolR\bprotocol\x129\n" +
	"\aoutcome\x18\x02 \x01(\x0e2\x1f.ctrlz.telemetry.v1.FreeOutcomeR\aoutcome\x12\x14\n" +
	"\x05rcode\x18\x03 \x01(\rR\x05rcode\x12\x14\n" +
	"\x05count\x18\x04 \x01(\x04R\x05count\"\xc2\x02\n" +
	"\aCounter\x12\x1f\n" +
	"\vendpoint_id\x18\x01 \x01(\fR\n" +
	"endpointId\x125\n" +
	"\bprotocol\x18\x02 \x01(\x0e2\x19.ctrlz.common.v1.ProtocolR\bprotocol\x12/\n" +
	"\x06action\x18\x03 \x01(\x0e2\x17.ctrlz.common.v1.ActionR\x06action\x12\x14\n" +
	"\x05count\x18\x04 \x01(\x04R\x05count\x12\x1b\n" +
	"\tclient_id\x18\x05 \x01(\fR\bclientId\x12\x1d\n" +
	"\n" +
	"profile_id\x18\x06 \x01(\fR\tprofileId\x12\x1f\n" +
	"\vprofile2_id\x18\a \x01(\fR\n" +
	"profile2Id\x12;\n" +
	"\arefusal\x18\b \x01(\x0e2!.ctrlz.telemetry.v1.RefusalReasonR\arefusal\"\xda\x01\n" +
	"\x0fCategoryCounter\x12\x1f\n" +
	"\vendpoint_id\x18\x01 \x01(\fR\n" +
	"endpointId\x12\x1d\n" +
	"\n" +
	"profile_id\x18\x02 \x01(\fR\tprofileId\x12\x1f\n" +
	"\vprofile2_id\x18\x03 \x01(\fR\n" +
	"profile2Id\x12/\n" +
	"\x06action\x18\x04 \x01(\x0e2\x17.ctrlz.common.v1.ActionR\x06action\x12\x1f\n" +
	"\vtraffic_cat\x18\x05 \x01(\rR\n" +
	"trafficCat\x12\x14\n" +
	"\x05count\x18\x06 \x01(\x04R\x05count\"\x8b\x01\n" +
	"\vCounterRows\x127\n" +
	"\bcounters\x18\x01 \x03(\v2\x1b.ctrlz.telemetry.v1.CounterR\bcounters\x12C\n" +
	"\n" +
	"categories\x18\x02 \x03(\v2#.ctrlz.telemetry.v1.CategoryCounterR\n" +
	"categories\"\xb7\x01\n" +
	"\rActivityBatch\x12\x19\n" +
	"\bbatch_id\x18\x01 \x01(\x04R\abatchId\x12;\n" +
	"\aentries\x18\x02 \x03(\v2!.ctrlz.telemetry.v1.ActivityEntryR\aentries\x12+\n" +
	"\x11dropped_endpoints\x18\x03 \x03(\fR\x10droppedEndpoints\x12!\n" +
	"\fdropped_more\x18\x04 \x01(\bR\vdroppedMore\"\xa1\x02\n" +
	"\rActivityEntry\x12\x1f\n" +
	"\vendpoint_id\x18\x01 \x01(\fR\n" +
	"endpointId\x12!\n" +
	"\fclient_label\x18\x02 \x01(\tR\vclientLabel\x12\x19\n" +
	"\bclaim_id\x18\x03 \x01(\fR\aclaimId\x12$\n" +
	"\x0esource_ip_hash\x18\x04 \x01(\fR\fsourceIpHash\x12(\n" +
	"\x10last_seen_bucket\x18\x05 \x01(\x03R\x0elastSeenBucket\x12*\n" +
	"\x11first_seen_bucket\x18\x06 \x01(\x03R\x0ffirstSeenBucket\x125\n" +
	"\bprotocol\x18\a \x01(\x0e2\x19.ctrlz.common.v1.ProtocolR\bprotocol\"t\n" +
	"\x03Ack\x12\x19\n" +
	"\bbatch_id\x18\x01 \x01(\x04R\abatchId\x12\x18\n" +
	"\adurable\x18\x02 \x01(\bR\adurable\x128\n" +
	"\arefused\x18\x03 \x01(\x0e2\x1e.ctrlz.telemetry.v1.AckRefusalR\arefused*\xbb\x03\n" +
	"\vFreeOutcome\x12\x1c\n" +
	"\x18FREE_OUTCOME_UNSPECIFIED\x10\x00\x12\x19\n" +
	"\x15FREE_OUTCOME_ANSWERED\x10\x01\x12\x14\n" +
	"\x10FREE_OUTCOME_OFF\x10\x02\x12\x14\n" +
	"\x10FREE_OUTCOME_HOP\x10\x03\x12\x1e\n" +
	"\x1aFREE_OUTCOME_NOT_CAUGHT_UP\x10\x04\x12\x14\n" +
	"\x10FREE_OUTCOME_RD0\x10\x05\x12\x1d\n" +
	"\x19FREE_OUTCOME_RATE_LIMITED\x10\x06\x12\x1d\n" +
	"\x19FREE_OUTCOME_PREFIX_SHARE\x10\a\x12\"\n" +
	"\x1eFREE_OUTCOME_UNVALIDATED_SHARE\x10\b\x12 \n" +
	"\x1cFREE_OUTCOME_VALIDATED_SHARE\x10\t\x12\x1d\n" +
	"\x19FREE_OUTCOME_SOURCE_SHARE\x10\n" +
	"\x12\x1c\n" +
	"\x18FREE_OUTCOME_OVER_BUDGET\x10\v\x12\x19\n" +
	"\x15FREE_OUTCOME_ISOLATED\x10\f\x12\x1e\n" +
	"\x1aFREE_OUTCOME_OVER_MISS_CAP\x10\r\x12\x15\n" +
	"\x11FREE_OUTCOME_MYIP\x10\x0e*\x90\x01\n" +
	"\rRefusalReason\x12\x1e\n" +
	"\x1aREFUSAL_REASON_UNSPECIFIED\x10\x00\x12 \n" +
	"\x1cREFUSAL_REASON_HARD_DISABLED\x10\x01\x12!\n" +
	"\x1dREFUSAL_REASON_NOT_AUTHORIZED\x10\x02\x12\x1a\n" +
	"\x16REFUSAL_REASON_REVOKED\x10\x03*n\n" +
	"\n" +
	"AckRefusal\x12\x1b\n" +
	"\x17ACK_REFUSAL_UNSPECIFIED\x10\x00\x12\x17\n" +
	"\x13ACK_REFUSAL_INVALID\x10\x01\x12\x14\n" +
	"\x10ACK_REFUSAL_FULL\x10\x02\x12\x14\n" +
	"\x10ACK_REFUSAL_RATE\x10\x03BCZAgithub.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/telemetry/v1;telemetryv1b\x06proto3"

var (
	file_ctrlz_telemetry_v1_telemetry_proto_rawDescOnce sync.Once
	file_ctrlz_telemetry_v1_telemetry_proto_rawDescData []byte
)

func file_ctrlz_telemetry_v1_telemetry_proto_rawDescGZIP() []byte {
	file_ctrlz_telemetry_v1_telemetry_proto_rawDescOnce.Do(func() {
		file_ctrlz_telemetry_v1_telemetry_proto_rawDescData = protoimpl.X.CompressGZIP(unsafe.Slice(unsafe.StringData(file_ctrlz_telemetry_v1_telemetry_proto_rawDesc), len(file_ctrlz_telemetry_v1_telemetry_proto_rawDesc)))
	})
	return file_ctrlz_telemetry_v1_telemetry_proto_rawDescData
}

var file_ctrlz_telemetry_v1_telemetry_proto_enumTypes = make([]protoimpl.EnumInfo, 3)
var file_ctrlz_telemetry_v1_telemetry_proto_msgTypes = make([]protoimpl.MessageInfo, 11)
var file_ctrlz_telemetry_v1_telemetry_proto_goTypes = []any{
	(FreeOutcome)(0),
	(RefusalReason)(0),
	(AckRefusal)(0),
	(*LogBatch)(nil),
	(*LogRows)(nil),
	(*LogRow)(nil),
	(*CountersBatch)(nil),
	(*FreeCounter)(nil),
	(*Counter)(nil),
	(*CategoryCounter)(nil),
	(*CounterRows)(nil),
	(*ActivityBatch)(nil),
	(*ActivityEntry)(nil),
	(*Ack)(nil),
	(v1.Action)(0),
	(v1.Stage)(0),
	(v1.Protocol)(0),
}
var file_ctrlz_telemetry_v1_telemetry_proto_depIdxs = []int32{
	5,
	14,
	15,
	16,
	7,
	16,
	0,
	16,
	14,
	1,
	14,
	8,
	9,
	12,
	16,
	2,
	16,
	16,
	16,
	16,
	0,
}

func init() { file_ctrlz_telemetry_v1_telemetry_proto_init() }
func file_ctrlz_telemetry_v1_telemetry_proto_init() {
	if File_ctrlz_telemetry_v1_telemetry_proto != nil {
		return
	}
	type x struct{}
	out := protoimpl.TypeBuilder{
		File: protoimpl.DescBuilder{
			GoPackagePath: reflect.TypeOf(x{}).PkgPath(),
			RawDescriptor: unsafe.Slice(unsafe.StringData(file_ctrlz_telemetry_v1_telemetry_proto_rawDesc), len(file_ctrlz_telemetry_v1_telemetry_proto_rawDesc)),
			NumEnums:      3,
			NumMessages:   11,
			NumExtensions: 0,
			NumServices:   0,
		},
		GoTypes:           file_ctrlz_telemetry_v1_telemetry_proto_goTypes,
		DependencyIndexes: file_ctrlz_telemetry_v1_telemetry_proto_depIdxs,
		EnumInfos:         file_ctrlz_telemetry_v1_telemetry_proto_enumTypes,
		MessageInfos:      file_ctrlz_telemetry_v1_telemetry_proto_msgTypes,
	}.Build()
	File_ctrlz_telemetry_v1_telemetry_proto = out.File
	file_ctrlz_telemetry_v1_telemetry_proto_goTypes = nil
	file_ctrlz_telemetry_v1_telemetry_proto_depIdxs = nil
}
