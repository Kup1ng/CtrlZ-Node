package hubv1

import (
	v11 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	v12 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	v1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	v13 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/telemetry/v1"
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

type Scope int32

const (
	Scope_SCOPE_UNSPECIFIED Scope = 0
	Scope_SCOPE_ENTRY       Scope = 1
	Scope_SCOPE_BLOB        Scope = 2
	Scope_SCOPE_RECORD      Scope = 3
)

var (
	Scope_name = map[int32]string{
		0: "SCOPE_UNSPECIFIED",
		1: "SCOPE_ENTRY",
		2: "SCOPE_BLOB",
		3: "SCOPE_RECORD",
	}
	Scope_value = map[string]int32{
		"SCOPE_UNSPECIFIED": 0,
		"SCOPE_ENTRY":       1,
		"SCOPE_BLOB":        2,
		"SCOPE_RECORD":      3,
	}
)

func (x Scope) Enum() *Scope {
	p := new(Scope)
	*p = x
	return p
}

func (x Scope) String() string {
	return protoimpl.X.EnumStringOf(x.Descriptor(), protoreflect.EnumNumber(x))
}

func (Scope) Descriptor() protoreflect.EnumDescriptor {
	return file_ctrlz_hub_v1_hub_proto_enumTypes[0].Descriptor()
}

func (Scope) Type() protoreflect.EnumType {
	return &file_ctrlz_hub_v1_hub_proto_enumTypes[0]
}

func (x Scope) Number() protoreflect.EnumNumber {
	return protoreflect.EnumNumber(x)
}

func (Scope) EnumDescriptor() ([]byte, []int) {
	return file_ctrlz_hub_v1_hub_proto_rawDescGZIP(), []int{0}
}

type BundleReportState int32

const (
	BundleReportState_BUNDLE_REPORT_STATE_UNSPECIFIED BundleReportState = 0
	BundleReportState_BUNDLE_REPORT_STATE_FETCHING    BundleReportState = 1
	BundleReportState_BUNDLE_REPORT_STATE_READY       BundleReportState = 2
	BundleReportState_BUNDLE_REPORT_STATE_FAILED      BundleReportState = 3
)

var (
	BundleReportState_name = map[int32]string{
		0: "BUNDLE_REPORT_STATE_UNSPECIFIED",
		1: "BUNDLE_REPORT_STATE_FETCHING",
		2: "BUNDLE_REPORT_STATE_READY",
		3: "BUNDLE_REPORT_STATE_FAILED",
	}
	BundleReportState_value = map[string]int32{
		"BUNDLE_REPORT_STATE_UNSPECIFIED": 0,
		"BUNDLE_REPORT_STATE_FETCHING":    1,
		"BUNDLE_REPORT_STATE_READY":       2,
		"BUNDLE_REPORT_STATE_FAILED":      3,
	}
)

func (x BundleReportState) Enum() *BundleReportState {
	p := new(BundleReportState)
	*p = x
	return p
}

func (x BundleReportState) String() string {
	return protoimpl.X.EnumStringOf(x.Descriptor(), protoreflect.EnumNumber(x))
}

func (BundleReportState) Descriptor() protoreflect.EnumDescriptor {
	return file_ctrlz_hub_v1_hub_proto_enumTypes[1].Descriptor()
}

func (BundleReportState) Type() protoreflect.EnumType {
	return &file_ctrlz_hub_v1_hub_proto_enumTypes[1]
}

func (x BundleReportState) Number() protoreflect.EnumNumber {
	return protoreflect.EnumNumber(x)
}

func (BundleReportState) EnumDescriptor() ([]byte, []int) {
	return file_ctrlz_hub_v1_hub_proto_rawDescGZIP(), []int{1}
}

type RootZoneState int32

const (
	RootZoneState_ROOT_ZONE_STATE_UNSPECIFIED    RootZoneState = 0
	RootZoneState_ROOT_ZONE_STATE_NONE           RootZoneState = 1
	RootZoneState_ROOT_ZONE_STATE_FRESH          RootZoneState = 2
	RootZoneState_ROOT_ZONE_STATE_STALE_ONLINE   RootZoneState = 3
	RootZoneState_ROOT_ZONE_STATE_STALE_ISOLATED RootZoneState = 4
)

var (
	RootZoneState_name = map[int32]string{
		0: "ROOT_ZONE_STATE_UNSPECIFIED",
		1: "ROOT_ZONE_STATE_NONE",
		2: "ROOT_ZONE_STATE_FRESH",
		3: "ROOT_ZONE_STATE_STALE_ONLINE",
		4: "ROOT_ZONE_STATE_STALE_ISOLATED",
	}
	RootZoneState_value = map[string]int32{
		"ROOT_ZONE_STATE_UNSPECIFIED":    0,
		"ROOT_ZONE_STATE_NONE":           1,
		"ROOT_ZONE_STATE_FRESH":          2,
		"ROOT_ZONE_STATE_STALE_ONLINE":   3,
		"ROOT_ZONE_STATE_STALE_ISOLATED": 4,
	}
)

func (x RootZoneState) Enum() *RootZoneState {
	p := new(RootZoneState)
	*p = x
	return p
}

func (x RootZoneState) String() string {
	return protoimpl.X.EnumStringOf(x.Descriptor(), protoreflect.EnumNumber(x))
}

func (RootZoneState) Descriptor() protoreflect.EnumDescriptor {
	return file_ctrlz_hub_v1_hub_proto_enumTypes[2].Descriptor()
}

func (RootZoneState) Type() protoreflect.EnumType {
	return &file_ctrlz_hub_v1_hub_proto_enumTypes[2]
}

func (x RootZoneState) Number() protoreflect.EnumNumber {
	return protoreflect.EnumNumber(x)
}

func (RootZoneState) EnumDescriptor() ([]byte, []int) {
	return file_ctrlz_hub_v1_hub_proto_rawDescGZIP(), []int{2}
}

type XrayConfigStateKind int32

const (
	XrayConfigStateKind_XRAY_CONFIG_STATE_KIND_UNSPECIFIED XrayConfigStateKind = 0
	XrayConfigStateKind_XRAY_CONFIG_STATE_KIND_PENDING     XrayConfigStateKind = 1
	XrayConfigStateKind_XRAY_CONFIG_STATE_KIND_APPLIED     XrayConfigStateKind = 2
	XrayConfigStateKind_XRAY_CONFIG_STATE_KIND_REFUSED     XrayConfigStateKind = 3
	XrayConfigStateKind_XRAY_CONFIG_STATE_KIND_LAST_GOOD   XrayConfigStateKind = 4
)

var (
	XrayConfigStateKind_name = map[int32]string{
		0: "XRAY_CONFIG_STATE_KIND_UNSPECIFIED",
		1: "XRAY_CONFIG_STATE_KIND_PENDING",
		2: "XRAY_CONFIG_STATE_KIND_APPLIED",
		3: "XRAY_CONFIG_STATE_KIND_REFUSED",
		4: "XRAY_CONFIG_STATE_KIND_LAST_GOOD",
	}
	XrayConfigStateKind_value = map[string]int32{
		"XRAY_CONFIG_STATE_KIND_UNSPECIFIED": 0,
		"XRAY_CONFIG_STATE_KIND_PENDING":     1,
		"XRAY_CONFIG_STATE_KIND_APPLIED":     2,
		"XRAY_CONFIG_STATE_KIND_REFUSED":     3,
		"XRAY_CONFIG_STATE_KIND_LAST_GOOD":   4,
	}
)

func (x XrayConfigStateKind) Enum() *XrayConfigStateKind {
	p := new(XrayConfigStateKind)
	*p = x
	return p
}

func (x XrayConfigStateKind) String() string {
	return protoimpl.X.EnumStringOf(x.Descriptor(), protoreflect.EnumNumber(x))
}

func (XrayConfigStateKind) Descriptor() protoreflect.EnumDescriptor {
	return file_ctrlz_hub_v1_hub_proto_enumTypes[3].Descriptor()
}

func (XrayConfigStateKind) Type() protoreflect.EnumType {
	return &file_ctrlz_hub_v1_hub_proto_enumTypes[3]
}

func (x XrayConfigStateKind) Number() protoreflect.EnumNumber {
	return protoreflect.EnumNumber(x)
}

func (XrayConfigStateKind) EnumDescriptor() ([]byte, []int) {
	return file_ctrlz_hub_v1_hub_proto_rawDescGZIP(), []int{3}
}

type NodeFault int32

const (
	NodeFault_NODE_FAULT_UNSPECIFIED       NodeFault = 0
	NodeFault_NODE_FAULT_NFT_FAILED        NodeFault = 1
	NodeFault_NODE_FAULT_XRAY_DOWN         NodeFault = 2
	NodeFault_NODE_FAULT_BLOCK_KEY_MISSING NodeFault = 3
	NodeFault_NODE_FAULT_GRANTS_FULL       NodeFault = 4

	NodeFault_NODE_FAULT_XRAY_STUCK NodeFault = 5

	NodeFault_NODE_FAULT_ROOT_REFUSED        NodeFault = 6
	NodeFault_NODE_FAULT_ROOT_ZONE_REFUSED   NodeFault = 7
	NodeFault_NODE_FAULT_ROOT_STALE_ISOLATED NodeFault = 8
	NodeFault_NODE_FAULT_HOST_FILTER         NodeFault = 9

	NodeFault_NODE_FAULT_FREE_BIND_FAILED NodeFault = 10
)

var (
	NodeFault_name = map[int32]string{
		0:  "NODE_FAULT_UNSPECIFIED",
		1:  "NODE_FAULT_NFT_FAILED",
		2:  "NODE_FAULT_XRAY_DOWN",
		3:  "NODE_FAULT_BLOCK_KEY_MISSING",
		4:  "NODE_FAULT_GRANTS_FULL",
		5:  "NODE_FAULT_XRAY_STUCK",
		6:  "NODE_FAULT_ROOT_REFUSED",
		7:  "NODE_FAULT_ROOT_ZONE_REFUSED",
		8:  "NODE_FAULT_ROOT_STALE_ISOLATED",
		9:  "NODE_FAULT_HOST_FILTER",
		10: "NODE_FAULT_FREE_BIND_FAILED",
	}
	NodeFault_value = map[string]int32{
		"NODE_FAULT_UNSPECIFIED":         0,
		"NODE_FAULT_NFT_FAILED":          1,
		"NODE_FAULT_XRAY_DOWN":           2,
		"NODE_FAULT_BLOCK_KEY_MISSING":   3,
		"NODE_FAULT_GRANTS_FULL":         4,
		"NODE_FAULT_XRAY_STUCK":          5,
		"NODE_FAULT_ROOT_REFUSED":        6,
		"NODE_FAULT_ROOT_ZONE_REFUSED":   7,
		"NODE_FAULT_ROOT_STALE_ISOLATED": 8,
		"NODE_FAULT_HOST_FILTER":         9,
		"NODE_FAULT_FREE_BIND_FAILED":    10,
	}
)

func (x NodeFault) Enum() *NodeFault {
	p := new(NodeFault)
	*p = x
	return p
}

func (x NodeFault) String() string {
	return protoimpl.X.EnumStringOf(x.Descriptor(), protoreflect.EnumNumber(x))
}

func (NodeFault) Descriptor() protoreflect.EnumDescriptor {
	return file_ctrlz_hub_v1_hub_proto_enumTypes[4].Descriptor()
}

func (NodeFault) Type() protoreflect.EnumType {
	return &file_ctrlz_hub_v1_hub_proto_enumTypes[4]
}

func (x NodeFault) Number() protoreflect.EnumNumber {
	return protoreflect.EnumNumber(x)
}

func (NodeFault) EnumDescriptor() ([]byte, []int) {
	return file_ctrlz_hub_v1_hub_proto_rawDescGZIP(), []int{4}
}

type BindError int32

const (
	BindError_BIND_ERROR_UNSPECIFIED     BindError = 0
	BindError_BIND_ERROR_DNS_NOT_LOCAL   BindError = 1
	BindError_BIND_ERROR_DNS_FAILED      BindError = 2
	BindError_BIND_ERROR_PROXY_NOT_LOCAL BindError = 3
	BindError_BIND_ERROR_PROXY_FAILED    BindError = 4
)

var (
	BindError_name = map[int32]string{
		0: "BIND_ERROR_UNSPECIFIED",
		1: "BIND_ERROR_DNS_NOT_LOCAL",
		2: "BIND_ERROR_DNS_FAILED",
		3: "BIND_ERROR_PROXY_NOT_LOCAL",
		4: "BIND_ERROR_PROXY_FAILED",
	}
	BindError_value = map[string]int32{
		"BIND_ERROR_UNSPECIFIED":     0,
		"BIND_ERROR_DNS_NOT_LOCAL":   1,
		"BIND_ERROR_DNS_FAILED":      2,
		"BIND_ERROR_PROXY_NOT_LOCAL": 3,
		"BIND_ERROR_PROXY_FAILED":    4,
	}
)

func (x BindError) Enum() *BindError {
	p := new(BindError)
	*p = x
	return p
}

func (x BindError) String() string {
	return protoimpl.X.EnumStringOf(x.Descriptor(), protoreflect.EnumNumber(x))
}

func (BindError) Descriptor() protoreflect.EnumDescriptor {
	return file_ctrlz_hub_v1_hub_proto_enumTypes[5].Descriptor()
}

func (BindError) Type() protoreflect.EnumType {
	return &file_ctrlz_hub_v1_hub_proto_enumTypes[5]
}

func (x BindError) Number() protoreflect.EnumNumber {
	return protoreflect.EnumNumber(x)
}

func (BindError) EnumDescriptor() ([]byte, []int) {
	return file_ctrlz_hub_v1_hub_proto_rawDescGZIP(), []int{5}
}

type PushRefusal int32

const (
	PushRefusal_PUSH_REFUSAL_UNSPECIFIED   PushRefusal = 0
	PushRefusal_PUSH_REFUSAL_SIGNATURE     PushRefusal = 1
	PushRefusal_PUSH_REFUSAL_INVALID       PushRefusal = 2
	PushRefusal_PUSH_REFUSAL_EXPIRED       PushRefusal = 3
	PushRefusal_PUSH_REFUSAL_LOWER_VERSION PushRefusal = 4
	PushRefusal_PUSH_REFUSAL_FLAG_CONFLICT PushRefusal = 5
	PushRefusal_PUSH_REFUSAL_BUILD         PushRefusal = 6
)

var (
	PushRefusal_name = map[int32]string{
		0: "PUSH_REFUSAL_UNSPECIFIED",
		1: "PUSH_REFUSAL_SIGNATURE",
		2: "PUSH_REFUSAL_INVALID",
		3: "PUSH_REFUSAL_EXPIRED",
		4: "PUSH_REFUSAL_LOWER_VERSION",
		5: "PUSH_REFUSAL_FLAG_CONFLICT",
		6: "PUSH_REFUSAL_BUILD",
	}
	PushRefusal_value = map[string]int32{
		"PUSH_REFUSAL_UNSPECIFIED":   0,
		"PUSH_REFUSAL_SIGNATURE":     1,
		"PUSH_REFUSAL_INVALID":       2,
		"PUSH_REFUSAL_EXPIRED":       3,
		"PUSH_REFUSAL_LOWER_VERSION": 4,
		"PUSH_REFUSAL_FLAG_CONFLICT": 5,
		"PUSH_REFUSAL_BUILD":         6,
	}
)

func (x PushRefusal) Enum() *PushRefusal {
	p := new(PushRefusal)
	*p = x
	return p
}

func (x PushRefusal) String() string {
	return protoimpl.X.EnumStringOf(x.Descriptor(), protoreflect.EnumNumber(x))
}

func (PushRefusal) Descriptor() protoreflect.EnumDescriptor {
	return file_ctrlz_hub_v1_hub_proto_enumTypes[6].Descriptor()
}

func (PushRefusal) Type() protoreflect.EnumType {
	return &file_ctrlz_hub_v1_hub_proto_enumTypes[6]
}

func (x PushRefusal) Number() protoreflect.EnumNumber {
	return protoreflect.EnumNumber(x)
}

func (PushRefusal) EnumDescriptor() ([]byte, []int) {
	return file_ctrlz_hub_v1_hub_proto_rawDescGZIP(), []int{6}
}

type CertUse int32

const (
	CertUse_CERT_USE_UNSPECIFIED        CertUse = 0
	CertUse_CERT_USE_BLOCK_INTERMEDIATE CertUse = 1
)

var (
	CertUse_name = map[int32]string{
		0: "CERT_USE_UNSPECIFIED",
		1: "CERT_USE_BLOCK_INTERMEDIATE",
	}
	CertUse_value = map[string]int32{
		"CERT_USE_UNSPECIFIED":        0,
		"CERT_USE_BLOCK_INTERMEDIATE": 1,
	}
)

func (x CertUse) Enum() *CertUse {
	p := new(CertUse)
	*p = x
	return p
}

func (x CertUse) String() string {
	return protoimpl.X.EnumStringOf(x.Descriptor(), protoreflect.EnumNumber(x))
}

func (CertUse) Descriptor() protoreflect.EnumDescriptor {
	return file_ctrlz_hub_v1_hub_proto_enumTypes[7].Descriptor()
}

func (CertUse) Type() protoreflect.EnumType {
	return &file_ctrlz_hub_v1_hub_proto_enumTypes[7]
}

func (x CertUse) Number() protoreflect.EnumNumber {
	return protoreflect.EnumNumber(x)
}

func (CertUse) EnumDescriptor() ([]byte, []int) {
	return file_ctrlz_hub_v1_hub_proto_rawDescGZIP(), []int{7}
}

type GrantWidth int32

const (
	GrantWidth_GRANT_WIDTH_UNSPECIFIED GrantWidth = 0
	GrantWidth_GRANT_WIDTH_EXACT       GrantWidth = 1
	GrantWidth_GRANT_WIDTH_PREFIX24    GrantWidth = 2
	GrantWidth_GRANT_WIDTH_CARRIER     GrantWidth = 3
)

var (
	GrantWidth_name = map[int32]string{
		0: "GRANT_WIDTH_UNSPECIFIED",
		1: "GRANT_WIDTH_EXACT",
		2: "GRANT_WIDTH_PREFIX24",
		3: "GRANT_WIDTH_CARRIER",
	}
	GrantWidth_value = map[string]int32{
		"GRANT_WIDTH_UNSPECIFIED": 0,
		"GRANT_WIDTH_EXACT":       1,
		"GRANT_WIDTH_PREFIX24":    2,
		"GRANT_WIDTH_CARRIER":     3,
	}
)

func (x GrantWidth) Enum() *GrantWidth {
	p := new(GrantWidth)
	*p = x
	return p
}

func (x GrantWidth) String() string {
	return protoimpl.X.EnumStringOf(x.Descriptor(), protoreflect.EnumNumber(x))
}

func (GrantWidth) Descriptor() protoreflect.EnumDescriptor {
	return file_ctrlz_hub_v1_hub_proto_enumTypes[8].Descriptor()
}

func (GrantWidth) Type() protoreflect.EnumType {
	return &file_ctrlz_hub_v1_hub_proto_enumTypes[8]
}

func (x GrantWidth) Number() protoreflect.EnumNumber {
	return protoreflect.EnumNumber(x)
}

func (GrantWidth) EnumDescriptor() ([]byte, []int) {
	return file_ctrlz_hub_v1_hub_proto_rawDescGZIP(), []int{8}
}

type FetchEntriesRequest struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	AfterSeq      uint64                 `protobuf:"varint,1,opt,name=after_seq,json=afterSeq,proto3" json:"after_seq,omitempty"`
	Limit         uint32                 `protobuf:"varint,2,opt,name=limit,proto3" json:"limit,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *FetchEntriesRequest) Reset() {
	*x = FetchEntriesRequest{}
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[0]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *FetchEntriesRequest) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*FetchEntriesRequest) ProtoMessage() {}

func (x *FetchEntriesRequest) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[0]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*FetchEntriesRequest) Descriptor() ([]byte, []int) {
	return file_ctrlz_hub_v1_hub_proto_rawDescGZIP(), []int{0}
}

func (x *FetchEntriesRequest) GetAfterSeq() uint64 {
	if x != nil {
		return x.AfterSeq
	}
	return 0
}

func (x *FetchEntriesRequest) GetLimit() uint32 {
	if x != nil {
		return x.Limit
	}
	return 0
}

type StoredEntry struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	Seq           uint64                 `protobuf:"varint,1,opt,name=seq,proto3" json:"seq,omitempty"`
	EntryHash     []byte                 `protobuf:"bytes,2,opt,name=entry_hash,json=entryHash,proto3" json:"entry_hash,omitempty"`
	EntryBytes    []byte                 `protobuf:"bytes,3,opt,name=entry_bytes,json=entryBytes,proto3" json:"entry_bytes,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *StoredEntry) Reset() {
	*x = StoredEntry{}
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[1]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *StoredEntry) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*StoredEntry) ProtoMessage() {}

func (x *StoredEntry) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[1]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*StoredEntry) Descriptor() ([]byte, []int) {
	return file_ctrlz_hub_v1_hub_proto_rawDescGZIP(), []int{1}
}

func (x *StoredEntry) GetSeq() uint64 {
	if x != nil {
		return x.Seq
	}
	return 0
}

func (x *StoredEntry) GetEntryHash() []byte {
	if x != nil {
		return x.EntryHash
	}
	return nil
}

func (x *StoredEntry) GetEntryBytes() []byte {
	if x != nil {
		return x.EntryBytes
	}
	return nil
}

type GetHeadRequest struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *GetHeadRequest) Reset() {
	*x = GetHeadRequest{}
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[2]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *GetHeadRequest) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*GetHeadRequest) ProtoMessage() {}

func (x *GetHeadRequest) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[2]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*GetHeadRequest) Descriptor() ([]byte, []int) {
	return file_ctrlz_hub_v1_hub_proto_rawDescGZIP(), []int{2}
}

type FetchBlobRequest struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	Hash          []byte                 `protobuf:"bytes,1,opt,name=hash,proto3" json:"hash,omitempty"`
	Offset        uint64                 `protobuf:"varint,2,opt,name=offset,proto3" json:"offset,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *FetchBlobRequest) Reset() {
	*x = FetchBlobRequest{}
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[3]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *FetchBlobRequest) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*FetchBlobRequest) ProtoMessage() {}

func (x *FetchBlobRequest) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[3]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*FetchBlobRequest) Descriptor() ([]byte, []int) {
	return file_ctrlz_hub_v1_hub_proto_rawDescGZIP(), []int{3}
}

func (x *FetchBlobRequest) GetHash() []byte {
	if x != nil {
		return x.Hash
	}
	return nil
}

func (x *FetchBlobRequest) GetOffset() uint64 {
	if x != nil {
		return x.Offset
	}
	return 0
}

type BlobChunk struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	Offset        uint64                 `protobuf:"varint,1,opt,name=offset,proto3" json:"offset,omitempty"`
	Data          []byte                 `protobuf:"bytes,2,opt,name=data,proto3" json:"data,omitempty"`
	Last          bool                   `protobuf:"varint,3,opt,name=last,proto3" json:"last,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *BlobChunk) Reset() {
	*x = BlobChunk{}
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[4]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *BlobChunk) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*BlobChunk) ProtoMessage() {}

func (x *BlobChunk) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[4]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*BlobChunk) Descriptor() ([]byte, []int) {
	return file_ctrlz_hub_v1_hub_proto_rawDescGZIP(), []int{4}
}

func (x *BlobChunk) GetOffset() uint64 {
	if x != nil {
		return x.Offset
	}
	return 0
}

func (x *BlobChunk) GetData() []byte {
	if x != nil {
		return x.Data
	}
	return nil
}

func (x *BlobChunk) GetLast() bool {
	if x != nil {
		return x.Last
	}
	return false
}

type GetSnapshotRequest struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	AtLeastSeq    uint64                 `protobuf:"varint,1,opt,name=at_least_seq,json=atLeastSeq,proto3" json:"at_least_seq,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *GetSnapshotRequest) Reset() {
	*x = GetSnapshotRequest{}
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[5]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *GetSnapshotRequest) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*GetSnapshotRequest) ProtoMessage() {}

func (x *GetSnapshotRequest) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[5]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*GetSnapshotRequest) Descriptor() ([]byte, []int) {
	return file_ctrlz_hub_v1_hub_proto_rawDescGZIP(), []int{5}
}

func (x *GetSnapshotRequest) GetAtLeastSeq() uint64 {
	if x != nil {
		return x.AtLeastSeq
	}
	return 0
}

type FetchBundleRequest struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	Kind          v1.Kind                `protobuf:"varint,1,opt,name=kind,proto3,enum=ctrlz.sign.v1.Kind" json:"kind,omitempty"`
	Version       uint64                 `protobuf:"varint,2,opt,name=version,proto3" json:"version,omitempty"`
	Path          string                 `protobuf:"bytes,3,opt,name=path,proto3" json:"path,omitempty"`
	Offset        uint64                 `protobuf:"varint,4,opt,name=offset,proto3" json:"offset,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *FetchBundleRequest) Reset() {
	*x = FetchBundleRequest{}
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[6]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *FetchBundleRequest) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*FetchBundleRequest) ProtoMessage() {}

func (x *FetchBundleRequest) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[6]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*FetchBundleRequest) Descriptor() ([]byte, []int) {
	return file_ctrlz_hub_v1_hub_proto_rawDescGZIP(), []int{6}
}

func (x *FetchBundleRequest) GetKind() v1.Kind {
	if x != nil {
		return x.Kind
	}
	return v1.Kind(0)
}

func (x *FetchBundleRequest) GetVersion() uint64 {
	if x != nil {
		return x.Version
	}
	return 0
}

func (x *FetchBundleRequest) GetPath() string {
	if x != nil {
		return x.Path
	}
	return ""
}

func (x *FetchBundleRequest) GetOffset() uint64 {
	if x != nil {
		return x.Offset
	}
	return 0
}

type RenewCertRequest struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	CsrDer        []byte                 `protobuf:"bytes,1,opt,name=csr_der,json=csrDer,proto3" json:"csr_der,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *RenewCertRequest) Reset() {
	*x = RenewCertRequest{}
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[7]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *RenewCertRequest) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*RenewCertRequest) ProtoMessage() {}

func (x *RenewCertRequest) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[7]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*RenewCertRequest) Descriptor() ([]byte, []int) {
	return file_ctrlz_hub_v1_hub_proto_rawDescGZIP(), []int{7}
}

func (x *RenewCertRequest) GetCsrDer() []byte {
	if x != nil {
		return x.CsrDer
	}
	return nil
}

type RenewCertResponse struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	CertDer       []byte                 `protobuf:"bytes,1,opt,name=cert_der,json=certDer,proto3" json:"cert_der,omitempty"`
	CaChainDer    [][]byte               `protobuf:"bytes,2,rep,name=ca_chain_der,json=caChainDer,proto3" json:"ca_chain_der,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *RenewCertResponse) Reset() {
	*x = RenewCertResponse{}
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[8]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *RenewCertResponse) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*RenewCertResponse) ProtoMessage() {}

func (x *RenewCertResponse) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[8]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*RenewCertResponse) Descriptor() ([]byte, []int) {
	return file_ctrlz_hub_v1_hub_proto_rawDescGZIP(), []int{8}
}

func (x *RenewCertResponse) GetCertDer() []byte {
	if x != nil {
		return x.CertDer
	}
	return nil
}

func (x *RenewCertResponse) GetCaChainDer() [][]byte {
	if x != nil {
		return x.CaChainDer
	}
	return nil
}

type NodeMessage struct {
	state protoimpl.MessageState `protogen:"open.v1"`

	Body          isNodeMessage_Body `protobuf_oneof:"body"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *NodeMessage) Reset() {
	*x = NodeMessage{}
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[9]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *NodeMessage) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*NodeMessage) ProtoMessage() {}

func (x *NodeMessage) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[9]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*NodeMessage) Descriptor() ([]byte, []int) {
	return file_ctrlz_hub_v1_hub_proto_rawDescGZIP(), []int{9}
}

func (x *NodeMessage) GetBody() isNodeMessage_Body {
	if x != nil {
		return x.Body
	}
	return nil
}

func (x *NodeMessage) GetHeartbeat() *Heartbeat {
	if x != nil {
		if x, ok := x.Body.(*NodeMessage_Heartbeat); ok {
			return x.Heartbeat
		}
	}
	return nil
}

func (x *NodeMessage) GetApplyResult() *ApplyResult {
	if x != nil {
		if x, ok := x.Body.(*NodeMessage_ApplyResult); ok {
			return x.ApplyResult
		}
	}
	return nil
}

func (x *NodeMessage) GetQuarantineReport() *QuarantineReport {
	if x != nil {
		if x, ok := x.Body.(*NodeMessage_QuarantineReport); ok {
			return x.QuarantineReport
		}
	}
	return nil
}

func (x *NodeMessage) GetRevocationAck() *RevocationAck {
	if x != nil {
		if x, ok := x.Body.(*NodeMessage_RevocationAck); ok {
			return x.RevocationAck
		}
	}
	return nil
}

func (x *NodeMessage) GetAcmeAck() *AcmeAck {
	if x != nil {
		if x, ok := x.Body.(*NodeMessage_AcmeAck); ok {
			return x.AcmeAck
		}
	}
	return nil
}

func (x *NodeMessage) GetLearnedIp() *LearnedIP {
	if x != nil {
		if x, ok := x.Body.(*NodeMessage_LearnedIp); ok {
			return x.LearnedIp
		}
	}
	return nil
}

func (x *NodeMessage) GetBlockUnblockRequest() *BlockUnblockRequest {
	if x != nil {
		if x, ok := x.Body.(*NodeMessage_BlockUnblockRequest); ok {
			return x.BlockUnblockRequest
		}
	}
	return nil
}

func (x *NodeMessage) GetBlockKeyRequest() *BlockKeyRequest {
	if x != nil {
		if x, ok := x.Body.(*NodeMessage_BlockKeyRequest); ok {
			return x.BlockKeyRequest
		}
	}
	return nil
}

func (x *NodeMessage) GetDomainTestResult() *DomainTestResult {
	if x != nil {
		if x, ok := x.Body.(*NodeMessage_DomainTestResult); ok {
			return x.DomainTestResult
		}
	}
	return nil
}

type isNodeMessage_Body interface {
	isNodeMessage_Body()
}

type NodeMessage_Heartbeat struct {
	Heartbeat *Heartbeat `protobuf:"bytes,1,opt,name=heartbeat,proto3,oneof"`
}

type NodeMessage_ApplyResult struct {
	ApplyResult *ApplyResult `protobuf:"bytes,2,opt,name=apply_result,json=applyResult,proto3,oneof"`
}

type NodeMessage_QuarantineReport struct {
	QuarantineReport *QuarantineReport `protobuf:"bytes,3,opt,name=quarantine_report,json=quarantineReport,proto3,oneof"`
}

type NodeMessage_RevocationAck struct {
	RevocationAck *RevocationAck `protobuf:"bytes,4,opt,name=revocation_ack,json=revocationAck,proto3,oneof"`
}

type NodeMessage_AcmeAck struct {
	AcmeAck *AcmeAck `protobuf:"bytes,5,opt,name=acme_ack,json=acmeAck,proto3,oneof"`
}

type NodeMessage_LearnedIp struct {
	LearnedIp *LearnedIP `protobuf:"bytes,6,opt,name=learned_ip,json=learnedIp,proto3,oneof"`
}

type NodeMessage_BlockUnblockRequest struct {
	BlockUnblockRequest *BlockUnblockRequest `protobuf:"bytes,8,opt,name=block_unblock_request,json=blockUnblockRequest,proto3,oneof"`
}

type NodeMessage_BlockKeyRequest struct {
	BlockKeyRequest *BlockKeyRequest `protobuf:"bytes,9,opt,name=block_key_request,json=blockKeyRequest,proto3,oneof"`
}

type NodeMessage_DomainTestResult struct {
	DomainTestResult *DomainTestResult `protobuf:"bytes,10,opt,name=domain_test_result,json=domainTestResult,proto3,oneof"`
}

func (*NodeMessage_Heartbeat) isNodeMessage_Body() {}

func (*NodeMessage_ApplyResult) isNodeMessage_Body() {}

func (*NodeMessage_QuarantineReport) isNodeMessage_Body() {}

func (*NodeMessage_RevocationAck) isNodeMessage_Body() {}

func (*NodeMessage_AcmeAck) isNodeMessage_Body() {}

func (*NodeMessage_LearnedIp) isNodeMessage_Body() {}

func (*NodeMessage_BlockUnblockRequest) isNodeMessage_Body() {}

func (*NodeMessage_BlockKeyRequest) isNodeMessage_Body() {}

func (*NodeMessage_DomainTestResult) isNodeMessage_Body() {}

type Heartbeat struct {
	state          protoimpl.MessageState `protogen:"open.v1"`
	NodeTime       int64                  `protobuf:"varint,1,opt,name=node_time,json=nodeTime,proto3" json:"node_time,omitempty"`
	AppliedSeq     uint64                 `protobuf:"varint,2,opt,name=applied_seq,json=appliedSeq,proto3" json:"applied_seq,omitempty"`
	CatalogVersion uint64                 `protobuf:"varint,3,opt,name=catalog_version,json=catalogVersion,proto3" json:"catalog_version,omitempty"`
	NodeVersion    string                 `protobuf:"bytes,4,opt,name=node_version,json=nodeVersion,proto3" json:"node_version,omitempty"`
	XrayVersion    string                 `protobuf:"bytes,5,opt,name=xray_version,json=xrayVersion,proto3" json:"xray_version,omitempty"`
	UnboundVersion string                 `protobuf:"bytes,6,opt,name=unbound_version,json=unboundVersion,proto3" json:"unbound_version,omitempty"`
	BlobMajorMax   uint32                 `protobuf:"varint,7,opt,name=blob_major_max,json=blobMajorMax,proto3" json:"blob_major_max,omitempty"`
	Isolated       bool                   `protobuf:"varint,8,opt,name=isolated,proto3" json:"isolated,omitempty"`
	Quarantined    uint32                 `protobuf:"varint,9,opt,name=quarantined,proto3" json:"quarantined,omitempty"`
	Upstreams      []*UpstreamHealth      `protobuf:"bytes,10,rep,name=upstreams,proto3" json:"upstreams,omitempty"`
	Locations      []*LocationHealth      `protobuf:"bytes,11,rep,name=locations,proto3" json:"locations,omitempty"`
	PeerView       []byte                 `protobuf:"bytes,12,opt,name=peer_view,json=peerView,proto3" json:"peer_view,omitempty"`

	NodeConfigVersion uint64 `protobuf:"varint,13,opt,name=node_config_version,json=nodeConfigVersion,proto3" json:"node_config_version,omitempty"`
	Qps               uint32 `protobuf:"varint,14,opt,name=qps,proto3" json:"qps,omitempty"`
	CacheHitPermille  uint32 `protobuf:"varint,15,opt,name=cache_hit_permille,json=cacheHitPermille,proto3" json:"cache_hit_permille,omitempty"`

	XrayConfigs []*XrayConfigState `protobuf:"bytes,16,rep,name=xray_configs,json=xrayConfigs,proto3" json:"xray_configs,omitempty"`
	Proxy       *ProxyState        `protobuf:"bytes,17,opt,name=proxy,proto3" json:"proxy,omitempty"`
	Faults      []NodeFault        `protobuf:"varint,18,rep,packed,name=faults,proto3,enum=ctrlz.hub.v1.NodeFault" json:"faults,omitempty"`
	XrayUpgrade *XrayUpgradeState  `protobuf:"bytes,19,opt,name=xray_upgrade,json=xrayUpgrade,proto3" json:"xray_upgrade,omitempty"`
	BindError   BindError          `protobuf:"varint,20,opt,name=bind_error,json=bindError,proto3,enum=ctrlz.hub.v1.BindError" json:"bind_error,omitempty"`

	SpoolBytes       uint64 `protobuf:"varint,21,opt,name=spool_bytes,json=spoolBytes,proto3" json:"spool_bytes,omitempty"`
	SpoolDroppedRows uint64 `protobuf:"varint,22,opt,name=spool_dropped_rows,json=spoolDroppedRows,proto3" json:"spool_dropped_rows,omitempty"`

	Bundles        []*BundleReport `protobuf:"bytes,23,rep,name=bundles,proto3" json:"bundles,omitempty"`
	RootVersion    uint64          `protobuf:"varint,24,opt,name=root_version,json=rootVersion,proto3" json:"root_version,omitempty"`
	RootZone       *RootZoneReport `protobuf:"bytes,25,opt,name=root_zone,json=rootZone,proto3" json:"root_zone,omitempty"`
	RebootRequired bool            `protobuf:"varint,26,opt,name=reboot_required,json=rebootRequired,proto3" json:"reboot_required,omitempty"`
	OsVersion      string          `protobuf:"bytes,27,opt,name=os_version,json=osVersion,proto3" json:"os_version,omitempty"`
	unknownFields  protoimpl.UnknownFields
	sizeCache      protoimpl.SizeCache
}

func (x *Heartbeat) Reset() {
	*x = Heartbeat{}
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[10]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *Heartbeat) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*Heartbeat) ProtoMessage() {}

func (x *Heartbeat) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[10]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*Heartbeat) Descriptor() ([]byte, []int) {
	return file_ctrlz_hub_v1_hub_proto_rawDescGZIP(), []int{10}
}

func (x *Heartbeat) GetNodeTime() int64 {
	if x != nil {
		return x.NodeTime
	}
	return 0
}

func (x *Heartbeat) GetAppliedSeq() uint64 {
	if x != nil {
		return x.AppliedSeq
	}
	return 0
}

func (x *Heartbeat) GetCatalogVersion() uint64 {
	if x != nil {
		return x.CatalogVersion
	}
	return 0
}

func (x *Heartbeat) GetNodeVersion() string {
	if x != nil {
		return x.NodeVersion
	}
	return ""
}

func (x *Heartbeat) GetXrayVersion() string {
	if x != nil {
		return x.XrayVersion
	}
	return ""
}

func (x *Heartbeat) GetUnboundVersion() string {
	if x != nil {
		return x.UnboundVersion
	}
	return ""
}

func (x *Heartbeat) GetBlobMajorMax() uint32 {
	if x != nil {
		return x.BlobMajorMax
	}
	return 0
}

func (x *Heartbeat) GetIsolated() bool {
	if x != nil {
		return x.Isolated
	}
	return false
}

func (x *Heartbeat) GetQuarantined() uint32 {
	if x != nil {
		return x.Quarantined
	}
	return 0
}

func (x *Heartbeat) GetUpstreams() []*UpstreamHealth {
	if x != nil {
		return x.Upstreams
	}
	return nil
}

func (x *Heartbeat) GetLocations() []*LocationHealth {
	if x != nil {
		return x.Locations
	}
	return nil
}

func (x *Heartbeat) GetPeerView() []byte {
	if x != nil {
		return x.PeerView
	}
	return nil
}

func (x *Heartbeat) GetNodeConfigVersion() uint64 {
	if x != nil {
		return x.NodeConfigVersion
	}
	return 0
}

func (x *Heartbeat) GetQps() uint32 {
	if x != nil {
		return x.Qps
	}
	return 0
}

func (x *Heartbeat) GetCacheHitPermille() uint32 {
	if x != nil {
		return x.CacheHitPermille
	}
	return 0
}

func (x *Heartbeat) GetXrayConfigs() []*XrayConfigState {
	if x != nil {
		return x.XrayConfigs
	}
	return nil
}

func (x *Heartbeat) GetProxy() *ProxyState {
	if x != nil {
		return x.Proxy
	}
	return nil
}

func (x *Heartbeat) GetFaults() []NodeFault {
	if x != nil {
		return x.Faults
	}
	return nil
}

func (x *Heartbeat) GetXrayUpgrade() *XrayUpgradeState {
	if x != nil {
		return x.XrayUpgrade
	}
	return nil
}

func (x *Heartbeat) GetBindError() BindError {
	if x != nil {
		return x.BindError
	}
	return BindError_BIND_ERROR_UNSPECIFIED
}

func (x *Heartbeat) GetSpoolBytes() uint64 {
	if x != nil {
		return x.SpoolBytes
	}
	return 0
}

func (x *Heartbeat) GetSpoolDroppedRows() uint64 {
	if x != nil {
		return x.SpoolDroppedRows
	}
	return 0
}

func (x *Heartbeat) GetBundles() []*BundleReport {
	if x != nil {
		return x.Bundles
	}
	return nil
}

func (x *Heartbeat) GetRootVersion() uint64 {
	if x != nil {
		return x.RootVersion
	}
	return 0
}

func (x *Heartbeat) GetRootZone() *RootZoneReport {
	if x != nil {
		return x.RootZone
	}
	return nil
}

func (x *Heartbeat) GetRebootRequired() bool {
	if x != nil {
		return x.RebootRequired
	}
	return false
}

func (x *Heartbeat) GetOsVersion() string {
	if x != nil {
		return x.OsVersion
	}
	return ""
}

type BundleReport struct {
	state            protoimpl.MessageState `protogen:"open.v1"`
	Kind             v1.Kind                `protobuf:"varint,1,opt,name=kind,proto3,enum=ctrlz.sign.v1.Kind" json:"kind,omitempty"`
	Version          uint64                 `protobuf:"varint,2,opt,name=version,proto3" json:"version,omitempty"`
	State            BundleReportState      `protobuf:"varint,3,opt,name=state,proto3,enum=ctrlz.hub.v1.BundleReportState" json:"state,omitempty"`
	Code             string                 `protobuf:"bytes,4,opt,name=code,proto3" json:"code,omitempty"`
	InstalledVersion uint64                 `protobuf:"varint,5,opt,name=installed_version,json=installedVersion,proto3" json:"installed_version,omitempty"`
	unknownFields    protoimpl.UnknownFields
	sizeCache        protoimpl.SizeCache
}

func (x *BundleReport) Reset() {
	*x = BundleReport{}
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[11]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *BundleReport) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*BundleReport) ProtoMessage() {}

func (x *BundleReport) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[11]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*BundleReport) Descriptor() ([]byte, []int) {
	return file_ctrlz_hub_v1_hub_proto_rawDescGZIP(), []int{11}
}

func (x *BundleReport) GetKind() v1.Kind {
	if x != nil {
		return x.Kind
	}
	return v1.Kind(0)
}

func (x *BundleReport) GetVersion() uint64 {
	if x != nil {
		return x.Version
	}
	return 0
}

func (x *BundleReport) GetState() BundleReportState {
	if x != nil {
		return x.State
	}
	return BundleReportState_BUNDLE_REPORT_STATE_UNSPECIFIED
}

func (x *BundleReport) GetCode() string {
	if x != nil {
		return x.Code
	}
	return ""
}

func (x *BundleReport) GetInstalledVersion() uint64 {
	if x != nil {
		return x.InstalledVersion
	}
	return 0
}

type RootZoneReport struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	State         RootZoneState          `protobuf:"varint,1,opt,name=state,proto3,enum=ctrlz.hub.v1.RootZoneState" json:"state,omitempty"`
	Serial        uint32                 `protobuf:"varint,2,opt,name=serial,proto3" json:"serial,omitempty"`
	ExpiresAt     int64                  `protobuf:"varint,3,opt,name=expires_at,json=expiresAt,proto3" json:"expires_at,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *RootZoneReport) Reset() {
	*x = RootZoneReport{}
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[12]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *RootZoneReport) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*RootZoneReport) ProtoMessage() {}

func (x *RootZoneReport) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[12]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*RootZoneReport) Descriptor() ([]byte, []int) {
	return file_ctrlz_hub_v1_hub_proto_rawDescGZIP(), []int{12}
}

func (x *RootZoneReport) GetState() RootZoneState {
	if x != nil {
		return x.State
	}
	return RootZoneState_ROOT_ZONE_STATE_UNSPECIFIED
}

func (x *RootZoneReport) GetSerial() uint32 {
	if x != nil {
		return x.Serial
	}
	return 0
}

func (x *RootZoneReport) GetExpiresAt() int64 {
	if x != nil {
		return x.ExpiresAt
	}
	return 0
}

type WantedBundle struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	Kind          v1.Kind                `protobuf:"varint,1,opt,name=kind,proto3,enum=ctrlz.sign.v1.Kind" json:"kind,omitempty"`
	Version       uint64                 `protobuf:"varint,2,opt,name=version,proto3" json:"version,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *WantedBundle) Reset() {
	*x = WantedBundle{}
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[13]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *WantedBundle) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*WantedBundle) ProtoMessage() {}

func (x *WantedBundle) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[13]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*WantedBundle) Descriptor() ([]byte, []int) {
	return file_ctrlz_hub_v1_hub_proto_rawDescGZIP(), []int{13}
}

func (x *WantedBundle) GetKind() v1.Kind {
	if x != nil {
		return x.Kind
	}
	return v1.Kind(0)
}

func (x *WantedBundle) GetVersion() uint64 {
	if x != nil {
		return x.Version
	}
	return 0
}

type XrayConfigState struct {
	state          protoimpl.MessageState `protogen:"open.v1"`
	Id             []byte                 `protobuf:"bytes,1,opt,name=id,proto3" json:"id,omitempty"`
	FragmentSha256 []byte                 `protobuf:"bytes,2,opt,name=fragment_sha256,json=fragmentSha256,proto3" json:"fragment_sha256,omitempty"`
	State          XrayConfigStateKind    `protobuf:"varint,3,opt,name=state,proto3,enum=ctrlz.hub.v1.XrayConfigStateKind" json:"state,omitempty"`
	Error          string                 `protobuf:"bytes,4,opt,name=error,proto3" json:"error,omitempty"`
	Healthy        bool                   `protobuf:"varint,5,opt,name=healthy,proto3" json:"healthy,omitempty"`
	LatencyMs      uint32                 `protobuf:"varint,6,opt,name=latency_ms,json=latencyMs,proto3" json:"latency_ms,omitempty"`
	unknownFields  protoimpl.UnknownFields
	sizeCache      protoimpl.SizeCache
}

func (x *XrayConfigState) Reset() {
	*x = XrayConfigState{}
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[14]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *XrayConfigState) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*XrayConfigState) ProtoMessage() {}

func (x *XrayConfigState) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[14]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*XrayConfigState) Descriptor() ([]byte, []int) {
	return file_ctrlz_hub_v1_hub_proto_rawDescGZIP(), []int{14}
}

func (x *XrayConfigState) GetId() []byte {
	if x != nil {
		return x.Id
	}
	return nil
}

func (x *XrayConfigState) GetFragmentSha256() []byte {
	if x != nil {
		return x.FragmentSha256
	}
	return nil
}

func (x *XrayConfigState) GetState() XrayConfigStateKind {
	if x != nil {
		return x.State
	}
	return XrayConfigStateKind_XRAY_CONFIG_STATE_KIND_UNSPECIFIED
}

func (x *XrayConfigState) GetError() string {
	if x != nil {
		return x.Error
	}
	return ""
}

func (x *XrayConfigState) GetHealthy() bool {
	if x != nil {
		return x.Healthy
	}
	return false
}

func (x *XrayConfigState) GetLatencyMs() uint32 {
	if x != nil {
		return x.LatencyMs
	}
	return 0
}

type ProxyState struct {
	state           protoimpl.MessageState `protogen:"open.v1"`
	Listening       bool                   `protobuf:"varint,1,opt,name=listening,proto3" json:"listening,omitempty"`
	OpenConnections uint32                 `protobuf:"varint,2,opt,name=open_connections,json=openConnections,proto3" json:"open_connections,omitempty"`
	unknownFields   protoimpl.UnknownFields
	sizeCache       protoimpl.SizeCache
}

func (x *ProxyState) Reset() {
	*x = ProxyState{}
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[15]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *ProxyState) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*ProxyState) ProtoMessage() {}

func (x *ProxyState) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[15]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*ProxyState) Descriptor() ([]byte, []int) {
	return file_ctrlz_hub_v1_hub_proto_rawDescGZIP(), []int{15}
}

func (x *ProxyState) GetListening() bool {
	if x != nil {
		return x.Listening
	}
	return false
}

func (x *ProxyState) GetOpenConnections() uint32 {
	if x != nil {
		return x.OpenConnections
	}
	return 0
}

type XrayUpgradeState struct {
	state     protoimpl.MessageState `protogen:"open.v1"`
	Fetched   string                 `protobuf:"bytes,1,opt,name=fetched,proto3" json:"fetched,omitempty"`
	Version   string                 `protobuf:"bytes,2,opt,name=version,proto3" json:"version,omitempty"`
	Ok        bool                   `protobuf:"varint,3,opt,name=ok,proto3" json:"ok,omitempty"`
	FailedIds [][]byte               `protobuf:"bytes,4,rep,name=failed_ids,json=failedIds,proto3" json:"failed_ids,omitempty"`

	Blocked       bool `protobuf:"varint,5,opt,name=blocked,proto3" json:"blocked,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *XrayUpgradeState) Reset() {
	*x = XrayUpgradeState{}
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[16]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *XrayUpgradeState) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*XrayUpgradeState) ProtoMessage() {}

func (x *XrayUpgradeState) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[16]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*XrayUpgradeState) Descriptor() ([]byte, []int) {
	return file_ctrlz_hub_v1_hub_proto_rawDescGZIP(), []int{16}
}

func (x *XrayUpgradeState) GetFetched() string {
	if x != nil {
		return x.Fetched
	}
	return ""
}

func (x *XrayUpgradeState) GetVersion() string {
	if x != nil {
		return x.Version
	}
	return ""
}

func (x *XrayUpgradeState) GetOk() bool {
	if x != nil {
		return x.Ok
	}
	return false
}

func (x *XrayUpgradeState) GetFailedIds() [][]byte {
	if x != nil {
		return x.FailedIds
	}
	return nil
}

func (x *XrayUpgradeState) GetBlocked() bool {
	if x != nil {
		return x.Blocked
	}
	return false
}

type PeerView struct {
	state            protoimpl.MessageState `protogen:"open.v1"`
	PairTableVersion uint64                 `protobuf:"varint,1,opt,name=pair_table_version,json=pairTableVersion,proto3" json:"pair_table_version,omitempty"`
	Peers            []*PeerProbe           `protobuf:"bytes,2,rep,name=peers,proto3" json:"peers,omitempty"`
	LastRefusal      PushRefusal            `protobuf:"varint,3,opt,name=last_refusal,json=lastRefusal,proto3,enum=ctrlz.hub.v1.PushRefusal" json:"last_refusal,omitempty"`
	Refusals         uint64                 `protobuf:"varint,4,opt,name=refusals,proto3" json:"refusals,omitempty"`
	unknownFields    protoimpl.UnknownFields
	sizeCache        protoimpl.SizeCache
}

func (x *PeerView) Reset() {
	*x = PeerView{}
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[17]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *PeerView) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*PeerView) ProtoMessage() {}

func (x *PeerView) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[17]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*PeerView) Descriptor() ([]byte, []int) {
	return file_ctrlz_hub_v1_hub_proto_rawDescGZIP(), []int{17}
}

func (x *PeerView) GetPairTableVersion() uint64 {
	if x != nil {
		return x.PairTableVersion
	}
	return 0
}

func (x *PeerView) GetPeers() []*PeerProbe {
	if x != nil {
		return x.Peers
	}
	return nil
}

func (x *PeerView) GetLastRefusal() PushRefusal {
	if x != nil {
		return x.LastRefusal
	}
	return PushRefusal_PUSH_REFUSAL_UNSPECIFIED
}

func (x *PeerView) GetRefusals() uint64 {
	if x != nil {
		return x.Refusals
	}
	return 0
}

type PeerProbe struct {
	state  protoimpl.MessageState `protogen:"open.v1"`
	NodeId []byte                 `protobuf:"bytes,1,opt,name=node_id,json=nodeId,proto3" json:"node_id,omitempty"`
	Known  bool                   `protobuf:"varint,2,opt,name=known,proto3" json:"known,omitempty"`
	Down   bool                   `protobuf:"varint,3,opt,name=down,proto3" json:"down,omitempty"`

	ProxyKnown    bool `protobuf:"varint,4,opt,name=proxy_known,json=proxyKnown,proto3" json:"proxy_known,omitempty"`
	ProxyDown     bool `protobuf:"varint,5,opt,name=proxy_down,json=proxyDown,proto3" json:"proxy_down,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *PeerProbe) Reset() {
	*x = PeerProbe{}
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[18]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *PeerProbe) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*PeerProbe) ProtoMessage() {}

func (x *PeerProbe) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[18]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*PeerProbe) Descriptor() ([]byte, []int) {
	return file_ctrlz_hub_v1_hub_proto_rawDescGZIP(), []int{18}
}

func (x *PeerProbe) GetNodeId() []byte {
	if x != nil {
		return x.NodeId
	}
	return nil
}

func (x *PeerProbe) GetKnown() bool {
	if x != nil {
		return x.Known
	}
	return false
}

func (x *PeerProbe) GetDown() bool {
	if x != nil {
		return x.Down
	}
	return false
}

func (x *PeerProbe) GetProxyKnown() bool {
	if x != nil {
		return x.ProxyKnown
	}
	return false
}

func (x *PeerProbe) GetProxyDown() bool {
	if x != nil {
		return x.ProxyDown
	}
	return false
}

type UpstreamHealth struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	Id            []byte                 `protobuf:"bytes,1,opt,name=id,proto3" json:"id,omitempty"`
	Healthy       bool                   `protobuf:"varint,2,opt,name=healthy,proto3" json:"healthy,omitempty"`
	LatencyMs     uint32                 `protobuf:"varint,3,opt,name=latency_ms,json=latencyMs,proto3" json:"latency_ms,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *UpstreamHealth) Reset() {
	*x = UpstreamHealth{}
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[19]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *UpstreamHealth) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*UpstreamHealth) ProtoMessage() {}

func (x *UpstreamHealth) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[19]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*UpstreamHealth) Descriptor() ([]byte, []int) {
	return file_ctrlz_hub_v1_hub_proto_rawDescGZIP(), []int{19}
}

func (x *UpstreamHealth) GetId() []byte {
	if x != nil {
		return x.Id
	}
	return nil
}

func (x *UpstreamHealth) GetHealthy() bool {
	if x != nil {
		return x.Healthy
	}
	return false
}

func (x *UpstreamHealth) GetLatencyMs() uint32 {
	if x != nil {
		return x.LatencyMs
	}
	return 0
}

type LocationHealth struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	Location      uint32                 `protobuf:"varint,1,opt,name=location,proto3" json:"location,omitempty"`
	Healthy       bool                   `protobuf:"varint,2,opt,name=healthy,proto3" json:"healthy,omitempty"`
	LatencyMs     uint32                 `protobuf:"varint,3,opt,name=latency_ms,json=latencyMs,proto3" json:"latency_ms,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *LocationHealth) Reset() {
	*x = LocationHealth{}
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[20]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *LocationHealth) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*LocationHealth) ProtoMessage() {}

func (x *LocationHealth) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[20]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*LocationHealth) Descriptor() ([]byte, []int) {
	return file_ctrlz_hub_v1_hub_proto_rawDescGZIP(), []int{20}
}

func (x *LocationHealth) GetLocation() uint32 {
	if x != nil {
		return x.Location
	}
	return 0
}

func (x *LocationHealth) GetHealthy() bool {
	if x != nil {
		return x.Healthy
	}
	return false
}

func (x *LocationHealth) GetLatencyMs() uint32 {
	if x != nil {
		return x.LatencyMs
	}
	return 0
}

type ApplyResult struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	Seq           uint64                 `protobuf:"varint,1,opt,name=seq,proto3" json:"seq,omitempty"`
	Ok            bool                   `protobuf:"varint,2,opt,name=ok,proto3" json:"ok,omitempty"`
	Quarantined   uint32                 `protobuf:"varint,3,opt,name=quarantined,proto3" json:"quarantined,omitempty"`
	ApplyMs       uint32                 `protobuf:"varint,4,opt,name=apply_ms,json=applyMs,proto3" json:"apply_ms,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *ApplyResult) Reset() {
	*x = ApplyResult{}
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[21]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *ApplyResult) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*ApplyResult) ProtoMessage() {}

func (x *ApplyResult) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[21]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*ApplyResult) Descriptor() ([]byte, []int) {
	return file_ctrlz_hub_v1_hub_proto_rawDescGZIP(), []int{21}
}

func (x *ApplyResult) GetSeq() uint64 {
	if x != nil {
		return x.Seq
	}
	return 0
}

func (x *ApplyResult) GetOk() bool {
	if x != nil {
		return x.Ok
	}
	return false
}

func (x *ApplyResult) GetQuarantined() uint32 {
	if x != nil {
		return x.Quarantined
	}
	return 0
}

func (x *ApplyResult) GetApplyMs() uint32 {
	if x != nil {
		return x.ApplyMs
	}
	return 0
}

type QuarantineReport struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	Seq           uint64                 `protobuf:"varint,1,opt,name=seq,proto3" json:"seq,omitempty"`
	Scope         Scope                  `protobuf:"varint,2,opt,name=scope,proto3,enum=ctrlz.hub.v1.Scope" json:"scope,omitempty"`
	Item          []byte                 `protobuf:"bytes,3,opt,name=item,proto3" json:"item,omitempty"`
	Reason        string                 `protobuf:"bytes,4,opt,name=reason,proto3" json:"reason,omitempty"`
	Section       string                 `protobuf:"bytes,5,opt,name=section,proto3" json:"section,omitempty"`
	Offset        uint64                 `protobuf:"varint,6,opt,name=offset,proto3" json:"offset,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *QuarantineReport) Reset() {
	*x = QuarantineReport{}
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[22]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *QuarantineReport) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*QuarantineReport) ProtoMessage() {}

func (x *QuarantineReport) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[22]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*QuarantineReport) Descriptor() ([]byte, []int) {
	return file_ctrlz_hub_v1_hub_proto_rawDescGZIP(), []int{22}
}

func (x *QuarantineReport) GetSeq() uint64 {
	if x != nil {
		return x.Seq
	}
	return 0
}

func (x *QuarantineReport) GetScope() Scope {
	if x != nil {
		return x.Scope
	}
	return Scope_SCOPE_UNSPECIFIED
}

func (x *QuarantineReport) GetItem() []byte {
	if x != nil {
		return x.Item
	}
	return nil
}

func (x *QuarantineReport) GetReason() string {
	if x != nil {
		return x.Reason
	}
	return ""
}

func (x *QuarantineReport) GetSection() string {
	if x != nil {
		return x.Section
	}
	return ""
}

func (x *QuarantineReport) GetOffset() uint64 {
	if x != nil {
		return x.Offset
	}
	return 0
}

type RevocationAck struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	RevSeq        uint64                 `protobuf:"varint,1,opt,name=rev_seq,json=revSeq,proto3" json:"rev_seq,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *RevocationAck) Reset() {
	*x = RevocationAck{}
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[23]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *RevocationAck) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*RevocationAck) ProtoMessage() {}

func (x *RevocationAck) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[23]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*RevocationAck) Descriptor() ([]byte, []int) {
	return file_ctrlz_hub_v1_hub_proto_rawDescGZIP(), []int{23}
}

func (x *RevocationAck) GetRevSeq() uint64 {
	if x != nil {
		return x.RevSeq
	}
	return 0
}

type AcmeAck struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	TokenId       []byte                 `protobuf:"bytes,1,opt,name=token_id,json=tokenId,proto3" json:"token_id,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *AcmeAck) Reset() {
	*x = AcmeAck{}
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[24]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *AcmeAck) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*AcmeAck) ProtoMessage() {}

func (x *AcmeAck) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[24]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*AcmeAck) Descriptor() ([]byte, []int) {
	return file_ctrlz_hub_v1_hub_proto_rawDescGZIP(), []int{24}
}

func (x *AcmeAck) GetTokenId() []byte {
	if x != nil {
		return x.TokenId
	}
	return nil
}

type LearnedIP struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	EndpointId    []byte                 `protobuf:"bytes,1,opt,name=endpoint_id,json=endpointId,proto3" json:"endpoint_id,omitempty"`
	SourceIp      []byte                 `protobuf:"bytes,2,opt,name=source_ip,json=sourceIp,proto3" json:"source_ip,omitempty"`
	Protocol      v11.Protocol           `protobuf:"varint,3,opt,name=protocol,proto3,enum=ctrlz.common.v1.Protocol" json:"protocol,omitempty"`
	ObservedAt    int64                  `protobuf:"varint,4,opt,name=observed_at,json=observedAt,proto3" json:"observed_at,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *LearnedIP) Reset() {
	*x = LearnedIP{}
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[25]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *LearnedIP) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*LearnedIP) ProtoMessage() {}

func (x *LearnedIP) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[25]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*LearnedIP) Descriptor() ([]byte, []int) {
	return file_ctrlz_hub_v1_hub_proto_rawDescGZIP(), []int{25}
}

func (x *LearnedIP) GetEndpointId() []byte {
	if x != nil {
		return x.EndpointId
	}
	return nil
}

func (x *LearnedIP) GetSourceIp() []byte {
	if x != nil {
		return x.SourceIp
	}
	return nil
}

func (x *LearnedIP) GetProtocol() v11.Protocol {
	if x != nil {
		return x.Protocol
	}
	return v11.Protocol(0)
}

func (x *LearnedIP) GetObservedAt() int64 {
	if x != nil {
		return x.ObservedAt
	}
	return 0
}

type BlockUnblockRequest struct {
	state      protoimpl.MessageState `protogen:"open.v1"`
	EndpointId []byte                 `protobuf:"bytes,1,opt,name=endpoint_id,json=endpointId,proto3" json:"endpoint_id,omitempty"`
	QnameWire  []byte                 `protobuf:"bytes,2,opt,name=qname_wire,json=qnameWire,proto3" json:"qname_wire,omitempty"`
	Message    string                 `protobuf:"bytes,3,opt,name=message,proto3" json:"message,omitempty"`
	At         int64                  `protobuf:"varint,4,opt,name=at,proto3" json:"at,omitempty"`

	ProfileId     []byte `protobuf:"bytes,5,opt,name=profile_id,json=profileId,proto3" json:"profile_id,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *BlockUnblockRequest) Reset() {
	*x = BlockUnblockRequest{}
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[26]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *BlockUnblockRequest) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*BlockUnblockRequest) ProtoMessage() {}

func (x *BlockUnblockRequest) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[26]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*BlockUnblockRequest) Descriptor() ([]byte, []int) {
	return file_ctrlz_hub_v1_hub_proto_rawDescGZIP(), []int{26}
}

func (x *BlockUnblockRequest) GetEndpointId() []byte {
	if x != nil {
		return x.EndpointId
	}
	return nil
}

func (x *BlockUnblockRequest) GetQnameWire() []byte {
	if x != nil {
		return x.QnameWire
	}
	return nil
}

func (x *BlockUnblockRequest) GetMessage() string {
	if x != nil {
		return x.Message
	}
	return ""
}

func (x *BlockUnblockRequest) GetAt() int64 {
	if x != nil {
		return x.At
	}
	return 0
}

func (x *BlockUnblockRequest) GetProfileId() []byte {
	if x != nil {
		return x.ProfileId
	}
	return nil
}

type BlockKeyRequest struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	EndpointId    []byte                 `protobuf:"bytes,1,opt,name=endpoint_id,json=endpointId,proto3" json:"endpoint_id,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *BlockKeyRequest) Reset() {
	*x = BlockKeyRequest{}
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[27]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *BlockKeyRequest) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*BlockKeyRequest) ProtoMessage() {}

func (x *BlockKeyRequest) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[27]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*BlockKeyRequest) Descriptor() ([]byte, []int) {
	return file_ctrlz_hub_v1_hub_proto_rawDescGZIP(), []int{27}
}

func (x *BlockKeyRequest) GetEndpointId() []byte {
	if x != nil {
		return x.EndpointId
	}
	return nil
}

type HubMessage struct {
	state protoimpl.MessageState `protogen:"open.v1"`

	Body          isHubMessage_Body `protobuf_oneof:"body"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *HubMessage) Reset() {
	*x = HubMessage{}
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[28]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *HubMessage) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*HubMessage) ProtoMessage() {}

func (x *HubMessage) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[28]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*HubMessage) Descriptor() ([]byte, []int) {
	return file_ctrlz_hub_v1_hub_proto_rawDescGZIP(), []int{28}
}

func (x *HubMessage) GetBody() isHubMessage_Body {
	if x != nil {
		return x.Body
	}
	return nil
}

func (x *HubMessage) GetHeadNotice() *HeadNotice {
	if x != nil {
		if x, ok := x.Body.(*HubMessage_HeadNotice); ok {
			return x.HeadNotice
		}
	}
	return nil
}

func (x *HubMessage) GetRevocation() *v12.Revocation {
	if x != nil {
		if x, ok := x.Body.(*HubMessage_Revocation); ok {
			return x.Revocation
		}
	}
	return nil
}

func (x *HubMessage) GetNodeConfig() *NodeConfig {
	if x != nil {
		if x, ok := x.Body.(*HubMessage_NodeConfig); ok {
			return x.NodeConfig
		}
	}
	return nil
}

func (x *HubMessage) GetCertBundle() *CertBundle {
	if x != nil {
		if x, ok := x.Body.(*HubMessage_CertBundle); ok {
			return x.CertBundle
		}
	}
	return nil
}

func (x *HubMessage) GetAcmeChallenge() *AcmeChallenge {
	if x != nil {
		if x, ok := x.Body.(*HubMessage_AcmeChallenge); ok {
			return x.AcmeChallenge
		}
	}
	return nil
}

func (x *HubMessage) GetServerTime() *ServerTime {
	if x != nil {
		if x, ok := x.Body.(*HubMessage_ServerTime); ok {
			return x.ServerTime
		}
	}
	return nil
}

func (x *HubMessage) GetPairTable() *v1.Envelope {
	if x != nil {
		if x, ok := x.Body.(*HubMessage_PairTable); ok {
			return x.PairTable
		}
	}
	return nil
}

func (x *HubMessage) GetFreeDnsOff() *FreeDnsOff {
	if x != nil {
		if x, ok := x.Body.(*HubMessage_FreeDnsOff); ok {
			return x.FreeDnsOff
		}
	}
	return nil
}

func (x *HubMessage) GetRoleHold() *RoleHold {
	if x != nil {
		if x, ok := x.Body.(*HubMessage_RoleHold); ok {
			return x.RoleHold
		}
	}
	return nil
}

func (x *HubMessage) GetDomainTest() *DomainTest {
	if x != nil {
		if x, ok := x.Body.(*HubMessage_DomainTest); ok {
			return x.DomainTest
		}
	}
	return nil
}

type isHubMessage_Body interface {
	isHubMessage_Body()
}

type HubMessage_HeadNotice struct {
	HeadNotice *HeadNotice `protobuf:"bytes,1,opt,name=head_notice,json=headNotice,proto3,oneof"`
}

type HubMessage_Revocation struct {
	Revocation *v12.Revocation `protobuf:"bytes,2,opt,name=revocation,proto3,oneof"`
}

type HubMessage_NodeConfig struct {
	NodeConfig *NodeConfig `protobuf:"bytes,3,opt,name=node_config,json=nodeConfig,proto3,oneof"`
}

type HubMessage_CertBundle struct {
	CertBundle *CertBundle `protobuf:"bytes,4,opt,name=cert_bundle,json=certBundle,proto3,oneof"`
}

type HubMessage_AcmeChallenge struct {
	AcmeChallenge *AcmeChallenge `protobuf:"bytes,5,opt,name=acme_challenge,json=acmeChallenge,proto3,oneof"`
}

type HubMessage_ServerTime struct {
	ServerTime *ServerTime `protobuf:"bytes,6,opt,name=server_time,json=serverTime,proto3,oneof"`
}

type HubMessage_PairTable struct {
	PairTable *v1.Envelope `protobuf:"bytes,7,opt,name=pair_table,json=pairTable,proto3,oneof"`
}

type HubMessage_FreeDnsOff struct {
	FreeDnsOff *FreeDnsOff `protobuf:"bytes,8,opt,name=free_dns_off,json=freeDnsOff,proto3,oneof"`
}

type HubMessage_RoleHold struct {
	RoleHold *RoleHold `protobuf:"bytes,9,opt,name=role_hold,json=roleHold,proto3,oneof"`
}

type HubMessage_DomainTest struct {
	DomainTest *DomainTest `protobuf:"bytes,10,opt,name=domain_test,json=domainTest,proto3,oneof"`
}

func (*HubMessage_HeadNotice) isHubMessage_Body() {}

func (*HubMessage_Revocation) isHubMessage_Body() {}

func (*HubMessage_NodeConfig) isHubMessage_Body() {}

func (*HubMessage_CertBundle) isHubMessage_Body() {}

func (*HubMessage_AcmeChallenge) isHubMessage_Body() {}

func (*HubMessage_ServerTime) isHubMessage_Body() {}

func (*HubMessage_PairTable) isHubMessage_Body() {}

func (*HubMessage_FreeDnsOff) isHubMessage_Body() {}

func (*HubMessage_RoleHold) isHubMessage_Body() {}

func (*HubMessage_DomainTest) isHubMessage_Body() {}

type FreeDnsOff struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	Version       uint64                 `protobuf:"varint,1,opt,name=version,proto3" json:"version,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *FreeDnsOff) Reset() {
	*x = FreeDnsOff{}
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[29]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *FreeDnsOff) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*FreeDnsOff) ProtoMessage() {}

func (x *FreeDnsOff) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[29]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*FreeDnsOff) Descriptor() ([]byte, []int) {
	return file_ctrlz_hub_v1_hub_proto_rawDescGZIP(), []int{29}
}

func (x *FreeDnsOff) GetVersion() uint64 {
	if x != nil {
		return x.Version
	}
	return 0
}

type RoleHold struct {
	state           protoimpl.MessageState `protogen:"open.v1"`
	Held            bool                   `protobuf:"varint,1,opt,name=held,proto3" json:"held,omitempty"`
	RoleAddrsSha256 []byte                 `protobuf:"bytes,2,opt,name=role_addrs_sha256,json=roleAddrsSha256,proto3" json:"role_addrs_sha256,omitempty"`
	unknownFields   protoimpl.UnknownFields
	sizeCache       protoimpl.SizeCache
}

func (x *RoleHold) Reset() {
	*x = RoleHold{}
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[30]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *RoleHold) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*RoleHold) ProtoMessage() {}

func (x *RoleHold) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[30]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*RoleHold) Descriptor() ([]byte, []int) {
	return file_ctrlz_hub_v1_hub_proto_rawDescGZIP(), []int{30}
}

func (x *RoleHold) GetHeld() bool {
	if x != nil {
		return x.Held
	}
	return false
}

func (x *RoleHold) GetRoleAddrsSha256() []byte {
	if x != nil {
		return x.RoleAddrsSha256
	}
	return nil
}

type HeadNotice struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	Seq           uint64                 `protobuf:"varint,1,opt,name=seq,proto3" json:"seq,omitempty"`
	Class         v11.EntryClass         `protobuf:"varint,2,opt,name=class,proto3,enum=ctrlz.common.v1.EntryClass" json:"class,omitempty"`
	Release       bool                   `protobuf:"varint,3,opt,name=release,proto3" json:"release,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *HeadNotice) Reset() {
	*x = HeadNotice{}
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[31]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *HeadNotice) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*HeadNotice) ProtoMessage() {}

func (x *HeadNotice) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[31]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*HeadNotice) Descriptor() ([]byte, []int) {
	return file_ctrlz_hub_v1_hub_proto_rawDescGZIP(), []int{31}
}

func (x *HeadNotice) GetSeq() uint64 {
	if x != nil {
		return x.Seq
	}
	return 0
}

func (x *HeadNotice) GetClass() v11.EntryClass {
	if x != nil {
		return x.Class
	}
	return v11.EntryClass(0)
}

func (x *HeadNotice) GetRelease() bool {
	if x != nil {
		return x.Release
	}
	return false
}

type CertBundle struct {
	state      protoimpl.MessageState `protogen:"open.v1"`
	Kind       v1.Kind                `protobuf:"varint,1,opt,name=kind,proto3,enum=ctrlz.sign.v1.Kind" json:"kind,omitempty"`
	WrappedKey []byte                 `protobuf:"bytes,2,opt,name=wrapped_key,json=wrappedKey,proto3" json:"wrapped_key,omitempty"`
	ChainPem   []byte                 `protobuf:"bytes,3,opt,name=chain_pem,json=chainPem,proto3" json:"chain_pem,omitempty"`
	NotAfter   int64                  `protobuf:"varint,4,opt,name=not_after,json=notAfter,proto3" json:"not_after,omitempty"`

	Use CertUse `protobuf:"varint,5,opt,name=use,proto3,enum=ctrlz.hub.v1.CertUse" json:"use,omitempty"`

	AccountHash    []byte `protobuf:"bytes,6,opt,name=account_hash,json=accountHash,proto3" json:"account_hash,omitempty"`
	BlockRootEpoch []byte `protobuf:"bytes,7,opt,name=block_root_epoch,json=blockRootEpoch,proto3" json:"block_root_epoch,omitempty"`
	unknownFields  protoimpl.UnknownFields
	sizeCache      protoimpl.SizeCache
}

func (x *CertBundle) Reset() {
	*x = CertBundle{}
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[32]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *CertBundle) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*CertBundle) ProtoMessage() {}

func (x *CertBundle) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[32]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*CertBundle) Descriptor() ([]byte, []int) {
	return file_ctrlz_hub_v1_hub_proto_rawDescGZIP(), []int{32}
}

func (x *CertBundle) GetKind() v1.Kind {
	if x != nil {
		return x.Kind
	}
	return v1.Kind(0)
}

func (x *CertBundle) GetWrappedKey() []byte {
	if x != nil {
		return x.WrappedKey
	}
	return nil
}

func (x *CertBundle) GetChainPem() []byte {
	if x != nil {
		return x.ChainPem
	}
	return nil
}

func (x *CertBundle) GetNotAfter() int64 {
	if x != nil {
		return x.NotAfter
	}
	return 0
}

func (x *CertBundle) GetUse() CertUse {
	if x != nil {
		return x.Use
	}
	return CertUse_CERT_USE_UNSPECIFIED
}

func (x *CertBundle) GetAccountHash() []byte {
	if x != nil {
		return x.AccountHash
	}
	return nil
}

func (x *CertBundle) GetBlockRootEpoch() []byte {
	if x != nil {
		return x.BlockRootEpoch
	}
	return nil
}

type AcmeChallenge struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	TokenId       []byte                 `protobuf:"bytes,1,opt,name=token_id,json=tokenId,proto3" json:"token_id,omitempty"`
	Fqdn          string                 `protobuf:"bytes,2,opt,name=fqdn,proto3" json:"fqdn,omitempty"`
	Value         string                 `protobuf:"bytes,3,opt,name=value,proto3" json:"value,omitempty"`
	ExpiresAt     int64                  `protobuf:"varint,4,opt,name=expires_at,json=expiresAt,proto3" json:"expires_at,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *AcmeChallenge) Reset() {
	*x = AcmeChallenge{}
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[33]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *AcmeChallenge) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*AcmeChallenge) ProtoMessage() {}

func (x *AcmeChallenge) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[33]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*AcmeChallenge) Descriptor() ([]byte, []int) {
	return file_ctrlz_hub_v1_hub_proto_rawDescGZIP(), []int{33}
}

func (x *AcmeChallenge) GetTokenId() []byte {
	if x != nil {
		return x.TokenId
	}
	return nil
}

func (x *AcmeChallenge) GetFqdn() string {
	if x != nil {
		return x.Fqdn
	}
	return ""
}

func (x *AcmeChallenge) GetValue() string {
	if x != nil {
		return x.Value
	}
	return ""
}

func (x *AcmeChallenge) GetExpiresAt() int64 {
	if x != nil {
		return x.ExpiresAt
	}
	return 0
}

type ServerTime struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	Now           int64                  `protobuf:"varint,1,opt,name=now,proto3" json:"now,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *ServerTime) Reset() {
	*x = ServerTime{}
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[34]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *ServerTime) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*ServerTime) ProtoMessage() {}

func (x *ServerTime) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[34]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*ServerTime) Descriptor() ([]byte, []int) {
	return file_ctrlz_hub_v1_hub_proto_rawDescGZIP(), []int{34}
}

func (x *ServerTime) GetNow() int64 {
	if x != nil {
		return x.Now
	}
	return 0
}

type NodeConfig struct {
	state             protoimpl.MessageState `protogen:"open.v1"`
	Version           uint64                 `protobuf:"varint,1,opt,name=version,proto3" json:"version,omitempty"`
	DnsBindIp         []byte                 `protobuf:"bytes,2,opt,name=dns_bind_ip,json=dnsBindIp,proto3" json:"dns_bind_ip,omitempty"`
	DnsAdvertisedIp   []byte                 `protobuf:"bytes,3,opt,name=dns_advertised_ip,json=dnsAdvertisedIp,proto3" json:"dns_advertised_ip,omitempty"`
	ProxyBindIp       []byte                 `protobuf:"bytes,4,opt,name=proxy_bind_ip,json=proxyBindIp,proto3" json:"proxy_bind_ip,omitempty"`
	ProxyAdvertisedIp []byte                 `protobuf:"bytes,5,opt,name=proxy_advertised_ip,json=proxyAdvertisedIp,proto3" json:"proxy_advertised_ip,omitempty"`
	Zones             []string               `protobuf:"bytes,6,rep,name=zones,proto3" json:"zones,omitempty"`
	PanelHostnames    []string               `protobuf:"bytes,7,rep,name=panel_hostnames,json=panelHostnames,proto3" json:"panel_hostnames,omitempty"`
	Mode              v11.ResolveMode        `protobuf:"varint,8,opt,name=mode,proto3,enum=ctrlz.common.v1.ResolveMode" json:"mode,omitempty"`
	Upstreams         []*Upstream            `protobuf:"bytes,9,rep,name=upstreams,proto3" json:"upstreams,omitempty"`
	Groups            []*UpstreamGroup       `protobuf:"bytes,10,rep,name=groups,proto3" json:"groups,omitempty"`
	Rules             []*ResolverRule        `protobuf:"bytes,11,rep,name=rules,proto3" json:"rules,omitempty"`
	SpoolPublicKey    []byte                 `protobuf:"bytes,13,opt,name=spool_public_key,json=spoolPublicKey,proto3" json:"spool_public_key,omitempty"`
	XraySchemaVersion string                 `protobuf:"bytes,14,opt,name=xray_schema_version,json=xraySchemaVersion,proto3" json:"xray_schema_version,omitempty"`
	XrayConfigs       []*XrayConfig          `protobuf:"bytes,15,rep,name=xray_configs,json=xrayConfigs,proto3" json:"xray_configs,omitempty"`

	GrantWidth     GrantWidth `protobuf:"varint,16,opt,name=grant_width,json=grantWidth,proto3,enum=ctrlz.hub.v1.GrantWidth" json:"grant_width,omitempty"`
	ProbeUrls      []string   `protobuf:"bytes,17,rep,name=probe_urls,json=probeUrls,proto3" json:"probe_urls,omitempty"`
	BlockRootEpoch []byte     `protobuf:"bytes,19,opt,name=block_root_epoch,json=blockRootEpoch,proto3" json:"block_root_epoch,omitempty"`

	FreeBindIp       []byte `protobuf:"bytes,20,opt,name=free_bind_ip,json=freeBindIp,proto3" json:"free_bind_ip,omitempty"`
	FreeAdvertisedIp []byte `protobuf:"bytes,21,opt,name=free_advertised_ip,json=freeAdvertisedIp,proto3" json:"free_advertised_ip,omitempty"`

	RootChain [][]byte `protobuf:"bytes,23,rep,name=root_chain,json=rootChain,proto3" json:"root_chain,omitempty"`

	WantedBundles []*WantedBundle `protobuf:"bytes,24,rep,name=wanted_bundles,json=wantedBundles,proto3" json:"wanted_bundles,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *NodeConfig) Reset() {
	*x = NodeConfig{}
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[35]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *NodeConfig) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*NodeConfig) ProtoMessage() {}

func (x *NodeConfig) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[35]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*NodeConfig) Descriptor() ([]byte, []int) {
	return file_ctrlz_hub_v1_hub_proto_rawDescGZIP(), []int{35}
}

func (x *NodeConfig) GetVersion() uint64 {
	if x != nil {
		return x.Version
	}
	return 0
}

func (x *NodeConfig) GetDnsBindIp() []byte {
	if x != nil {
		return x.DnsBindIp
	}
	return nil
}

func (x *NodeConfig) GetDnsAdvertisedIp() []byte {
	if x != nil {
		return x.DnsAdvertisedIp
	}
	return nil
}

func (x *NodeConfig) GetProxyBindIp() []byte {
	if x != nil {
		return x.ProxyBindIp
	}
	return nil
}

func (x *NodeConfig) GetProxyAdvertisedIp() []byte {
	if x != nil {
		return x.ProxyAdvertisedIp
	}
	return nil
}

func (x *NodeConfig) GetZones() []string {
	if x != nil {
		return x.Zones
	}
	return nil
}

func (x *NodeConfig) GetPanelHostnames() []string {
	if x != nil {
		return x.PanelHostnames
	}
	return nil
}

func (x *NodeConfig) GetMode() v11.ResolveMode {
	if x != nil {
		return x.Mode
	}
	return v11.ResolveMode(0)
}

func (x *NodeConfig) GetUpstreams() []*Upstream {
	if x != nil {
		return x.Upstreams
	}
	return nil
}

func (x *NodeConfig) GetGroups() []*UpstreamGroup {
	if x != nil {
		return x.Groups
	}
	return nil
}

func (x *NodeConfig) GetRules() []*ResolverRule {
	if x != nil {
		return x.Rules
	}
	return nil
}

func (x *NodeConfig) GetSpoolPublicKey() []byte {
	if x != nil {
		return x.SpoolPublicKey
	}
	return nil
}

func (x *NodeConfig) GetXraySchemaVersion() string {
	if x != nil {
		return x.XraySchemaVersion
	}
	return ""
}

func (x *NodeConfig) GetXrayConfigs() []*XrayConfig {
	if x != nil {
		return x.XrayConfigs
	}
	return nil
}

func (x *NodeConfig) GetGrantWidth() GrantWidth {
	if x != nil {
		return x.GrantWidth
	}
	return GrantWidth_GRANT_WIDTH_UNSPECIFIED
}

func (x *NodeConfig) GetProbeUrls() []string {
	if x != nil {
		return x.ProbeUrls
	}
	return nil
}

func (x *NodeConfig) GetBlockRootEpoch() []byte {
	if x != nil {
		return x.BlockRootEpoch
	}
	return nil
}

func (x *NodeConfig) GetFreeBindIp() []byte {
	if x != nil {
		return x.FreeBindIp
	}
	return nil
}

func (x *NodeConfig) GetFreeAdvertisedIp() []byte {
	if x != nil {
		return x.FreeAdvertisedIp
	}
	return nil
}

func (x *NodeConfig) GetRootChain() [][]byte {
	if x != nil {
		return x.RootChain
	}
	return nil
}

func (x *NodeConfig) GetWantedBundles() []*WantedBundle {
	if x != nil {
		return x.WantedBundles
	}
	return nil
}

type Upstream struct {
	state           protoimpl.MessageState `protogen:"open.v1"`
	Id              []byte                 `protobuf:"bytes,1,opt,name=id,proto3" json:"id,omitempty"`
	Kind            v11.UpstreamKind       `protobuf:"varint,2,opt,name=kind,proto3,enum=ctrlz.common.v1.UpstreamKind" json:"kind,omitempty"`
	Address         string                 `protobuf:"bytes,3,opt,name=address,proto3" json:"address,omitempty"`
	BootstrapIp     []byte                 `protobuf:"bytes,4,opt,name=bootstrap_ip,json=bootstrapIp,proto3" json:"bootstrap_ip,omitempty"`
	TlsName         string                 `protobuf:"bytes,5,opt,name=tls_name,json=tlsName,proto3" json:"tls_name,omitempty"`
	TimeoutMs       uint32                 `protobuf:"varint,6,opt,name=timeout_ms,json=timeoutMs,proto3" json:"timeout_ms,omitempty"`
	HealthIntervalS uint32                 `protobuf:"varint,7,opt,name=health_interval_s,json=healthIntervalS,proto3" json:"health_interval_s,omitempty"`
	Trusted         bool                   `protobuf:"varint,8,opt,name=trusted,proto3" json:"trusted,omitempty"`
	ViaLocation     uint32                 `protobuf:"varint,9,opt,name=via_location,json=viaLocation,proto3" json:"via_location,omitempty"`
	unknownFields   protoimpl.UnknownFields
	sizeCache       protoimpl.SizeCache
}

func (x *Upstream) Reset() {
	*x = Upstream{}
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[36]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *Upstream) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*Upstream) ProtoMessage() {}

func (x *Upstream) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[36]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*Upstream) Descriptor() ([]byte, []int) {
	return file_ctrlz_hub_v1_hub_proto_rawDescGZIP(), []int{36}
}

func (x *Upstream) GetId() []byte {
	if x != nil {
		return x.Id
	}
	return nil
}

func (x *Upstream) GetKind() v11.UpstreamKind {
	if x != nil {
		return x.Kind
	}
	return v11.UpstreamKind(0)
}

func (x *Upstream) GetAddress() string {
	if x != nil {
		return x.Address
	}
	return ""
}

func (x *Upstream) GetBootstrapIp() []byte {
	if x != nil {
		return x.BootstrapIp
	}
	return nil
}

func (x *Upstream) GetTlsName() string {
	if x != nil {
		return x.TlsName
	}
	return ""
}

func (x *Upstream) GetTimeoutMs() uint32 {
	if x != nil {
		return x.TimeoutMs
	}
	return 0
}

func (x *Upstream) GetHealthIntervalS() uint32 {
	if x != nil {
		return x.HealthIntervalS
	}
	return 0
}

func (x *Upstream) GetTrusted() bool {
	if x != nil {
		return x.Trusted
	}
	return false
}

func (x *Upstream) GetViaLocation() uint32 {
	if x != nil {
		return x.ViaLocation
	}
	return 0
}

type UpstreamGroup struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	Name          string                 `protobuf:"bytes,1,opt,name=name,proto3" json:"name,omitempty"`
	UpstreamIds   [][]byte               `protobuf:"bytes,2,rep,name=upstream_ids,json=upstreamIds,proto3" json:"upstream_ids,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *UpstreamGroup) Reset() {
	*x = UpstreamGroup{}
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[37]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *UpstreamGroup) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*UpstreamGroup) ProtoMessage() {}

func (x *UpstreamGroup) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[37]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*UpstreamGroup) Descriptor() ([]byte, []int) {
	return file_ctrlz_hub_v1_hub_proto_rawDescGZIP(), []int{37}
}

func (x *UpstreamGroup) GetName() string {
	if x != nil {
		return x.Name
	}
	return ""
}

func (x *UpstreamGroup) GetUpstreamIds() [][]byte {
	if x != nil {
		return x.UpstreamIds
	}
	return nil
}

type ResolverRule struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	Order         uint32                 `protobuf:"varint,1,opt,name=order,proto3" json:"order,omitempty"`
	MatchType     string                 `protobuf:"bytes,2,opt,name=match_type,json=matchType,proto3" json:"match_type,omitempty"`
	MatchValue    string                 `protobuf:"bytes,3,opt,name=match_value,json=matchValue,proto3" json:"match_value,omitempty"`
	Group         string                 `protobuf:"bytes,4,opt,name=group,proto3" json:"group,omitempty"`
	FinalDefault  bool                   `protobuf:"varint,5,opt,name=final_default,json=finalDefault,proto3" json:"final_default,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *ResolverRule) Reset() {
	*x = ResolverRule{}
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[38]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *ResolverRule) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*ResolverRule) ProtoMessage() {}

func (x *ResolverRule) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[38]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*ResolverRule) Descriptor() ([]byte, []int) {
	return file_ctrlz_hub_v1_hub_proto_rawDescGZIP(), []int{38}
}

func (x *ResolverRule) GetOrder() uint32 {
	if x != nil {
		return x.Order
	}
	return 0
}

func (x *ResolverRule) GetMatchType() string {
	if x != nil {
		return x.MatchType
	}
	return ""
}

func (x *ResolverRule) GetMatchValue() string {
	if x != nil {
		return x.MatchValue
	}
	return ""
}

func (x *ResolverRule) GetGroup() string {
	if x != nil {
		return x.Group
	}
	return ""
}

func (x *ResolverRule) GetFinalDefault() bool {
	if x != nil {
		return x.FinalDefault
	}
	return false
}

type XrayConfig struct {
	state        protoimpl.MessageState `protogen:"open.v1"`
	Id           []byte                 `protobuf:"bytes,1,opt,name=id,proto3" json:"id,omitempty"`
	Location     uint32                 `protobuf:"varint,2,opt,name=location,proto3" json:"location,omitempty"`
	Tag          string                 `protobuf:"bytes,3,opt,name=tag,proto3" json:"tag,omitempty"`
	Priority     uint32                 `protobuf:"varint,4,opt,name=priority,proto3" json:"priority,omitempty"`
	Enabled      bool                   `protobuf:"varint,5,opt,name=enabled,proto3" json:"enabled,omitempty"`
	FragmentJson []byte                 `protobuf:"bytes,6,opt,name=fragment_json,json=fragmentJson,proto3" json:"fragment_json,omitempty"`

	AcceptedUnknown []string `protobuf:"bytes,7,rep,name=accepted_unknown,json=acceptedUnknown,proto3" json:"accepted_unknown,omitempty"`
	unknownFields   protoimpl.UnknownFields
	sizeCache       protoimpl.SizeCache
}

func (x *XrayConfig) Reset() {
	*x = XrayConfig{}
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[39]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *XrayConfig) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*XrayConfig) ProtoMessage() {}

func (x *XrayConfig) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[39]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*XrayConfig) Descriptor() ([]byte, []int) {
	return file_ctrlz_hub_v1_hub_proto_rawDescGZIP(), []int{39}
}

func (x *XrayConfig) GetId() []byte {
	if x != nil {
		return x.Id
	}
	return nil
}

func (x *XrayConfig) GetLocation() uint32 {
	if x != nil {
		return x.Location
	}
	return 0
}

func (x *XrayConfig) GetTag() string {
	if x != nil {
		return x.Tag
	}
	return ""
}

func (x *XrayConfig) GetPriority() uint32 {
	if x != nil {
		return x.Priority
	}
	return 0
}

func (x *XrayConfig) GetEnabled() bool {
	if x != nil {
		return x.Enabled
	}
	return false
}

func (x *XrayConfig) GetFragmentJson() []byte {
	if x != nil {
		return x.FragmentJson
	}
	return nil
}

func (x *XrayConfig) GetAcceptedUnknown() []string {
	if x != nil {
		return x.AcceptedUnknown
	}
	return nil
}

type DomainTest struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	TestId        []byte                 `protobuf:"bytes,1,opt,name=test_id,json=testId,proto3" json:"test_id,omitempty"`
	EndpointId    []byte                 `protobuf:"bytes,2,opt,name=endpoint_id,json=endpointId,proto3" json:"endpoint_id,omitempty"`
	ClientLabel   string                 `protobuf:"bytes,3,opt,name=client_label,json=clientLabel,proto3" json:"client_label,omitempty"`
	QnameWire     []byte                 `protobuf:"bytes,4,opt,name=qname_wire,json=qnameWire,proto3" json:"qname_wire,omitempty"`
	Qtype         uint32                 `protobuf:"varint,5,opt,name=qtype,proto3" json:"qtype,omitempty"`
	SourceIp      []byte                 `protobuf:"bytes,6,opt,name=source_ip,json=sourceIp,proto3" json:"source_ip,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *DomainTest) Reset() {
	*x = DomainTest{}
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[40]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *DomainTest) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*DomainTest) ProtoMessage() {}

func (x *DomainTest) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[40]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*DomainTest) Descriptor() ([]byte, []int) {
	return file_ctrlz_hub_v1_hub_proto_rawDescGZIP(), []int{40}
}

func (x *DomainTest) GetTestId() []byte {
	if x != nil {
		return x.TestId
	}
	return nil
}

func (x *DomainTest) GetEndpointId() []byte {
	if x != nil {
		return x.EndpointId
	}
	return nil
}

func (x *DomainTest) GetClientLabel() string {
	if x != nil {
		return x.ClientLabel
	}
	return ""
}

func (x *DomainTest) GetQnameWire() []byte {
	if x != nil {
		return x.QnameWire
	}
	return nil
}

func (x *DomainTest) GetQtype() uint32 {
	if x != nil {
		return x.Qtype
	}
	return 0
}

func (x *DomainTest) GetSourceIp() []byte {
	if x != nil {
		return x.SourceIp
	}
	return nil
}

type DomainTestResult struct {
	state          protoimpl.MessageState `protogen:"open.v1"`
	TestId         []byte                 `protobuf:"bytes,1,opt,name=test_id,json=testId,proto3" json:"test_id,omitempty"`
	Error          string                 `protobuf:"bytes,2,opt,name=error,proto3" json:"error,omitempty"`
	Rcode          uint32                 `protobuf:"varint,3,opt,name=rcode,proto3" json:"rcode,omitempty"`
	Rd             bool                   `protobuf:"varint,4,opt,name=rd,proto3" json:"rd,omitempty"`
	Ra             bool                   `protobuf:"varint,5,opt,name=ra,proto3" json:"ra,omitempty"`
	Ad             bool                   `protobuf:"varint,6,opt,name=ad,proto3" json:"ad,omitempty"`
	Cd             bool                   `protobuf:"varint,7,opt,name=cd,proto3" json:"cd,omitempty"`
	Answers        []*DomainTestAnswer    `protobuf:"bytes,8,rep,name=answers,proto3" json:"answers,omitempty"`
	Action         v11.Action             `protobuf:"varint,9,opt,name=action,proto3,enum=ctrlz.common.v1.Action" json:"action,omitempty"`
	Stage          v11.Stage              `protobuf:"varint,10,opt,name=stage,proto3,enum=ctrlz.common.v1.Stage" json:"stage,omitempty"`
	DecisionRef    string                 `protobuf:"bytes,11,opt,name=decision_ref,json=decisionRef,proto3" json:"decision_ref,omitempty"`
	Slot           uint32                 `protobuf:"varint,12,opt,name=slot,proto3" json:"slot,omitempty"`
	Location       uint32                 `protobuf:"varint,13,opt,name=location,proto3" json:"location,omitempty"`
	Flags          []string               `protobuf:"bytes,14,rep,name=flags,proto3" json:"flags,omitempty"`
	TrafficCat     uint32                 `protobuf:"varint,15,opt,name=traffic_cat,json=trafficCat,proto3" json:"traffic_cat,omitempty"`
	Trace          []*DomainTestTrace     `protobuf:"bytes,16,rep,name=trace,proto3" json:"trace,omitempty"`
	ConfigSeq      uint64                 `protobuf:"varint,17,opt,name=config_seq,json=configSeq,proto3" json:"config_seq,omitempty"`
	CatalogVersion uint64                 `protobuf:"varint,18,opt,name=catalog_version,json=catalogVersion,proto3" json:"catalog_version,omitempty"`
	LatencyUs      uint32                 `protobuf:"varint,19,opt,name=latency_us,json=latencyUs,proto3" json:"latency_us,omitempty"`
	unknownFields  protoimpl.UnknownFields
	sizeCache      protoimpl.SizeCache
}

func (x *DomainTestResult) Reset() {
	*x = DomainTestResult{}
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[41]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *DomainTestResult) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*DomainTestResult) ProtoMessage() {}

func (x *DomainTestResult) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[41]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*DomainTestResult) Descriptor() ([]byte, []int) {
	return file_ctrlz_hub_v1_hub_proto_rawDescGZIP(), []int{41}
}

func (x *DomainTestResult) GetTestId() []byte {
	if x != nil {
		return x.TestId
	}
	return nil
}

func (x *DomainTestResult) GetError() string {
	if x != nil {
		return x.Error
	}
	return ""
}

func (x *DomainTestResult) GetRcode() uint32 {
	if x != nil {
		return x.Rcode
	}
	return 0
}

func (x *DomainTestResult) GetRd() bool {
	if x != nil {
		return x.Rd
	}
	return false
}

func (x *DomainTestResult) GetRa() bool {
	if x != nil {
		return x.Ra
	}
	return false
}

func (x *DomainTestResult) GetAd() bool {
	if x != nil {
		return x.Ad
	}
	return false
}

func (x *DomainTestResult) GetCd() bool {
	if x != nil {
		return x.Cd
	}
	return false
}

func (x *DomainTestResult) GetAnswers() []*DomainTestAnswer {
	if x != nil {
		return x.Answers
	}
	return nil
}

func (x *DomainTestResult) GetAction() v11.Action {
	if x != nil {
		return x.Action
	}
	return v11.Action(0)
}

func (x *DomainTestResult) GetStage() v11.Stage {
	if x != nil {
		return x.Stage
	}
	return v11.Stage(0)
}

func (x *DomainTestResult) GetDecisionRef() string {
	if x != nil {
		return x.DecisionRef
	}
	return ""
}

func (x *DomainTestResult) GetSlot() uint32 {
	if x != nil {
		return x.Slot
	}
	return 0
}

func (x *DomainTestResult) GetLocation() uint32 {
	if x != nil {
		return x.Location
	}
	return 0
}

func (x *DomainTestResult) GetFlags() []string {
	if x != nil {
		return x.Flags
	}
	return nil
}

func (x *DomainTestResult) GetTrafficCat() uint32 {
	if x != nil {
		return x.TrafficCat
	}
	return 0
}

func (x *DomainTestResult) GetTrace() []*DomainTestTrace {
	if x != nil {
		return x.Trace
	}
	return nil
}

func (x *DomainTestResult) GetConfigSeq() uint64 {
	if x != nil {
		return x.ConfigSeq
	}
	return 0
}

func (x *DomainTestResult) GetCatalogVersion() uint64 {
	if x != nil {
		return x.CatalogVersion
	}
	return 0
}

func (x *DomainTestResult) GetLatencyUs() uint32 {
	if x != nil {
		return x.LatencyUs
	}
	return 0
}

type DomainTestAnswer struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	Type          string                 `protobuf:"bytes,1,opt,name=type,proto3" json:"type,omitempty"`
	Ttl           uint32                 `protobuf:"varint,2,opt,name=ttl,proto3" json:"ttl,omitempty"`
	Data          string                 `protobuf:"bytes,3,opt,name=data,proto3" json:"data,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *DomainTestAnswer) Reset() {
	*x = DomainTestAnswer{}
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[42]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *DomainTestAnswer) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*DomainTestAnswer) ProtoMessage() {}

func (x *DomainTestAnswer) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[42]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*DomainTestAnswer) Descriptor() ([]byte, []int) {
	return file_ctrlz_hub_v1_hub_proto_rawDescGZIP(), []int{42}
}

func (x *DomainTestAnswer) GetType() string {
	if x != nil {
		return x.Type
	}
	return ""
}

func (x *DomainTestAnswer) GetTtl() uint32 {
	if x != nil {
		return x.Ttl
	}
	return 0
}

func (x *DomainTestAnswer) GetData() string {
	if x != nil {
		return x.Data
	}
	return ""
}

type DomainTestTrace struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	Level         uint32                 `protobuf:"varint,1,opt,name=level,proto3" json:"level,omitempty"`
	Stage         v11.Stage              `protobuf:"varint,2,opt,name=stage,proto3,enum=ctrlz.common.v1.Stage" json:"stage,omitempty"`
	Slot          uint32                 `protobuf:"varint,3,opt,name=slot,proto3" json:"slot,omitempty"`
	Hit           bool                   `protobuf:"varint,4,opt,name=hit,proto3" json:"hit,omitempty"`
	Detail        string                 `protobuf:"bytes,5,opt,name=detail,proto3" json:"detail,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *DomainTestTrace) Reset() {
	*x = DomainTestTrace{}
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[43]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *DomainTestTrace) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*DomainTestTrace) ProtoMessage() {}

func (x *DomainTestTrace) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_hub_v1_hub_proto_msgTypes[43]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*DomainTestTrace) Descriptor() ([]byte, []int) {
	return file_ctrlz_hub_v1_hub_proto_rawDescGZIP(), []int{43}
}

func (x *DomainTestTrace) GetLevel() uint32 {
	if x != nil {
		return x.Level
	}
	return 0
}

func (x *DomainTestTrace) GetStage() v11.Stage {
	if x != nil {
		return x.Stage
	}
	return v11.Stage(0)
}

func (x *DomainTestTrace) GetSlot() uint32 {
	if x != nil {
		return x.Slot
	}
	return 0
}

func (x *DomainTestTrace) GetHit() bool {
	if x != nil {
		return x.Hit
	}
	return false
}

func (x *DomainTestTrace) GetDetail() string {
	if x != nil {
		return x.Detail
	}
	return ""
}

var File_ctrlz_hub_v1_hub_proto protoreflect.FileDescriptor

const file_ctrlz_hub_v1_hub_proto_rawDesc = "" +
	"\n" +
	"\x16ctrlz/hub/v1/hub.proto\x12\fctrlz.hub.v1\x1a\x1cctrlz/common/v1/common.proto\x1a\x1cctrlz/policy/v1/policy.proto\x1a\x18ctrlz/sign/v1/sign.proto\x1a\"ctrlz/telemetry/v1/telemetry.proto\"H\n" +
	"\x13FetchEntriesRequest\x12\x1b\n" +
	"\tafter_seq\x18\x01 \x01(\x04R\bafterSeq\x12\x14\n" +
	"\x05limit\x18\x02 \x01(\rR\x05limit\"_\n" +
	"\vStoredEntry\x12\x10\n" +
	"\x03seq\x18\x01 \x01(\x04R\x03seq\x12\x1d\n" +
	"\n" +
	"entry_hash\x18\x02 \x01(\fR\tentryHash\x12\x1f\n" +
	"\ventry_bytes\x18\x03 \x01(\fR\n" +
	"entryBytes\"\x10\n" +
	"\x0eGetHeadRequest\">\n" +
	"\x10FetchBlobRequest\x12\x12\n" +
	"\x04hash\x18\x01 \x01(\fR\x04hash\x12\x16\n" +
	"\x06offset\x18\x02 \x01(\x04R\x06offset\"K\n" +
	"\tBlobChunk\x12\x16\n" +
	"\x06offset\x18\x01 \x01(\x04R\x06offset\x12\x12\n" +
	"\x04data\x18\x02 \x01(\fR\x04data\x12\x12\n" +
	"\x04last\x18\x03 \x01(\bR\x04last\"6\n" +
	"\x12GetSnapshotRequest\x12 \n" +
	"\fat_least_seq\x18\x01 \x01(\x04R\n" +
	"atLeastSeq\"\x83\x01\n" +
	"\x12FetchBundleRequest\x12'\n" +
	"\x04kind\x18\x01 \x01(\x0e2\x13.ctrlz.sign.v1.KindR\x04kind\x12\x18\n" +
	"\aversion\x18\x02 \x01(\x04R\aversion\x12\x12\n" +
	"\x04path\x18\x03 \x01(\tR\x04path\x12\x16\n" +
	"\x06offset\x18\x04 \x01(\x04R\x06offset\"+\n" +
	"\x10RenewCertRequest\x12\x17\n" +
	"\acsr_der\x18\x01 \x01(\fR\x06csrDer\"P\n" +
	"\x11RenewCertResponse\x12\x19\n" +
	"\bcert_der\x18\x01 \x01(\fR\acertDer\x12 \n" +
	"\fca_chain_der\x18\x02 \x03(\fR\n" +
	"caChainDer\"\xa0\x05\n" +
	"\vNodeMessage\x127\n" +
	"\theartbeat\x18\x01 \x01(\v2\x17.ctrlz.hub.v1.HeartbeatH\x00R\theartbeat\x12>\n" +
	"\fapply_result\x18\x02 \x01(\v2\x19.ctrlz.hub.v1.ApplyResultH\x00R\vapplyResult\x12M\n" +
	"\x11quarantine_report\x18\x03 \x01(\v2\x1e.ctrlz.hub.v1.QuarantineReportH\x00R\x10quarantineReport\x12D\n" +
	"\x0erevocation_ack\x18\x04 \x01(\v2\x1b.ctrlz.hub.v1.RevocationAckH\x00R\rrevocationAck\x122\n" +
	"\bacme_ack\x18\x05 \x01(\v2\x15.ctrlz.hub.v1.AcmeAckH\x00R\aacmeAck\x128\n" +
	"\n" +
	"learned_ip\x18\x06 \x01(\v2\x17.ctrlz.hub.v1.LearnedIPH\x00R\tlearnedIp\x12W\n" +
	"\x15block_unblock_request\x18\b \x01(\v2!.ctrlz.hub.v1.BlockUnblockRequestH\x00R\x13blockUnblockRequest\x12K\n" +
	"\x11block_key_request\x18\t \x01(\v2\x1d.ctrlz.hub.v1.BlockKeyRequestH\x00R\x0fblockKeyRequest\x12N\n" +
	"\x12domain_test_result\x18\n" +
	" \x01(\v2\x1e.ctrlz.hub.v1.DomainTestResultH\x00R\x10domainTestResultB\x06\n" +
	"\x04bodyJ\x04\b\a\x10\bR\x11proof_observation\"\x93\t\n" +
	"\tHeartbeat\x12\x1b\n" +
	"\tnode_time\x18\x01 \x01(\x03R\bnodeTime\x12\x1f\n" +
	"\vapplied_seq\x18\x02 \x01(\x04R\n" +
	"appliedSeq\x12'\n" +
	"\x0fcatalog_version\x18\x03 \x01(\x04R\x0ecatalogVersion\x12!\n" +
	"\fnode_version\x18\x04 \x01(\tR\vnodeVersion\x12!\n" +
	"\fxray_version\x18\x05 \x01(\tR\vxrayVersion\x12'\n" +
	"\x0funbound_version\x18\x06 \x01(\tR\x0eunboundVersion\x12$\n" +
	"\x0eblob_major_max\x18\a \x01(\rR\fblobMajorMax\x12\x1a\n" +
	"\bisolated\x18\b \x01(\bR\bisolated\x12 \n" +
	"\vquarantined\x18\t \x01(\rR\vquarantined\x12:\n" +
	"\tupstreams\x18\n" +
	" \x03(\v2\x1c.ctrlz.hub.v1.UpstreamHealthR\tupstreams\x12:\n" +
	"\tlocations\x18\v \x03(\v2\x1c.ctrlz.hub.v1.LocationHealthR\tlocations\x12\x1b\n" +
	"\tpeer_view\x18\f \x01(\fR\bpeerView\x12.\n" +
	"\x13node_config_version\x18\r \x01(\x04R\x11nodeConfigVersion\x12\x10\n" +
	"\x03qps\x18\x0e \x01(\rR\x03qps\x12,\n" +
	"\x12cache_hit_permille\x18\x0f \x01(\rR\x10cacheHitPermille\x12@\n" +
	"\fxray_configs\x18\x10 \x03(\v2\x1d.ctrlz.hub.v1.XrayConfigStateR\vxrayConfigs\x12.\n" +
	"\x05proxy\x18\x11 \x01(\v2\x18.ctrlz.hub.v1.ProxyStateR\x05proxy\x12/\n" +
	"\x06faults\x18\x12 \x03(\x0e2\x17.ctrlz.hub.v1.NodeFaultR\x06faults\x12A\n" +
	"\fxray_upgrade\x18\x13 \x01(\v2\x1e.ctrlz.hub.v1.XrayUpgradeStateR\vxrayUpgrade\x126\n" +
	"\n" +
	"bind_error\x18\x14 \x01(\x0e2\x17.ctrlz.hub.v1.BindErrorR\tbindError\x12\x1f\n" +
	"\vspool_bytes\x18\x15 \x01(\x04R\n" +
	"spoolBytes\x12,\n" +
	"\x12spool_dropped_rows\x18\x16 \x01(\x04R\x10spoolDroppedRows\x124\n" +
	"\abundles\x18\x17 \x03(\v2\x1a.ctrlz.hub.v1.BundleReportR\abundles\x12!\n" +
	"\froot_version\x18\x18 \x01(\x04R\vrootVersion\x129\n" +
	"\troot_zone\x18\x19 \x01(\v2\x1c.ctrlz.hub.v1.RootZoneReportR\brootZone\x12'\n" +
	"\x0freboot_required\x18\x1a \x01(\bR\x0erebootRequired\x12\x1d\n" +
	"\n" +
	"os_version\x18\x1b \x01(\tR\tosVersion\"\xc9\x01\n" +
	"\fBundleReport\x12'\n" +
	"\x04kind\x18\x01 \x01(\x0e2\x13.ctrlz.sign.v1.KindR\x04kind\x12\x18\n" +
	"\aversion\x18\x02 \x01(\x04R\aversion\x125\n" +
	"\x05state\x18\x03 \x01(\x0e2\x1f.ctrlz.hub.v1.BundleReportStateR\x05state\x12\x12\n" +
	"\x04code\x18\x04 \x01(\tR\x04code\x12+\n" +
	"\x11installed_version\x18\x05 \x01(\x04R\x10installedVersion\"z\n" +
	"\x0eRootZoneReport\x121\n" +
	"\x05state\x18\x01 \x01(\x0e2\x1b.ctrlz.hub.v1.RootZoneStateR\x05state\x12\x16\n" +
	"\x06serial\x18\x02 \x01(\rR\x06serial\x12\x1d\n" +
	"\n" +
	"expires_at\x18\x03 \x01(\x03R\texpiresAt\"Q\n" +
	"\fWantedBundle\x12'\n" +
	"\x04kind\x18\x01 \x01(\x0e2\x13.ctrlz.sign.v1.KindR\x04kind\x12\x18\n" +
	"\aversion\x18\x02 \x01(\x04R\aversion\"\xd2\x01\n" +
	"\x0fXrayConfigState\x12\x0e\n" +
	"\x02id\x18\x01 \x01(\fR\x02id\x12'\n" +
	"\x0ffragment_sha256\x18\x02 \x01(\fR\x0efragmentSha256\x127\n" +
	"\x05state\x18\x03 \x01(\x0e2!.ctrlz.hub.v1.XrayConfigStateKindR\x05state\x12\x14\n" +
	"\x05error\x18\x04 \x01(\tR\x05error\x12\x18\n" +
	"\ahealthy\x18\x05 \x01(\bR\ahealthy\x12\x1d\n" +
	"\n" +
	"latency_ms\x18\x06 \x01(\rR\tlatencyMs\"U\n" +
	"\n" +
	"ProxyState\x12\x1c\n" +
	"\tlistening\x18\x01 \x01(\bR\tlistening\x12)\n" +
	"\x10open_connections\x18\x02 \x01(\rR\x0fopenConnections\"\x8f\x01\n" +
	"\x10XrayUpgradeState\x12\x18\n" +
	"\afetched\x18\x01 \x01(\tR\afetched\x12\x18\n" +
	"\aversion\x18\x02 \x01(\tR\aversion\x12\x0e\n" +
	"\x02ok\x18\x03 \x01(\bR\x02ok\x12\x1d\n" +
	"\n" +
	"failed_ids\x18\x04 \x03(\fR\tfailedIds\x12\x18\n" +
	"\ablocked\x18\x05 \x01(\bR\ablocked\"\xc1\x01\n" +
	"\bPeerView\x12,\n" +
	"\x12pair_table_version\x18\x01 \x01(\x04R\x10pairTableVersion\x12-\n" +
	"\x05peers\x18\x02 \x03(\v2\x17.ctrlz.hub.v1.PeerProbeR\x05peers\x12<\n" +
	"\flast_refusal\x18\x03 \x01(\x0e2\x19.ctrlz.hub.v1.PushRefusalR\vlastRefusal\x12\x1a\n" +
	"\brefusals\x18\x04 \x01(\x04R\brefusals\"\x8e\x01\n" +
	"\tPeerProbe\x12\x17\n" +
	"\anode_id\x18\x01 \x01(\fR\x06nodeId\x12\x14\n" +
	"\x05known\x18\x02 \x01(\bR\x05known\x12\x12\n" +
	"\x04down\x18\x03 \x01(\bR\x04down\x12\x1f\n" +
	"\vproxy_known\x18\x04 \x01(\bR\n" +
	"proxyKnown\x12\x1d\n" +
	"\n" +
	"proxy_down\x18\x05 \x01(\bR\tproxyDown\"Y\n" +
	"\x0eUpstreamHealth\x12\x0e\n" +
	"\x02id\x18\x01 \x01(\fR\x02id\x12\x18\n" +
	"\ahealthy\x18\x02 \x01(\bR\ahealthy\x12\x1d\n" +
	"\n" +
	"latency_ms\x18\x03 \x01(\rR\tlatencyMs\"e\n" +
	"\x0eLocationHealth\x12\x1a\n" +
	"\blocation\x18\x01 \x01(\rR\blocation\x12\x18\n" +
	"\ahealthy\x18\x02 \x01(\bR\ahealthy\x12\x1d\n" +
	"\n" +
	"latency_ms\x18\x03 \x01(\rR\tlatencyMs\"l\n" +
	"\vApplyResult\x12\x10\n" +
	"\x03seq\x18\x01 \x01(\x04R\x03seq\x12\x0e\n" +
	"\x02ok\x18\x02 \x01(\bR\x02ok\x12 \n" +
	"\vquarantined\x18\x03 \x01(\rR\vquarantined\x12\x19\n" +
	"\bapply_ms\x18\x04 \x01(\rR\aapplyMs\"\xad\x01\n" +
	"\x10QuarantineReport\x12\x10\n" +
	"\x03seq\x18\x01 \x01(\x04R\x03seq\x12)\n" +
	"\x05scope\x18\x02 \x01(\x0e2\x13.ctrlz.hub.v1.ScopeR\x05scope\x12\x12\n" +
	"\x04item\x18\x03 \x01(\fR\x04item\x12\x16\n" +
	"\x06reason\x18\x04 \x01(\tR\x06reason\x12\x18\n" +
	"\asection\x18\x05 \x01(\tR\asection\x12\x16\n" +
	"\x06offset\x18\x06 \x01(\x04R\x06offset\"(\n" +
	"\rRevocationAck\x12\x17\n" +
	"\arev_seq\x18\x01 \x01(\x04R\x06revSeq\"$\n" +
	"\aAcmeAck\x12\x19\n" +
	"\btoken_id\x18\x01 \x01(\fR\atokenId\"\xa1\x01\n" +
	"\tLearnedIP\x12\x1f\n" +
	"\vendpoint_id\x18\x01 \x01(\fR\n" +
	"endpointId\x12\x1b\n" +
	"\tsource_ip\x18\x02 \x01(\fR\bsourceIp\x125\n" +
	"\bprotocol\x18\x03 \x01(\x0e2\x19.ctrlz.common.v1.ProtocolR\bprotocol\x12\x1f\n" +
	"\vobserved_at\x18\x04 \x01(\x03R\n" +
	"observedAt\"\x9e\x01\n" +
	"\x13BlockUnblockRequest\x12\x1f\n" +
	"\vendpoint_id\x18\x01 \x01(\fR\n" +
	"endpointId\x12\x1d\n" +
	"\n" +
	"qname_wire\x18\x02 \x01(\fR\tqnameWire\x12\x18\n" +
	"\amessage\x18\x03 \x01(\tR\amessage\x12\x0e\n" +
	"\x02at\x18\x04 \x01(\x03R\x02at\x12\x1d\n" +
	"\n" +
	"profile_id\x18\x05 \x01(\fR\tprofileId\"2\n" +
	"\x0fBlockKeyRequest\x12\x1f\n" +
	"\vendpoint_id\x18\x01 \x01(\fR\n" +
	"endpointId\"\xf9\x04\n" +
	"\n" +
	"HubMessage\x12;\n" +
	"\vhead_notice\x18\x01 \x01(\v2\x18.ctrlz.hub.v1.HeadNoticeH\x00R\n" +
	"headNotice\x12=\n" +
	"\n" +
	"revocation\x18\x02 \x01(\v2\x1b.ctrlz.policy.v1.RevocationH\x00R\n" +
	"revocation\x12;\n" +
	"\vnode_config\x18\x03 \x01(\v2\x18.ctrlz.hub.v1.NodeConfigH\x00R\n" +
	"nodeConfig\x12;\n" +
	"\vcert_bundle\x18\x04 \x01(\v2\x18.ctrlz.hub.v1.CertBundleH\x00R\n" +
	"certBundle\x12D\n" +
	"\x0eacme_challenge\x18\x05 \x01(\v2\x1b.ctrlz.hub.v1.AcmeChallengeH\x00R\racmeChallenge\x12;\n" +
	"\vserver_time\x18\x06 \x01(\v2\x18.ctrlz.hub.v1.ServerTimeH\x00R\n" +
	"serverTime\x128\n" +
	"\n" +
	"pair_table\x18\a \x01(\v2\x17.ctrlz.sign.v1.EnvelopeH\x00R\tpairTable\x12<\n" +
	"\ffree_dns_off\x18\b \x01(\v2\x18.ctrlz.hub.v1.FreeDnsOffH\x00R\n" +
	"freeDnsOff\x125\n" +
	"\trole_hold\x18\t \x01(\v2\x16.ctrlz.hub.v1.RoleHoldH\x00R\broleHold\x12;\n" +
	"\vdomain_test\x18\n" +
	" \x01(\v2\x18.ctrlz.hub.v1.DomainTestH\x00R\n" +
	"domainTestB\x06\n" +
	"\x04body\"&\n" +
	"\n" +
	"FreeDnsOff\x12\x18\n" +
	"\aversion\x18\x01 \x01(\x04R\aversion\"J\n" +
	"\bRoleHold\x12\x12\n" +
	"\x04held\x18\x01 \x01(\bR\x04held\x12*\n" +
	"\x11role_addrs_sha256\x18\x02 \x01(\fR\x0froleAddrsSha256\"k\n" +
	"\n" +
	"HeadNotice\x12\x10\n" +
	"\x03seq\x18\x01 \x01(\x04R\x03seq\x121\n" +
	"\x05class\x18\x02 \x01(\x0e2\x1b.ctrlz.common.v1.EntryClassR\x05class\x12\x18\n" +
	"\arelease\x18\x03 \x01(\bR\arelease\"\x86\x02\n" +
	"\n" +
	"CertBundle\x12'\n" +
	"\x04kind\x18\x01 \x01(\x0e2\x13.ctrlz.sign.v1.KindR\x04kind\x12\x1f\n" +
	"\vwrapped_key\x18\x02 \x01(\fR\n" +
	"wrappedKey\x12\x1b\n" +
	"\tchain_pem\x18\x03 \x01(\fR\bchainPem\x12\x1b\n" +
	"\tnot_after\x18\x04 \x01(\x03R\bnotAfter\x12'\n" +
	"\x03use\x18\x05 \x01(\x0e2\x15.ctrlz.hub.v1.CertUseR\x03use\x12!\n" +
	"\faccount_hash\x18\x06 \x01(\fR\vaccountHash\x12(\n" +
	"\x10block_root_epoch\x18\a \x01(\fR\x0eblockRootEpoch\"s\n" +
	"\rAcmeChallenge\x12\x19\n" +
	"\btoken_id\x18\x01 \x01(\fR\atokenId\x12\x12\n" +
	"\x04fqdn\x18\x02 \x01(\tR\x04fqdn\x12\x14\n" +
	"\x05value\x18\x03 \x01(\tR\x05value\x12\x1d\n" +
	"\n" +
	"expires_at\x18\x04 \x01(\x03R\texpiresAt\"\x1e\n" +
	"\n" +
	"ServerTime\x12\x10\n" +
	"\x03now\x18\x01 \x01(\x03R\x03now\"\xcc\a\n" +
	"\n" +
	"NodeConfig\x12\x18\n" +
	"\aversion\x18\x01 \x01(\x04R\aversion\x12\x1e\n" +
	"\vdns_bind_ip\x18\x02 \x01(\fR\tdnsBindIp\x12*\n" +
	"\x11dns_advertised_ip\x18\x03 \x01(\fR\x0fdnsAdvertisedIp\x12\"\n" +
	"\rproxy_bind_ip\x18\x04 \x01(\fR\vproxyBindIp\x12.\n" +
	"\x13proxy_advertised_ip\x18\x05 \x01(\fR\x11proxyAdvertisedIp\x12\x14\n" +
	"\x05zones\x18\x06 \x03(\tR\x05zones\x12'\n" +
	"\x0fpanel_hostnames\x18\a \x03(\tR\x0epanelHostnames\x120\n" +
	"\x04mode\x18\b \x01(\x0e2\x1c.ctrlz.common.v1.ResolveModeR\x04mode\x124\n" +
	"\tupstreams\x18\t \x03(\v2\x16.ctrlz.hub.v1.UpstreamR\tupstreams\x123\n" +
	"\x06groups\x18\n" +
	" \x03(\v2\x1b.ctrlz.hub.v1.UpstreamGroupR\x06groups\x120\n" +
	"\x05rules\x18\v \x03(\v2\x1a.ctrlz.hub.v1.ResolverRuleR\x05rules\x12(\n" +
	"\x10spool_public_key\x18\r \x01(\fR\x0espoolPublicKey\x12.\n" +
	"\x13xray_schema_version\x18\x0e \x01(\tR\x11xraySchemaVersion\x12;\n" +
	"\fxray_configs\x18\x0f \x03(\v2\x18.ctrlz.hub.v1.XrayConfigR\vxrayConfigs\x129\n" +
	"\vgrant_width\x18\x10 \x01(\x0e2\x18.ctrlz.hub.v1.GrantWidthR\n" +
	"grantWidth\x12\x1d\n" +
	"\n" +
	"probe_urls\x18\x11 \x03(\tR\tprobeUrls\x12(\n" +
	"\x10block_root_epoch\x18\x13 \x01(\fR\x0eblockRootEpoch\x12 \n" +
	"\ffree_bind_ip\x18\x14 \x01(\fR\n" +
	"freeBindIp\x12,\n" +
	"\x12free_advertised_ip\x18\x15 \x01(\fR\x10freeAdvertisedIp\x12\x1d\n" +
	"\n" +
	"root_chain\x18\x17 \x03(\fR\trootChain\x12A\n" +
	"\x0ewanted_bundles\x18\x18 \x03(\v2\x1a.ctrlz.hub.v1.WantedBundleR\rwantedBundlesJ\x04\b\f\x10\rJ\x04\b\x12\x10\x13R\tproof_keyR\x12xray_fetch_version\"\xad\x02\n" +
	"\bUpstream\x12\x0e\n" +
	"\x02id\x18\x01 \x01(\fR\x02id\x121\n" +
	"\x04kind\x18\x02 \x01(\x0e2\x1d.ctrlz.common.v1.UpstreamKindR\x04kind\x12\x18\n" +
	"\aaddress\x18\x03 \x01(\tR\aaddress\x12!\n" +
	"\fbootstrap_ip\x18\x04 \x01(\fR\vbootstrapIp\x12\x19\n" +
	"\btls_name\x18\x05 \x01(\tR\atlsName\x12\x1d\n" +
	"\n" +
	"timeout_ms\x18\x06 \x01(\rR\ttimeoutMs\x12*\n" +
	"\x11health_interval_s\x18\a \x01(\rR\x0fhealthIntervalS\x12\x18\n" +
	"\atrusted\x18\b \x01(\bR\atrusted\x12!\n" +
	"\fvia_location\x18\t \x01(\rR\vviaLocation\"F\n" +
	"\rUpstreamGroup\x12\x12\n" +
	"\x04name\x18\x01 \x01(\tR\x04name\x12!\n" +
	"\fupstream_ids\x18\x02 \x03(\fR\vupstreamIds\"\x9f\x01\n" +
	"\fResolverRule\x12\x14\n" +
	"\x05order\x18\x01 \x01(\rR\x05order\x12\x1d\n" +
	"\n" +
	"match_type\x18\x02 \x01(\tR\tmatchType\x12\x1f\n" +
	"\vmatch_value\x18\x03 \x01(\tR\n" +
	"matchValue\x12\x14\n" +
	"\x05group\x18\x04 \x01(\tR\x05group\x12#\n" +
	"\rfinal_default\x18\x05 \x01(\bR\ffinalDefault\"\xd0\x01\n" +
	"\n" +
	"XrayConfig\x12\x0e\n" +
	"\x02id\x18\x01 \x01(\fR\x02id\x12\x1a\n" +
	"\blocation\x18\x02 \x01(\rR\blocation\x12\x10\n" +
	"\x03tag\x18\x03 \x01(\tR\x03tag\x12\x1a\n" +
	"\bpriority\x18\x04 \x01(\rR\bpriority\x12\x18\n" +
	"\aenabled\x18\x05 \x01(\bR\aenabled\x12#\n" +
	"\rfragment_json\x18\x06 \x01(\fR\ffragmentJson\x12)\n" +
	"\x10accepted_unknown\x18\a \x03(\tR\x0facceptedUnknown\"\xbb\x01\n" +
	"\n" +
	"DomainTest\x12\x17\n" +
	"\atest_id\x18\x01 \x01(\fR\x06testId\x12\x1f\n" +
	"\vendpoint_id\x18\x02 \x01(\fR\n" +
	"endpointId\x12!\n" +
	"\fclient_label\x18\x03 \x01(\tR\vclientLabel\x12\x1d\n" +
	"\n" +
	"qname_wire\x18\x04 \x01(\fR\tqnameWire\x12\x14\n" +
	"\x05qtype\x18\x05 \x01(\rR\x05qtype\x12\x1b\n" +
	"\tsource_ip\x18\x06 \x01(\fR\bsourceIp\"\xd6\x04\n" +
	"\x10DomainTestResult\x12\x17\n" +
	"\atest_id\x18\x01 \x01(\fR\x06testId\x12\x14\n" +
	"\x05error\x18\x02 \x01(\tR\x05error\x12\x14\n" +
	"\x05rcode\x18\x03 \x01(\rR\x05rcode\x12\x0e\n" +
	"\x02rd\x18\x04 \x01(\bR\x02rd\x12\x0e\n" +
	"\x02ra\x18\x05 \x01(\bR\x02ra\x12\x0e\n" +
	"\x02ad\x18\x06 \x01(\bR\x02ad\x12\x0e\n" +
	"\x02cd\x18\a \x01(\bR\x02cd\x128\n" +
	"\aanswers\x18\b \x03(\v2\x1e.ctrlz.hub.v1.DomainTestAnswerR\aanswers\x12/\n" +
	"\x06action\x18\t \x01(\x0e2\x17.ctrlz.common.v1.ActionR\x06action\x12,\n" +
	"\x05stage\x18\n" +
	" \x01(\x0e2\x16.ctrlz.common.v1.StageR\x05stage\x12!\n" +
	"\fdecision_ref\x18\v \x01(\tR\vdecisionRef\x12\x12\n" +
	"\x04slot\x18\f \x01(\rR\x04slot\x12\x1a\n" +
	"\blocation\x18\r \x01(\rR\blocation\x12\x14\n" +
	"\x05flags\x18\x0e \x03(\tR\x05flags\x12\x1f\n" +
	"\vtraffic_cat\x18\x0f \x01(\rR\n" +
	"trafficCat\x123\n" +
	"\x05trace\x18\x10 \x03(\v2\x1d.ctrlz.hub.v1.DomainTestTraceR\x05trace\x12\x1d\n" +
	"\n" +
	"config_seq\x18\x11 \x01(\x04R\tconfigSeq\x12'\n" +
	"\x0fcatalog_version\x18\x12 \x01(\x04R\x0ecatalogVersion\x12\x1d\n" +
	"\n" +
	"latency_us\x18\x13 \x01(\rR\tlatencyUs\"L\n" +
	"\x10DomainTestAnswer\x12\x12\n" +
	"\x04type\x18\x01 \x01(\tR\x04type\x12\x10\n" +
	"\x03ttl\x18\x02 \x01(\rR\x03ttl\x12\x12\n" +
	"\x04data\x18\x03 \x01(\tR\x04data\"\x93\x01\n" +
	"\x0fDomainTestTrace\x12\x14\n" +
	"\x05level\x18\x01 \x01(\rR\x05level\x12,\n" +
	"\x05stage\x18\x02 \x01(\x0e2\x16.ctrlz.common.v1.StageR\x05stage\x12\x12\n" +
	"\x04slot\x18\x03 \x01(\rR\x04slot\x12\x10\n" +
	"\x03hit\x18\x04 \x01(\bR\x03hit\x12\x16\n" +
	"\x06detail\x18\x05 \x01(\tR\x06detail*Q\n" +
	"\x05Scope\x12\x15\n" +
	"\x11SCOPE_UNSPECIFIED\x10\x00\x12\x0f\n" +
	"\vSCOPE_ENTRY\x10\x01\x12\x0e\n" +
	"\n" +
	"SCOPE_BLOB\x10\x02\x12\x10\n" +
	"\fSCOPE_RECORD\x10\x03*\x99\x01\n" +
	"\x11BundleReportState\x12#\n" +
	"\x1fBUNDLE_REPORT_STATE_UNSPECIFIED\x10\x00\x12 \n" +
	"\x1cBUNDLE_REPORT_STATE_FETCHING\x10\x01\x12\x1d\n" +
	"\x19BUNDLE_REPORT_STATE_READY\x10\x02\x12\x1e\n" +
	"\x1aBUNDLE_REPORT_STATE_FAILED\x10\x03*\xab\x01\n" +
	"\rRootZoneState\x12\x1f\n" +
	"\x1bROOT_ZONE_STATE_UNSPECIFIED\x10\x00\x12\x18\n" +
	"\x14ROOT_ZONE_STATE_NONE\x10\x01\x12\x19\n" +
	"\x15ROOT_ZONE_STATE_FRESH\x10\x02\x12 \n" +
	"\x1cROOT_ZONE_STATE_STALE_ONLINE\x10\x03\x12\"\n" +
	"\x1eROOT_ZONE_STATE_STALE_ISOLATED\x10\x04*\xcf\x01\n" +
	"\x13XrayConfigStateKind\x12&\n" +
	"\"XRAY_CONFIG_STATE_KIND_UNSPECIFIED\x10\x00\x12\"\n" +
	"\x1eXRAY_CONFIG_STATE_KIND_PENDING\x10\x01\x12\"\n" +
	"\x1eXRAY_CONFIG_STATE_KIND_APPLIED\x10\x02\x12\"\n" +
	"\x1eXRAY_CONFIG_STATE_KIND_REFUSED\x10\x03\x12$\n" +
	" XRAY_CONFIG_STATE_KIND_LAST_GOOD\x10\x04*\xd5\x02\n" +
	"\tNodeFault\x12\x1a\n" +
	"\x16NODE_FAULT_UNSPECIFIED\x10\x00\x12\x19\n" +
	"\x15NODE_FAULT_NFT_FAILED\x10\x01\x12\x18\n" +
	"\x14NODE_FAULT_XRAY_DOWN\x10\x02\x12 \n" +
	"\x1cNODE_FAULT_BLOCK_KEY_MISSING\x10\x03\x12\x1a\n" +
	"\x16NODE_FAULT_GRANTS_FULL\x10\x04\x12\x19\n" +
	"\x15NODE_FAULT_XRAY_STUCK\x10\x05\x12\x1b\n" +
	"\x17NODE_FAULT_ROOT_REFUSED\x10\x06\x12 \n" +
	"\x1cNODE_FAULT_ROOT_ZONE_REFUSED\x10\a\x12\"\n" +
	"\x1eNODE_FAULT_ROOT_STALE_ISOLATED\x10\b\x12\x1a\n" +
	"\x16NODE_FAULT_HOST_FILTER\x10\t\x12\x1f\n" +
	"\x1bNODE_FAULT_FREE_BIND_FAILED\x10\n" +
	"*\x9d\x01\n" +
	"\tBindError\x12\x1a\n" +
	"\x16BIND_ERROR_UNSPECIFIED\x10\x00\x12\x1c\n" +
	"\x18BIND_ERROR_DNS_NOT_LOCAL\x10\x01\x12\x19\n" +
	"\x15BIND_ERROR_DNS_FAILED\x10\x02\x12\x1e\n" +
	"\x1aBIND_ERROR_PROXY_NOT_LOCAL\x10\x03\x12\x1b\n" +
	"\x17BIND_ERROR_PROXY_FAILED\x10\x04*\xd3\x01\n" +
	"\vPushRefusal\x12\x1c\n" +
	"\x18PUSH_REFUSAL_UNSPECIFIED\x10\x00\x12\x1a\n" +
	"\x16PUSH_REFUSAL_SIGNATURE\x10\x01\x12\x18\n" +
	"\x14PUSH_REFUSAL_INVALID\x10\x02\x12\x18\n" +
	"\x14PUSH_REFUSAL_EXPIRED\x10\x03\x12\x1e\n" +
	"\x1aPUSH_REFUSAL_LOWER_VERSION\x10\x04\x12\x1e\n" +
	"\x1aPUSH_REFUSAL_FLAG_CONFLICT\x10\x05\x12\x16\n" +
	"\x12PUSH_REFUSAL_BUILD\x10\x06*D\n" +
	"\aCertUse\x12\x18\n" +
	"\x14CERT_USE_UNSPECIFIED\x10\x00\x12\x1f\n" +
	"\x1bCERT_USE_BLOCK_INTERMEDIATE\x10\x01*s\n" +
	"\n" +
	"GrantWidth\x12\x1b\n" +
	"\x17GRANT_WIDTH_UNSPECIFIED\x10\x00\x12\x15\n" +
	"\x11GRANT_WIDTH_EXACT\x10\x01\x12\x18\n" +
	"\x14GRANT_WIDTH_PREFIX24\x10\x02\x12\x17\n" +
	"\x13GRANT_WIDTH_CARRIER\x10\x032\xfa\x05\n" +
	"\aNodeHub\x12B\n" +
	"\aControl\x12\x19.ctrlz.hub.v1.NodeMessage\x1a\x18.ctrlz.hub.v1.HubMessage(\x010\x01\x12N\n" +
	"\fFetchEntries\x12!.ctrlz.hub.v1.FetchEntriesRequest\x1a\x19.ctrlz.hub.v1.StoredEntry0\x01\x12@\n" +
	"\aGetHead\x12\x1c.ctrlz.hub.v1.GetHeadRequest\x1a\x17.ctrlz.sign.v1.Envelope\x12F\n" +
	"\tFetchBlob\x12\x1e.ctrlz.hub.v1.FetchBlobRequest\x1a\x17.ctrlz.hub.v1.BlobChunk0\x01\x12J\n" +
	"\vGetSnapshot\x12 .ctrlz.hub.v1.GetSnapshotRequest\x1a\x17.ctrlz.hub.v1.BlobChunk0\x01\x12J\n" +
	"\vFetchBundle\x12 .ctrlz.hub.v1.FetchBundleRequest\x1a\x17.ctrlz.hub.v1.BlobChunk0\x01\x12L\n" +
	"\tRenewCert\x12\x1e.ctrlz.hub.v1.RenewCertRequest\x1a\x1f.ctrlz.hub.v1.RenewCertResponse\x12G\n" +
	"\n" +
	"UploadLogs\x12\x1c.ctrlz.telemetry.v1.LogBatch\x1a\x17.ctrlz.telemetry.v1.Ack(\x010\x01\x12P\n" +
	"\x0eUploadCounters\x12!.ctrlz.telemetry.v1.CountersBatch\x1a\x17.ctrlz.telemetry.v1.Ack(\x010\x01\x12P\n" +
	"\x0eReportActivity\x12!.ctrlz.telemetry.v1.ActivityBatch\x1a\x17.ctrlz.telemetry.v1.Ack(\x010\x01B7Z5github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1;hubv1b\x06proto3"

var (
	file_ctrlz_hub_v1_hub_proto_rawDescOnce sync.Once
	file_ctrlz_hub_v1_hub_proto_rawDescData []byte
)

func file_ctrlz_hub_v1_hub_proto_rawDescGZIP() []byte {
	file_ctrlz_hub_v1_hub_proto_rawDescOnce.Do(func() {
		file_ctrlz_hub_v1_hub_proto_rawDescData = protoimpl.X.CompressGZIP(unsafe.Slice(unsafe.StringData(file_ctrlz_hub_v1_hub_proto_rawDesc), len(file_ctrlz_hub_v1_hub_proto_rawDesc)))
	})
	return file_ctrlz_hub_v1_hub_proto_rawDescData
}

var file_ctrlz_hub_v1_hub_proto_enumTypes = make([]protoimpl.EnumInfo, 9)
var file_ctrlz_hub_v1_hub_proto_msgTypes = make([]protoimpl.MessageInfo, 44)
var file_ctrlz_hub_v1_hub_proto_goTypes = []any{
	(Scope)(0),
	(BundleReportState)(0),
	(RootZoneState)(0),
	(XrayConfigStateKind)(0),
	(NodeFault)(0),
	(BindError)(0),
	(PushRefusal)(0),
	(CertUse)(0),
	(GrantWidth)(0),
	(*FetchEntriesRequest)(nil),
	(*StoredEntry)(nil),
	(*GetHeadRequest)(nil),
	(*FetchBlobRequest)(nil),
	(*BlobChunk)(nil),
	(*GetSnapshotRequest)(nil),
	(*FetchBundleRequest)(nil),
	(*RenewCertRequest)(nil),
	(*RenewCertResponse)(nil),
	(*NodeMessage)(nil),
	(*Heartbeat)(nil),
	(*BundleReport)(nil),
	(*RootZoneReport)(nil),
	(*WantedBundle)(nil),
	(*XrayConfigState)(nil),
	(*ProxyState)(nil),
	(*XrayUpgradeState)(nil),
	(*PeerView)(nil),
	(*PeerProbe)(nil),
	(*UpstreamHealth)(nil),
	(*LocationHealth)(nil),
	(*ApplyResult)(nil),
	(*QuarantineReport)(nil),
	(*RevocationAck)(nil),
	(*AcmeAck)(nil),
	(*LearnedIP)(nil),
	(*BlockUnblockRequest)(nil),
	(*BlockKeyRequest)(nil),
	(*HubMessage)(nil),
	(*FreeDnsOff)(nil),
	(*RoleHold)(nil),
	(*HeadNotice)(nil),
	(*CertBundle)(nil),
	(*AcmeChallenge)(nil),
	(*ServerTime)(nil),
	(*NodeConfig)(nil),
	(*Upstream)(nil),
	(*UpstreamGroup)(nil),
	(*ResolverRule)(nil),
	(*XrayConfig)(nil),
	(*DomainTest)(nil),
	(*DomainTestResult)(nil),
	(*DomainTestAnswer)(nil),
	(*DomainTestTrace)(nil),
	(v1.Kind)(0),
	(v11.Protocol)(0),
	(*v12.Revocation)(nil),
	(*v1.Envelope)(nil),
	(v11.EntryClass)(0),
	(v11.ResolveMode)(0),
	(v11.UpstreamKind)(0),
	(v11.Action)(0),
	(v11.Stage)(0),
	(*v13.LogBatch)(nil),
	(*v13.CountersBatch)(nil),
	(*v13.ActivityBatch)(nil),
	(*v13.Ack)(nil),
}
var file_ctrlz_hub_v1_hub_proto_depIdxs = []int32{
	53,
	19,
	30,
	31,
	32,
	33,
	34,
	35,
	36,
	50,
	28,
	29,
	23,
	24,
	4,
	25,
	5,
	20,
	21,
	53,
	1,
	2,
	53,
	3,
	27,
	6,
	0,
	54,
	40,
	55,
	44,
	41,
	42,
	43,
	56,
	38,
	39,
	49,
	57,
	53,
	7,
	58,
	45,
	46,
	47,
	48,
	8,
	22,
	59,
	51,
	60,
	61,
	52,
	61,
	18,
	9,
	11,
	12,
	14,
	15,
	16,
	62,
	63,
	64,
	37,
	10,
	56,
	13,
	13,
	13,
	17,
	65,
	65,
	65,
	64,
	54,
	54,
	54,
	0,
}

func init() { file_ctrlz_hub_v1_hub_proto_init() }
func file_ctrlz_hub_v1_hub_proto_init() {
	if File_ctrlz_hub_v1_hub_proto != nil {
		return
	}
	file_ctrlz_hub_v1_hub_proto_msgTypes[9].OneofWrappers = []any{
		(*NodeMessage_Heartbeat)(nil),
		(*NodeMessage_ApplyResult)(nil),
		(*NodeMessage_QuarantineReport)(nil),
		(*NodeMessage_RevocationAck)(nil),
		(*NodeMessage_AcmeAck)(nil),
		(*NodeMessage_LearnedIp)(nil),
		(*NodeMessage_BlockUnblockRequest)(nil),
		(*NodeMessage_BlockKeyRequest)(nil),
		(*NodeMessage_DomainTestResult)(nil),
	}
	file_ctrlz_hub_v1_hub_proto_msgTypes[28].OneofWrappers = []any{
		(*HubMessage_HeadNotice)(nil),
		(*HubMessage_Revocation)(nil),
		(*HubMessage_NodeConfig)(nil),
		(*HubMessage_CertBundle)(nil),
		(*HubMessage_AcmeChallenge)(nil),
		(*HubMessage_ServerTime)(nil),
		(*HubMessage_PairTable)(nil),
		(*HubMessage_FreeDnsOff)(nil),
		(*HubMessage_RoleHold)(nil),
		(*HubMessage_DomainTest)(nil),
	}
	type x struct{}
	out := protoimpl.TypeBuilder{
		File: protoimpl.DescBuilder{
			GoPackagePath: reflect.TypeOf(x{}).PkgPath(),
			RawDescriptor: unsafe.Slice(unsafe.StringData(file_ctrlz_hub_v1_hub_proto_rawDesc), len(file_ctrlz_hub_v1_hub_proto_rawDesc)),
			NumEnums:      9,
			NumMessages:   44,
			NumExtensions: 0,
			NumServices:   1,
		},
		GoTypes:           file_ctrlz_hub_v1_hub_proto_goTypes,
		DependencyIndexes: file_ctrlz_hub_v1_hub_proto_depIdxs,
		EnumInfos:         file_ctrlz_hub_v1_hub_proto_enumTypes,
		MessageInfos:      file_ctrlz_hub_v1_hub_proto_msgTypes,
	}.Build()
	File_ctrlz_hub_v1_hub_proto = out.File
	file_ctrlz_hub_v1_hub_proto_goTypes = nil
	file_ctrlz_hub_v1_hub_proto_depIdxs = nil
}
