package policyv1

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

type BlobKind int32

const (
	BlobKind_BLOB_KIND_UNSPECIFIED BlobKind = 0
	BlobKind_BLOB_KIND_PROFILE     BlobKind = 1
	BlobKind_BLOB_KIND_BLOCK_PAGE  BlobKind = 2
)

var (
	BlobKind_name = map[int32]string{
		0: "BLOB_KIND_UNSPECIFIED",
		1: "BLOB_KIND_PROFILE",
		2: "BLOB_KIND_BLOCK_PAGE",
	}
	BlobKind_value = map[string]int32{
		"BLOB_KIND_UNSPECIFIED": 0,
		"BLOB_KIND_PROFILE":     1,
		"BLOB_KIND_BLOCK_PAGE":  2,
	}
)

func (x BlobKind) Enum() *BlobKind {
	p := new(BlobKind)
	*p = x
	return p
}

func (x BlobKind) String() string {
	return protoimpl.X.EnumStringOf(x.Descriptor(), protoreflect.EnumNumber(x))
}

func (BlobKind) Descriptor() protoreflect.EnumDescriptor {
	return file_ctrlz_policy_v1_policy_proto_enumTypes[0].Descriptor()
}

func (BlobKind) Type() protoreflect.EnumType {
	return &file_ctrlz_policy_v1_policy_proto_enumTypes[0]
}

func (x BlobKind) Number() protoreflect.EnumNumber {
	return protoreflect.EnumNumber(x)
}

func (BlobKind) EnumDescriptor() ([]byte, []int) {
	return file_ctrlz_policy_v1_policy_proto_rawDescGZIP(), []int{0}
}

type TableKind int32

const (
	TableKind_TABLE_KIND_UNSPECIFIED TableKind = 0
	TableKind_TABLE_KIND_FILTER      TableKind = 1
	TableKind_TABLE_KIND_SERVICE     TableKind = 2
	TableKind_TABLE_KIND_CATEGORY    TableKind = 3

	TableKind_TABLE_KIND_NO_REDIRECT TableKind = 4
)

var (
	TableKind_name = map[int32]string{
		0: "TABLE_KIND_UNSPECIFIED",
		1: "TABLE_KIND_FILTER",
		2: "TABLE_KIND_SERVICE",
		3: "TABLE_KIND_CATEGORY",
		4: "TABLE_KIND_NO_REDIRECT",
	}
	TableKind_value = map[string]int32{
		"TABLE_KIND_UNSPECIFIED": 0,
		"TABLE_KIND_FILTER":      1,
		"TABLE_KIND_SERVICE":     2,
		"TABLE_KIND_CATEGORY":    3,
		"TABLE_KIND_NO_REDIRECT": 4,
	}
)

func (x TableKind) Enum() *TableKind {
	p := new(TableKind)
	*p = x
	return p
}

func (x TableKind) String() string {
	return protoimpl.X.EnumStringOf(x.Descriptor(), protoreflect.EnumNumber(x))
}

func (TableKind) Descriptor() protoreflect.EnumDescriptor {
	return file_ctrlz_policy_v1_policy_proto_enumTypes[1].Descriptor()
}

func (TableKind) Type() protoreflect.EnumType {
	return &file_ctrlz_policy_v1_policy_proto_enumTypes[1]
}

func (x TableKind) Number() protoreflect.EnumNumber {
	return protoreflect.EnumNumber(x)
}

func (TableKind) EnumDescriptor() ([]byte, []int) {
	return file_ctrlz_policy_v1_policy_proto_rawDescGZIP(), []int{1}
}

type RewriteKind int32

const (
	RewriteKind_REWRITE_KIND_UNSPECIFIED RewriteKind = 0
	RewriteKind_REWRITE_KIND_SAFE_SEARCH RewriteKind = 1
	RewriteKind_REWRITE_KIND_YOUTUBE     RewriteKind = 2
)

var (
	RewriteKind_name = map[int32]string{
		0: "REWRITE_KIND_UNSPECIFIED",
		1: "REWRITE_KIND_SAFE_SEARCH",
		2: "REWRITE_KIND_YOUTUBE",
	}
	RewriteKind_value = map[string]int32{
		"REWRITE_KIND_UNSPECIFIED": 0,
		"REWRITE_KIND_SAFE_SEARCH": 1,
		"REWRITE_KIND_YOUTUBE":     2,
	}
)

func (x RewriteKind) Enum() *RewriteKind {
	p := new(RewriteKind)
	*p = x
	return p
}

func (x RewriteKind) String() string {
	return protoimpl.X.EnumStringOf(x.Descriptor(), protoreflect.EnumNumber(x))
}

func (RewriteKind) Descriptor() protoreflect.EnumDescriptor {
	return file_ctrlz_policy_v1_policy_proto_enumTypes[2].Descriptor()
}

func (RewriteKind) Type() protoreflect.EnumType {
	return &file_ctrlz_policy_v1_policy_proto_enumTypes[2]
}

func (x RewriteKind) Number() protoreflect.EnumNumber {
	return protoreflect.EnumNumber(x)
}

func (RewriteKind) EnumDescriptor() ([]byte, []int) {
	return file_ctrlz_policy_v1_policy_proto_rawDescGZIP(), []int{2}
}

type UnblockMode int32

const (
	UnblockMode_UNBLOCK_MODE_UNSPECIFIED UnblockMode = 0
	UnblockMode_UNBLOCK_MODE_NONE        UnblockMode = 1
	UnblockMode_UNBLOCK_MODE_REQUEST     UnblockMode = 2
	UnblockMode_UNBLOCK_MODE_URL         UnblockMode = 3
)

var (
	UnblockMode_name = map[int32]string{
		0: "UNBLOCK_MODE_UNSPECIFIED",
		1: "UNBLOCK_MODE_NONE",
		2: "UNBLOCK_MODE_REQUEST",
		3: "UNBLOCK_MODE_URL",
	}
	UnblockMode_value = map[string]int32{
		"UNBLOCK_MODE_UNSPECIFIED": 0,
		"UNBLOCK_MODE_NONE":        1,
		"UNBLOCK_MODE_REQUEST":     2,
		"UNBLOCK_MODE_URL":         3,
	}
)

func (x UnblockMode) Enum() *UnblockMode {
	p := new(UnblockMode)
	*p = x
	return p
}

func (x UnblockMode) String() string {
	return protoimpl.X.EnumStringOf(x.Descriptor(), protoreflect.EnumNumber(x))
}

func (UnblockMode) Descriptor() protoreflect.EnumDescriptor {
	return file_ctrlz_policy_v1_policy_proto_enumTypes[3].Descriptor()
}

func (UnblockMode) Type() protoreflect.EnumType {
	return &file_ctrlz_policy_v1_policy_proto_enumTypes[3]
}

func (x UnblockMode) Number() protoreflect.EnumNumber {
	return protoreflect.EnumNumber(x)
}

func (UnblockMode) EnumDescriptor() ([]byte, []int) {
	return file_ctrlz_policy_v1_policy_proto_rawDescGZIP(), []int{3}
}

type RevocationKind int32

const (
	RevocationKind_REVOCATION_KIND_UNSPECIFIED        RevocationKind = 0
	RevocationKind_REVOCATION_KIND_ENDPOINT           RevocationKind = 1
	RevocationKind_REVOCATION_KIND_CLAIM              RevocationKind = 2
	RevocationKind_REVOCATION_KIND_GRANTS_BY_ENDPOINT RevocationKind = 3
)

var (
	RevocationKind_name = map[int32]string{
		0: "REVOCATION_KIND_UNSPECIFIED",
		1: "REVOCATION_KIND_ENDPOINT",
		2: "REVOCATION_KIND_CLAIM",
		3: "REVOCATION_KIND_GRANTS_BY_ENDPOINT",
	}
	RevocationKind_value = map[string]int32{
		"REVOCATION_KIND_UNSPECIFIED":        0,
		"REVOCATION_KIND_ENDPOINT":           1,
		"REVOCATION_KIND_CLAIM":              2,
		"REVOCATION_KIND_GRANTS_BY_ENDPOINT": 3,
	}
)

func (x RevocationKind) Enum() *RevocationKind {
	p := new(RevocationKind)
	*p = x
	return p
}

func (x RevocationKind) String() string {
	return protoimpl.X.EnumStringOf(x.Descriptor(), protoreflect.EnumNumber(x))
}

func (RevocationKind) Descriptor() protoreflect.EnumDescriptor {
	return file_ctrlz_policy_v1_policy_proto_enumTypes[4].Descriptor()
}

func (RevocationKind) Type() protoreflect.EnumType {
	return &file_ctrlz_policy_v1_policy_proto_enumTypes[4]
}

func (x RevocationKind) Number() protoreflect.EnumNumber {
	return protoreflect.EnumNumber(x)
}

func (RevocationKind) EnumDescriptor() ([]byte, []int) {
	return file_ctrlz_policy_v1_policy_proto_rawDescGZIP(), []int{4}
}

type ConfigEntry struct {
	state        protoimpl.MessageState `protogen:"open.v1"`
	Seq          uint64                 `protobuf:"varint,1,opt,name=seq,proto3" json:"seq,omitempty"`
	Class        v1.EntryClass          `protobuf:"varint,2,opt,name=class,proto3,enum=ctrlz.common.v1.EntryClass" json:"class,omitempty"`
	PrevHash     []byte                 `protobuf:"bytes,3,opt,name=prev_hash,json=prevHash,proto3" json:"prev_hash,omitempty"`
	CreatedAt    int64                  `protobuf:"varint,4,opt,name=created_at,json=createdAt,proto3" json:"created_at,omitempty"`
	PutBlobs     []*BlobRef             `protobuf:"bytes,5,rep,name=put_blobs,json=putBlobs,proto3" json:"put_blobs,omitempty"`
	DelBlobs     [][]byte               `protobuf:"bytes,6,rep,name=del_blobs,json=delBlobs,proto3" json:"del_blobs,omitempty"`
	PutEndpoints []*EndpointRecord      `protobuf:"bytes,7,rep,name=put_endpoints,json=putEndpoints,proto3" json:"put_endpoints,omitempty"`
	DelEndpoints [][]byte               `protobuf:"bytes,8,rep,name=del_endpoints,json=delEndpoints,proto3" json:"del_endpoints,omitempty"`
	PutClaims    []*ClaimRecord         `protobuf:"bytes,9,rep,name=put_claims,json=putClaims,proto3" json:"put_claims,omitempty"`
	DelClaims    [][]byte               `protobuf:"bytes,10,rep,name=del_claims,json=delClaims,proto3" json:"del_claims,omitempty"`
	PairTable    *PairTable             `protobuf:"bytes,11,opt,name=pair_table,json=pairTable,proto3" json:"pair_table,omitempty"`
	Catalog      *CatalogRef            `protobuf:"bytes,12,opt,name=catalog,proto3" json:"catalog,omitempty"`
	MinBlobMajor uint32                 `protobuf:"varint,13,opt,name=min_blob_major,json=minBlobMajor,proto3" json:"min_blob_major,omitempty"`

	FreeDns       *FreeDns `protobuf:"bytes,14,opt,name=free_dns,json=freeDns,proto3" json:"free_dns,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *ConfigEntry) Reset() {
	*x = ConfigEntry{}
	mi := &file_ctrlz_policy_v1_policy_proto_msgTypes[0]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *ConfigEntry) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*ConfigEntry) ProtoMessage() {}

func (x *ConfigEntry) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_policy_v1_policy_proto_msgTypes[0]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*ConfigEntry) Descriptor() ([]byte, []int) {
	return file_ctrlz_policy_v1_policy_proto_rawDescGZIP(), []int{0}
}

func (x *ConfigEntry) GetSeq() uint64 {
	if x != nil {
		return x.Seq
	}
	return 0
}

func (x *ConfigEntry) GetClass() v1.EntryClass {
	if x != nil {
		return x.Class
	}
	return v1.EntryClass(0)
}

func (x *ConfigEntry) GetPrevHash() []byte {
	if x != nil {
		return x.PrevHash
	}
	return nil
}

func (x *ConfigEntry) GetCreatedAt() int64 {
	if x != nil {
		return x.CreatedAt
	}
	return 0
}

func (x *ConfigEntry) GetPutBlobs() []*BlobRef {
	if x != nil {
		return x.PutBlobs
	}
	return nil
}

func (x *ConfigEntry) GetDelBlobs() [][]byte {
	if x != nil {
		return x.DelBlobs
	}
	return nil
}

func (x *ConfigEntry) GetPutEndpoints() []*EndpointRecord {
	if x != nil {
		return x.PutEndpoints
	}
	return nil
}

func (x *ConfigEntry) GetDelEndpoints() [][]byte {
	if x != nil {
		return x.DelEndpoints
	}
	return nil
}

func (x *ConfigEntry) GetPutClaims() []*ClaimRecord {
	if x != nil {
		return x.PutClaims
	}
	return nil
}

func (x *ConfigEntry) GetDelClaims() [][]byte {
	if x != nil {
		return x.DelClaims
	}
	return nil
}

func (x *ConfigEntry) GetPairTable() *PairTable {
	if x != nil {
		return x.PairTable
	}
	return nil
}

func (x *ConfigEntry) GetCatalog() *CatalogRef {
	if x != nil {
		return x.Catalog
	}
	return nil
}

func (x *ConfigEntry) GetMinBlobMajor() uint32 {
	if x != nil {
		return x.MinBlobMajor
	}
	return 0
}

func (x *ConfigEntry) GetFreeDns() *FreeDns {
	if x != nil {
		return x.FreeDns
	}
	return nil
}

type FreeDns struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	Enabled       bool                   `protobuf:"varint,1,opt,name=enabled,proto3" json:"enabled,omitempty"`
	Qps           uint32                 `protobuf:"varint,2,opt,name=qps,proto3" json:"qps,omitempty"`
	Version       uint64                 `protobuf:"varint,3,opt,name=version,proto3" json:"version,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *FreeDns) Reset() {
	*x = FreeDns{}
	mi := &file_ctrlz_policy_v1_policy_proto_msgTypes[1]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *FreeDns) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*FreeDns) ProtoMessage() {}

func (x *FreeDns) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_policy_v1_policy_proto_msgTypes[1]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*FreeDns) Descriptor() ([]byte, []int) {
	return file_ctrlz_policy_v1_policy_proto_rawDescGZIP(), []int{1}
}

func (x *FreeDns) GetEnabled() bool {
	if x != nil {
		return x.Enabled
	}
	return false
}

func (x *FreeDns) GetQps() uint32 {
	if x != nil {
		return x.Qps
	}
	return 0
}

func (x *FreeDns) GetVersion() uint64 {
	if x != nil {
		return x.Version
	}
	return 0
}

type BlobRef struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	Hash          []byte                 `protobuf:"bytes,1,opt,name=hash,proto3" json:"hash,omitempty"`
	Size          uint64                 `protobuf:"varint,2,opt,name=size,proto3" json:"size,omitempty"`
	Kind          BlobKind               `protobuf:"varint,3,opt,name=kind,proto3,enum=ctrlz.policy.v1.BlobKind" json:"kind,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *BlobRef) Reset() {
	*x = BlobRef{}
	mi := &file_ctrlz_policy_v1_policy_proto_msgTypes[2]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *BlobRef) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*BlobRef) ProtoMessage() {}

func (x *BlobRef) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_policy_v1_policy_proto_msgTypes[2]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*BlobRef) Descriptor() ([]byte, []int) {
	return file_ctrlz_policy_v1_policy_proto_rawDescGZIP(), []int{2}
}

func (x *BlobRef) GetHash() []byte {
	if x != nil {
		return x.Hash
	}
	return nil
}

func (x *BlobRef) GetSize() uint64 {
	if x != nil {
		return x.Size
	}
	return 0
}

func (x *BlobRef) GetKind() BlobKind {
	if x != nil {
		return x.Kind
	}
	return BlobKind_BLOB_KIND_UNSPECIFIED
}

type EndpointRecord struct {
	state                protoimpl.MessageState `protogen:"open.v1"`
	EndpointId           []byte                 `protobuf:"bytes,1,opt,name=endpoint_id,json=endpointId,proto3" json:"endpoint_id,omitempty"`
	RidHash              []byte                 `protobuf:"bytes,2,opt,name=rid_hash,json=ridHash,proto3" json:"rid_hash,omitempty"`
	DohTokenHash         []byte                 `protobuf:"bytes,3,opt,name=doh_token_hash,json=dohTokenHash,proto3" json:"doh_token_hash,omitempty"`
	AdminState           v1.AdminState          `protobuf:"varint,4,opt,name=admin_state,json=adminState,proto3,enum=ctrlz.common.v1.AdminState" json:"admin_state,omitempty"`
	LegacyDns            bool                   `protobuf:"varint,5,opt,name=legacy_dns,json=legacyDns,proto3" json:"legacy_dns,omitempty"`
	RequireAuthorizedIps bool                   `protobuf:"varint,6,opt,name=require_authorized_ips,json=requireAuthorizedIps,proto3" json:"require_authorized_ips,omitempty"`
	ExposeIp             bool                   `protobuf:"varint,7,opt,name=expose_ip,json=exposeIp,proto3" json:"expose_ip,omitempty"`
	AuthorizeSecureDns   bool                   `protobuf:"varint,8,opt,name=authorize_secure_dns,json=authorizeSecureDns,proto3" json:"authorize_secure_dns,omitempty"`
	AnalyticsLevel       v1.AnalyticsLevel      `protobuf:"varint,9,opt,name=analytics_level,json=analyticsLevel,proto3,enum=ctrlz.common.v1.AnalyticsLevel" json:"analytics_level,omitempty"`
	PairId               []byte                 `protobuf:"bytes,10,opt,name=pair_id,json=pairId,proto3" json:"pair_id,omitempty"`
	PairVersion          uint32                 `protobuf:"varint,11,opt,name=pair_version,json=pairVersion,proto3" json:"pair_version,omitempty"`
	Base                 *StackRecord           `protobuf:"bytes,12,opt,name=base,proto3" json:"base,omitempty"`
	Schedule             *ScheduleRecord        `protobuf:"bytes,13,opt,name=schedule,proto3" json:"schedule,omitempty"`
	Clients              []*ClientRecord        `protobuf:"bytes,14,rep,name=clients,proto3" json:"clients,omitempty"`
	Authorized           []*v1.Prefix           `protobuf:"bytes,15,rep,name=authorized,proto3" json:"authorized,omitempty"`
	ClientCap            uint32                 `protobuf:"varint,16,opt,name=client_cap,json=clientCap,proto3" json:"client_cap,omitempty"`
	GrantCap             uint32                 `protobuf:"varint,17,opt,name=grant_cap,json=grantCap,proto3" json:"grant_cap,omitempty"`

	AccountHash   []byte `protobuf:"bytes,18,opt,name=account_hash,json=accountHash,proto3" json:"account_hash,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *EndpointRecord) Reset() {
	*x = EndpointRecord{}
	mi := &file_ctrlz_policy_v1_policy_proto_msgTypes[3]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *EndpointRecord) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*EndpointRecord) ProtoMessage() {}

func (x *EndpointRecord) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_policy_v1_policy_proto_msgTypes[3]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*EndpointRecord) Descriptor() ([]byte, []int) {
	return file_ctrlz_policy_v1_policy_proto_rawDescGZIP(), []int{3}
}

func (x *EndpointRecord) GetEndpointId() []byte {
	if x != nil {
		return x.EndpointId
	}
	return nil
}

func (x *EndpointRecord) GetRidHash() []byte {
	if x != nil {
		return x.RidHash
	}
	return nil
}

func (x *EndpointRecord) GetDohTokenHash() []byte {
	if x != nil {
		return x.DohTokenHash
	}
	return nil
}

func (x *EndpointRecord) GetAdminState() v1.AdminState {
	if x != nil {
		return x.AdminState
	}
	return v1.AdminState(0)
}

func (x *EndpointRecord) GetLegacyDns() bool {
	if x != nil {
		return x.LegacyDns
	}
	return false
}

func (x *EndpointRecord) GetRequireAuthorizedIps() bool {
	if x != nil {
		return x.RequireAuthorizedIps
	}
	return false
}

func (x *EndpointRecord) GetExposeIp() bool {
	if x != nil {
		return x.ExposeIp
	}
	return false
}

func (x *EndpointRecord) GetAuthorizeSecureDns() bool {
	if x != nil {
		return x.AuthorizeSecureDns
	}
	return false
}

func (x *EndpointRecord) GetAnalyticsLevel() v1.AnalyticsLevel {
	if x != nil {
		return x.AnalyticsLevel
	}
	return v1.AnalyticsLevel(0)
}

func (x *EndpointRecord) GetPairId() []byte {
	if x != nil {
		return x.PairId
	}
	return nil
}

func (x *EndpointRecord) GetPairVersion() uint32 {
	if x != nil {
		return x.PairVersion
	}
	return 0
}

func (x *EndpointRecord) GetBase() *StackRecord {
	if x != nil {
		return x.Base
	}
	return nil
}

func (x *EndpointRecord) GetSchedule() *ScheduleRecord {
	if x != nil {
		return x.Schedule
	}
	return nil
}

func (x *EndpointRecord) GetClients() []*ClientRecord {
	if x != nil {
		return x.Clients
	}
	return nil
}

func (x *EndpointRecord) GetAuthorized() []*v1.Prefix {
	if x != nil {
		return x.Authorized
	}
	return nil
}

func (x *EndpointRecord) GetClientCap() uint32 {
	if x != nil {
		return x.ClientCap
	}
	return 0
}

func (x *EndpointRecord) GetGrantCap() uint32 {
	if x != nil {
		return x.GrantCap
	}
	return 0
}

func (x *EndpointRecord) GetAccountHash() []byte {
	if x != nil {
		return x.AccountHash
	}
	return nil
}

type StackRecord struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	Profile1Hash  []byte                 `protobuf:"bytes,1,opt,name=profile1_hash,json=profile1Hash,proto3" json:"profile1_hash,omitempty"`
	Profile2Hash  []byte                 `protobuf:"bytes,2,opt,name=profile2_hash,json=profile2Hash,proto3" json:"profile2_hash,omitempty"`
	MergedOptions []byte                 `protobuf:"bytes,3,opt,name=merged_options,json=mergedOptions,proto3" json:"merged_options,omitempty"`
	MaxDepth      uint32                 `protobuf:"varint,4,opt,name=max_depth,json=maxDepth,proto3" json:"max_depth,omitempty"`
	HasDestGeo    bool                   `protobuf:"varint,5,opt,name=has_dest_geo,json=hasDestGeo,proto3" json:"has_dest_geo,omitempty"`
	Explicit      bool                   `protobuf:"varint,6,opt,name=explicit,proto3" json:"explicit,omitempty"`

	Profile1Id    []byte `protobuf:"bytes,7,opt,name=profile1_id,json=profile1Id,proto3" json:"profile1_id,omitempty"`
	Profile2Id    []byte `protobuf:"bytes,8,opt,name=profile2_id,json=profile2Id,proto3" json:"profile2_id,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *StackRecord) Reset() {
	*x = StackRecord{}
	mi := &file_ctrlz_policy_v1_policy_proto_msgTypes[4]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *StackRecord) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*StackRecord) ProtoMessage() {}

func (x *StackRecord) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_policy_v1_policy_proto_msgTypes[4]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*StackRecord) Descriptor() ([]byte, []int) {
	return file_ctrlz_policy_v1_policy_proto_rawDescGZIP(), []int{4}
}

func (x *StackRecord) GetProfile1Hash() []byte {
	if x != nil {
		return x.Profile1Hash
	}
	return nil
}

func (x *StackRecord) GetProfile2Hash() []byte {
	if x != nil {
		return x.Profile2Hash
	}
	return nil
}

func (x *StackRecord) GetMergedOptions() []byte {
	if x != nil {
		return x.MergedOptions
	}
	return nil
}

func (x *StackRecord) GetMaxDepth() uint32 {
	if x != nil {
		return x.MaxDepth
	}
	return 0
}

func (x *StackRecord) GetHasDestGeo() bool {
	if x != nil {
		return x.HasDestGeo
	}
	return false
}

func (x *StackRecord) GetExplicit() bool {
	if x != nil {
		return x.Explicit
	}
	return false
}

func (x *StackRecord) GetProfile1Id() []byte {
	if x != nil {
		return x.Profile1Id
	}
	return nil
}

func (x *StackRecord) GetProfile2Id() []byte {
	if x != nil {
		return x.Profile2Id
	}
	return nil
}

type ScheduleRecord struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	Zone          string                 `protobuf:"bytes,1,opt,name=zone,proto3" json:"zone,omitempty"`
	BaseOffset    int32                  `protobuf:"varint,2,opt,name=base_offset,json=baseOffset,proto3" json:"base_offset,omitempty"`
	Transitions   []*OffsetTransition    `protobuf:"bytes,3,rep,name=transitions,proto3" json:"transitions,omitempty"`
	Grid          []byte                 `protobuf:"bytes,4,opt,name=grid,proto3" json:"grid,omitempty"`
	Windows       []*WindowRecord        `protobuf:"bytes,5,rep,name=windows,proto3" json:"windows,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *ScheduleRecord) Reset() {
	*x = ScheduleRecord{}
	mi := &file_ctrlz_policy_v1_policy_proto_msgTypes[5]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *ScheduleRecord) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*ScheduleRecord) ProtoMessage() {}

func (x *ScheduleRecord) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_policy_v1_policy_proto_msgTypes[5]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*ScheduleRecord) Descriptor() ([]byte, []int) {
	return file_ctrlz_policy_v1_policy_proto_rawDescGZIP(), []int{5}
}

func (x *ScheduleRecord) GetZone() string {
	if x != nil {
		return x.Zone
	}
	return ""
}

func (x *ScheduleRecord) GetBaseOffset() int32 {
	if x != nil {
		return x.BaseOffset
	}
	return 0
}

func (x *ScheduleRecord) GetTransitions() []*OffsetTransition {
	if x != nil {
		return x.Transitions
	}
	return nil
}

func (x *ScheduleRecord) GetGrid() []byte {
	if x != nil {
		return x.Grid
	}
	return nil
}

func (x *ScheduleRecord) GetWindows() []*WindowRecord {
	if x != nil {
		return x.Windows
	}
	return nil
}

type OffsetTransition struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	At            int64                  `protobuf:"varint,1,opt,name=at,proto3" json:"at,omitempty"`
	Offset        int32                  `protobuf:"varint,2,opt,name=offset,proto3" json:"offset,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *OffsetTransition) Reset() {
	*x = OffsetTransition{}
	mi := &file_ctrlz_policy_v1_policy_proto_msgTypes[6]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *OffsetTransition) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*OffsetTransition) ProtoMessage() {}

func (x *OffsetTransition) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_policy_v1_policy_proto_msgTypes[6]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*OffsetTransition) Descriptor() ([]byte, []int) {
	return file_ctrlz_policy_v1_policy_proto_rawDescGZIP(), []int{6}
}

func (x *OffsetTransition) GetAt() int64 {
	if x != nil {
		return x.At
	}
	return 0
}

func (x *OffsetTransition) GetOffset() int32 {
	if x != nil {
		return x.Offset
	}
	return 0
}

type WindowRecord struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	WindowId      []byte                 `protobuf:"bytes,1,opt,name=window_id,json=windowId,proto3" json:"window_id,omitempty"`
	Stack         *StackRecord           `protobuf:"bytes,2,opt,name=stack,proto3" json:"stack,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *WindowRecord) Reset() {
	*x = WindowRecord{}
	mi := &file_ctrlz_policy_v1_policy_proto_msgTypes[7]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *WindowRecord) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*WindowRecord) ProtoMessage() {}

func (x *WindowRecord) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_policy_v1_policy_proto_msgTypes[7]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*WindowRecord) Descriptor() ([]byte, []int) {
	return file_ctrlz_policy_v1_policy_proto_rawDescGZIP(), []int{7}
}

func (x *WindowRecord) GetWindowId() []byte {
	if x != nil {
		return x.WindowId
	}
	return nil
}

func (x *WindowRecord) GetStack() *StackRecord {
	if x != nil {
		return x.Stack
	}
	return nil
}

type ClientRecord struct {
	state                protoimpl.MessageState `protogen:"open.v1"`
	ClientId             []byte                 `protobuf:"bytes,1,opt,name=client_id,json=clientId,proto3" json:"client_id,omitempty"`
	ClientHash           []byte                 `protobuf:"bytes,2,opt,name=client_hash,json=clientHash,proto3" json:"client_hash,omitempty"`
	Stack                *StackRecord           `protobuf:"bytes,3,opt,name=stack,proto3" json:"stack,omitempty"`
	AnalyticsOverride    v1.AnalyticsLevel      `protobuf:"varint,4,opt,name=analytics_override,json=analyticsOverride,proto3,enum=ctrlz.common.v1.AnalyticsLevel" json:"analytics_override,omitempty"`
	HasAnalyticsOverride bool                   `protobuf:"varint,5,opt,name=has_analytics_override,json=hasAnalyticsOverride,proto3" json:"has_analytics_override,omitempty"`
	unknownFields        protoimpl.UnknownFields
	sizeCache            protoimpl.SizeCache
}

func (x *ClientRecord) Reset() {
	*x = ClientRecord{}
	mi := &file_ctrlz_policy_v1_policy_proto_msgTypes[8]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *ClientRecord) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*ClientRecord) ProtoMessage() {}

func (x *ClientRecord) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_policy_v1_policy_proto_msgTypes[8]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*ClientRecord) Descriptor() ([]byte, []int) {
	return file_ctrlz_policy_v1_policy_proto_rawDescGZIP(), []int{8}
}

func (x *ClientRecord) GetClientId() []byte {
	if x != nil {
		return x.ClientId
	}
	return nil
}

func (x *ClientRecord) GetClientHash() []byte {
	if x != nil {
		return x.ClientHash
	}
	return nil
}

func (x *ClientRecord) GetStack() *StackRecord {
	if x != nil {
		return x.Stack
	}
	return nil
}

func (x *ClientRecord) GetAnalyticsOverride() v1.AnalyticsLevel {
	if x != nil {
		return x.AnalyticsOverride
	}
	return v1.AnalyticsLevel(0)
}

func (x *ClientRecord) GetHasAnalyticsOverride() bool {
	if x != nil {
		return x.HasAnalyticsOverride
	}
	return false
}

type ClaimRecord struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	ClaimId       []byte                 `protobuf:"bytes,1,opt,name=claim_id,json=claimId,proto3" json:"claim_id,omitempty"`
	EndpointId    []byte                 `protobuf:"bytes,2,opt,name=endpoint_id,json=endpointId,proto3" json:"endpoint_id,omitempty"`
	Prefix        *v1.Prefix             `protobuf:"bytes,3,opt,name=prefix,proto3" json:"prefix,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *ClaimRecord) Reset() {
	*x = ClaimRecord{}
	mi := &file_ctrlz_policy_v1_policy_proto_msgTypes[9]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *ClaimRecord) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*ClaimRecord) ProtoMessage() {}

func (x *ClaimRecord) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_policy_v1_policy_proto_msgTypes[9]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*ClaimRecord) Descriptor() ([]byte, []int) {
	return file_ctrlz_policy_v1_policy_proto_rawDescGZIP(), []int{9}
}

func (x *ClaimRecord) GetClaimId() []byte {
	if x != nil {
		return x.ClaimId
	}
	return nil
}

func (x *ClaimRecord) GetEndpointId() []byte {
	if x != nil {
		return x.EndpointId
	}
	return nil
}

func (x *ClaimRecord) GetPrefix() *v1.Prefix {
	if x != nil {
		return x.Prefix
	}
	return nil
}

type PairTable struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	Version       uint64                 `protobuf:"varint,1,opt,name=version,proto3" json:"version,omitempty"`
	ExpiresAt     int64                  `protobuf:"varint,2,opt,name=expires_at,json=expiresAt,proto3" json:"expires_at,omitempty"`
	GlobalPairId  []byte                 `protobuf:"bytes,3,opt,name=global_pair_id,json=globalPairId,proto3" json:"global_pair_id,omitempty"`
	Nodes         []*NodeEntry           `protobuf:"bytes,4,rep,name=nodes,proto3" json:"nodes,omitempty"`
	Pairs         []*Pair                `protobuf:"bytes,5,rep,name=pairs,proto3" json:"pairs,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *PairTable) Reset() {
	*x = PairTable{}
	mi := &file_ctrlz_policy_v1_policy_proto_msgTypes[10]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *PairTable) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*PairTable) ProtoMessage() {}

func (x *PairTable) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_policy_v1_policy_proto_msgTypes[10]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*PairTable) Descriptor() ([]byte, []int) {
	return file_ctrlz_policy_v1_policy_proto_rawDescGZIP(), []int{10}
}

func (x *PairTable) GetVersion() uint64 {
	if x != nil {
		return x.Version
	}
	return 0
}

func (x *PairTable) GetExpiresAt() int64 {
	if x != nil {
		return x.ExpiresAt
	}
	return 0
}

func (x *PairTable) GetGlobalPairId() []byte {
	if x != nil {
		return x.GlobalPairId
	}
	return nil
}

func (x *PairTable) GetNodes() []*NodeEntry {
	if x != nil {
		return x.Nodes
	}
	return nil
}

func (x *PairTable) GetPairs() []*Pair {
	if x != nil {
		return x.Pairs
	}
	return nil
}

type NodeEntry struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	NodeId        []byte                 `protobuf:"bytes,1,opt,name=node_id,json=nodeId,proto3" json:"node_id,omitempty"`
	DnsIp         []byte                 `protobuf:"bytes,2,opt,name=dns_ip,json=dnsIp,proto3" json:"dns_ip,omitempty"`
	ProxyIp       []byte                 `protobuf:"bytes,3,opt,name=proxy_ip,json=proxyIp,proto3" json:"proxy_ip,omitempty"`
	SpkiSha256    []byte                 `protobuf:"bytes,4,opt,name=spki_sha256,json=spkiSha256,proto3" json:"spki_sha256,omitempty"`
	ProxyBlocked  bool                   `protobuf:"varint,5,opt,name=proxy_blocked,json=proxyBlocked,proto3" json:"proxy_blocked,omitempty"`
	DnsWithdrawn  bool                   `protobuf:"varint,6,opt,name=dns_withdrawn,json=dnsWithdrawn,proto3" json:"dns_withdrawn,omitempty"`
	Slot          uint32                 `protobuf:"varint,7,opt,name=slot,proto3" json:"slot,omitempty"`
	FreeIp        []byte                 `protobuf:"bytes,8,opt,name=free_ip,json=freeIp,proto3" json:"free_ip,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *NodeEntry) Reset() {
	*x = NodeEntry{}
	mi := &file_ctrlz_policy_v1_policy_proto_msgTypes[11]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *NodeEntry) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*NodeEntry) ProtoMessage() {}

func (x *NodeEntry) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_policy_v1_policy_proto_msgTypes[11]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*NodeEntry) Descriptor() ([]byte, []int) {
	return file_ctrlz_policy_v1_policy_proto_rawDescGZIP(), []int{11}
}

func (x *NodeEntry) GetNodeId() []byte {
	if x != nil {
		return x.NodeId
	}
	return nil
}

func (x *NodeEntry) GetDnsIp() []byte {
	if x != nil {
		return x.DnsIp
	}
	return nil
}

func (x *NodeEntry) GetProxyIp() []byte {
	if x != nil {
		return x.ProxyIp
	}
	return nil
}

func (x *NodeEntry) GetSpkiSha256() []byte {
	if x != nil {
		return x.SpkiSha256
	}
	return nil
}

func (x *NodeEntry) GetProxyBlocked() bool {
	if x != nil {
		return x.ProxyBlocked
	}
	return false
}

func (x *NodeEntry) GetDnsWithdrawn() bool {
	if x != nil {
		return x.DnsWithdrawn
	}
	return false
}

func (x *NodeEntry) GetSlot() uint32 {
	if x != nil {
		return x.Slot
	}
	return 0
}

func (x *NodeEntry) GetFreeIp() []byte {
	if x != nil {
		return x.FreeIp
	}
	return nil
}

type Pair struct {
	state          protoimpl.MessageState `protogen:"open.v1"`
	PairId         []byte                 `protobuf:"bytes,1,opt,name=pair_id,json=pairId,proto3" json:"pair_id,omitempty"`
	Primary        []byte                 `protobuf:"bytes,2,opt,name=primary,proto3" json:"primary,omitempty"`
	Fallback       []byte                 `protobuf:"bytes,3,opt,name=fallback,proto3" json:"fallback,omitempty"`
	LocationBitmap []byte                 `protobuf:"bytes,4,opt,name=location_bitmap,json=locationBitmap,proto3" json:"location_bitmap,omitempty"`
	unknownFields  protoimpl.UnknownFields
	sizeCache      protoimpl.SizeCache
}

func (x *Pair) Reset() {
	*x = Pair{}
	mi := &file_ctrlz_policy_v1_policy_proto_msgTypes[12]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *Pair) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*Pair) ProtoMessage() {}

func (x *Pair) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_policy_v1_policy_proto_msgTypes[12]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*Pair) Descriptor() ([]byte, []int) {
	return file_ctrlz_policy_v1_policy_proto_rawDescGZIP(), []int{12}
}

func (x *Pair) GetPairId() []byte {
	if x != nil {
		return x.PairId
	}
	return nil
}

func (x *Pair) GetPrimary() []byte {
	if x != nil {
		return x.Primary
	}
	return nil
}

func (x *Pair) GetFallback() []byte {
	if x != nil {
		return x.Fallback
	}
	return nil
}

func (x *Pair) GetLocationBitmap() []byte {
	if x != nil {
		return x.LocationBitmap
	}
	return nil
}

type CatalogRef struct {
	state           protoimpl.MessageState `protogen:"open.v1"`
	CatalogVersion  uint64                 `protobuf:"varint,1,opt,name=catalog_version,json=catalogVersion,proto3" json:"catalog_version,omitempty"`
	Key             []byte                 `protobuf:"bytes,2,opt,name=key,proto3" json:"key,omitempty"`
	Tables          []*TableRef            `protobuf:"bytes,3,rep,name=tables,proto3" json:"tables,omitempty"`
	Locations       []*LocationEntry       `protobuf:"bytes,4,rep,name=locations,proto3" json:"locations,omitempty"`
	SysnamesVersion uint32                 `protobuf:"varint,5,opt,name=sysnames_version,json=sysnamesVersion,proto3" json:"sysnames_version,omitempty"`

	Rewrites      []*RewriteRow `protobuf:"bytes,6,rep,name=rewrites,proto3" json:"rewrites,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *CatalogRef) Reset() {
	*x = CatalogRef{}
	mi := &file_ctrlz_policy_v1_policy_proto_msgTypes[13]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *CatalogRef) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*CatalogRef) ProtoMessage() {}

func (x *CatalogRef) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_policy_v1_policy_proto_msgTypes[13]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*CatalogRef) Descriptor() ([]byte, []int) {
	return file_ctrlz_policy_v1_policy_proto_rawDescGZIP(), []int{13}
}

func (x *CatalogRef) GetCatalogVersion() uint64 {
	if x != nil {
		return x.CatalogVersion
	}
	return 0
}

func (x *CatalogRef) GetKey() []byte {
	if x != nil {
		return x.Key
	}
	return nil
}

func (x *CatalogRef) GetTables() []*TableRef {
	if x != nil {
		return x.Tables
	}
	return nil
}

func (x *CatalogRef) GetLocations() []*LocationEntry {
	if x != nil {
		return x.Locations
	}
	return nil
}

func (x *CatalogRef) GetSysnamesVersion() uint32 {
	if x != nil {
		return x.SysnamesVersion
	}
	return 0
}

func (x *CatalogRef) GetRewrites() []*RewriteRow {
	if x != nil {
		return x.Rewrites
	}
	return nil
}

type RewriteRow struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	Name          []byte                 `protobuf:"bytes,1,opt,name=name,proto3" json:"name,omitempty"`
	Target        []byte                 `protobuf:"bytes,2,opt,name=target,proto3" json:"target,omitempty"`
	Kind          RewriteKind            `protobuf:"varint,3,opt,name=kind,proto3,enum=ctrlz.policy.v1.RewriteKind" json:"kind,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *RewriteRow) Reset() {
	*x = RewriteRow{}
	mi := &file_ctrlz_policy_v1_policy_proto_msgTypes[14]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *RewriteRow) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*RewriteRow) ProtoMessage() {}

func (x *RewriteRow) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_policy_v1_policy_proto_msgTypes[14]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*RewriteRow) Descriptor() ([]byte, []int) {
	return file_ctrlz_policy_v1_policy_proto_rawDescGZIP(), []int{14}
}

func (x *RewriteRow) GetName() []byte {
	if x != nil {
		return x.Name
	}
	return nil
}

func (x *RewriteRow) GetTarget() []byte {
	if x != nil {
		return x.Target
	}
	return nil
}

func (x *RewriteRow) GetKind() RewriteKind {
	if x != nil {
		return x.Kind
	}
	return RewriteKind_REWRITE_KIND_UNSPECIFIED
}

type TableRef struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	WireId        uint32                 `protobuf:"varint,1,opt,name=wire_id,json=wireId,proto3" json:"wire_id,omitempty"`
	Kind          TableKind              `protobuf:"varint,2,opt,name=kind,proto3,enum=ctrlz.policy.v1.TableKind" json:"kind,omitempty"`
	Hash          []byte                 `protobuf:"bytes,3,opt,name=hash,proto3" json:"hash,omitempty"`
	Size          uint64                 `protobuf:"varint,4,opt,name=size,proto3" json:"size,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *TableRef) Reset() {
	*x = TableRef{}
	mi := &file_ctrlz_policy_v1_policy_proto_msgTypes[15]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *TableRef) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*TableRef) ProtoMessage() {}

func (x *TableRef) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_policy_v1_policy_proto_msgTypes[15]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*TableRef) Descriptor() ([]byte, []int) {
	return file_ctrlz_policy_v1_policy_proto_rawDescGZIP(), []int{15}
}

func (x *TableRef) GetWireId() uint32 {
	if x != nil {
		return x.WireId
	}
	return 0
}

func (x *TableRef) GetKind() TableKind {
	if x != nil {
		return x.Kind
	}
	return TableKind_TABLE_KIND_UNSPECIFIED
}

func (x *TableRef) GetHash() []byte {
	if x != nil {
		return x.Hash
	}
	return nil
}

func (x *TableRef) GetSize() uint64 {
	if x != nil {
		return x.Size
	}
	return 0
}

type LocationEntry struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	WireId        uint32                 `protobuf:"varint,1,opt,name=wire_id,json=wireId,proto3" json:"wire_id,omitempty"`
	Country       string                 `protobuf:"bytes,2,opt,name=country,proto3" json:"country,omitempty"`
	City          string                 `protobuf:"bytes,3,opt,name=city,proto3" json:"city,omitempty"`
	Label         string                 `protobuf:"bytes,4,opt,name=label,proto3" json:"label,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *LocationEntry) Reset() {
	*x = LocationEntry{}
	mi := &file_ctrlz_policy_v1_policy_proto_msgTypes[16]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *LocationEntry) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*LocationEntry) ProtoMessage() {}

func (x *LocationEntry) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_policy_v1_policy_proto_msgTypes[16]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*LocationEntry) Descriptor() ([]byte, []int) {
	return file_ctrlz_policy_v1_policy_proto_rawDescGZIP(), []int{16}
}

func (x *LocationEntry) GetWireId() uint32 {
	if x != nil {
		return x.WireId
	}
	return 0
}

func (x *LocationEntry) GetCountry() string {
	if x != nil {
		return x.Country
	}
	return ""
}

func (x *LocationEntry) GetCity() string {
	if x != nil {
		return x.City
	}
	return ""
}

func (x *LocationEntry) GetLabel() string {
	if x != nil {
		return x.Label
	}
	return ""
}

type BlockPage struct {
	state       protoimpl.MessageState `protogen:"open.v1"`
	Title       string                 `protobuf:"bytes,1,opt,name=title,proto3" json:"title,omitempty"`
	Message     string                 `protobuf:"bytes,2,opt,name=message,proto3" json:"message,omitempty"`
	LogoHash    []byte                 `protobuf:"bytes,3,opt,name=logo_hash,json=logoHash,proto3" json:"logo_hash,omitempty"`
	UnblockMode UnblockMode            `protobuf:"varint,4,opt,name=unblock_mode,json=unblockMode,proto3,enum=ctrlz.policy.v1.UnblockMode" json:"unblock_mode,omitempty"`
	UnblockUrl  string                 `protobuf:"bytes,5,opt,name=unblock_url,json=unblockUrl,proto3" json:"unblock_url,omitempty"`

	Logo []byte `protobuf:"bytes,6,opt,name=logo,proto3" json:"logo,omitempty"`

	ProfileId     []byte `protobuf:"bytes,7,opt,name=profile_id,json=profileId,proto3" json:"profile_id,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *BlockPage) Reset() {
	*x = BlockPage{}
	mi := &file_ctrlz_policy_v1_policy_proto_msgTypes[17]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *BlockPage) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*BlockPage) ProtoMessage() {}

func (x *BlockPage) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_policy_v1_policy_proto_msgTypes[17]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*BlockPage) Descriptor() ([]byte, []int) {
	return file_ctrlz_policy_v1_policy_proto_rawDescGZIP(), []int{17}
}

func (x *BlockPage) GetTitle() string {
	if x != nil {
		return x.Title
	}
	return ""
}

func (x *BlockPage) GetMessage() string {
	if x != nil {
		return x.Message
	}
	return ""
}

func (x *BlockPage) GetLogoHash() []byte {
	if x != nil {
		return x.LogoHash
	}
	return nil
}

func (x *BlockPage) GetUnblockMode() UnblockMode {
	if x != nil {
		return x.UnblockMode
	}
	return UnblockMode_UNBLOCK_MODE_UNSPECIFIED
}

func (x *BlockPage) GetUnblockUrl() string {
	if x != nil {
		return x.UnblockUrl
	}
	return ""
}

func (x *BlockPage) GetLogo() []byte {
	if x != nil {
		return x.Logo
	}
	return nil
}

func (x *BlockPage) GetProfileId() []byte {
	if x != nil {
		return x.ProfileId
	}
	return nil
}

type Revocation struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	RevSeq        uint64                 `protobuf:"varint,1,opt,name=rev_seq,json=revSeq,proto3" json:"rev_seq,omitempty"`
	Kind          RevocationKind         `protobuf:"varint,2,opt,name=kind,proto3,enum=ctrlz.policy.v1.RevocationKind" json:"kind,omitempty"`
	Ids           [][]byte               `protobuf:"bytes,3,rep,name=ids,proto3" json:"ids,omitempty"`
	IssuedAt      int64                  `protobuf:"varint,4,opt,name=issued_at,json=issuedAt,proto3" json:"issued_at,omitempty"`
	ExpiresAt     int64                  `protobuf:"varint,5,opt,name=expires_at,json=expiresAt,proto3" json:"expires_at,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *Revocation) Reset() {
	*x = Revocation{}
	mi := &file_ctrlz_policy_v1_policy_proto_msgTypes[18]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *Revocation) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*Revocation) ProtoMessage() {}

func (x *Revocation) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_policy_v1_policy_proto_msgTypes[18]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*Revocation) Descriptor() ([]byte, []int) {
	return file_ctrlz_policy_v1_policy_proto_rawDescGZIP(), []int{18}
}

func (x *Revocation) GetRevSeq() uint64 {
	if x != nil {
		return x.RevSeq
	}
	return 0
}

func (x *Revocation) GetKind() RevocationKind {
	if x != nil {
		return x.Kind
	}
	return RevocationKind_REVOCATION_KIND_UNSPECIFIED
}

func (x *Revocation) GetIds() [][]byte {
	if x != nil {
		return x.Ids
	}
	return nil
}

func (x *Revocation) GetIssuedAt() int64 {
	if x != nil {
		return x.IssuedAt
	}
	return 0
}

func (x *Revocation) GetExpiresAt() int64 {
	if x != nil {
		return x.ExpiresAt
	}
	return 0
}

var File_ctrlz_policy_v1_policy_proto protoreflect.FileDescriptor

const file_ctrlz_policy_v1_policy_proto_rawDesc = "" +
	"\n" +
	"\x1cctrlz/policy/v1/policy.proto\x12\x0fctrlz.policy.v1\x1a\x1cctrlz/common/v1/common.proto\"\xf6\x04\n" +
	"\vConfigEntry\x12\x10\n" +
	"\x03seq\x18\x01 \x01(\x04R\x03seq\x121\n" +
	"\x05class\x18\x02 \x01(\x0e2\x1b.ctrlz.common.v1.EntryClassR\x05class\x12\x1b\n" +
	"\tprev_hash\x18\x03 \x01(\fR\bprevHash\x12\x1d\n" +
	"\n" +
	"created_at\x18\x04 \x01(\x03R\tcreatedAt\x125\n" +
	"\tput_blobs\x18\x05 \x03(\v2\x18.ctrlz.policy.v1.BlobRefR\bputBlobs\x12\x1b\n" +
	"\tdel_blobs\x18\x06 \x03(\fR\bdelBlobs\x12D\n" +
	"\rput_endpoints\x18\a \x03(\v2\x1f.ctrlz.policy.v1.EndpointRecordR\fputEndpoints\x12#\n" +
	"\rdel_endpoints\x18\b \x03(\fR\fdelEndpoints\x12;\n" +
	"\n" +
	"put_claims\x18\t \x03(\v2\x1c.ctrlz.policy.v1.ClaimRecordR\tputClaims\x12\x1d\n" +
	"\n" +
	"del_claims\x18\n" +
	" \x03(\fR\tdelClaims\x129\n" +
	"\n" +
	"pair_table\x18\v \x01(\v2\x1a.ctrlz.policy.v1.PairTableR\tpairTable\x125\n" +
	"\acatalog\x18\f \x01(\v2\x1b.ctrlz.policy.v1.CatalogRefR\acatalog\x12$\n" +
	"\x0emin_blob_major\x18\r \x01(\rR\fminBlobMajor\x123\n" +
	"\bfree_dns\x18\x0e \x01(\v2\x18.ctrlz.policy.v1.FreeDnsR\afreeDns\"O\n" +
	"\aFreeDns\x12\x18\n" +
	"\aenabled\x18\x01 \x01(\bR\aenabled\x12\x10\n" +
	"\x03qps\x18\x02 \x01(\rR\x03qps\x12\x18\n" +
	"\aversion\x18\x03 \x01(\x04R\aversion\"`\n" +
	"\aBlobRef\x12\x12\n" +
	"\x04hash\x18\x01 \x01(\fR\x04hash\x12\x12\n" +
	"\x04size\x18\x02 \x01(\x04R\x04size\x12-\n" +
	"\x04kind\x18\x03 \x01(\x0e2\x19.ctrlz.policy.v1.BlobKindR\x04kind\"\x9a\x06\n" +
	"\x0eEndpointRecord\x12\x1f\n" +
	"\vendpoint_id\x18\x01 \x01(\fR\n" +
	"endpointId\x12\x19\n" +
	"\brid_hash\x18\x02 \x01(\fR\aridHash\x12$\n" +
	"\x0edoh_token_hash\x18\x03 \x01(\fR\fdohTokenHash\x12<\n" +
	"\vadmin_state\x18\x04 \x01(\x0e2\x1b.ctrlz.common.v1.AdminStateR\n" +
	"adminState\x12\x1d\n" +
	"\n" +
	"legacy_dns\x18\x05 \x01(\bR\tlegacyDns\x124\n" +
	"\x16require_authorized_ips\x18\x06 \x01(\bR\x14requireAuthorizedIps\x12\x1b\n" +
	"\texpose_ip\x18\a \x01(\bR\bexposeIp\x120\n" +
	"\x14authorize_secure_dns\x18\b \x01(\bR\x12authorizeSecureDns\x12H\n" +
	"\x0fanalytics_level\x18\t \x01(\x0e2\x1f.ctrlz.common.v1.AnalyticsLevelR\x0eanalyticsLevel\x12\x17\n" +
	"\apair_id\x18\n" +
	" \x01(\fR\x06pairId\x12!\n" +
	"\fpair_version\x18\v \x01(\rR\vpairVersion\x120\n" +
	"\x04base\x18\f \x01(\v2\x1c.ctrlz.policy.v1.StackRecordR\x04base\x12;\n" +
	"\bschedule\x18\r \x01(\v2\x1f.ctrlz.policy.v1.ScheduleRecordR\bschedule\x127\n" +
	"\aclients\x18\x0e \x03(\v2\x1d.ctrlz.policy.v1.ClientRecordR\aclients\x127\n" +
	"\n" +
	"authorized\x18\x0f \x03(\v2\x17.ctrlz.common.v1.PrefixR\n" +
	"authorized\x12\x1d\n" +
	"\n" +
	"client_cap\x18\x10 \x01(\rR\tclientCap\x12\x1b\n" +
	"\tgrant_cap\x18\x11 \x01(\rR\bgrantCap\x12!\n" +
	"\faccount_hash\x18\x12 \x01(\fR\vaccountHash\"\x9b\x02\n" +
	"\vStackRecord\x12#\n" +
	"\rprofile1_hash\x18\x01 \x01(\fR\fprofile1Hash\x12#\n" +
	"\rprofile2_hash\x18\x02 \x01(\fR\fprofile2Hash\x12%\n" +
	"\x0emerged_options\x18\x03 \x01(\fR\rmergedOptions\x12\x1b\n" +
	"\tmax_depth\x18\x04 \x01(\rR\bmaxDepth\x12 \n" +
	"\fhas_dest_geo\x18\x05 \x01(\bR\n" +
	"hasDestGeo\x12\x1a\n" +
	"\bexplicit\x18\x06 \x01(\bR\bexplicit\x12\x1f\n" +
	"\vprofile1_id\x18\a \x01(\fR\n" +
	"profile1Id\x12\x1f\n" +
	"\vprofile2_id\x18\b \x01(\fR\n" +
	"profile2Id\"\xd7\x01\n" +
	"\x0eScheduleRecord\x12\x12\n" +
	"\x04zone\x18\x01 \x01(\tR\x04zone\x12\x1f\n" +
	"\vbase_offset\x18\x02 \x01(\x05R\n" +
	"baseOffset\x12C\n" +
	"\vtransitions\x18\x03 \x03(\v2!.ctrlz.policy.v1.OffsetTransitionR\vtransitions\x12\x12\n" +
	"\x04grid\x18\x04 \x01(\fR\x04grid\x127\n" +
	"\awindows\x18\x05 \x03(\v2\x1d.ctrlz.policy.v1.WindowRecordR\awindows\":\n" +
	"\x10OffsetTransition\x12\x0e\n" +
	"\x02at\x18\x01 \x01(\x03R\x02at\x12\x16\n" +
	"\x06offset\x18\x02 \x01(\x05R\x06offset\"_\n" +
	"\fWindowRecord\x12\x1b\n" +
	"\twindow_id\x18\x01 \x01(\fR\bwindowId\x122\n" +
	"\x05stack\x18\x02 \x01(\v2\x1c.ctrlz.policy.v1.StackRecordR\x05stack\"\x86\x02\n" +
	"\fClientRecord\x12\x1b\n" +
	"\tclient_id\x18\x01 \x01(\fR\bclientId\x12\x1f\n" +
	"\vclient_hash\x18\x02 \x01(\fR\n" +
	"clientHash\x122\n" +
	"\x05stack\x18\x03 \x01(\v2\x1c.ctrlz.policy.v1.StackRecordR\x05stack\x12N\n" +
	"\x12analytics_override\x18\x04 \x01(\x0e2\x1f.ctrlz.common.v1.AnalyticsLevelR\x11analyticsOverride\x124\n" +
	"\x16has_analytics_override\x18\x05 \x01(\bR\x14hasAnalyticsOverride\"z\n" +
	"\vClaimRecord\x12\x19\n" +
	"\bclaim_id\x18\x01 \x01(\fR\aclaimId\x12\x1f\n" +
	"\vendpoint_id\x18\x02 \x01(\fR\n" +
	"endpointId\x12/\n" +
	"\x06prefix\x18\x03 \x01(\v2\x17.ctrlz.common.v1.PrefixR\x06prefix\"\xc9\x01\n" +
	"\tPairTable\x12\x18\n" +
	"\aversion\x18\x01 \x01(\x04R\aversion\x12\x1d\n" +
	"\n" +
	"expires_at\x18\x02 \x01(\x03R\texpiresAt\x12$\n" +
	"\x0eglobal_pair_id\x18\x03 \x01(\fR\fglobalPairId\x120\n" +
	"\x05nodes\x18\x04 \x03(\v2\x1a.ctrlz.policy.v1.NodeEntryR\x05nodes\x12+\n" +
	"\x05pairs\x18\x05 \x03(\v2\x15.ctrlz.policy.v1.PairR\x05pairs\"\xee\x01\n" +
	"\tNodeEntry\x12\x17\n" +
	"\anode_id\x18\x01 \x01(\fR\x06nodeId\x12\x15\n" +
	"\x06dns_ip\x18\x02 \x01(\fR\x05dnsIp\x12\x19\n" +
	"\bproxy_ip\x18\x03 \x01(\fR\aproxyIp\x12\x1f\n" +
	"\vspki_sha256\x18\x04 \x01(\fR\n" +
	"spkiSha256\x12#\n" +
	"\rproxy_blocked\x18\x05 \x01(\bR\fproxyBlocked\x12#\n" +
	"\rdns_withdrawn\x18\x06 \x01(\bR\fdnsWithdrawn\x12\x12\n" +
	"\x04slot\x18\a \x01(\rR\x04slot\x12\x17\n" +
	"\afree_ip\x18\b \x01(\fR\x06freeIp\"~\n" +
	"\x04Pair\x12\x17\n" +
	"\apair_id\x18\x01 \x01(\fR\x06pairId\x12\x18\n" +
	"\aprimary\x18\x02 \x01(\fR\aprimary\x12\x1a\n" +
	"\bfallback\x18\x03 \x01(\fR\bfallback\x12'\n" +
	"\x0flocation_bitmap\x18\x04 \x01(\fR\x0elocationBitmap\"\x9c\x02\n" +
	"\n" +
	"CatalogRef\x12'\n" +
	"\x0fcatalog_version\x18\x01 \x01(\x04R\x0ecatalogVersion\x12\x10\n" +
	"\x03key\x18\x02 \x01(\fR\x03key\x121\n" +
	"\x06tables\x18\x03 \x03(\v2\x19.ctrlz.policy.v1.TableRefR\x06tables\x12<\n" +
	"\tlocations\x18\x04 \x03(\v2\x1e.ctrlz.policy.v1.LocationEntryR\tlocations\x12)\n" +
	"\x10sysnames_version\x18\x05 \x01(\rR\x0fsysnamesVersion\x127\n" +
	"\brewrites\x18\x06 \x03(\v2\x1b.ctrlz.policy.v1.RewriteRowR\brewrites\"j\n" +
	"\n" +
	"RewriteRow\x12\x12\n" +
	"\x04name\x18\x01 \x01(\fR\x04name\x12\x16\n" +
	"\x06target\x18\x02 \x01(\fR\x06target\x120\n" +
	"\x04kind\x18\x03 \x01(\x0e2\x1c.ctrlz.policy.v1.RewriteKindR\x04kind\"{\n" +
	"\bTableRef\x12\x17\n" +
	"\awire_id\x18\x01 \x01(\rR\x06wireId\x12.\n" +
	"\x04kind\x18\x02 \x01(\x0e2\x1a.ctrlz.policy.v1.TableKindR\x04kind\x12\x12\n" +
	"\x04hash\x18\x03 \x01(\fR\x04hash\x12\x12\n" +
	"\x04size\x18\x04 \x01(\x04R\x04size\"l\n" +
	"\rLocationEntry\x12\x17\n" +
	"\awire_id\x18\x01 \x01(\rR\x06wireId\x12\x18\n" +
	"\acountry\x18\x02 \x01(\tR\acountry\x12\x12\n" +
	"\x04city\x18\x03 \x01(\tR\x04city\x12\x14\n" +
	"\x05label\x18\x04 \x01(\tR\x05label\"\xed\x01\n" +
	"\tBlockPage\x12\x14\n" +
	"\x05title\x18\x01 \x01(\tR\x05title\x12\x18\n" +
	"\amessage\x18\x02 \x01(\tR\amessage\x12\x1b\n" +
	"\tlogo_hash\x18\x03 \x01(\fR\blogoHash\x12?\n" +
	"\funblock_mode\x18\x04 \x01(\x0e2\x1c.ctrlz.policy.v1.UnblockModeR\vunblockMode\x12\x1f\n" +
	"\vunblock_url\x18\x05 \x01(\tR\n" +
	"unblockUrl\x12\x12\n" +
	"\x04logo\x18\x06 \x01(\fR\x04logo\x12\x1d\n" +
	"\n" +
	"profile_id\x18\a \x01(\fR\tprofileId\"\xa8\x01\n" +
	"\n" +
	"Revocation\x12\x17\n" +
	"\arev_seq\x18\x01 \x01(\x04R\x06revSeq\x123\n" +
	"\x04kind\x18\x02 \x01(\x0e2\x1f.ctrlz.policy.v1.RevocationKindR\x04kind\x12\x10\n" +
	"\x03ids\x18\x03 \x03(\fR\x03ids\x12\x1b\n" +
	"\tissued_at\x18\x04 \x01(\x03R\bissuedAt\x12\x1d\n" +
	"\n" +
	"expires_at\x18\x05 \x01(\x03R\texpiresAt*V\n" +
	"\bBlobKind\x12\x19\n" +
	"\x15BLOB_KIND_UNSPECIFIED\x10\x00\x12\x15\n" +
	"\x11BLOB_KIND_PROFILE\x10\x01\x12\x18\n" +
	"\x14BLOB_KIND_BLOCK_PAGE\x10\x02*\x8b\x01\n" +
	"\tTableKind\x12\x1a\n" +
	"\x16TABLE_KIND_UNSPECIFIED\x10\x00\x12\x15\n" +
	"\x11TABLE_KIND_FILTER\x10\x01\x12\x16\n" +
	"\x12TABLE_KIND_SERVICE\x10\x02\x12\x17\n" +
	"\x13TABLE_KIND_CATEGORY\x10\x03\x12\x1a\n" +
	"\x16TABLE_KIND_NO_REDIRECT\x10\x04*c\n" +
	"\vRewriteKind\x12\x1c\n" +
	"\x18REWRITE_KIND_UNSPECIFIED\x10\x00\x12\x1c\n" +
	"\x18REWRITE_KIND_SAFE_SEARCH\x10\x01\x12\x18\n" +
	"\x14REWRITE_KIND_YOUTUBE\x10\x02*r\n" +
	"\vUnblockMode\x12\x1c\n" +
	"\x18UNBLOCK_MODE_UNSPECIFIED\x10\x00\x12\x15\n" +
	"\x11UNBLOCK_MODE_NONE\x10\x01\x12\x18\n" +
	"\x14UNBLOCK_MODE_REQUEST\x10\x02\x12\x14\n" +
	"\x10UNBLOCK_MODE_URL\x10\x03*\x92\x01\n" +
	"\x0eRevocationKind\x12\x1f\n" +
	"\x1bREVOCATION_KIND_UNSPECIFIED\x10\x00\x12\x1c\n" +
	"\x18REVOCATION_KIND_ENDPOINT\x10\x01\x12\x19\n" +
	"\x15REVOCATION_KIND_CLAIM\x10\x02\x12&\n" +
	"\"REVOCATION_KIND_GRANTS_BY_ENDPOINT\x10\x03B=Z;github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1;policyv1b\x06proto3"

var (
	file_ctrlz_policy_v1_policy_proto_rawDescOnce sync.Once
	file_ctrlz_policy_v1_policy_proto_rawDescData []byte
)

func file_ctrlz_policy_v1_policy_proto_rawDescGZIP() []byte {
	file_ctrlz_policy_v1_policy_proto_rawDescOnce.Do(func() {
		file_ctrlz_policy_v1_policy_proto_rawDescData = protoimpl.X.CompressGZIP(unsafe.Slice(unsafe.StringData(file_ctrlz_policy_v1_policy_proto_rawDesc), len(file_ctrlz_policy_v1_policy_proto_rawDesc)))
	})
	return file_ctrlz_policy_v1_policy_proto_rawDescData
}

var file_ctrlz_policy_v1_policy_proto_enumTypes = make([]protoimpl.EnumInfo, 5)
var file_ctrlz_policy_v1_policy_proto_msgTypes = make([]protoimpl.MessageInfo, 19)
var file_ctrlz_policy_v1_policy_proto_goTypes = []any{
	(BlobKind)(0),
	(TableKind)(0),
	(RewriteKind)(0),
	(UnblockMode)(0),
	(RevocationKind)(0),
	(*ConfigEntry)(nil),
	(*FreeDns)(nil),
	(*BlobRef)(nil),
	(*EndpointRecord)(nil),
	(*StackRecord)(nil),
	(*ScheduleRecord)(nil),
	(*OffsetTransition)(nil),
	(*WindowRecord)(nil),
	(*ClientRecord)(nil),
	(*ClaimRecord)(nil),
	(*PairTable)(nil),
	(*NodeEntry)(nil),
	(*Pair)(nil),
	(*CatalogRef)(nil),
	(*RewriteRow)(nil),
	(*TableRef)(nil),
	(*LocationEntry)(nil),
	(*BlockPage)(nil),
	(*Revocation)(nil),
	(v1.EntryClass)(0),
	(v1.AdminState)(0),
	(v1.AnalyticsLevel)(0),
	(*v1.Prefix)(nil),
}
var file_ctrlz_policy_v1_policy_proto_depIdxs = []int32{
	24,
	7,
	8,
	14,
	15,
	18,
	6,
	0,
	25,
	26,
	9,
	10,
	13,
	27,
	11,
	12,
	9,
	9,
	26,
	27,
	16,
	17,
	20,
	21,
	19,
	2,
	1,
	3,
	4,
	29,
	29,
	29,
	29,
	0,
}

func init() { file_ctrlz_policy_v1_policy_proto_init() }
func file_ctrlz_policy_v1_policy_proto_init() {
	if File_ctrlz_policy_v1_policy_proto != nil {
		return
	}
	type x struct{}
	out := protoimpl.TypeBuilder{
		File: protoimpl.DescBuilder{
			GoPackagePath: reflect.TypeOf(x{}).PkgPath(),
			RawDescriptor: unsafe.Slice(unsafe.StringData(file_ctrlz_policy_v1_policy_proto_rawDesc), len(file_ctrlz_policy_v1_policy_proto_rawDesc)),
			NumEnums:      5,
			NumMessages:   19,
			NumExtensions: 0,
			NumServices:   0,
		},
		GoTypes:           file_ctrlz_policy_v1_policy_proto_goTypes,
		DependencyIndexes: file_ctrlz_policy_v1_policy_proto_depIdxs,
		EnumInfos:         file_ctrlz_policy_v1_policy_proto_enumTypes,
		MessageInfos:      file_ctrlz_policy_v1_policy_proto_msgTypes,
	}.Build()
	File_ctrlz_policy_v1_policy_proto = out.File
	file_ctrlz_policy_v1_policy_proto_goTypes = nil
	file_ctrlz_policy_v1_policy_proto_depIdxs = nil
}
