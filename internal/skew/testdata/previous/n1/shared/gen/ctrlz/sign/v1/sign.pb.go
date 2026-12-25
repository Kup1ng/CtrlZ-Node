package signv1

import (
	v1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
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

type Role int32

const (
	Role_ROLE_UNSPECIFIED Role = 0
	Role_ROLE_POLICY      Role = 1
	Role_ROLE_CATALOG     Role = 2
	Role_ROLE_BUNDLE      Role = 3
)

var (
	Role_name = map[int32]string{
		0: "ROLE_UNSPECIFIED",
		1: "ROLE_POLICY",
		2: "ROLE_CATALOG",
		3: "ROLE_BUNDLE",
	}
	Role_value = map[string]int32{
		"ROLE_UNSPECIFIED": 0,
		"ROLE_POLICY":      1,
		"ROLE_CATALOG":     2,
		"ROLE_BUNDLE":      3,
	}
)

func (x Role) Enum() *Role {
	p := new(Role)
	*p = x
	return p
}

func (x Role) String() string {
	return protoimpl.X.EnumStringOf(x.Descriptor(), protoreflect.EnumNumber(x))
}

func (Role) Descriptor() protoreflect.EnumDescriptor {
	return file_ctrlz_sign_v1_sign_proto_enumTypes[0].Descriptor()
}

func (Role) Type() protoreflect.EnumType {
	return &file_ctrlz_sign_v1_sign_proto_enumTypes[0]
}

func (x Role) Number() protoreflect.EnumNumber {
	return protoreflect.EnumNumber(x)
}

func (Role) EnumDescriptor() ([]byte, []int) {
	return file_ctrlz_sign_v1_sign_proto_rawDescGZIP(), []int{0}
}

type Kind int32

const (
	Kind_KIND_UNSPECIFIED Kind = 0
	Kind_KIND_FILTERS     Kind = 1
	Kind_KIND_GEOIP       Kind = 2
	Kind_KIND_SERVICES    Kind = 3
	Kind_KIND_XRAY        Kind = 4
	Kind_KIND_IMAGES      Kind = 5
	Kind_KIND_NODE        Kind = 6
	Kind_KIND_UNBOUND     Kind = 7
	Kind_KIND_DNSROOT     Kind = 8
	Kind_KIND_CERTS       Kind = 9
	Kind_KIND_OS_DEBS     Kind = 10
	Kind_KIND_PANEL       Kind = 11
)

var (
	Kind_name = map[int32]string{
		0:  "KIND_UNSPECIFIED",
		1:  "KIND_FILTERS",
		2:  "KIND_GEOIP",
		3:  "KIND_SERVICES",
		4:  "KIND_XRAY",
		5:  "KIND_IMAGES",
		6:  "KIND_NODE",
		7:  "KIND_UNBOUND",
		8:  "KIND_DNSROOT",
		9:  "KIND_CERTS",
		10: "KIND_OS_DEBS",
		11: "KIND_PANEL",
	}
	Kind_value = map[string]int32{
		"KIND_UNSPECIFIED": 0,
		"KIND_FILTERS":     1,
		"KIND_GEOIP":       2,
		"KIND_SERVICES":    3,
		"KIND_XRAY":        4,
		"KIND_IMAGES":      5,
		"KIND_NODE":        6,
		"KIND_UNBOUND":     7,
		"KIND_DNSROOT":     8,
		"KIND_CERTS":       9,
		"KIND_OS_DEBS":     10,
		"KIND_PANEL":       11,
	}
)

func (x Kind) Enum() *Kind {
	p := new(Kind)
	*p = x
	return p
}

func (x Kind) String() string {
	return protoimpl.X.EnumStringOf(x.Descriptor(), protoreflect.EnumNumber(x))
}

func (Kind) Descriptor() protoreflect.EnumDescriptor {
	return file_ctrlz_sign_v1_sign_proto_enumTypes[1].Descriptor()
}

func (Kind) Type() protoreflect.EnumType {
	return &file_ctrlz_sign_v1_sign_proto_enumTypes[1]
}

func (x Kind) Number() protoreflect.EnumNumber {
	return protoreflect.EnumNumber(x)
}

func (Kind) EnumDescriptor() ([]byte, []int) {
	return file_ctrlz_sign_v1_sign_proto_rawDescGZIP(), []int{1}
}

type Envelope struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	PayloadType   string                 `protobuf:"bytes,1,opt,name=payload_type,json=payloadType,proto3" json:"payload_type,omitempty"`
	Payload       []byte                 `protobuf:"bytes,2,opt,name=payload,proto3" json:"payload,omitempty"`
	Signatures    []*Signature           `protobuf:"bytes,3,rep,name=signatures,proto3" json:"signatures,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *Envelope) Reset() {
	*x = Envelope{}
	mi := &file_ctrlz_sign_v1_sign_proto_msgTypes[0]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *Envelope) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*Envelope) ProtoMessage() {}

func (x *Envelope) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_sign_v1_sign_proto_msgTypes[0]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*Envelope) Descriptor() ([]byte, []int) {
	return file_ctrlz_sign_v1_sign_proto_rawDescGZIP(), []int{0}
}

func (x *Envelope) GetPayloadType() string {
	if x != nil {
		return x.PayloadType
	}
	return ""
}

func (x *Envelope) GetPayload() []byte {
	if x != nil {
		return x.Payload
	}
	return nil
}

func (x *Envelope) GetSignatures() []*Signature {
	if x != nil {
		return x.Signatures
	}
	return nil
}

type Signature struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	KeyId         []byte                 `protobuf:"bytes,1,opt,name=key_id,json=keyId,proto3" json:"key_id,omitempty"`
	Sig           []byte                 `protobuf:"bytes,2,opt,name=sig,proto3" json:"sig,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *Signature) Reset() {
	*x = Signature{}
	mi := &file_ctrlz_sign_v1_sign_proto_msgTypes[1]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *Signature) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*Signature) ProtoMessage() {}

func (x *Signature) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_sign_v1_sign_proto_msgTypes[1]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*Signature) Descriptor() ([]byte, []int) {
	return file_ctrlz_sign_v1_sign_proto_rawDescGZIP(), []int{1}
}

func (x *Signature) GetKeyId() []byte {
	if x != nil {
		return x.KeyId
	}
	return nil
}

func (x *Signature) GetSig() []byte {
	if x != nil {
		return x.Sig
	}
	return nil
}

type Root struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	Version       uint64                 `protobuf:"varint,1,opt,name=version,proto3" json:"version,omitempty"`
	ExpiresAt     int64                  `protobuf:"varint,2,opt,name=expires_at,json=expiresAt,proto3" json:"expires_at,omitempty"`
	Keys          []*PublicKey           `protobuf:"bytes,3,rep,name=keys,proto3" json:"keys,omitempty"`
	Threshold     uint32                 `protobuf:"varint,4,opt,name=threshold,proto3" json:"threshold,omitempty"`
	Roles         []*RoleGrant           `protobuf:"bytes,5,rep,name=roles,proto3" json:"roles,omitempty"`
	RootKeyIds    [][]byte               `protobuf:"bytes,6,rep,name=root_key_ids,json=rootKeyIds,proto3" json:"root_key_ids,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *Root) Reset() {
	*x = Root{}
	mi := &file_ctrlz_sign_v1_sign_proto_msgTypes[2]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *Root) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*Root) ProtoMessage() {}

func (x *Root) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_sign_v1_sign_proto_msgTypes[2]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*Root) Descriptor() ([]byte, []int) {
	return file_ctrlz_sign_v1_sign_proto_rawDescGZIP(), []int{2}
}

func (x *Root) GetVersion() uint64 {
	if x != nil {
		return x.Version
	}
	return 0
}

func (x *Root) GetExpiresAt() int64 {
	if x != nil {
		return x.ExpiresAt
	}
	return 0
}

func (x *Root) GetKeys() []*PublicKey {
	if x != nil {
		return x.Keys
	}
	return nil
}

func (x *Root) GetThreshold() uint32 {
	if x != nil {
		return x.Threshold
	}
	return 0
}

func (x *Root) GetRoles() []*RoleGrant {
	if x != nil {
		return x.Roles
	}
	return nil
}

func (x *Root) GetRootKeyIds() [][]byte {
	if x != nil {
		return x.RootKeyIds
	}
	return nil
}

type PublicKey struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	KeyId         []byte                 `protobuf:"bytes,1,opt,name=key_id,json=keyId,proto3" json:"key_id,omitempty"`
	Ed25519       []byte                 `protobuf:"bytes,2,opt,name=ed25519,proto3" json:"ed25519,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *PublicKey) Reset() {
	*x = PublicKey{}
	mi := &file_ctrlz_sign_v1_sign_proto_msgTypes[3]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *PublicKey) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*PublicKey) ProtoMessage() {}

func (x *PublicKey) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_sign_v1_sign_proto_msgTypes[3]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*PublicKey) Descriptor() ([]byte, []int) {
	return file_ctrlz_sign_v1_sign_proto_rawDescGZIP(), []int{3}
}

func (x *PublicKey) GetKeyId() []byte {
	if x != nil {
		return x.KeyId
	}
	return nil
}

func (x *PublicKey) GetEd25519() []byte {
	if x != nil {
		return x.Ed25519
	}
	return nil
}

type RoleGrant struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	Role          Role                   `protobuf:"varint,1,opt,name=role,proto3,enum=ctrlz.sign.v1.Role" json:"role,omitempty"`
	KeyIds        [][]byte               `protobuf:"bytes,2,rep,name=key_ids,json=keyIds,proto3" json:"key_ids,omitempty"`
	Threshold     uint32                 `protobuf:"varint,3,opt,name=threshold,proto3" json:"threshold,omitempty"`
	ExpiresAt     int64                  `protobuf:"varint,4,opt,name=expires_at,json=expiresAt,proto3" json:"expires_at,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *RoleGrant) Reset() {
	*x = RoleGrant{}
	mi := &file_ctrlz_sign_v1_sign_proto_msgTypes[4]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *RoleGrant) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*RoleGrant) ProtoMessage() {}

func (x *RoleGrant) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_sign_v1_sign_proto_msgTypes[4]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*RoleGrant) Descriptor() ([]byte, []int) {
	return file_ctrlz_sign_v1_sign_proto_rawDescGZIP(), []int{4}
}

func (x *RoleGrant) GetRole() Role {
	if x != nil {
		return x.Role
	}
	return Role_ROLE_UNSPECIFIED
}

func (x *RoleGrant) GetKeyIds() [][]byte {
	if x != nil {
		return x.KeyIds
	}
	return nil
}

func (x *RoleGrant) GetThreshold() uint32 {
	if x != nil {
		return x.Threshold
	}
	return 0
}

func (x *RoleGrant) GetExpiresAt() int64 {
	if x != nil {
		return x.ExpiresAt
	}
	return 0
}

type Manifest struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	Kind          Kind                   `protobuf:"varint,1,opt,name=kind,proto3,enum=ctrlz.sign.v1.Kind" json:"kind,omitempty"`
	Version       uint64                 `protobuf:"varint,2,opt,name=version,proto3" json:"version,omitempty"`
	CreatedAt     int64                  `protobuf:"varint,3,opt,name=created_at,json=createdAt,proto3" json:"created_at,omitempty"`
	ExpiresAt     int64                  `protobuf:"varint,4,opt,name=expires_at,json=expiresAt,proto3" json:"expires_at,omitempty"`
	MinVersion    uint64                 `protobuf:"varint,5,opt,name=min_version,json=minVersion,proto3" json:"min_version,omitempty"`
	Files         []*FileEntry           `protobuf:"bytes,6,rep,name=files,proto3" json:"files,omitempty"`
	Tag           string                 `protobuf:"bytes,7,opt,name=tag,proto3" json:"tag,omitempty"`
	SourceHash    string                 `protobuf:"bytes,8,opt,name=source_hash,json=sourceHash,proto3" json:"source_hash,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *Manifest) Reset() {
	*x = Manifest{}
	mi := &file_ctrlz_sign_v1_sign_proto_msgTypes[5]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *Manifest) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*Manifest) ProtoMessage() {}

func (x *Manifest) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_sign_v1_sign_proto_msgTypes[5]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*Manifest) Descriptor() ([]byte, []int) {
	return file_ctrlz_sign_v1_sign_proto_rawDescGZIP(), []int{5}
}

func (x *Manifest) GetKind() Kind {
	if x != nil {
		return x.Kind
	}
	return Kind_KIND_UNSPECIFIED
}

func (x *Manifest) GetVersion() uint64 {
	if x != nil {
		return x.Version
	}
	return 0
}

func (x *Manifest) GetCreatedAt() int64 {
	if x != nil {
		return x.CreatedAt
	}
	return 0
}

func (x *Manifest) GetExpiresAt() int64 {
	if x != nil {
		return x.ExpiresAt
	}
	return 0
}

func (x *Manifest) GetMinVersion() uint64 {
	if x != nil {
		return x.MinVersion
	}
	return 0
}

func (x *Manifest) GetFiles() []*FileEntry {
	if x != nil {
		return x.Files
	}
	return nil
}

func (x *Manifest) GetTag() string {
	if x != nil {
		return x.Tag
	}
	return ""
}

func (x *Manifest) GetSourceHash() string {
	if x != nil {
		return x.SourceHash
	}
	return ""
}

type FileEntry struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	Path          string                 `protobuf:"bytes,1,opt,name=path,proto3" json:"path,omitempty"`
	Sha256        []byte                 `protobuf:"bytes,2,opt,name=sha256,proto3" json:"sha256,omitempty"`
	Size          uint64                 `protobuf:"varint,3,opt,name=size,proto3" json:"size,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *FileEntry) Reset() {
	*x = FileEntry{}
	mi := &file_ctrlz_sign_v1_sign_proto_msgTypes[6]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *FileEntry) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*FileEntry) ProtoMessage() {}

func (x *FileEntry) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_sign_v1_sign_proto_msgTypes[6]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*FileEntry) Descriptor() ([]byte, []int) {
	return file_ctrlz_sign_v1_sign_proto_rawDescGZIP(), []int{6}
}

func (x *FileEntry) GetPath() string {
	if x != nil {
		return x.Path
	}
	return ""
}

func (x *FileEntry) GetSha256() []byte {
	if x != nil {
		return x.Sha256
	}
	return nil
}

func (x *FileEntry) GetSize() uint64 {
	if x != nil {
		return x.Size
	}
	return 0
}

type SignedHead struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	Seq           uint64                 `protobuf:"varint,1,opt,name=seq,proto3" json:"seq,omitempty"`
	EntryHash     []byte                 `protobuf:"bytes,2,opt,name=entry_hash,json=entryHash,proto3" json:"entry_hash,omitempty"`
	CreatedAt     int64                  `protobuf:"varint,3,opt,name=created_at,json=createdAt,proto3" json:"created_at,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *SignedHead) Reset() {
	*x = SignedHead{}
	mi := &file_ctrlz_sign_v1_sign_proto_msgTypes[7]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *SignedHead) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*SignedHead) ProtoMessage() {}

func (x *SignedHead) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_sign_v1_sign_proto_msgTypes[7]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*SignedHead) Descriptor() ([]byte, []int) {
	return file_ctrlz_sign_v1_sign_proto_rawDescGZIP(), []int{7}
}

func (x *SignedHead) GetSeq() uint64 {
	if x != nil {
		return x.Seq
	}
	return 0
}

func (x *SignedHead) GetEntryHash() []byte {
	if x != nil {
		return x.EntryHash
	}
	return nil
}

func (x *SignedHead) GetCreatedAt() int64 {
	if x != nil {
		return x.CreatedAt
	}
	return 0
}

type Snapshot struct {
	state     protoimpl.MessageState `protogen:"open.v1"`
	Seq       uint64                 `protobuf:"varint,1,opt,name=seq,proto3" json:"seq,omitempty"`
	EntryHash []byte                 `protobuf:"bytes,2,opt,name=entry_hash,json=entryHash,proto3" json:"entry_hash,omitempty"`
	Blobs     []*v1.BlobRef          `protobuf:"bytes,3,rep,name=blobs,proto3" json:"blobs,omitempty"`
	Endpoints []*v1.EndpointRecord   `protobuf:"bytes,4,rep,name=endpoints,proto3" json:"endpoints,omitempty"`
	Claims    []*v1.ClaimRecord      `protobuf:"bytes,5,rep,name=claims,proto3" json:"claims,omitempty"`
	PairTable *v1.PairTable          `protobuf:"bytes,6,opt,name=pair_table,json=pairTable,proto3" json:"pair_table,omitempty"`
	Catalog   *v1.CatalogRef         `protobuf:"bytes,7,opt,name=catalog,proto3" json:"catalog,omitempty"`

	FreeDns       *v1.FreeDns `protobuf:"bytes,8,opt,name=free_dns,json=freeDns,proto3" json:"free_dns,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *Snapshot) Reset() {
	*x = Snapshot{}
	mi := &file_ctrlz_sign_v1_sign_proto_msgTypes[8]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *Snapshot) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*Snapshot) ProtoMessage() {}

func (x *Snapshot) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_sign_v1_sign_proto_msgTypes[8]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*Snapshot) Descriptor() ([]byte, []int) {
	return file_ctrlz_sign_v1_sign_proto_rawDescGZIP(), []int{8}
}

func (x *Snapshot) GetSeq() uint64 {
	if x != nil {
		return x.Seq
	}
	return 0
}

func (x *Snapshot) GetEntryHash() []byte {
	if x != nil {
		return x.EntryHash
	}
	return nil
}

func (x *Snapshot) GetBlobs() []*v1.BlobRef {
	if x != nil {
		return x.Blobs
	}
	return nil
}

func (x *Snapshot) GetEndpoints() []*v1.EndpointRecord {
	if x != nil {
		return x.Endpoints
	}
	return nil
}

func (x *Snapshot) GetClaims() []*v1.ClaimRecord {
	if x != nil {
		return x.Claims
	}
	return nil
}

func (x *Snapshot) GetPairTable() *v1.PairTable {
	if x != nil {
		return x.PairTable
	}
	return nil
}

func (x *Snapshot) GetCatalog() *v1.CatalogRef {
	if x != nil {
		return x.Catalog
	}
	return nil
}

func (x *Snapshot) GetFreeDns() *v1.FreeDns {
	if x != nil {
		return x.FreeDns
	}
	return nil
}

var File_ctrlz_sign_v1_sign_proto protoreflect.FileDescriptor

const file_ctrlz_sign_v1_sign_proto_rawDesc = "" +
	"\n" +
	"\x18ctrlz/sign/v1/sign.proto\x12\rctrlz.sign.v1\x1a\x1cctrlz/policy/v1/policy.proto\"\x81\x01\n" +
	"\bEnvelope\x12!\n" +
	"\fpayload_type\x18\x01 \x01(\tR\vpayloadType\x12\x18\n" +
	"\apayload\x18\x02 \x01(\fR\apayload\x128\n" +
	"\n" +
	"signatures\x18\x03 \x03(\v2\x18.ctrlz.sign.v1.SignatureR\n" +
	"signatures\"4\n" +
	"\tSignature\x12\x15\n" +
	"\x06key_id\x18\x01 \x01(\fR\x05keyId\x12\x10\n" +
	"\x03sig\x18\x02 \x01(\fR\x03sig\"\xdd\x01\n" +
	"\x04Root\x12\x18\n" +
	"\aversion\x18\x01 \x01(\x04R\aversion\x12\x1d\n" +
	"\n" +
	"expires_at\x18\x02 \x01(\x03R\texpiresAt\x12,\n" +
	"\x04keys\x18\x03 \x03(\v2\x18.ctrlz.sign.v1.PublicKeyR\x04keys\x12\x1c\n" +
	"\tthreshold\x18\x04 \x01(\rR\tthreshold\x12.\n" +
	"\x05roles\x18\x05 \x03(\v2\x18.ctrlz.sign.v1.RoleGrantR\x05roles\x12 \n" +
	"\froot_key_ids\x18\x06 \x03(\fR\n" +
	"rootKeyIds\"<\n" +
	"\tPublicKey\x12\x15\n" +
	"\x06key_id\x18\x01 \x01(\fR\x05keyId\x12\x18\n" +
	"\aed25519\x18\x02 \x01(\fR\aed25519\"\x8a\x01\n" +
	"\tRoleGrant\x12'\n" +
	"\x04role\x18\x01 \x01(\x0e2\x13.ctrlz.sign.v1.RoleR\x04role\x12\x17\n" +
	"\akey_ids\x18\x02 \x03(\fR\x06keyIds\x12\x1c\n" +
	"\tthreshold\x18\x03 \x01(\rR\tthreshold\x12\x1d\n" +
	"\n" +
	"expires_at\x18\x04 \x01(\x03R\texpiresAt\"\x8f\x02\n" +
	"\bManifest\x12'\n" +
	"\x04kind\x18\x01 \x01(\x0e2\x13.ctrlz.sign.v1.KindR\x04kind\x12\x18\n" +
	"\aversion\x18\x02 \x01(\x04R\aversion\x12\x1d\n" +
	"\n" +
	"created_at\x18\x03 \x01(\x03R\tcreatedAt\x12\x1d\n" +
	"\n" +
	"expires_at\x18\x04 \x01(\x03R\texpiresAt\x12\x1f\n" +
	"\vmin_version\x18\x05 \x01(\x04R\n" +
	"minVersion\x12.\n" +
	"\x05files\x18\x06 \x03(\v2\x18.ctrlz.sign.v1.FileEntryR\x05files\x12\x10\n" +
	"\x03tag\x18\a \x01(\tR\x03tag\x12\x1f\n" +
	"\vsource_hash\x18\b \x01(\tR\n" +
	"sourceHash\"K\n" +
	"\tFileEntry\x12\x12\n" +
	"\x04path\x18\x01 \x01(\tR\x04path\x12\x16\n" +
	"\x06sha256\x18\x02 \x01(\fR\x06sha256\x12\x12\n" +
	"\x04size\x18\x03 \x01(\x04R\x04size\"\\\n" +
	"\n" +
	"SignedHead\x12\x10\n" +
	"\x03seq\x18\x01 \x01(\x04R\x03seq\x12\x1d\n" +
	"\n" +
	"entry_hash\x18\x02 \x01(\fR\tentryHash\x12\x1d\n" +
	"\n" +
	"created_at\x18\x03 \x01(\x03R\tcreatedAt\"\x87\x03\n" +
	"\bSnapshot\x12\x10\n" +
	"\x03seq\x18\x01 \x01(\x04R\x03seq\x12\x1d\n" +
	"\n" +
	"entry_hash\x18\x02 \x01(\fR\tentryHash\x12.\n" +
	"\x05blobs\x18\x03 \x03(\v2\x18.ctrlz.policy.v1.BlobRefR\x05blobs\x12=\n" +
	"\tendpoints\x18\x04 \x03(\v2\x1f.ctrlz.policy.v1.EndpointRecordR\tendpoints\x124\n" +
	"\x06claims\x18\x05 \x03(\v2\x1c.ctrlz.policy.v1.ClaimRecordR\x06claims\x129\n" +
	"\n" +
	"pair_table\x18\x06 \x01(\v2\x1a.ctrlz.policy.v1.PairTableR\tpairTable\x125\n" +
	"\acatalog\x18\a \x01(\v2\x1b.ctrlz.policy.v1.CatalogRefR\acatalog\x123\n" +
	"\bfree_dns\x18\b \x01(\v2\x18.ctrlz.policy.v1.FreeDnsR\afreeDns*P\n" +
	"\x04Role\x12\x14\n" +
	"\x10ROLE_UNSPECIFIED\x10\x00\x12\x0f\n" +
	"\vROLE_POLICY\x10\x01\x12\x10\n" +
	"\fROLE_CATALOG\x10\x02\x12\x0f\n" +
	"\vROLE_BUNDLE\x10\x03*\xd6\x01\n" +
	"\x04Kind\x12\x14\n" +
	"\x10KIND_UNSPECIFIED\x10\x00\x12\x10\n" +
	"\fKIND_FILTERS\x10\x01\x12\x0e\n" +
	"\n" +
	"KIND_GEOIP\x10\x02\x12\x11\n" +
	"\rKIND_SERVICES\x10\x03\x12\r\n" +
	"\tKIND_XRAY\x10\x04\x12\x0f\n" +
	"\vKIND_IMAGES\x10\x05\x12\r\n" +
	"\tKIND_NODE\x10\x06\x12\x10\n" +
	"\fKIND_UNBOUND\x10\a\x12\x10\n" +
	"\fKIND_DNSROOT\x10\b\x12\x0e\n" +
	"\n" +
	"KIND_CERTS\x10\t\x12\x10\n" +
	"\fKIND_OS_DEBS\x10\n" +
	"\x12\x0e\n" +
	"\n" +
	"KIND_PANEL\x10\vB9Z7github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1;signv1b\x06proto3"

var (
	file_ctrlz_sign_v1_sign_proto_rawDescOnce sync.Once
	file_ctrlz_sign_v1_sign_proto_rawDescData []byte
)

func file_ctrlz_sign_v1_sign_proto_rawDescGZIP() []byte {
	file_ctrlz_sign_v1_sign_proto_rawDescOnce.Do(func() {
		file_ctrlz_sign_v1_sign_proto_rawDescData = protoimpl.X.CompressGZIP(unsafe.Slice(unsafe.StringData(file_ctrlz_sign_v1_sign_proto_rawDesc), len(file_ctrlz_sign_v1_sign_proto_rawDesc)))
	})
	return file_ctrlz_sign_v1_sign_proto_rawDescData
}

var file_ctrlz_sign_v1_sign_proto_enumTypes = make([]protoimpl.EnumInfo, 2)
var file_ctrlz_sign_v1_sign_proto_msgTypes = make([]protoimpl.MessageInfo, 9)
var file_ctrlz_sign_v1_sign_proto_goTypes = []any{
	(Role)(0),
	(Kind)(0),
	(*Envelope)(nil),
	(*Signature)(nil),
	(*Root)(nil),
	(*PublicKey)(nil),
	(*RoleGrant)(nil),
	(*Manifest)(nil),
	(*FileEntry)(nil),
	(*SignedHead)(nil),
	(*Snapshot)(nil),
	(*v1.BlobRef)(nil),
	(*v1.EndpointRecord)(nil),
	(*v1.ClaimRecord)(nil),
	(*v1.PairTable)(nil),
	(*v1.CatalogRef)(nil),
	(*v1.FreeDns)(nil),
}
var file_ctrlz_sign_v1_sign_proto_depIdxs = []int32{
	3,
	5,
	6,
	0,
	1,
	8,
	11,
	12,
	13,
	14,
	15,
	16,
	12,
	12,
	12,
	12,
	0,
}

func init() { file_ctrlz_sign_v1_sign_proto_init() }
func file_ctrlz_sign_v1_sign_proto_init() {
	if File_ctrlz_sign_v1_sign_proto != nil {
		return
	}
	type x struct{}
	out := protoimpl.TypeBuilder{
		File: protoimpl.DescBuilder{
			GoPackagePath: reflect.TypeOf(x{}).PkgPath(),
			RawDescriptor: unsafe.Slice(unsafe.StringData(file_ctrlz_sign_v1_sign_proto_rawDesc), len(file_ctrlz_sign_v1_sign_proto_rawDesc)),
			NumEnums:      2,
			NumMessages:   9,
			NumExtensions: 0,
			NumServices:   0,
		},
		GoTypes:           file_ctrlz_sign_v1_sign_proto_goTypes,
		DependencyIndexes: file_ctrlz_sign_v1_sign_proto_depIdxs,
		EnumInfos:         file_ctrlz_sign_v1_sign_proto_enumTypes,
		MessageInfos:      file_ctrlz_sign_v1_sign_proto_msgTypes,
	}.Build()
	File_ctrlz_sign_v1_sign_proto = out.File
	file_ctrlz_sign_v1_sign_proto_goTypes = nil
	file_ctrlz_sign_v1_sign_proto_depIdxs = nil
}
