package enrollv1

import (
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

type EnrollState int32

const (
	EnrollState_ENROLL_STATE_UNSPECIFIED EnrollState = 0
	EnrollState_ENROLL_STATE_PENDING     EnrollState = 1
	EnrollState_ENROLL_STATE_APPROVED    EnrollState = 2
	EnrollState_ENROLL_STATE_REJECTED    EnrollState = 3
)

var (
	EnrollState_name = map[int32]string{
		0: "ENROLL_STATE_UNSPECIFIED",
		1: "ENROLL_STATE_PENDING",
		2: "ENROLL_STATE_APPROVED",
		3: "ENROLL_STATE_REJECTED",
	}
	EnrollState_value = map[string]int32{
		"ENROLL_STATE_UNSPECIFIED": 0,
		"ENROLL_STATE_PENDING":     1,
		"ENROLL_STATE_APPROVED":    2,
		"ENROLL_STATE_REJECTED":    3,
	}
)

func (x EnrollState) Enum() *EnrollState {
	p := new(EnrollState)
	*p = x
	return p
}

func (x EnrollState) String() string {
	return protoimpl.X.EnumStringOf(x.Descriptor(), protoreflect.EnumNumber(x))
}

func (EnrollState) Descriptor() protoreflect.EnumDescriptor {
	return file_ctrlz_enroll_v1_enroll_proto_enumTypes[0].Descriptor()
}

func (EnrollState) Type() protoreflect.EnumType {
	return &file_ctrlz_enroll_v1_enroll_proto_enumTypes[0]
}

func (x EnrollState) Number() protoreflect.EnumNumber {
	return protoreflect.EnumNumber(x)
}

func (EnrollState) EnumDescriptor() ([]byte, []int) {
	return file_ctrlz_enroll_v1_enroll_proto_rawDescGZIP(), []int{0}
}

type EnrollRequest struct {
	state             protoimpl.MessageState `protogen:"open.v1"`
	Token             string                 `protobuf:"bytes,1,opt,name=token,proto3" json:"token,omitempty"`
	CsrDer            []byte                 `protobuf:"bytes,2,opt,name=csr_der,json=csrDer,proto3" json:"csr_der,omitempty"`
	Hostname          string                 `protobuf:"bytes,3,opt,name=hostname,proto3" json:"hostname,omitempty"`
	DnsBindIp         []byte                 `protobuf:"bytes,4,opt,name=dns_bind_ip,json=dnsBindIp,proto3" json:"dns_bind_ip,omitempty"`
	DnsAdvertisedIp   []byte                 `protobuf:"bytes,5,opt,name=dns_advertised_ip,json=dnsAdvertisedIp,proto3" json:"dns_advertised_ip,omitempty"`
	ProxyBindIp       []byte                 `protobuf:"bytes,6,opt,name=proxy_bind_ip,json=proxyBindIp,proto3" json:"proxy_bind_ip,omitempty"`
	ProxyAdvertisedIp []byte                 `protobuf:"bytes,7,opt,name=proxy_advertised_ip,json=proxyAdvertisedIp,proto3" json:"proxy_advertised_ip,omitempty"`
	OsRelease         string                 `protobuf:"bytes,8,opt,name=os_release,json=osRelease,proto3" json:"os_release,omitempty"`
	NodeVersion       string                 `protobuf:"bytes,9,opt,name=node_version,json=nodeVersion,proto3" json:"node_version,omitempty"`

	FreeBindIp       []byte `protobuf:"bytes,10,opt,name=free_bind_ip,json=freeBindIp,proto3" json:"free_bind_ip,omitempty"`
	FreeAdvertisedIp []byte `protobuf:"bytes,11,opt,name=free_advertised_ip,json=freeAdvertisedIp,proto3" json:"free_advertised_ip,omitempty"`
	unknownFields    protoimpl.UnknownFields
	sizeCache        protoimpl.SizeCache
}

func (x *EnrollRequest) Reset() {
	*x = EnrollRequest{}
	mi := &file_ctrlz_enroll_v1_enroll_proto_msgTypes[0]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *EnrollRequest) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*EnrollRequest) ProtoMessage() {}

func (x *EnrollRequest) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_enroll_v1_enroll_proto_msgTypes[0]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*EnrollRequest) Descriptor() ([]byte, []int) {
	return file_ctrlz_enroll_v1_enroll_proto_rawDescGZIP(), []int{0}
}

func (x *EnrollRequest) GetToken() string {
	if x != nil {
		return x.Token
	}
	return ""
}

func (x *EnrollRequest) GetCsrDer() []byte {
	if x != nil {
		return x.CsrDer
	}
	return nil
}

func (x *EnrollRequest) GetHostname() string {
	if x != nil {
		return x.Hostname
	}
	return ""
}

func (x *EnrollRequest) GetDnsBindIp() []byte {
	if x != nil {
		return x.DnsBindIp
	}
	return nil
}

func (x *EnrollRequest) GetDnsAdvertisedIp() []byte {
	if x != nil {
		return x.DnsAdvertisedIp
	}
	return nil
}

func (x *EnrollRequest) GetProxyBindIp() []byte {
	if x != nil {
		return x.ProxyBindIp
	}
	return nil
}

func (x *EnrollRequest) GetProxyAdvertisedIp() []byte {
	if x != nil {
		return x.ProxyAdvertisedIp
	}
	return nil
}

func (x *EnrollRequest) GetOsRelease() string {
	if x != nil {
		return x.OsRelease
	}
	return ""
}

func (x *EnrollRequest) GetNodeVersion() string {
	if x != nil {
		return x.NodeVersion
	}
	return ""
}

func (x *EnrollRequest) GetFreeBindIp() []byte {
	if x != nil {
		return x.FreeBindIp
	}
	return nil
}

func (x *EnrollRequest) GetFreeAdvertisedIp() []byte {
	if x != nil {
		return x.FreeAdvertisedIp
	}
	return nil
}

type EnrollResponse struct {
	state          protoimpl.MessageState `protogen:"open.v1"`
	EnrollmentId   []byte                 `protobuf:"bytes,1,opt,name=enrollment_id,json=enrollmentId,proto3" json:"enrollment_id,omitempty"`
	KeyFingerprint string                 `protobuf:"bytes,2,opt,name=key_fingerprint,json=keyFingerprint,proto3" json:"key_fingerprint,omitempty"`
	unknownFields  protoimpl.UnknownFields
	sizeCache      protoimpl.SizeCache
}

func (x *EnrollResponse) Reset() {
	*x = EnrollResponse{}
	mi := &file_ctrlz_enroll_v1_enroll_proto_msgTypes[1]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *EnrollResponse) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*EnrollResponse) ProtoMessage() {}

func (x *EnrollResponse) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_enroll_v1_enroll_proto_msgTypes[1]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*EnrollResponse) Descriptor() ([]byte, []int) {
	return file_ctrlz_enroll_v1_enroll_proto_rawDescGZIP(), []int{1}
}

func (x *EnrollResponse) GetEnrollmentId() []byte {
	if x != nil {
		return x.EnrollmentId
	}
	return nil
}

func (x *EnrollResponse) GetKeyFingerprint() string {
	if x != nil {
		return x.KeyFingerprint
	}
	return ""
}

type PollRequest struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	EnrollmentId  []byte                 `protobuf:"bytes,1,opt,name=enrollment_id,json=enrollmentId,proto3" json:"enrollment_id,omitempty"`
	ProofSig      []byte                 `protobuf:"bytes,2,opt,name=proof_sig,json=proofSig,proto3" json:"proof_sig,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *PollRequest) Reset() {
	*x = PollRequest{}
	mi := &file_ctrlz_enroll_v1_enroll_proto_msgTypes[2]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *PollRequest) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*PollRequest) ProtoMessage() {}

func (x *PollRequest) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_enroll_v1_enroll_proto_msgTypes[2]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*PollRequest) Descriptor() ([]byte, []int) {
	return file_ctrlz_enroll_v1_enroll_proto_rawDescGZIP(), []int{2}
}

func (x *PollRequest) GetEnrollmentId() []byte {
	if x != nil {
		return x.EnrollmentId
	}
	return nil
}

func (x *PollRequest) GetProofSig() []byte {
	if x != nil {
		return x.ProofSig
	}
	return nil
}

type PollResponse struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	State         EnrollState            `protobuf:"varint,1,opt,name=state,proto3,enum=ctrlz.enroll.v1.EnrollState" json:"state,omitempty"`
	NodeId        []byte                 `protobuf:"bytes,2,opt,name=node_id,json=nodeId,proto3" json:"node_id,omitempty"`
	ClientCertDer []byte                 `protobuf:"bytes,3,opt,name=client_cert_der,json=clientCertDer,proto3" json:"client_cert_der,omitempty"`
	CaChainDer    [][]byte               `protobuf:"bytes,4,rep,name=ca_chain_der,json=caChainDer,proto3" json:"ca_chain_der,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *PollResponse) Reset() {
	*x = PollResponse{}
	mi := &file_ctrlz_enroll_v1_enroll_proto_msgTypes[3]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *PollResponse) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*PollResponse) ProtoMessage() {}

func (x *PollResponse) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_enroll_v1_enroll_proto_msgTypes[3]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*PollResponse) Descriptor() ([]byte, []int) {
	return file_ctrlz_enroll_v1_enroll_proto_rawDescGZIP(), []int{3}
}

func (x *PollResponse) GetState() EnrollState {
	if x != nil {
		return x.State
	}
	return EnrollState_ENROLL_STATE_UNSPECIFIED
}

func (x *PollResponse) GetNodeId() []byte {
	if x != nil {
		return x.NodeId
	}
	return nil
}

func (x *PollResponse) GetClientCertDer() []byte {
	if x != nil {
		return x.ClientCertDer
	}
	return nil
}

func (x *PollResponse) GetCaChainDer() [][]byte {
	if x != nil {
		return x.CaChainDer
	}
	return nil
}

var File_ctrlz_enroll_v1_enroll_proto protoreflect.FileDescriptor

const file_ctrlz_enroll_v1_enroll_proto_rawDesc = "" +
	"\n" +
	"\x1cctrlz/enroll/v1/enroll.proto\x12\x0fctrlz.enroll.v1\"\x8c\x03\n" +
	"\rEnrollRequest\x12\x14\n" +
	"\x05token\x18\x01 \x01(\tR\x05token\x12\x17\n" +
	"\acsr_der\x18\x02 \x01(\fR\x06csrDer\x12\x1a\n" +
	"\bhostname\x18\x03 \x01(\tR\bhostname\x12\x1e\n" +
	"\vdns_bind_ip\x18\x04 \x01(\fR\tdnsBindIp\x12*\n" +
	"\x11dns_advertised_ip\x18\x05 \x01(\fR\x0fdnsAdvertisedIp\x12\"\n" +
	"\rproxy_bind_ip\x18\x06 \x01(\fR\vproxyBindIp\x12.\n" +
	"\x13proxy_advertised_ip\x18\a \x01(\fR\x11proxyAdvertisedIp\x12\x1d\n" +
	"\n" +
	"os_release\x18\b \x01(\tR\tosRelease\x12!\n" +
	"\fnode_version\x18\t \x01(\tR\vnodeVersion\x12 \n" +
	"\ffree_bind_ip\x18\n" +
	" \x01(\fR\n" +
	"freeBindIp\x12,\n" +
	"\x12free_advertised_ip\x18\v \x01(\fR\x10freeAdvertisedIp\"^\n" +
	"\x0eEnrollResponse\x12#\n" +
	"\renrollment_id\x18\x01 \x01(\fR\fenrollmentId\x12'\n" +
	"\x0fkey_fingerprint\x18\x02 \x01(\tR\x0ekeyFingerprint\"O\n" +
	"\vPollRequest\x12#\n" +
	"\renrollment_id\x18\x01 \x01(\fR\fenrollmentId\x12\x1b\n" +
	"\tproof_sig\x18\x02 \x01(\fR\bproofSig\"\xa5\x01\n" +
	"\fPollResponse\x122\n" +
	"\x05state\x18\x01 \x01(\x0e2\x1c.ctrlz.enroll.v1.EnrollStateR\x05state\x12\x17\n" +
	"\anode_id\x18\x02 \x01(\fR\x06nodeId\x12&\n" +
	"\x0fclient_cert_der\x18\x03 \x01(\fR\rclientCertDer\x12 \n" +
	"\fca_chain_der\x18\x04 \x03(\fR\n" +
	"caChainDer*{\n" +
	"\vEnrollState\x12\x1c\n" +
	"\x18ENROLL_STATE_UNSPECIFIED\x10\x00\x12\x18\n" +
	"\x14ENROLL_STATE_PENDING\x10\x01\x12\x19\n" +
	"\x15ENROLL_STATE_APPROVED\x10\x02\x12\x19\n" +
	"\x15ENROLL_STATE_REJECTED\x10\x032\x9c\x01\n" +
	"\n" +
	"Enrollment\x12I\n" +
	"\x06Enroll\x12\x1e.ctrlz.enroll.v1.EnrollRequest\x1a\x1f.ctrlz.enroll.v1.EnrollResponse\x12C\n" +
	"\x04Poll\x12\x1c.ctrlz.enroll.v1.PollRequest\x1a\x1d.ctrlz.enroll.v1.PollResponseB=Z;github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/enroll/v1;enrollv1b\x06proto3"

var (
	file_ctrlz_enroll_v1_enroll_proto_rawDescOnce sync.Once
	file_ctrlz_enroll_v1_enroll_proto_rawDescData []byte
)

func file_ctrlz_enroll_v1_enroll_proto_rawDescGZIP() []byte {
	file_ctrlz_enroll_v1_enroll_proto_rawDescOnce.Do(func() {
		file_ctrlz_enroll_v1_enroll_proto_rawDescData = protoimpl.X.CompressGZIP(unsafe.Slice(unsafe.StringData(file_ctrlz_enroll_v1_enroll_proto_rawDesc), len(file_ctrlz_enroll_v1_enroll_proto_rawDesc)))
	})
	return file_ctrlz_enroll_v1_enroll_proto_rawDescData
}

var file_ctrlz_enroll_v1_enroll_proto_enumTypes = make([]protoimpl.EnumInfo, 1)
var file_ctrlz_enroll_v1_enroll_proto_msgTypes = make([]protoimpl.MessageInfo, 4)
var file_ctrlz_enroll_v1_enroll_proto_goTypes = []any{
	(EnrollState)(0),
	(*EnrollRequest)(nil),
	(*EnrollResponse)(nil),
	(*PollRequest)(nil),
	(*PollResponse)(nil),
}
var file_ctrlz_enroll_v1_enroll_proto_depIdxs = []int32{
	0,
	1,
	3,
	2,
	4,
	3,
	1,
	1,
	1,
	0,
}

func init() { file_ctrlz_enroll_v1_enroll_proto_init() }
func file_ctrlz_enroll_v1_enroll_proto_init() {
	if File_ctrlz_enroll_v1_enroll_proto != nil {
		return
	}
	type x struct{}
	out := protoimpl.TypeBuilder{
		File: protoimpl.DescBuilder{
			GoPackagePath: reflect.TypeOf(x{}).PkgPath(),
			RawDescriptor: unsafe.Slice(unsafe.StringData(file_ctrlz_enroll_v1_enroll_proto_rawDesc), len(file_ctrlz_enroll_v1_enroll_proto_rawDesc)),
			NumEnums:      1,
			NumMessages:   4,
			NumExtensions: 0,
			NumServices:   1,
		},
		GoTypes:           file_ctrlz_enroll_v1_enroll_proto_goTypes,
		DependencyIndexes: file_ctrlz_enroll_v1_enroll_proto_depIdxs,
		EnumInfos:         file_ctrlz_enroll_v1_enroll_proto_enumTypes,
		MessageInfos:      file_ctrlz_enroll_v1_enroll_proto_msgTypes,
	}.Build()
	File_ctrlz_enroll_v1_enroll_proto = out.File
	file_ctrlz_enroll_v1_enroll_proto_goTypes = nil
	file_ctrlz_enroll_v1_enroll_proto_depIdxs = nil
}
