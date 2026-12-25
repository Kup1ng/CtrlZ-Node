package peerv1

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

type GrantForward struct {
	state           protoimpl.MessageState `protogen:"open.v1"`
	GrantId         []byte                 `protobuf:"bytes,1,opt,name=grant_id,json=grantId,proto3" json:"grant_id,omitempty"`
	EndpointId      []byte                 `protobuf:"bytes,2,opt,name=endpoint_id,json=endpointId,proto3" json:"endpoint_id,omitempty"`
	SourcePrefix    []byte                 `protobuf:"bytes,3,opt,name=source_prefix,json=sourcePrefix,proto3" json:"source_prefix,omitempty"`
	NameWire        []byte                 `protobuf:"bytes,4,opt,name=name_wire,json=nameWire,proto3" json:"name_wire,omitempty"`
	Location        uint32                 `protobuf:"varint,5,opt,name=location,proto3" json:"location,omitempty"`
	DialHostWire    []byte                 `protobuf:"bytes,6,opt,name=dial_host_wire,json=dialHostWire,proto3" json:"dial_host_wire,omitempty"`
	GrantKind       uint32                 `protobuf:"varint,7,opt,name=grant_kind,json=grantKind,proto3" json:"grant_kind,omitempty"`
	ExpiresAt       int64                  `protobuf:"varint,8,opt,name=expires_at,json=expiresAt,proto3" json:"expires_at,omitempty"`
	SenderConfigSeq uint64                 `protobuf:"varint,9,opt,name=sender_config_seq,json=senderConfigSeq,proto3" json:"sender_config_seq,omitempty"`

	ClientHash    []byte `protobuf:"bytes,10,opt,name=client_hash,json=clientHash,proto3" json:"client_hash,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *GrantForward) Reset() {
	*x = GrantForward{}
	mi := &file_ctrlz_peer_v1_peer_proto_msgTypes[0]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *GrantForward) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*GrantForward) ProtoMessage() {}

func (x *GrantForward) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_peer_v1_peer_proto_msgTypes[0]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*GrantForward) Descriptor() ([]byte, []int) {
	return file_ctrlz_peer_v1_peer_proto_rawDescGZIP(), []int{0}
}

func (x *GrantForward) GetGrantId() []byte {
	if x != nil {
		return x.GrantId
	}
	return nil
}

func (x *GrantForward) GetEndpointId() []byte {
	if x != nil {
		return x.EndpointId
	}
	return nil
}

func (x *GrantForward) GetSourcePrefix() []byte {
	if x != nil {
		return x.SourcePrefix
	}
	return nil
}

func (x *GrantForward) GetNameWire() []byte {
	if x != nil {
		return x.NameWire
	}
	return nil
}

func (x *GrantForward) GetLocation() uint32 {
	if x != nil {
		return x.Location
	}
	return 0
}

func (x *GrantForward) GetDialHostWire() []byte {
	if x != nil {
		return x.DialHostWire
	}
	return nil
}

func (x *GrantForward) GetGrantKind() uint32 {
	if x != nil {
		return x.GrantKind
	}
	return 0
}

func (x *GrantForward) GetExpiresAt() int64 {
	if x != nil {
		return x.ExpiresAt
	}
	return 0
}

func (x *GrantForward) GetSenderConfigSeq() uint64 {
	if x != nil {
		return x.SenderConfigSeq
	}
	return 0
}

func (x *GrantForward) GetClientHash() []byte {
	if x != nil {
		return x.ClientHash
	}
	return nil
}

type GrantAck struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	GrantId       []byte                 `protobuf:"bytes,1,opt,name=grant_id,json=grantId,proto3" json:"grant_id,omitempty"`
	Accepted      bool                   `protobuf:"varint,2,opt,name=accepted,proto3" json:"accepted,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *GrantAck) Reset() {
	*x = GrantAck{}
	mi := &file_ctrlz_peer_v1_peer_proto_msgTypes[1]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *GrantAck) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*GrantAck) ProtoMessage() {}

func (x *GrantAck) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_peer_v1_peer_proto_msgTypes[1]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*GrantAck) Descriptor() ([]byte, []int) {
	return file_ctrlz_peer_v1_peer_proto_rawDescGZIP(), []int{1}
}

func (x *GrantAck) GetGrantId() []byte {
	if x != nil {
		return x.GrantId
	}
	return nil
}

func (x *GrantAck) GetAccepted() bool {
	if x != nil {
		return x.Accepted
	}
	return false
}

type GrantRevoke struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	EndpointId    []byte                 `protobuf:"bytes,1,opt,name=endpoint_id,json=endpointId,proto3" json:"endpoint_id,omitempty"`
	RevSeq        uint64                 `protobuf:"varint,2,opt,name=rev_seq,json=revSeq,proto3" json:"rev_seq,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *GrantRevoke) Reset() {
	*x = GrantRevoke{}
	mi := &file_ctrlz_peer_v1_peer_proto_msgTypes[2]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *GrantRevoke) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*GrantRevoke) ProtoMessage() {}

func (x *GrantRevoke) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_peer_v1_peer_proto_msgTypes[2]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*GrantRevoke) Descriptor() ([]byte, []int) {
	return file_ctrlz_peer_v1_peer_proto_rawDescGZIP(), []int{2}
}

func (x *GrantRevoke) GetEndpointId() []byte {
	if x != nil {
		return x.EndpointId
	}
	return nil
}

func (x *GrantRevoke) GetRevSeq() uint64 {
	if x != nil {
		return x.RevSeq
	}
	return 0
}

type RevokeAck struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *RevokeAck) Reset() {
	*x = RevokeAck{}
	mi := &file_ctrlz_peer_v1_peer_proto_msgTypes[3]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *RevokeAck) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*RevokeAck) ProtoMessage() {}

func (x *RevokeAck) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_peer_v1_peer_proto_msgTypes[3]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*RevokeAck) Descriptor() ([]byte, []int) {
	return file_ctrlz_peer_v1_peer_proto_rawDescGZIP(), []int{3}
}

var File_ctrlz_peer_v1_peer_proto protoreflect.FileDescriptor

const file_ctrlz_peer_v1_peer_proto_rawDesc = "" +
	"\n" +
	"\x18ctrlz/peer/v1/peer.proto\x12\rctrlz.peer.v1\"\xd9\x02\n" +
	"\fGrantForward\x12\x19\n" +
	"\bgrant_id\x18\x01 \x01(\fR\agrantId\x12\x1f\n" +
	"\vendpoint_id\x18\x02 \x01(\fR\n" +
	"endpointId\x12#\n" +
	"\rsource_prefix\x18\x03 \x01(\fR\fsourcePrefix\x12\x1b\n" +
	"\tname_wire\x18\x04 \x01(\fR\bnameWire\x12\x1a\n" +
	"\blocation\x18\x05 \x01(\rR\blocation\x12$\n" +
	"\x0edial_host_wire\x18\x06 \x01(\fR\fdialHostWire\x12\x1d\n" +
	"\n" +
	"grant_kind\x18\a \x01(\rR\tgrantKind\x12\x1d\n" +
	"\n" +
	"expires_at\x18\b \x01(\x03R\texpiresAt\x12*\n" +
	"\x11sender_config_seq\x18\t \x01(\x04R\x0fsenderConfigSeq\x12\x1f\n" +
	"\vclient_hash\x18\n" +
	" \x01(\fR\n" +
	"clientHash\"A\n" +
	"\bGrantAck\x12\x19\n" +
	"\bgrant_id\x18\x01 \x01(\fR\agrantId\x12\x1a\n" +
	"\baccepted\x18\x02 \x01(\bR\baccepted\"G\n" +
	"\vGrantRevoke\x12\x1f\n" +
	"\vendpoint_id\x18\x01 \x01(\fR\n" +
	"endpointId\x12\x17\n" +
	"\arev_seq\x18\x02 \x01(\x04R\x06revSeq\"\v\n" +
	"\tRevokeAck2\x8f\x01\n" +
	"\bPeerNode\x12C\n" +
	"\aForward\x12\x1b.ctrlz.peer.v1.GrantForward\x1a\x17.ctrlz.peer.v1.GrantAck(\x010\x01\x12>\n" +
	"\x06Revoke\x12\x1a.ctrlz.peer.v1.GrantRevoke\x1a\x18.ctrlz.peer.v1.RevokeAckB9Z7github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/peer/v1;peerv1b\x06proto3"

var (
	file_ctrlz_peer_v1_peer_proto_rawDescOnce sync.Once
	file_ctrlz_peer_v1_peer_proto_rawDescData []byte
)

func file_ctrlz_peer_v1_peer_proto_rawDescGZIP() []byte {
	file_ctrlz_peer_v1_peer_proto_rawDescOnce.Do(func() {
		file_ctrlz_peer_v1_peer_proto_rawDescData = protoimpl.X.CompressGZIP(unsafe.Slice(unsafe.StringData(file_ctrlz_peer_v1_peer_proto_rawDesc), len(file_ctrlz_peer_v1_peer_proto_rawDesc)))
	})
	return file_ctrlz_peer_v1_peer_proto_rawDescData
}

var file_ctrlz_peer_v1_peer_proto_msgTypes = make([]protoimpl.MessageInfo, 4)
var file_ctrlz_peer_v1_peer_proto_goTypes = []any{
	(*GrantForward)(nil),
	(*GrantAck)(nil),
	(*GrantRevoke)(nil),
	(*RevokeAck)(nil),
}
var file_ctrlz_peer_v1_peer_proto_depIdxs = []int32{
	0,
	2,
	1,
	3,
	2,
	0,
	0,
	0,
	0,
}

func init() { file_ctrlz_peer_v1_peer_proto_init() }
func file_ctrlz_peer_v1_peer_proto_init() {
	if File_ctrlz_peer_v1_peer_proto != nil {
		return
	}
	type x struct{}
	out := protoimpl.TypeBuilder{
		File: protoimpl.DescBuilder{
			GoPackagePath: reflect.TypeOf(x{}).PkgPath(),
			RawDescriptor: unsafe.Slice(unsafe.StringData(file_ctrlz_peer_v1_peer_proto_rawDesc), len(file_ctrlz_peer_v1_peer_proto_rawDesc)),
			NumEnums:      0,
			NumMessages:   4,
			NumExtensions: 0,
			NumServices:   1,
		},
		GoTypes:           file_ctrlz_peer_v1_peer_proto_goTypes,
		DependencyIndexes: file_ctrlz_peer_v1_peer_proto_depIdxs,
		MessageInfos:      file_ctrlz_peer_v1_peer_proto_msgTypes,
	}.Build()
	File_ctrlz_peer_v1_peer_proto = out.File
	file_ctrlz_peer_v1_peer_proto_goTypes = nil
	file_ctrlz_peer_v1_peer_proto_depIdxs = nil
}
