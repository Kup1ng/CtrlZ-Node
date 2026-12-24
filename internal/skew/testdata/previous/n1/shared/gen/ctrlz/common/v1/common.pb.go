package commonv1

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

type Protocol int32

const (
	Protocol_PROTOCOL_UNSPECIFIED Protocol = 0
	Protocol_PROTOCOL_UDP         Protocol = 1
	Protocol_PROTOCOL_TCP         Protocol = 2
	Protocol_PROTOCOL_DOH         Protocol = 3
	Protocol_PROTOCOL_DOT         Protocol = 4
	Protocol_PROTOCOL_DOQ         Protocol = 5

	Protocol_PROTOCOL_DOH3 Protocol = 6
)

var (
	Protocol_name = map[int32]string{
		0: "PROTOCOL_UNSPECIFIED",
		1: "PROTOCOL_UDP",
		2: "PROTOCOL_TCP",
		3: "PROTOCOL_DOH",
		4: "PROTOCOL_DOT",
		5: "PROTOCOL_DOQ",
		6: "PROTOCOL_DOH3",
	}
	Protocol_value = map[string]int32{
		"PROTOCOL_UNSPECIFIED": 0,
		"PROTOCOL_UDP":         1,
		"PROTOCOL_TCP":         2,
		"PROTOCOL_DOH":         3,
		"PROTOCOL_DOT":         4,
		"PROTOCOL_DOQ":         5,
		"PROTOCOL_DOH3":        6,
	}
)

func (x Protocol) Enum() *Protocol {
	p := new(Protocol)
	*p = x
	return p
}

func (x Protocol) String() string {
	return protoimpl.X.EnumStringOf(x.Descriptor(), protoreflect.EnumNumber(x))
}

func (Protocol) Descriptor() protoreflect.EnumDescriptor {
	return file_ctrlz_common_v1_common_proto_enumTypes[0].Descriptor()
}

func (Protocol) Type() protoreflect.EnumType {
	return &file_ctrlz_common_v1_common_proto_enumTypes[0]
}

func (x Protocol) Number() protoreflect.EnumNumber {
	return protoreflect.EnumNumber(x)
}

func (Protocol) EnumDescriptor() ([]byte, []int) {
	return file_ctrlz_common_v1_common_proto_rawDescGZIP(), []int{0}
}

type Action int32

const (
	Action_ACTION_UNSPECIFIED Action = 0
	Action_ACTION_BLOCK       Action = 1
	Action_ACTION_BYPASS      Action = 2
	Action_ACTION_REDIRECT    Action = 3
)

var (
	Action_name = map[int32]string{
		0: "ACTION_UNSPECIFIED",
		1: "ACTION_BLOCK",
		2: "ACTION_BYPASS",
		3: "ACTION_REDIRECT",
	}
	Action_value = map[string]int32{
		"ACTION_UNSPECIFIED": 0,
		"ACTION_BLOCK":       1,
		"ACTION_BYPASS":      2,
		"ACTION_REDIRECT":    3,
	}
)

func (x Action) Enum() *Action {
	p := new(Action)
	*p = x
	return p
}

func (x Action) String() string {
	return protoimpl.X.EnumStringOf(x.Descriptor(), protoreflect.EnumNumber(x))
}

func (Action) Descriptor() protoreflect.EnumDescriptor {
	return file_ctrlz_common_v1_common_proto_enumTypes[1].Descriptor()
}

func (Action) Type() protoreflect.EnumType {
	return &file_ctrlz_common_v1_common_proto_enumTypes[1]
}

func (x Action) Number() protoreflect.EnumNumber {
	return protoreflect.EnumNumber(x)
}

func (Action) EnumDescriptor() ([]byte, []int) {
	return file_ctrlz_common_v1_common_proto_rawDescGZIP(), []int{1}
}

type Stage int32

const (
	Stage_STAGE_UNSPECIFIED   Stage = 0
	Stage_STAGE_RULE          Stage = 1
	Stage_STAGE_GEO           Stage = 2
	Stage_STAGE_SERVICE       Stage = 3
	Stage_STAGE_FILTER        Stage = 4
	Stage_STAGE_DEFAULT       Stage = 5
	Stage_STAGE_SYSTEM        Stage = 6
	Stage_STAGE_SOFT_DISABLED Stage = 7
)

var (
	Stage_name = map[int32]string{
		0: "STAGE_UNSPECIFIED",
		1: "STAGE_RULE",
		2: "STAGE_GEO",
		3: "STAGE_SERVICE",
		4: "STAGE_FILTER",
		5: "STAGE_DEFAULT",
		6: "STAGE_SYSTEM",
		7: "STAGE_SOFT_DISABLED",
	}
	Stage_value = map[string]int32{
		"STAGE_UNSPECIFIED":   0,
		"STAGE_RULE":          1,
		"STAGE_GEO":           2,
		"STAGE_SERVICE":       3,
		"STAGE_FILTER":        4,
		"STAGE_DEFAULT":       5,
		"STAGE_SYSTEM":        6,
		"STAGE_SOFT_DISABLED": 7,
	}
)

func (x Stage) Enum() *Stage {
	p := new(Stage)
	*p = x
	return p
}

func (x Stage) String() string {
	return protoimpl.X.EnumStringOf(x.Descriptor(), protoreflect.EnumNumber(x))
}

func (Stage) Descriptor() protoreflect.EnumDescriptor {
	return file_ctrlz_common_v1_common_proto_enumTypes[2].Descriptor()
}

func (Stage) Type() protoreflect.EnumType {
	return &file_ctrlz_common_v1_common_proto_enumTypes[2]
}

func (x Stage) Number() protoreflect.EnumNumber {
	return protoreflect.EnumNumber(x)
}

func (Stage) EnumDescriptor() ([]byte, []int) {
	return file_ctrlz_common_v1_common_proto_rawDescGZIP(), []int{2}
}

type AdminState int32

const (
	AdminState_ADMIN_STATE_UNSPECIFIED   AdminState = 0
	AdminState_ADMIN_STATE_ENABLED       AdminState = 1
	AdminState_ADMIN_STATE_SOFT_DISABLED AdminState = 2
	AdminState_ADMIN_STATE_HARD_DISABLED AdminState = 3
)

var (
	AdminState_name = map[int32]string{
		0: "ADMIN_STATE_UNSPECIFIED",
		1: "ADMIN_STATE_ENABLED",
		2: "ADMIN_STATE_SOFT_DISABLED",
		3: "ADMIN_STATE_HARD_DISABLED",
	}
	AdminState_value = map[string]int32{
		"ADMIN_STATE_UNSPECIFIED":   0,
		"ADMIN_STATE_ENABLED":       1,
		"ADMIN_STATE_SOFT_DISABLED": 2,
		"ADMIN_STATE_HARD_DISABLED": 3,
	}
)

func (x AdminState) Enum() *AdminState {
	p := new(AdminState)
	*p = x
	return p
}

func (x AdminState) String() string {
	return protoimpl.X.EnumStringOf(x.Descriptor(), protoreflect.EnumNumber(x))
}

func (AdminState) Descriptor() protoreflect.EnumDescriptor {
	return file_ctrlz_common_v1_common_proto_enumTypes[3].Descriptor()
}

func (AdminState) Type() protoreflect.EnumType {
	return &file_ctrlz_common_v1_common_proto_enumTypes[3]
}

func (x AdminState) Number() protoreflect.EnumNumber {
	return protoreflect.EnumNumber(x)
}

func (AdminState) EnumDescriptor() ([]byte, []int) {
	return file_ctrlz_common_v1_common_proto_rawDescGZIP(), []int{3}
}

type AnalyticsLevel int32

const (
	AnalyticsLevel_ANALYTICS_LEVEL_UNSPECIFIED AnalyticsLevel = 0
	AnalyticsLevel_ANALYTICS_LEVEL_NONE        AnalyticsLevel = 1
	AnalyticsLevel_ANALYTICS_LEVEL_SOME        AnalyticsLevel = 2
	AnalyticsLevel_ANALYTICS_LEVEL_FULL        AnalyticsLevel = 3
)

var (
	AnalyticsLevel_name = map[int32]string{
		0: "ANALYTICS_LEVEL_UNSPECIFIED",
		1: "ANALYTICS_LEVEL_NONE",
		2: "ANALYTICS_LEVEL_SOME",
		3: "ANALYTICS_LEVEL_FULL",
	}
	AnalyticsLevel_value = map[string]int32{
		"ANALYTICS_LEVEL_UNSPECIFIED": 0,
		"ANALYTICS_LEVEL_NONE":        1,
		"ANALYTICS_LEVEL_SOME":        2,
		"ANALYTICS_LEVEL_FULL":        3,
	}
)

func (x AnalyticsLevel) Enum() *AnalyticsLevel {
	p := new(AnalyticsLevel)
	*p = x
	return p
}

func (x AnalyticsLevel) String() string {
	return protoimpl.X.EnumStringOf(x.Descriptor(), protoreflect.EnumNumber(x))
}

func (AnalyticsLevel) Descriptor() protoreflect.EnumDescriptor {
	return file_ctrlz_common_v1_common_proto_enumTypes[4].Descriptor()
}

func (AnalyticsLevel) Type() protoreflect.EnumType {
	return &file_ctrlz_common_v1_common_proto_enumTypes[4]
}

func (x AnalyticsLevel) Number() protoreflect.EnumNumber {
	return protoreflect.EnumNumber(x)
}

func (AnalyticsLevel) EnumDescriptor() ([]byte, []int) {
	return file_ctrlz_common_v1_common_proto_rawDescGZIP(), []int{4}
}

type EntryClass int32

const (
	EntryClass_ENTRY_CLASS_UNSPECIFIED EntryClass = 0
	EntryClass_ENTRY_CLASS_POLICY      EntryClass = 1
	EntryClass_ENTRY_CLASS_CATALOG     EntryClass = 2
)

var (
	EntryClass_name = map[int32]string{
		0: "ENTRY_CLASS_UNSPECIFIED",
		1: "ENTRY_CLASS_POLICY",
		2: "ENTRY_CLASS_CATALOG",
	}
	EntryClass_value = map[string]int32{
		"ENTRY_CLASS_UNSPECIFIED": 0,
		"ENTRY_CLASS_POLICY":      1,
		"ENTRY_CLASS_CATALOG":     2,
	}
)

func (x EntryClass) Enum() *EntryClass {
	p := new(EntryClass)
	*p = x
	return p
}

func (x EntryClass) String() string {
	return protoimpl.X.EnumStringOf(x.Descriptor(), protoreflect.EnumNumber(x))
}

func (EntryClass) Descriptor() protoreflect.EnumDescriptor {
	return file_ctrlz_common_v1_common_proto_enumTypes[5].Descriptor()
}

func (EntryClass) Type() protoreflect.EnumType {
	return &file_ctrlz_common_v1_common_proto_enumTypes[5]
}

func (x EntryClass) Number() protoreflect.EnumNumber {
	return protoreflect.EnumNumber(x)
}

func (EntryClass) EnumDescriptor() ([]byte, []int) {
	return file_ctrlz_common_v1_common_proto_rawDescGZIP(), []int{5}
}

type ResolveMode int32

const (
	ResolveMode_RESOLVE_MODE_UNSPECIFIED ResolveMode = 0
	ResolveMode_RESOLVE_MODE_RECURSIVE   ResolveMode = 1
	ResolveMode_RESOLVE_MODE_UPSTREAM    ResolveMode = 2
	ResolveMode_RESOLVE_MODE_HYBRID      ResolveMode = 3
)

var (
	ResolveMode_name = map[int32]string{
		0: "RESOLVE_MODE_UNSPECIFIED",
		1: "RESOLVE_MODE_RECURSIVE",
		2: "RESOLVE_MODE_UPSTREAM",
		3: "RESOLVE_MODE_HYBRID",
	}
	ResolveMode_value = map[string]int32{
		"RESOLVE_MODE_UNSPECIFIED": 0,
		"RESOLVE_MODE_RECURSIVE":   1,
		"RESOLVE_MODE_UPSTREAM":    2,
		"RESOLVE_MODE_HYBRID":      3,
	}
)

func (x ResolveMode) Enum() *ResolveMode {
	p := new(ResolveMode)
	*p = x
	return p
}

func (x ResolveMode) String() string {
	return protoimpl.X.EnumStringOf(x.Descriptor(), protoreflect.EnumNumber(x))
}

func (ResolveMode) Descriptor() protoreflect.EnumDescriptor {
	return file_ctrlz_common_v1_common_proto_enumTypes[6].Descriptor()
}

func (ResolveMode) Type() protoreflect.EnumType {
	return &file_ctrlz_common_v1_common_proto_enumTypes[6]
}

func (x ResolveMode) Number() protoreflect.EnumNumber {
	return protoreflect.EnumNumber(x)
}

func (ResolveMode) EnumDescriptor() ([]byte, []int) {
	return file_ctrlz_common_v1_common_proto_rawDescGZIP(), []int{6}
}

type UpstreamKind int32

const (
	UpstreamKind_UPSTREAM_KIND_UNSPECIFIED UpstreamKind = 0
	UpstreamKind_UPSTREAM_KIND_UDP         UpstreamKind = 1
	UpstreamKind_UPSTREAM_KIND_DOH         UpstreamKind = 2
	UpstreamKind_UPSTREAM_KIND_DOT         UpstreamKind = 3
	UpstreamKind_UPSTREAM_KIND_DOQ         UpstreamKind = 4
)

var (
	UpstreamKind_name = map[int32]string{
		0: "UPSTREAM_KIND_UNSPECIFIED",
		1: "UPSTREAM_KIND_UDP",
		2: "UPSTREAM_KIND_DOH",
		3: "UPSTREAM_KIND_DOT",
		4: "UPSTREAM_KIND_DOQ",
	}
	UpstreamKind_value = map[string]int32{
		"UPSTREAM_KIND_UNSPECIFIED": 0,
		"UPSTREAM_KIND_UDP":         1,
		"UPSTREAM_KIND_DOH":         2,
		"UPSTREAM_KIND_DOT":         3,
		"UPSTREAM_KIND_DOQ":         4,
	}
)

func (x UpstreamKind) Enum() *UpstreamKind {
	p := new(UpstreamKind)
	*p = x
	return p
}

func (x UpstreamKind) String() string {
	return protoimpl.X.EnumStringOf(x.Descriptor(), protoreflect.EnumNumber(x))
}

func (UpstreamKind) Descriptor() protoreflect.EnumDescriptor {
	return file_ctrlz_common_v1_common_proto_enumTypes[7].Descriptor()
}

func (UpstreamKind) Type() protoreflect.EnumType {
	return &file_ctrlz_common_v1_common_proto_enumTypes[7]
}

func (x UpstreamKind) Number() protoreflect.EnumNumber {
	return protoreflect.EnumNumber(x)
}

func (UpstreamKind) EnumDescriptor() ([]byte, []int) {
	return file_ctrlz_common_v1_common_proto_rawDescGZIP(), []int{7}
}

type TargetKind int32

const (
	TargetKind_TARGET_KIND_UNSPECIFIED TargetKind = 0
	TargetKind_TARGET_KIND_LOCATION    TargetKind = 1
	TargetKind_TARGET_KIND_AUTO        TargetKind = 2
	TargetKind_TARGET_KIND_RANDOM      TargetKind = 3
	TargetKind_TARGET_KIND_IP          TargetKind = 4
	TargetKind_TARGET_KIND_HOST        TargetKind = 5
)

var (
	TargetKind_name = map[int32]string{
		0: "TARGET_KIND_UNSPECIFIED",
		1: "TARGET_KIND_LOCATION",
		2: "TARGET_KIND_AUTO",
		3: "TARGET_KIND_RANDOM",
		4: "TARGET_KIND_IP",
		5: "TARGET_KIND_HOST",
	}
	TargetKind_value = map[string]int32{
		"TARGET_KIND_UNSPECIFIED": 0,
		"TARGET_KIND_LOCATION":    1,
		"TARGET_KIND_AUTO":        2,
		"TARGET_KIND_RANDOM":      3,
		"TARGET_KIND_IP":          4,
		"TARGET_KIND_HOST":        5,
	}
)

func (x TargetKind) Enum() *TargetKind {
	p := new(TargetKind)
	*p = x
	return p
}

func (x TargetKind) String() string {
	return protoimpl.X.EnumStringOf(x.Descriptor(), protoreflect.EnumNumber(x))
}

func (TargetKind) Descriptor() protoreflect.EnumDescriptor {
	return file_ctrlz_common_v1_common_proto_enumTypes[8].Descriptor()
}

func (TargetKind) Type() protoreflect.EnumType {
	return &file_ctrlz_common_v1_common_proto_enumTypes[8]
}

func (x TargetKind) Number() protoreflect.EnumNumber {
	return protoreflect.EnumNumber(x)
}

func (TargetKind) EnumDescriptor() ([]byte, []int) {
	return file_ctrlz_common_v1_common_proto_rawDescGZIP(), []int{8}
}

type Prefix struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	Addr          []byte                 `protobuf:"bytes,1,opt,name=addr,proto3" json:"addr,omitempty"`
	Bits          uint32                 `protobuf:"varint,2,opt,name=bits,proto3" json:"bits,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *Prefix) Reset() {
	*x = Prefix{}
	mi := &file_ctrlz_common_v1_common_proto_msgTypes[0]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *Prefix) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*Prefix) ProtoMessage() {}

func (x *Prefix) ProtoReflect() protoreflect.Message {
	mi := &file_ctrlz_common_v1_common_proto_msgTypes[0]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

func (*Prefix) Descriptor() ([]byte, []int) {
	return file_ctrlz_common_v1_common_proto_rawDescGZIP(), []int{0}
}

func (x *Prefix) GetAddr() []byte {
	if x != nil {
		return x.Addr
	}
	return nil
}

func (x *Prefix) GetBits() uint32 {
	if x != nil {
		return x.Bits
	}
	return 0
}

var File_ctrlz_common_v1_common_proto protoreflect.FileDescriptor

const file_ctrlz_common_v1_common_proto_rawDesc = "" +
	"\n" +
	"\x1cctrlz/common/v1/common.proto\x12\x0fctrlz.common.v1\"0\n" +
	"\x06Prefix\x12\x12\n" +
	"\x04addr\x18\x01 \x01(\fR\x04addr\x12\x12\n" +
	"\x04bits\x18\x02 \x01(\rR\x04bits*\x91\x01\n" +
	"\bProtocol\x12\x18\n" +
	"\x14PROTOCOL_UNSPECIFIED\x10\x00\x12\x10\n" +
	"\fPROTOCOL_UDP\x10\x01\x12\x10\n" +
	"\fPROTOCOL_TCP\x10\x02\x12\x10\n" +
	"\fPROTOCOL_DOH\x10\x03\x12\x10\n" +
	"\fPROTOCOL_DOT\x10\x04\x12\x10\n" +
	"\fPROTOCOL_DOQ\x10\x05\x12\x11\n" +
	"\rPROTOCOL_DOH3\x10\x06*Z\n" +
	"\x06Action\x12\x16\n" +
	"\x12ACTION_UNSPECIFIED\x10\x00\x12\x10\n" +
	"\fACTION_BLOCK\x10\x01\x12\x11\n" +
	"\rACTION_BYPASS\x10\x02\x12\x13\n" +
	"\x0fACTION_REDIRECT\x10\x03*\xa0\x01\n" +
	"\x05Stage\x12\x15\n" +
	"\x11STAGE_UNSPECIFIED\x10\x00\x12\x0e\n" +
	"\n" +
	"STAGE_RULE\x10\x01\x12\r\n" +
	"\tSTAGE_GEO\x10\x02\x12\x11\n" +
	"\rSTAGE_SERVICE\x10\x03\x12\x10\n" +
	"\fSTAGE_FILTER\x10\x04\x12\x11\n" +
	"\rSTAGE_DEFAULT\x10\x05\x12\x10\n" +
	"\fSTAGE_SYSTEM\x10\x06\x12\x17\n" +
	"\x13STAGE_SOFT_DISABLED\x10\a*\x80\x01\n" +
	"\n" +
	"AdminState\x12\x1b\n" +
	"\x17ADMIN_STATE_UNSPECIFIED\x10\x00\x12\x17\n" +
	"\x13ADMIN_STATE_ENABLED\x10\x01\x12\x1d\n" +
	"\x19ADMIN_STATE_SOFT_DISABLED\x10\x02\x12\x1d\n" +
	"\x19ADMIN_STATE_HARD_DISABLED\x10\x03*\x7f\n" +
	"\x0eAnalyticsLevel\x12\x1f\n" +
	"\x1bANALYTICS_LEVEL_UNSPECIFIED\x10\x00\x12\x18\n" +
	"\x14ANALYTICS_LEVEL_NONE\x10\x01\x12\x18\n" +
	"\x14ANALYTICS_LEVEL_SOME\x10\x02\x12\x18\n" +
	"\x14ANALYTICS_LEVEL_FULL\x10\x03*Z\n" +
	"\n" +
	"EntryClass\x12\x1b\n" +
	"\x17ENTRY_CLASS_UNSPECIFIED\x10\x00\x12\x16\n" +
	"\x12ENTRY_CLASS_POLICY\x10\x01\x12\x17\n" +
	"\x13ENTRY_CLASS_CATALOG\x10\x02*{\n" +
	"\vResolveMode\x12\x1c\n" +
	"\x18RESOLVE_MODE_UNSPECIFIED\x10\x00\x12\x1a\n" +
	"\x16RESOLVE_MODE_RECURSIVE\x10\x01\x12\x19\n" +
	"\x15RESOLVE_MODE_UPSTREAM\x10\x02\x12\x17\n" +
	"\x13RESOLVE_MODE_HYBRID\x10\x03*\x89\x01\n" +
	"\fUpstreamKind\x12\x1d\n" +
	"\x19UPSTREAM_KIND_UNSPECIFIED\x10\x00\x12\x15\n" +
	"\x11UPSTREAM_KIND_UDP\x10\x01\x12\x15\n" +
	"\x11UPSTREAM_KIND_DOH\x10\x02\x12\x15\n" +
	"\x11UPSTREAM_KIND_DOT\x10\x03\x12\x15\n" +
	"\x11UPSTREAM_KIND_DOQ\x10\x04*\x9b\x01\n" +
	"\n" +
	"TargetKind\x12\x1b\n" +
	"\x17TARGET_KIND_UNSPECIFIED\x10\x00\x12\x18\n" +
	"\x14TARGET_KIND_LOCATION\x10\x01\x12\x14\n" +
	"\x10TARGET_KIND_AUTO\x10\x02\x12\x16\n" +
	"\x12TARGET_KIND_RANDOM\x10\x03\x12\x12\n" +
	"\x0eTARGET_KIND_IP\x10\x04\x12\x14\n" +
	"\x10TARGET_KIND_HOST\x10\x05B=Z;github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1;commonv1b\x06proto3"

var (
	file_ctrlz_common_v1_common_proto_rawDescOnce sync.Once
	file_ctrlz_common_v1_common_proto_rawDescData []byte
)

func file_ctrlz_common_v1_common_proto_rawDescGZIP() []byte {
	file_ctrlz_common_v1_common_proto_rawDescOnce.Do(func() {
		file_ctrlz_common_v1_common_proto_rawDescData = protoimpl.X.CompressGZIP(unsafe.Slice(unsafe.StringData(file_ctrlz_common_v1_common_proto_rawDesc), len(file_ctrlz_common_v1_common_proto_rawDesc)))
	})
	return file_ctrlz_common_v1_common_proto_rawDescData
}

var file_ctrlz_common_v1_common_proto_enumTypes = make([]protoimpl.EnumInfo, 9)
var file_ctrlz_common_v1_common_proto_msgTypes = make([]protoimpl.MessageInfo, 1)
var file_ctrlz_common_v1_common_proto_goTypes = []any{
	(Protocol)(0),
	(Action)(0),
	(Stage)(0),
	(AdminState)(0),
	(AnalyticsLevel)(0),
	(EntryClass)(0),
	(ResolveMode)(0),
	(UpstreamKind)(0),
	(TargetKind)(0),
	(*Prefix)(nil),
}
var file_ctrlz_common_v1_common_proto_depIdxs = []int32{
	0,
	0,
	0,
	0,
	0,
}

func init() { file_ctrlz_common_v1_common_proto_init() }
func file_ctrlz_common_v1_common_proto_init() {
	if File_ctrlz_common_v1_common_proto != nil {
		return
	}
	type x struct{}
	out := protoimpl.TypeBuilder{
		File: protoimpl.DescBuilder{
			GoPackagePath: reflect.TypeOf(x{}).PkgPath(),
			RawDescriptor: unsafe.Slice(unsafe.StringData(file_ctrlz_common_v1_common_proto_rawDesc), len(file_ctrlz_common_v1_common_proto_rawDesc)),
			NumEnums:      9,
			NumMessages:   1,
			NumExtensions: 0,
			NumServices:   0,
		},
		GoTypes:           file_ctrlz_common_v1_common_proto_goTypes,
		DependencyIndexes: file_ctrlz_common_v1_common_proto_depIdxs,
		EnumInfos:         file_ctrlz_common_v1_common_proto_enumTypes,
		MessageInfos:      file_ctrlz_common_v1_common_proto_msgTypes,
	}.Build()
	File_ctrlz_common_v1_common_proto = out.File
	file_ctrlz_common_v1_common_proto_goTypes = nil
	file_ctrlz_common_v1_common_proto_depIdxs = nil
}
