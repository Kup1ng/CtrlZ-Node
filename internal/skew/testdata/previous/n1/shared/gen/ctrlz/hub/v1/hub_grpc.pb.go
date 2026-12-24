package hubv1

import (
	context "context"
	v1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	v11 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/telemetry/v1"
	grpc "google.golang.org/grpc"
	codes "google.golang.org/grpc/codes"
	status "google.golang.org/grpc/status"
)

const _ = grpc.SupportPackageIsVersion9

const (
	NodeHub_Control_FullMethodName        = "/ctrlz.hub.v1.NodeHub/Control"
	NodeHub_FetchEntries_FullMethodName   = "/ctrlz.hub.v1.NodeHub/FetchEntries"
	NodeHub_GetHead_FullMethodName        = "/ctrlz.hub.v1.NodeHub/GetHead"
	NodeHub_FetchBlob_FullMethodName      = "/ctrlz.hub.v1.NodeHub/FetchBlob"
	NodeHub_GetSnapshot_FullMethodName    = "/ctrlz.hub.v1.NodeHub/GetSnapshot"
	NodeHub_FetchBundle_FullMethodName    = "/ctrlz.hub.v1.NodeHub/FetchBundle"
	NodeHub_RenewCert_FullMethodName      = "/ctrlz.hub.v1.NodeHub/RenewCert"
	NodeHub_UploadLogs_FullMethodName     = "/ctrlz.hub.v1.NodeHub/UploadLogs"
	NodeHub_UploadCounters_FullMethodName = "/ctrlz.hub.v1.NodeHub/UploadCounters"
	NodeHub_ReportActivity_FullMethodName = "/ctrlz.hub.v1.NodeHub/ReportActivity"
)

type NodeHubClient interface {
	Control(ctx context.Context, opts ...grpc.CallOption) (grpc.BidiStreamingClient[NodeMessage, HubMessage], error)
	FetchEntries(ctx context.Context, in *FetchEntriesRequest, opts ...grpc.CallOption) (grpc.ServerStreamingClient[StoredEntry], error)
	GetHead(ctx context.Context, in *GetHeadRequest, opts ...grpc.CallOption) (*v1.Envelope, error)
	FetchBlob(ctx context.Context, in *FetchBlobRequest, opts ...grpc.CallOption) (grpc.ServerStreamingClient[BlobChunk], error)
	GetSnapshot(ctx context.Context, in *GetSnapshotRequest, opts ...grpc.CallOption) (grpc.ServerStreamingClient[BlobChunk], error)
	FetchBundle(ctx context.Context, in *FetchBundleRequest, opts ...grpc.CallOption) (grpc.ServerStreamingClient[BlobChunk], error)
	RenewCert(ctx context.Context, in *RenewCertRequest, opts ...grpc.CallOption) (*RenewCertResponse, error)
	UploadLogs(ctx context.Context, opts ...grpc.CallOption) (grpc.BidiStreamingClient[v11.LogBatch, v11.Ack], error)
	UploadCounters(ctx context.Context, opts ...grpc.CallOption) (grpc.BidiStreamingClient[v11.CountersBatch, v11.Ack], error)
	ReportActivity(ctx context.Context, opts ...grpc.CallOption) (grpc.BidiStreamingClient[v11.ActivityBatch, v11.Ack], error)
}

type nodeHubClient struct {
	cc grpc.ClientConnInterface
}

func NewNodeHubClient(cc grpc.ClientConnInterface) NodeHubClient {
	return &nodeHubClient{cc}
}

func (c *nodeHubClient) Control(ctx context.Context, opts ...grpc.CallOption) (grpc.BidiStreamingClient[NodeMessage, HubMessage], error) {
	cOpts := append([]grpc.CallOption{grpc.StaticMethod()}, opts...)
	stream, err := c.cc.NewStream(ctx, &NodeHub_ServiceDesc.Streams[0], NodeHub_Control_FullMethodName, cOpts...)
	if err != nil {
		return nil, err
	}
	x := &grpc.GenericClientStream[NodeMessage, HubMessage]{ClientStream: stream}
	return x, nil
}

type NodeHub_ControlClient = grpc.BidiStreamingClient[NodeMessage, HubMessage]

func (c *nodeHubClient) FetchEntries(ctx context.Context, in *FetchEntriesRequest, opts ...grpc.CallOption) (grpc.ServerStreamingClient[StoredEntry], error) {
	cOpts := append([]grpc.CallOption{grpc.StaticMethod()}, opts...)
	stream, err := c.cc.NewStream(ctx, &NodeHub_ServiceDesc.Streams[1], NodeHub_FetchEntries_FullMethodName, cOpts...)
	if err != nil {
		return nil, err
	}
	x := &grpc.GenericClientStream[FetchEntriesRequest, StoredEntry]{ClientStream: stream}
	if err := x.ClientStream.SendMsg(in); err != nil {
		return nil, err
	}
	if err := x.ClientStream.CloseSend(); err != nil {
		return nil, err
	}
	return x, nil
}

type NodeHub_FetchEntriesClient = grpc.ServerStreamingClient[StoredEntry]

func (c *nodeHubClient) GetHead(ctx context.Context, in *GetHeadRequest, opts ...grpc.CallOption) (*v1.Envelope, error) {
	cOpts := append([]grpc.CallOption{grpc.StaticMethod()}, opts...)
	out := new(v1.Envelope)
	err := c.cc.Invoke(ctx, NodeHub_GetHead_FullMethodName, in, out, cOpts...)
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (c *nodeHubClient) FetchBlob(ctx context.Context, in *FetchBlobRequest, opts ...grpc.CallOption) (grpc.ServerStreamingClient[BlobChunk], error) {
	cOpts := append([]grpc.CallOption{grpc.StaticMethod()}, opts...)
	stream, err := c.cc.NewStream(ctx, &NodeHub_ServiceDesc.Streams[2], NodeHub_FetchBlob_FullMethodName, cOpts...)
	if err != nil {
		return nil, err
	}
	x := &grpc.GenericClientStream[FetchBlobRequest, BlobChunk]{ClientStream: stream}
	if err := x.ClientStream.SendMsg(in); err != nil {
		return nil, err
	}
	if err := x.ClientStream.CloseSend(); err != nil {
		return nil, err
	}
	return x, nil
}

type NodeHub_FetchBlobClient = grpc.ServerStreamingClient[BlobChunk]

func (c *nodeHubClient) GetSnapshot(ctx context.Context, in *GetSnapshotRequest, opts ...grpc.CallOption) (grpc.ServerStreamingClient[BlobChunk], error) {
	cOpts := append([]grpc.CallOption{grpc.StaticMethod()}, opts...)
	stream, err := c.cc.NewStream(ctx, &NodeHub_ServiceDesc.Streams[3], NodeHub_GetSnapshot_FullMethodName, cOpts...)
	if err != nil {
		return nil, err
	}
	x := &grpc.GenericClientStream[GetSnapshotRequest, BlobChunk]{ClientStream: stream}
	if err := x.ClientStream.SendMsg(in); err != nil {
		return nil, err
	}
	if err := x.ClientStream.CloseSend(); err != nil {
		return nil, err
	}
	return x, nil
}

type NodeHub_GetSnapshotClient = grpc.ServerStreamingClient[BlobChunk]

func (c *nodeHubClient) FetchBundle(ctx context.Context, in *FetchBundleRequest, opts ...grpc.CallOption) (grpc.ServerStreamingClient[BlobChunk], error) {
	cOpts := append([]grpc.CallOption{grpc.StaticMethod()}, opts...)
	stream, err := c.cc.NewStream(ctx, &NodeHub_ServiceDesc.Streams[4], NodeHub_FetchBundle_FullMethodName, cOpts...)
	if err != nil {
		return nil, err
	}
	x := &grpc.GenericClientStream[FetchBundleRequest, BlobChunk]{ClientStream: stream}
	if err := x.ClientStream.SendMsg(in); err != nil {
		return nil, err
	}
	if err := x.ClientStream.CloseSend(); err != nil {
		return nil, err
	}
	return x, nil
}

type NodeHub_FetchBundleClient = grpc.ServerStreamingClient[BlobChunk]

func (c *nodeHubClient) RenewCert(ctx context.Context, in *RenewCertRequest, opts ...grpc.CallOption) (*RenewCertResponse, error) {
	cOpts := append([]grpc.CallOption{grpc.StaticMethod()}, opts...)
	out := new(RenewCertResponse)
	err := c.cc.Invoke(ctx, NodeHub_RenewCert_FullMethodName, in, out, cOpts...)
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (c *nodeHubClient) UploadLogs(ctx context.Context, opts ...grpc.CallOption) (grpc.BidiStreamingClient[v11.LogBatch, v11.Ack], error) {
	cOpts := append([]grpc.CallOption{grpc.StaticMethod()}, opts...)
	stream, err := c.cc.NewStream(ctx, &NodeHub_ServiceDesc.Streams[5], NodeHub_UploadLogs_FullMethodName, cOpts...)
	if err != nil {
		return nil, err
	}
	x := &grpc.GenericClientStream[v11.LogBatch, v11.Ack]{ClientStream: stream}
	return x, nil
}

type NodeHub_UploadLogsClient = grpc.BidiStreamingClient[v11.LogBatch, v11.Ack]

func (c *nodeHubClient) UploadCounters(ctx context.Context, opts ...grpc.CallOption) (grpc.BidiStreamingClient[v11.CountersBatch, v11.Ack], error) {
	cOpts := append([]grpc.CallOption{grpc.StaticMethod()}, opts...)
	stream, err := c.cc.NewStream(ctx, &NodeHub_ServiceDesc.Streams[6], NodeHub_UploadCounters_FullMethodName, cOpts...)
	if err != nil {
		return nil, err
	}
	x := &grpc.GenericClientStream[v11.CountersBatch, v11.Ack]{ClientStream: stream}
	return x, nil
}

type NodeHub_UploadCountersClient = grpc.BidiStreamingClient[v11.CountersBatch, v11.Ack]

func (c *nodeHubClient) ReportActivity(ctx context.Context, opts ...grpc.CallOption) (grpc.BidiStreamingClient[v11.ActivityBatch, v11.Ack], error) {
	cOpts := append([]grpc.CallOption{grpc.StaticMethod()}, opts...)
	stream, err := c.cc.NewStream(ctx, &NodeHub_ServiceDesc.Streams[7], NodeHub_ReportActivity_FullMethodName, cOpts...)
	if err != nil {
		return nil, err
	}
	x := &grpc.GenericClientStream[v11.ActivityBatch, v11.Ack]{ClientStream: stream}
	return x, nil
}

type NodeHub_ReportActivityClient = grpc.BidiStreamingClient[v11.ActivityBatch, v11.Ack]

type NodeHubServer interface {
	Control(grpc.BidiStreamingServer[NodeMessage, HubMessage]) error
	FetchEntries(*FetchEntriesRequest, grpc.ServerStreamingServer[StoredEntry]) error
	GetHead(context.Context, *GetHeadRequest) (*v1.Envelope, error)
	FetchBlob(*FetchBlobRequest, grpc.ServerStreamingServer[BlobChunk]) error
	GetSnapshot(*GetSnapshotRequest, grpc.ServerStreamingServer[BlobChunk]) error
	FetchBundle(*FetchBundleRequest, grpc.ServerStreamingServer[BlobChunk]) error
	RenewCert(context.Context, *RenewCertRequest) (*RenewCertResponse, error)
	UploadLogs(grpc.BidiStreamingServer[v11.LogBatch, v11.Ack]) error
	UploadCounters(grpc.BidiStreamingServer[v11.CountersBatch, v11.Ack]) error
	ReportActivity(grpc.BidiStreamingServer[v11.ActivityBatch, v11.Ack]) error
	mustEmbedUnimplementedNodeHubServer()
}

type UnimplementedNodeHubServer struct{}

func (UnimplementedNodeHubServer) Control(grpc.BidiStreamingServer[NodeMessage, HubMessage]) error {
	return status.Error(codes.Unimplemented, "method Control not implemented")
}
func (UnimplementedNodeHubServer) FetchEntries(*FetchEntriesRequest, grpc.ServerStreamingServer[StoredEntry]) error {
	return status.Error(codes.Unimplemented, "method FetchEntries not implemented")
}
func (UnimplementedNodeHubServer) GetHead(context.Context, *GetHeadRequest) (*v1.Envelope, error) {
	return nil, status.Error(codes.Unimplemented, "method GetHead not implemented")
}
func (UnimplementedNodeHubServer) FetchBlob(*FetchBlobRequest, grpc.ServerStreamingServer[BlobChunk]) error {
	return status.Error(codes.Unimplemented, "method FetchBlob not implemented")
}
func (UnimplementedNodeHubServer) GetSnapshot(*GetSnapshotRequest, grpc.ServerStreamingServer[BlobChunk]) error {
	return status.Error(codes.Unimplemented, "method GetSnapshot not implemented")
}
func (UnimplementedNodeHubServer) FetchBundle(*FetchBundleRequest, grpc.ServerStreamingServer[BlobChunk]) error {
	return status.Error(codes.Unimplemented, "method FetchBundle not implemented")
}
func (UnimplementedNodeHubServer) RenewCert(context.Context, *RenewCertRequest) (*RenewCertResponse, error) {
	return nil, status.Error(codes.Unimplemented, "method RenewCert not implemented")
}
func (UnimplementedNodeHubServer) UploadLogs(grpc.BidiStreamingServer[v11.LogBatch, v11.Ack]) error {
	return status.Error(codes.Unimplemented, "method UploadLogs not implemented")
}
func (UnimplementedNodeHubServer) UploadCounters(grpc.BidiStreamingServer[v11.CountersBatch, v11.Ack]) error {
	return status.Error(codes.Unimplemented, "method UploadCounters not implemented")
}
func (UnimplementedNodeHubServer) ReportActivity(grpc.BidiStreamingServer[v11.ActivityBatch, v11.Ack]) error {
	return status.Error(codes.Unimplemented, "method ReportActivity not implemented")
}
func (UnimplementedNodeHubServer) mustEmbedUnimplementedNodeHubServer() {}
func (UnimplementedNodeHubServer) testEmbeddedByValue()                 {}

type UnsafeNodeHubServer interface {
	mustEmbedUnimplementedNodeHubServer()
}

func RegisterNodeHubServer(s grpc.ServiceRegistrar, srv NodeHubServer) {

	if t, ok := srv.(interface{ testEmbeddedByValue() }); ok {
		t.testEmbeddedByValue()
	}
	s.RegisterService(&NodeHub_ServiceDesc, srv)
}

func _NodeHub_Control_Handler(srv interface{}, stream grpc.ServerStream) error {
	return srv.(NodeHubServer).Control(&grpc.GenericServerStream[NodeMessage, HubMessage]{ServerStream: stream})
}

type NodeHub_ControlServer = grpc.BidiStreamingServer[NodeMessage, HubMessage]

func _NodeHub_FetchEntries_Handler(srv interface{}, stream grpc.ServerStream) error {
	m := new(FetchEntriesRequest)
	if err := stream.RecvMsg(m); err != nil {
		return err
	}
	return srv.(NodeHubServer).FetchEntries(m, &grpc.GenericServerStream[FetchEntriesRequest, StoredEntry]{ServerStream: stream})
}

type NodeHub_FetchEntriesServer = grpc.ServerStreamingServer[StoredEntry]

func _NodeHub_GetHead_Handler(srv interface{}, ctx context.Context, dec func(interface{}) error, interceptor grpc.UnaryServerInterceptor) (interface{}, error) {
	in := new(GetHeadRequest)
	if err := dec(in); err != nil {
		return nil, err
	}
	if interceptor == nil {
		return srv.(NodeHubServer).GetHead(ctx, in)
	}
	info := &grpc.UnaryServerInfo{
		Server:     srv,
		FullMethod: NodeHub_GetHead_FullMethodName,
	}
	handler := func(ctx context.Context, req interface{}) (interface{}, error) {
		return srv.(NodeHubServer).GetHead(ctx, req.(*GetHeadRequest))
	}
	return interceptor(ctx, in, info, handler)
}

func _NodeHub_FetchBlob_Handler(srv interface{}, stream grpc.ServerStream) error {
	m := new(FetchBlobRequest)
	if err := stream.RecvMsg(m); err != nil {
		return err
	}
	return srv.(NodeHubServer).FetchBlob(m, &grpc.GenericServerStream[FetchBlobRequest, BlobChunk]{ServerStream: stream})
}

type NodeHub_FetchBlobServer = grpc.ServerStreamingServer[BlobChunk]

func _NodeHub_GetSnapshot_Handler(srv interface{}, stream grpc.ServerStream) error {
	m := new(GetSnapshotRequest)
	if err := stream.RecvMsg(m); err != nil {
		return err
	}
	return srv.(NodeHubServer).GetSnapshot(m, &grpc.GenericServerStream[GetSnapshotRequest, BlobChunk]{ServerStream: stream})
}

type NodeHub_GetSnapshotServer = grpc.ServerStreamingServer[BlobChunk]

func _NodeHub_FetchBundle_Handler(srv interface{}, stream grpc.ServerStream) error {
	m := new(FetchBundleRequest)
	if err := stream.RecvMsg(m); err != nil {
		return err
	}
	return srv.(NodeHubServer).FetchBundle(m, &grpc.GenericServerStream[FetchBundleRequest, BlobChunk]{ServerStream: stream})
}

type NodeHub_FetchBundleServer = grpc.ServerStreamingServer[BlobChunk]

func _NodeHub_RenewCert_Handler(srv interface{}, ctx context.Context, dec func(interface{}) error, interceptor grpc.UnaryServerInterceptor) (interface{}, error) {
	in := new(RenewCertRequest)
	if err := dec(in); err != nil {
		return nil, err
	}
	if interceptor == nil {
		return srv.(NodeHubServer).RenewCert(ctx, in)
	}
	info := &grpc.UnaryServerInfo{
		Server:     srv,
		FullMethod: NodeHub_RenewCert_FullMethodName,
	}
	handler := func(ctx context.Context, req interface{}) (interface{}, error) {
		return srv.(NodeHubServer).RenewCert(ctx, req.(*RenewCertRequest))
	}
	return interceptor(ctx, in, info, handler)
}

func _NodeHub_UploadLogs_Handler(srv interface{}, stream grpc.ServerStream) error {
	return srv.(NodeHubServer).UploadLogs(&grpc.GenericServerStream[v11.LogBatch, v11.Ack]{ServerStream: stream})
}

type NodeHub_UploadLogsServer = grpc.BidiStreamingServer[v11.LogBatch, v11.Ack]

func _NodeHub_UploadCounters_Handler(srv interface{}, stream grpc.ServerStream) error {
	return srv.(NodeHubServer).UploadCounters(&grpc.GenericServerStream[v11.CountersBatch, v11.Ack]{ServerStream: stream})
}

type NodeHub_UploadCountersServer = grpc.BidiStreamingServer[v11.CountersBatch, v11.Ack]

func _NodeHub_ReportActivity_Handler(srv interface{}, stream grpc.ServerStream) error {
	return srv.(NodeHubServer).ReportActivity(&grpc.GenericServerStream[v11.ActivityBatch, v11.Ack]{ServerStream: stream})
}

type NodeHub_ReportActivityServer = grpc.BidiStreamingServer[v11.ActivityBatch, v11.Ack]

var NodeHub_ServiceDesc = grpc.ServiceDesc{
	ServiceName: "ctrlz.hub.v1.NodeHub",
	HandlerType: (*NodeHubServer)(nil),
	Methods: []grpc.MethodDesc{
		{
			MethodName: "GetHead",
			Handler:    _NodeHub_GetHead_Handler,
		},
		{
			MethodName: "RenewCert",
			Handler:    _NodeHub_RenewCert_Handler,
		},
	},
	Streams: []grpc.StreamDesc{
		{
			StreamName:    "Control",
			Handler:       _NodeHub_Control_Handler,
			ServerStreams: true,
			ClientStreams: true,
		},
		{
			StreamName:    "FetchEntries",
			Handler:       _NodeHub_FetchEntries_Handler,
			ServerStreams: true,
		},
		{
			StreamName:    "FetchBlob",
			Handler:       _NodeHub_FetchBlob_Handler,
			ServerStreams: true,
		},
		{
			StreamName:    "GetSnapshot",
			Handler:       _NodeHub_GetSnapshot_Handler,
			ServerStreams: true,
		},
		{
			StreamName:    "FetchBundle",
			Handler:       _NodeHub_FetchBundle_Handler,
			ServerStreams: true,
		},
		{
			StreamName:    "UploadLogs",
			Handler:       _NodeHub_UploadLogs_Handler,
			ServerStreams: true,
			ClientStreams: true,
		},
		{
			StreamName:    "UploadCounters",
			Handler:       _NodeHub_UploadCounters_Handler,
			ServerStreams: true,
			ClientStreams: true,
		},
		{
			StreamName:    "ReportActivity",
			Handler:       _NodeHub_ReportActivity_Handler,
			ServerStreams: true,
			ClientStreams: true,
		},
	},
	Metadata: "ctrlz/hub/v1/hub.proto",
}
