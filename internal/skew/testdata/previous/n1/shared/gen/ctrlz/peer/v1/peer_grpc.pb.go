package peerv1

import (
	context "context"
	grpc "google.golang.org/grpc"
	codes "google.golang.org/grpc/codes"
	status "google.golang.org/grpc/status"
)

const _ = grpc.SupportPackageIsVersion9

const (
	PeerNode_Forward_FullMethodName = "/ctrlz.peer.v1.PeerNode/Forward"
	PeerNode_Revoke_FullMethodName  = "/ctrlz.peer.v1.PeerNode/Revoke"
)

type PeerNodeClient interface {
	Forward(ctx context.Context, opts ...grpc.CallOption) (grpc.BidiStreamingClient[GrantForward, GrantAck], error)
	Revoke(ctx context.Context, in *GrantRevoke, opts ...grpc.CallOption) (*RevokeAck, error)
}

type peerNodeClient struct {
	cc grpc.ClientConnInterface
}

func NewPeerNodeClient(cc grpc.ClientConnInterface) PeerNodeClient {
	return &peerNodeClient{cc}
}

func (c *peerNodeClient) Forward(ctx context.Context, opts ...grpc.CallOption) (grpc.BidiStreamingClient[GrantForward, GrantAck], error) {
	cOpts := append([]grpc.CallOption{grpc.StaticMethod()}, opts...)
	stream, err := c.cc.NewStream(ctx, &PeerNode_ServiceDesc.Streams[0], PeerNode_Forward_FullMethodName, cOpts...)
	if err != nil {
		return nil, err
	}
	x := &grpc.GenericClientStream[GrantForward, GrantAck]{ClientStream: stream}
	return x, nil
}

type PeerNode_ForwardClient = grpc.BidiStreamingClient[GrantForward, GrantAck]

func (c *peerNodeClient) Revoke(ctx context.Context, in *GrantRevoke, opts ...grpc.CallOption) (*RevokeAck, error) {
	cOpts := append([]grpc.CallOption{grpc.StaticMethod()}, opts...)
	out := new(RevokeAck)
	err := c.cc.Invoke(ctx, PeerNode_Revoke_FullMethodName, in, out, cOpts...)
	if err != nil {
		return nil, err
	}
	return out, nil
}

type PeerNodeServer interface {
	Forward(grpc.BidiStreamingServer[GrantForward, GrantAck]) error
	Revoke(context.Context, *GrantRevoke) (*RevokeAck, error)
	mustEmbedUnimplementedPeerNodeServer()
}

type UnimplementedPeerNodeServer struct{}

func (UnimplementedPeerNodeServer) Forward(grpc.BidiStreamingServer[GrantForward, GrantAck]) error {
	return status.Error(codes.Unimplemented, "method Forward not implemented")
}
func (UnimplementedPeerNodeServer) Revoke(context.Context, *GrantRevoke) (*RevokeAck, error) {
	return nil, status.Error(codes.Unimplemented, "method Revoke not implemented")
}
func (UnimplementedPeerNodeServer) mustEmbedUnimplementedPeerNodeServer() {}
func (UnimplementedPeerNodeServer) testEmbeddedByValue()                  {}

type UnsafePeerNodeServer interface {
	mustEmbedUnimplementedPeerNodeServer()
}

func RegisterPeerNodeServer(s grpc.ServiceRegistrar, srv PeerNodeServer) {

	if t, ok := srv.(interface{ testEmbeddedByValue() }); ok {
		t.testEmbeddedByValue()
	}
	s.RegisterService(&PeerNode_ServiceDesc, srv)
}

func _PeerNode_Forward_Handler(srv interface{}, stream grpc.ServerStream) error {
	return srv.(PeerNodeServer).Forward(&grpc.GenericServerStream[GrantForward, GrantAck]{ServerStream: stream})
}

type PeerNode_ForwardServer = grpc.BidiStreamingServer[GrantForward, GrantAck]

func _PeerNode_Revoke_Handler(srv interface{}, ctx context.Context, dec func(interface{}) error, interceptor grpc.UnaryServerInterceptor) (interface{}, error) {
	in := new(GrantRevoke)
	if err := dec(in); err != nil {
		return nil, err
	}
	if interceptor == nil {
		return srv.(PeerNodeServer).Revoke(ctx, in)
	}
	info := &grpc.UnaryServerInfo{
		Server:     srv,
		FullMethod: PeerNode_Revoke_FullMethodName,
	}
	handler := func(ctx context.Context, req interface{}) (interface{}, error) {
		return srv.(PeerNodeServer).Revoke(ctx, req.(*GrantRevoke))
	}
	return interceptor(ctx, in, info, handler)
}

var PeerNode_ServiceDesc = grpc.ServiceDesc{
	ServiceName: "ctrlz.peer.v1.PeerNode",
	HandlerType: (*PeerNodeServer)(nil),
	Methods: []grpc.MethodDesc{
		{
			MethodName: "Revoke",
			Handler:    _PeerNode_Revoke_Handler,
		},
	},
	Streams: []grpc.StreamDesc{
		{
			StreamName:    "Forward",
			Handler:       _PeerNode_Forward_Handler,
			ServerStreams: true,
			ClientStreams: true,
		},
	},
	Metadata: "ctrlz/peer/v1/peer.proto",
}
