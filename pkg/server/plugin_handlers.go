package server

import (
	"context"
	"errors"
	"fmt"

	"connectrpc.com/connect"
	"github.com/ark-cloud-os/ark-control-plane/pkg/auth"
	"github.com/ark-cloud-os/ark-control-plane/pkg/plugins"
	"github.com/ark-cloud-os/ark-control-plane/pkg/plugins/dnsbridge"
	"github.com/ark-cloud-os/ark-control-plane/pkg/plugins/faasbridge"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
)

func (s *services) ListPlugins(_ context.Context, _ *connect.Request[arkv1.ListPluginsRequest]) (*connect.Response[arkv1.ListPluginsResponse], error) {
	return connect.NewResponse(&arkv1.ListPluginsResponse{Plugins: s.store.ListPlugins()}), nil
}

func (s *services) GetPlugin(_ context.Context, req *connect.Request[arkv1.GetPluginRequest]) (*connect.Response[arkv1.GetPluginResponse], error) {
	p, ok := s.store.GetPlugin(req.Msg.Id)
	if !ok {
		return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("plugin %s not found", req.Msg.Id))
	}
	return connect.NewResponse(&arkv1.GetPluginResponse{Plugin: p}), nil
}

func (s *services) EnablePlugin(ctx context.Context, req *connect.Request[arkv1.EnablePluginRequest]) (*connect.Response[arkv1.EnablePluginResponse], error) {
	if s.pluginMgr == nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("plugin manager unavailable"))
	}
	id := auth.FromContext(ctx)
	p, receipt, err := s.pluginMgr.EnablePlugin(ctx, id.Actor, sourceIPFromContext(ctx), req.Msg)
	if err != nil {
		return nil, pluginConnectError(err)
	}
	return connect.NewResponse(&arkv1.EnablePluginResponse{
		Plugin:  p,
		Receipt: receipt,
	}), nil
}

func (s *services) DisablePlugin(ctx context.Context, req *connect.Request[arkv1.DisablePluginRequest]) (*connect.Response[arkv1.DisablePluginResponse], error) {
	if s.pluginMgr == nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("plugin manager unavailable"))
	}
	id := auth.FromContext(ctx)
	p, receipt, err := s.pluginMgr.DisablePlugin(ctx, id.Actor, sourceIPFromContext(ctx), req.Msg)
	if err != nil {
		return nil, pluginConnectError(err)
	}
	return connect.NewResponse(&arkv1.DisablePluginResponse{
		Plugin:  p,
		Receipt: receipt,
	}), nil
}

func (s *services) WatchPlugins(ctx context.Context, _ *connect.Request[arkv1.WatchPluginsRequest], stream *connect.ServerStream[arkv1.WatchPluginsResponse]) error {
	ch := s.store.SubscribePlugins(ctx)
	for _, p := range s.store.ListPlugins() {
		if err := stream.Send(&arkv1.WatchPluginsResponse{
			EventType: arkv1.WatchEventType_WATCH_EVENT_TYPE_SNAPSHOT,
			Plugin:    p,
		}); err != nil {
			return err
		}
	}
	for {
		select {
		case <-ctx.Done():
			return nil
		case msg, ok := <-ch:
			if !ok {
				return nil
			}
			if err := stream.Send(msg); err != nil {
				return err
			}
		}
	}
}

func (s *services) UpdatePluginConfig(ctx context.Context, req *connect.Request[arkv1.UpdatePluginConfigRequest]) (*connect.Response[arkv1.UpdatePluginConfigResponse], error) {
	if s.pluginMgr == nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("plugin manager unavailable"))
	}
	id := auth.FromContext(ctx)
	p, receipt, err := s.pluginMgr.UpdatePluginConfig(ctx, id.Actor, sourceIPFromContext(ctx), req.Msg)
	if err != nil {
		return nil, pluginConnectError(err)
	}
	return connect.NewResponse(&arkv1.UpdatePluginConfigResponse{
		Plugin:  p,
		Receipt: receipt,
	}), nil
}

func (s *services) GetDnsDhcpStatus(ctx context.Context, _ *connect.Request[arkv1.GetDnsDhcpStatusRequest]) (*connect.Response[arkv1.GetDnsDhcpStatusResponse], error) {
	if s.dnsBridge == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, dnsbridge.ErrPluginNotActive)
	}
	resp, err := s.dnsBridge.GetStatus(ctx)
	if err != nil {
		if errors.Is(err, dnsbridge.ErrPluginNotActive) {
			return nil, connect.NewError(connect.CodeFailedPrecondition, err)
		}
		return nil, connect.NewError(connect.CodeUnavailable, err)
	}
	return connect.NewResponse(resp), nil
}

func (s *services) PreviewDnsDhcpSync(ctx context.Context, req *connect.Request[arkv1.PreviewDnsDhcpSyncRequest]) (*connect.Response[arkv1.PreviewDnsDhcpSyncResponse], error) {
	if s.dnsBridge == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, dnsbridge.ErrPluginNotActive)
	}
	resp, err := s.dnsBridge.Preview(ctx, req.Msg)
	if err != nil {
		if errors.Is(err, dnsbridge.ErrPluginNotActive) {
			return nil, connect.NewError(connect.CodeFailedPrecondition, err)
		}
		return nil, connect.NewError(connect.CodeUnavailable, err)
	}
	return connect.NewResponse(resp), nil
}

func (s *services) TriggerDnsDhcpSync(ctx context.Context, req *connect.Request[arkv1.TriggerDnsDhcpSyncRequest]) (*connect.Response[arkv1.TriggerDnsDhcpSyncResponse], error) {
	if s.dnsBridge == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, dnsbridge.ErrPluginNotActive)
	}
	resp, err := s.dnsBridge.Sync(ctx, req.Msg)
	if err != nil {
		if errors.Is(err, dnsbridge.ErrPluginNotActive) {
			return nil, connect.NewError(connect.CodeFailedPrecondition, err)
		}
		return nil, connect.NewError(connect.CodeUnavailable, err)
	}
	return connect.NewResponse(resp), nil
}

func (s *services) ListFaasFunctions(ctx context.Context, _ *connect.Request[arkv1.ListFaasFunctionsRequest]) (*connect.Response[arkv1.ListFaasFunctionsResponse], error) {
	if s.faasBridge == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, faasbridge.ErrPluginNotActive)
	}
	fns, err := s.faasBridge.ListFunctions(ctx)
	if err != nil {
		return nil, faasConnectError(err)
	}
	return connect.NewResponse(&arkv1.ListFaasFunctionsResponse{Functions: fns}), nil
}

func (s *services) GetFaasFunction(ctx context.Context, req *connect.Request[arkv1.GetFaasFunctionRequest]) (*connect.Response[arkv1.GetFaasFunctionResponse], error) {
	if s.faasBridge == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, faasbridge.ErrPluginNotActive)
	}
	fn, err := s.faasBridge.GetFunction(ctx, req.Msg.GetName())
	if err != nil {
		return nil, faasConnectError(err)
	}
	return connect.NewResponse(&arkv1.GetFaasFunctionResponse{Function: fn}), nil
}

func (s *services) CreateFaasFunction(ctx context.Context, req *connect.Request[arkv1.CreateFaasFunctionRequest]) (*connect.Response[arkv1.CreateFaasFunctionResponse], error) {
	if s.faasBridge == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, faasbridge.ErrPluginNotActive)
	}
	fn, err := s.faasBridge.CreateFunction(ctx, req.Msg)
	if err != nil {
		return nil, faasConnectError(err)
	}
	return connect.NewResponse(&arkv1.CreateFaasFunctionResponse{Function: fn}), nil
}

func (s *services) UpdateFaasFunction(ctx context.Context, req *connect.Request[arkv1.UpdateFaasFunctionRequest]) (*connect.Response[arkv1.UpdateFaasFunctionResponse], error) {
	if s.faasBridge == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, faasbridge.ErrPluginNotActive)
	}
	fn, err := s.faasBridge.UpdateFunction(ctx, req.Msg)
	if err != nil {
		return nil, faasConnectError(err)
	}
	return connect.NewResponse(&arkv1.UpdateFaasFunctionResponse{Function: fn}), nil
}

func (s *services) DeleteFaasFunction(ctx context.Context, req *connect.Request[arkv1.DeleteFaasFunctionRequest]) (*connect.Response[arkv1.DeleteFaasFunctionResponse], error) {
	if s.faasBridge == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, faasbridge.ErrPluginNotActive)
	}
	if err := s.faasBridge.DeleteFunction(ctx, req.Msg.GetName()); err != nil {
		return nil, faasConnectError(err)
	}
	return connect.NewResponse(&arkv1.DeleteFaasFunctionResponse{}), nil
}

func (s *services) InvokeFaasFunction(ctx context.Context, req *connect.Request[arkv1.InvokeFaasFunctionRequest]) (*connect.Response[arkv1.InvokeFaasFunctionResponse], error) {
	if s.faasBridge == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, faasbridge.ErrPluginNotActive)
	}
	resp, err := s.faasBridge.InvokeFunction(ctx, req.Msg)
	if err != nil {
		return nil, faasConnectError(err)
	}
	return connect.NewResponse(resp), nil
}

func (s *services) WatchFaasFunctions(ctx context.Context, _ *connect.Request[arkv1.WatchFaasFunctionsRequest], stream *connect.ServerStream[arkv1.WatchFaasFunctionsResponse]) error {
	if s.faasBridge == nil {
		return connect.NewError(connect.CodeFailedPrecondition, faasbridge.ErrPluginNotActive)
	}
	ch, snap := s.faasBridge.Subscribe(ctx)
	for _, fn := range snap {
		if err := stream.Send(&arkv1.WatchFaasFunctionsResponse{
			EventType: arkv1.WatchEventType_WATCH_EVENT_TYPE_SNAPSHOT,
			Function:  fn,
		}); err != nil {
			return err
		}
	}
	for {
		select {
		case <-ctx.Done():
			return nil
		case msg, ok := <-ch:
			if !ok {
				return nil
			}
			if err := stream.Send(msg); err != nil {
				return err
			}
		}
	}
}

func pluginConnectError(err error) error {
	switch {
	case errors.Is(err, plugins.ErrPluginNotFound):
		return connect.NewError(connect.CodeNotFound, err)
	case errors.Is(err, plugins.ErrSecretInPlaintextConfig):
		return connect.NewError(connect.CodeInvalidArgument, err)
	case errors.Is(err, plugins.ErrPluginHelmNotArkManaged), errors.Is(err, plugins.ErrPluginHelmStateAmbiguous):
		return connect.NewError(connect.CodeFailedPrecondition, err)
	case errors.Is(err, plugins.ErrSecretModifiedConcurrently):
		return connect.NewError(connect.CodeAborted, err)
	default:
		return connect.NewError(connect.CodeInvalidArgument, err)
	}
}

func faasConnectError(err error) error {
	switch {
	case errors.Is(err, faasbridge.ErrPluginNotActive), errors.Is(err, faasbridge.ErrKataUnavailable):
		return connect.NewError(connect.CodeFailedPrecondition, err)
	case errors.Is(err, faasbridge.ErrFunctionNotFound):
		return connect.NewError(connect.CodeNotFound, err)
	case errors.Is(err, faasbridge.ErrFunctionBusy):
		return connect.NewError(connect.CodeAborted, err)
	case errors.Is(err, faasbridge.ErrConcurrencyLimit):
		return connect.NewError(connect.CodeResourceExhausted, err)
	case errors.Is(err, faasbridge.ErrInvalidArgument):
		return connect.NewError(connect.CodeInvalidArgument, err)
	default:
		return connect.NewError(connect.CodeUnavailable, err)
	}
}
