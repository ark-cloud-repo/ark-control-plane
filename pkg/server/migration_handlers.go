package server

import (
	"context"
	"errors"
	"fmt"

	"connectrpc.com/connect"
	"github.com/ark-cloud-os/ark-control-plane/pkg/auth"
	"github.com/ark-cloud-os/ark-control-plane/pkg/migration"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
)

func (s *services) DiscoverSourceVms(ctx context.Context, req *connect.Request[arkv1.DiscoverSourceVmsRequest]) (*connect.Response[arkv1.DiscoverSourceVmsResponse], error) {
	if s.migrationMgr == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, migration.ErrPluginNotActive)
	}
	resp, err := s.migrationMgr.DiscoverSourceVms(ctx, req.Msg)
	if err != nil {
		return nil, migrationConnectError(err)
	}
	return connect.NewResponse(resp), nil
}

func (s *services) StartMigration(ctx context.Context, req *connect.Request[arkv1.StartMigrationRequest]) (*connect.Response[arkv1.StartMigrationResponse], error) {
	if s.migrationMgr == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, migration.ErrPluginNotActive)
	}
	id := auth.FromContext(ctx)
	job, receipt, err := s.migrationMgr.StartMigration(ctx, id.Actor, sourceIPFromContext(ctx), req.Msg)
	if err != nil {
		return nil, migrationConnectError(err)
	}
	return connect.NewResponse(&arkv1.StartMigrationResponse{
		Job:     job,
		Receipt: receipt,
	}), nil
}

func (s *services) ListMigrations(_ context.Context, req *connect.Request[arkv1.ListMigrationsRequest]) (*connect.Response[arkv1.ListMigrationsResponse], error) {
	if s.migrationMgr == nil {
		return connect.NewResponse(&arkv1.ListMigrationsResponse{}), nil
	}
	jobs := s.migrationMgr.ListMigrations(req.Msg.GetTenantId(), req.Msg.GetPhaseFilter())
	return connect.NewResponse(&arkv1.ListMigrationsResponse{Jobs: jobs}), nil
}

func (s *services) GetMigration(_ context.Context, req *connect.Request[arkv1.GetMigrationRequest]) (*connect.Response[arkv1.GetMigrationResponse], error) {
	if s.migrationMgr == nil {
		return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("migration %s not found", req.Msg.GetId()))
	}
	job, ok := s.migrationMgr.GetMigration(req.Msg.GetId())
	if !ok {
		return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("migration %s not found", req.Msg.GetId()))
	}
	return connect.NewResponse(&arkv1.GetMigrationResponse{Job: job}), nil
}

func (s *services) AdvanceMigrationCutover(ctx context.Context, req *connect.Request[arkv1.AdvanceMigrationCutoverRequest]) (*connect.Response[arkv1.AdvanceMigrationCutoverResponse], error) {
	if s.migrationMgr == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, migration.ErrPluginNotActive)
	}
	id := auth.FromContext(ctx)
	job, wl, receipt, err := s.migrationMgr.AdvanceMigrationCutover(ctx, id.Actor, sourceIPFromContext(ctx), req.Msg.GetId())
	if err != nil {
		return nil, migrationConnectError(err)
	}
	return connect.NewResponse(&arkv1.AdvanceMigrationCutoverResponse{
		Job:      job,
		Workload: wl,
		Receipt:  receipt,
	}), nil
}

func (s *services) RollbackMigration(ctx context.Context, req *connect.Request[arkv1.RollbackMigrationRequest]) (*connect.Response[arkv1.RollbackMigrationResponse], error) {
	if s.migrationMgr == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, migration.ErrPluginNotActive)
	}
	id := auth.FromContext(ctx)
	job, receipt, err := s.migrationMgr.RollbackMigration(ctx, id.Actor, sourceIPFromContext(ctx), req.Msg.GetId(), req.Msg.GetReason())
	if err != nil {
		return nil, migrationConnectError(err)
	}
	return connect.NewResponse(&arkv1.RollbackMigrationResponse{
		Job:     job,
		Receipt: receipt,
	}), nil
}

func (s *services) WatchMigrations(ctx context.Context, req *connect.Request[arkv1.WatchMigrationsRequest], stream *connect.ServerStream[arkv1.WatchMigrationsResponse]) error {
	if s.migrationMgr == nil {
		return nil
	}
	ch, snap := s.migrationMgr.Subscribe(ctx, req.Msg.GetTenantId())
	for _, job := range snap {
		if err := stream.Send(&arkv1.WatchMigrationsResponse{
			EventType: arkv1.WatchEventType_WATCH_EVENT_TYPE_SNAPSHOT,
			Job:       job,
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

func migrationConnectError(err error) error {
	switch {
	case errors.Is(err, migration.ErrPluginNotActive),
		errors.Is(err, migration.ErrRollbackUnsafePostCutover),
		errors.Is(err, migration.ErrCutoverPrecondition):
		return connect.NewError(connect.CodeFailedPrecondition, err)
	case errors.Is(err, migration.ErrMigrationNotFound), errors.Is(err, migration.ErrMigratorNotFound):
		return connect.NewError(connect.CodeNotFound, err)
	case errors.Is(err, migration.ErrIdentityConflict), errors.Is(err, migration.ErrMigratorConflict):
		return connect.NewError(connect.CodeAlreadyExists, err)
	case errors.Is(err, migration.ErrInvalidMigrationRequest), errors.Is(err, migration.ErrMigratorBadReq):
		return connect.NewError(connect.CodeInvalidArgument, err)
	default:
		return connect.NewError(connect.CodeUnavailable, err)
	}
}
