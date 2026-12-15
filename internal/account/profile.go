package account

import (
	"bytes"
	"context"

	"github.com/danielgtaylor/huma/v2"

	"github.com/zibyn/polaris/internal/audit"
	"github.com/zibyn/polaris/internal/profile"
	"github.com/zibyn/polaris/internal/validation"
)

type profileInput struct{ Body profile.Patch }

type profileOutput struct{ Body profile.Profile }

func (s *Service) profileOf(ctx context.Context, sub string) (*profileOutput, error) {
	p, err := s.profiles.Get(ctx, sub)
	return &profileOutput{Body: p}, err
}

func (s *Service) setProfile(ctx context.Context, in *profileInput) (*profileOutput, error) {
	sub := callerOf(ctx).sub
	if err := profileErr(s.profiles.Update(ctx, sub, in.Body, audit.User(sub))); err != nil {
		return nil, err
	}
	return s.profileOf(ctx, sub)
}

type avatarInput struct {
	RawBody []byte `contentType:"image/*"`
}

func (s *Service) setAvatar(ctx context.Context, in *avatarInput) (*profileOutput, error) {
	sub := callerOf(ctx).sub
	if err := profileErr(s.profiles.SetAvatar(ctx, sub, bytes.NewReader(in.RawBody), audit.User(sub))); err != nil {
		return nil, err
	}
	return s.profileOf(ctx, sub)
}

func (s *Service) removeAvatar(ctx context.Context, _ *struct{}) (*profileOutput, error) {
	sub := callerOf(ctx).sub
	if err := s.profiles.RemoveAvatar(ctx, sub, audit.User(sub)); err != nil {
		return nil, err
	}
	return s.profileOf(ctx, sub)
}

// profileErr maps a refused field or avatar to its HTTP status (400, or 413
// for an avatar over the size limit).
func profileErr(err error) error {
	if status, msg, ok := validation.Status(err); ok {
		return huma.NewError(status, msg)
	}
	return err
}
