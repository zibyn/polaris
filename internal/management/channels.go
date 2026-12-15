package management

import (
	"context"
	"errors"

	"github.com/danielgtaylor/huma/v2"

	"github.com/zibyn/polaris/internal/channel"
	"github.com/zibyn/polaris/internal/db/sqlc"
	"github.com/zibyn/polaris/internal/identity"
	"github.com/zibyn/polaris/internal/otp"
	"github.com/zibyn/polaris/internal/validation"
)

type listChannelsOutput struct {
	Body struct {
		Plugins  []channel.Plugin   `json:"plugins" nullable:"false"`
		Channels []channel.Settings `json:"channels" nullable:"false" doc:"At most one per Identifier kind"`
	}
}

func (s *Service) listChannels(ctx context.Context, _ *struct{}) (*listChannelsOutput, error) {
	out := &listChannelsOutput{}
	var err error
	out.Body.Plugins = channel.Plugins()
	out.Body.Channels, err = s.channels.List(ctx)
	return out, err
}

type kindPath struct {
	Kind string `path:"kind" enum:"phone,email"`
}

type putChannelInput struct {
	Kind string `path:"kind" enum:"phone,email"`
	Body struct {
		Plugin string            `json:"plugin"`
		Config map[string]string `json:"config" doc:"By field key; an empty secret field keeps the stored value"`
	}
}

func (s *Service) putChannel(ctx context.Context, in *putChannelInput) (*struct{}, error) {
	return nil, invalid(s.channels.Put(ctx, in.Kind, in.Body.Plugin, in.Body.Config, callerActor(ctx)))
}

func (s *Service) deleteChannel(ctx context.Context, in *kindPath) (*struct{}, error) {
	return nil, s.channels.Delete(ctx, in.Kind, callerActor(ctx))
}

type testChannelInput struct {
	Kind string `path:"kind" enum:"phone,email"`
	Body struct {
		To string `json:"to" doc:"E.164 phone number or email address"`
	}
}

type testChannelOutput struct {
	Body struct {
		Code string `json:"code" doc:"The code sent, to compare with the one received"`
	}
}

func (s *Service) testChannel(ctx context.Context, in *testChannelInput) (*testChannelOutput, error) {
	kind, value, err := identity.ParseIdentifier(in.Body.To)
	if err != nil || kind != in.Kind {
		if in.Kind == "phone" {
			return nil, huma.Error422UnprocessableEntity("手机号须为国际格式,如 +8613800001111")
		}
		return nil, huma.Error422UnprocessableEntity("邮箱格式不对")
	}
	ch, err := s.channels.Channel(ctx, in.Kind)
	if errors.Is(err, channel.ErrNotConfigured) {
		return nil, huma.Error404NotFound("还没有配置这类 Channel")
	} else if err != nil {
		return nil, err
	}
	code, err := otp.NewCode()
	if err != nil {
		return nil, err
	}
	out := &testChannelOutput{}
	out.Body.Code = code
	if err := ch.Send(ctx, value, out.Body.Code); err != nil {
		return nil, huma.Error502BadGateway("发送失败:" + err.Error())
	}
	// Nothing in PG changed, so there is no transaction to share; the
	// recipient stays out of the log.
	detail := callerActor(ctx).Detail(map[string]string{"kind": in.Kind})
	return out, s.q.Audit(ctx, sqlc.AuditParams{Event: "channel.tested", Detail: detail})
}

// invalid turns a validation error safe to show the admin into its HTTP
// status (422 for an Invalid).
func invalid(err error) error {
	if status, msg, ok := validation.Status(err); ok {
		return huma.NewError(status, msg)
	}
	return err
}
