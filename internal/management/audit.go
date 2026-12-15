package management

import (
	"context"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/zibyn/polaris/internal/db/sqlc"
	"github.com/zibyn/polaris/internal/oidcstore"
)

// Every write audits itself, in the transaction that makes the change
// (ADR 0025); TestEveryWriteIsAudited holds each one to it.

type AuditEvent struct {
	ID     int64          `json:"id"`
	At     time.Time      `json:"at"`
	Event  string         `json:"event"`
	Sub    string         `json:"sub,omitempty" doc:"The User it is about"`
	User   string         `json:"user,omitempty" doc:"sub's primary Identifier; absent once the User is deleted"`
	ByUser string         `json:"byUser,omitempty" doc:"detail.by's primary Identifier; absent once that User is deleted"`
	Detail map[string]any `json:"detail" doc:"by is the User or M2M Application (byType) who did it"`
}

type listAuditInput struct {
	Event  string    `query:"event"`
	Sub    string    `query:"sub" doc:"Events about this User or done by them"`
	Since  time.Time `query:"since" doc:"From this time on"`
	Until  time.Time `query:"until" doc:"Before this time"`
	Before int64     `query:"before" doc:"Events older than this id: the next page"`
	Limit  int32     `query:"limit" default:"50" minimum:"1" maximum:"200"`
}

type listAuditOutput struct {
	Body struct {
		Events []AuditEvent `json:"events" nullable:"false" doc:"Newest first"`
	}
}

func (s *Service) listAudit(ctx context.Context, in *listAuditInput) (*listAuditOutput, error) {
	ts := func(t time.Time) pgtype.Timestamptz { return pgtype.Timestamptz{Time: t, Valid: !t.IsZero()} }
	rows, err := s.q.ListAudit(ctx, sqlc.ListAuditParams{
		Event: in.Event, Sub: in.Sub, Since: ts(in.Since), Until: ts(in.Until), Before: in.Before, Lim: in.Limit,
	})
	if err != nil {
		return nil, err
	}
	out := &listAuditOutput{}
	out.Body.Events = []AuditEvent{}
	for _, r := range rows {
		ev := AuditEvent{ID: r.ID, At: r.At.Time, Event: r.Event, Sub: r.Sub, User: r.UserIdentifier, ByUser: r.ByIdentifier}
		if err := json.Unmarshal(r.Detail, &ev.Detail); err != nil {
			return nil, err
		}
		out.Body.Events = append(out.Body.Events, ev)
	}
	return out, nil
}

type overviewOutput struct {
	Body struct {
		Users          int64 `json:"users"`
		LoginsToday    int64 `json:"loginsToday" doc:"Sessions signed in to since midnight"`
		LiveSessions   int64 `json:"liveSessions"`
		Applications   int64 `json:"applications"`
		SendsLastDay   int64 `json:"sendsLastDay" doc:"Codes sent in the last 24 hours, which the daily limit caps"`
		DailySendLimit int32 `json:"dailySendLimit"`
		Trend          []Day `json:"trend" nullable:"false" doc:"The last 7 days, today last"`
	}
}

// Day is one day of the overview's trend.
type Day struct {
	Day    string `json:"day" format:"date"`
	Users  int64  `json:"users" doc:"Users created that day"`
	Logins int64  `json:"logins" doc:"Sessions signed in to that day, as loginsToday counts them"`
}

func (s *Service) overview(ctx context.Context, _ *struct{}) (*overviewOutput, error) {
	r, err := s.q.Overview(ctx, int32((24 * time.Hour).Seconds()))
	if err != nil {
		return nil, err
	}
	out := &overviewOutput{}
	b := &out.Body
	lapses, err := s.q.SessionLapses(ctx)
	if err != nil {
		return nil, err
	}
	var live int64
	for _, l := range lapses {
		if oidcstore.SessionLive(l.EndedAt, l.LapsesAt.Time, l.Now.Time) {
			live++
		}
	}
	b.Users, b.LoginsToday, b.LiveSessions, b.Applications, b.SendsLastDay, b.DailySendLimit =
		r.Users, r.LoginsToday, live, r.Applications, r.SendsLastDay, r.DailySendLimit
	days, err := s.q.OverviewTrend(ctx)
	if err != nil {
		return nil, err
	}
	b.Trend = make([]Day, len(days))
	for i, d := range days {
		b.Trend[i] = Day{Day: d.Day.Time.Format(time.DateOnly), Users: d.Users, Logins: d.Logins}
	}
	return out, nil
}
