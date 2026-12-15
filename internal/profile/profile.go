// Package profile is the User's 用户资料: a nickname, an avatar (ADR 0020)
// and the other OIDC standard profile and address claims (ADR 0029). The avatar is re-encoded here, kept in the blob store and served at
// /avatars/{key}. 用户资料 is not identity (ADR 0018): nothing here guards
// how a User signs in.
package profile

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/jpeg"
	"image/png"
	"io"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata" // zoneinfo is checked against it wherever Polaris runs
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/image/draw"
	"golang.org/x/image/webp"
	"golang.org/x/text/language"

	"github.com/zibyn/polaris/internal/audit"
	"github.com/zibyn/polaris/internal/blob"
	"github.com/zibyn/polaris/internal/db"
	"github.com/zibyn/polaris/internal/db/sqlc"
	"github.com/zibyn/polaris/internal/urlcheck"
	"github.com/zibyn/polaris/internal/validation"
	"github.com/zibyn/polaris/internal/webhook/facts"
)

// Invalid is a nickname or an avatar refused: 400 with its message, or 413
// for an avatar over the size limit.
type Invalid = validation.Error

func badRequest(format string, a ...any) Invalid {
	return Invalid{Status: http.StatusBadRequest, Message: fmt.Sprintf(format, a...)}
}

var (
	ErrNotImage      = badRequest("头像须为 JPEG、PNG 或 WebP 图片")
	ErrImageTooLarge = Invalid{Status: http.StatusRequestEntityTooLarge, Message: "头像不能超过 5 MB"}
)

// ErrNoUser is a sub with no User.
var ErrNoUser = errors.New("no such User")

// MaxAvatarBytes is the largest upload taken.
const MaxAvatarBytes = 5 << 20

// size is the side of the square avatar kept.
const size = 512

// maxPixels turns away images that would take too much memory to decode,
// whatever their file size.
const maxPixels = 50_000_000

// keyPrefix keeps avatars apart from other blobs: /avatars/ reads only these.
const keyPrefix = "avatar/"

// CheckNickname trims a nickname and checks it: at most 32 characters, no
// control characters. "" clears it.
func CheckNickname(s string) (string, error) { return checkClaim("nickname", s) }

// checkText trims s and checks it: at most max characters, no control
// characters but, when multiline, line breaks (kept as \n).
func checkText(label, s string, max int, multiline bool) (string, error) {
	s = strings.TrimSpace(s)
	if multiline {
		s = strings.ReplaceAll(s, "\r\n", "\n")
	}
	if utf8.RuneCountInString(s) > max {
		return "", badRequest("%s最多 %d 个字符", label, max)
	}
	if strings.IndexFunc(s, func(r rune) bool { return unicode.IsControl(r) && (!multiline || r != '\n') }) >= 0 {
		return "", badRequest("%s不能含控制字符", label)
	}
	return s, nil
}

// Address is the address claim (OIDC Core 5.1.1); empty for unset.
type Address struct {
	Formatted     string `json:"formatted,omitempty" doc:"The full address to display; may hold line breaks" label:"完整地址" rule:"multiline" max:"256"`
	StreetAddress string `json:"street_address,omitempty" doc:"Street, house number, apartment; may hold line breaks" label:"街道地址" rule:"multiline" max:"256"`
	Locality      string `json:"locality,omitempty" doc:"City" label:"城市" rule:"text" max:"64"`
	Region        string `json:"region,omitempty" doc:"State, province or prefecture" label:"省/州" rule:"text" max:"64"`
	PostalCode    string `json:"postal_code,omitempty" label:"邮编" rule:"text" max:"16"`
	Country       string `json:"country,omitempty" doc:"Country name or code" label:"国家/地区" rule:"text" max:"64"`
}

// ClaimFields is the one description of the 用户资料 claims: JSON name, label
// and validation rule live on each field. T is string on Profile and *string
// on Patch, so adding a claim is one field here.
type ClaimFields[T any] struct {
	Nickname   T        `json:"nickname,omitempty" doc:"Trimmed; at most 32 characters with no control characters" label:"昵称" rule:"text" max:"32"`
	Name       T        `json:"name,omitempty" doc:"Full name, as the User wants it shown; at most 64 characters" label:"姓名" rule:"text" max:"64"`
	GivenName  T        `json:"given_name,omitempty" doc:"At most 64 characters" label:"名" rule:"text" max:"64"`
	FamilyName T        `json:"family_name,omitempty" doc:"At most 64 characters" label:"姓" rule:"text" max:"64"`
	MiddleName T        `json:"middle_name,omitempty" doc:"At most 64 characters" label:"中间名" rule:"text" max:"64"`
	Profile    T        `json:"profile,omitempty" doc:"Profile page URL, http(s)" label:"个人主页" rule:"url"`
	Website    T        `json:"website,omitempty" doc:"Web page or blog URL, http(s)" label:"网站" rule:"url"`
	Gender     T        `json:"gender,omitempty" doc:"female, male, or anything else the User says; at most 32 characters" label:"性别" rule:"text" max:"32"`
	Birthdate  T        `json:"birthdate,omitempty" doc:"YYYY-MM-DD, 0000-MM-DD without the year, or YYYY alone" label:"生日" rule:"birthdate"`
	Zoneinfo   T        `json:"zoneinfo,omitempty" doc:"IANA time zone, such as Asia/Shanghai" label:"时区" rule:"zoneinfo"`
	Locale     T        `json:"locale,omitempty" doc:"BCP 47 language tag, such as zh-CN" label:"语言" rule:"locale"`
	Address    *Address `json:"address,omitempty" doc:"Replaces the whole address; {} clears it" label:"地址" rule:"address"`
}

// Claims are the standard claims kept as they are sent: every profile claim
// but picture, preferred_username and updated_at, plus address.
type Claims struct {
	ClaimFields[string]
}

// Profile is the User's 用户资料 as Applications see it, named as the OIDC
// claims are; empty for unset.
type Profile struct {
	Claims
	Picture   string `json:"picture,omitempty" doc:"Avatar URL: a 512×512 JPEG; it changes with every upload"`
	UpdatedAt int64  `json:"updated_at,omitempty" doc:"When 用户资料 last changed, in Unix seconds; absent if it never has"`
}

// Patch changes 用户资料: a field left out stays, "" clears it.
type Patch struct {
	ClaimFields[*string]
}

type Store struct {
	issuer string
	pool   *pgxpool.Pool
	q      *sqlc.Queries
}

func New(pool *pgxpool.Pool, issuer string) *Store {
	return &Store{issuer: issuer, pool: pool, q: sqlc.New(pool)}
}

// Get is the User's Profile.
func (s *Store) Get(ctx context.Context, sub string) (Profile, error) {
	r, err := s.q.UserProfile(ctx, sub)
	if errors.Is(err, pgx.ErrNoRows) {
		return Profile{}, ErrNoUser
	} else if err != nil {
		return Profile{}, err
	}
	p := Profile{Nickname: r.Nickname, Picture: s.Picture(r.Avatar)}
	if r.ProfileUpdatedAt.Valid {
		p.UpdatedAt = r.ProfileUpdatedAt.Time.Unix()
	}
	return p, json.Unmarshal(r.Profile, &p.Claims)
}

// Picture is the URL of the avatar under key, "" for none.
func (s *Store) Picture(key string) string {
	if key == "" {
		return ""
	}
	return s.issuer + "/avatars/" + strings.TrimPrefix(key, keyPrefix)
}

// Update checks p and applies it; audited as done by by.
func (s *Store) Update(ctx context.Context, sub string, p Patch, by audit.Actor) error {
	arg, err := p.params()
	if err != nil {
		return err
	}
	arg.UserID = sub
	arg.DeliveryID, arg.DeliveryKind, arg.DeliveryAttempts = rand.Text(), "webhook", 0
	arg.DeliveryPayload = facts.UserUpdated(sub, "profile").Payload()
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := s.q.WithTx(tx)
		if n, err := q.SetProfile(ctx, arg); err != nil {
			return err
		} else if n == 0 {
			return ErrNoUser
		}
		return writeAudit(ctx, q, "user.profile_updated", sub, by)
	})
}

// params checks every field p sets and sorts them into the claims to set
// and the ones to clear. The field descriptions drive both: one walk over
// ClaimFields tags validates, trims and canonicalises every claim.
func (p Patch) params() (sqlc.SetProfileParams, error) {
	arg := sqlc.SetProfileParams{Clear: []string{}}
	set := map[string]any{}
	err := eachField(reflect.ValueOf(p), func(f reflect.StructField, v reflect.Value) error {
		key, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		switch f.Type {
		case reflect.TypeFor[*string]():
			if v.IsNil() {
				return nil
			}
			s, err := checkRule(f, v.Elem().String())
			if err != nil {
				return err
			}
			if key == "nickname" {
				arg.SetNickname, arg.Nickname = true, s
				return nil
			}
			if s == "" {
				arg.Clear = append(arg.Clear, key)
			} else {
				set[key] = s
			}
		case reflect.TypeFor[*Address]():
			if v.IsNil() {
				return nil
			}
			a := v.Interface().(*Address)
			if err := eachField(reflect.ValueOf(a).Elem(), func(f reflect.StructField, v reflect.Value) error {
				s, err := checkRule(f, v.String())
				if err != nil {
					return err
				}
				v.SetString(s)
				return nil
			}); err != nil {
				return err
			}
			if *a == (Address{}) {
				arg.Clear = append(arg.Clear, key)
			} else {
				set[key] = a
			}
		}
		return nil
	})
	if err != nil {
		return arg, err
	}
	arg.Set, err = json.Marshal(set)
	return arg, err
}

// eachField calls fn for every field of v, descending into anonymous embedded
// structs (ClaimFields is embedded in Patch and Address).
func eachField(v reflect.Value, fn func(reflect.StructField, reflect.Value) error) error {
	t := v.Type()
	for i := range t.NumField() {
		f := t.Field(i)
		fv := v.Field(i)
		if f.Anonymous {
			if err := eachField(fv, fn); err != nil {
				return err
			}
			continue
		}
		if err := fn(f, fv); err != nil {
			return err
		}
	}
	return nil
}

// checkRule validates s with the rule tag on f.
func checkRule(f reflect.StructField, s string) (string, error) {
	label := f.Tag.Get("label")
	switch f.Tag.Get("rule") {
	case "text", "multiline":
		max, err := strconv.Atoi(f.Tag.Get("max"))
		if err != nil {
			return "", fmt.Errorf("profile: claim %s has bad max %q", f.Name, f.Tag.Get("max"))
		}
		return checkText(label, s, max, f.Tag.Get("rule") == "multiline")
	case "url":
		return checkURL(label, s)
	case "birthdate":
		return checkBirthdate(label, s)
	case "zoneinfo":
		return checkZoneinfo(label, s)
	case "locale":
		return checkLocale(label, s)
	}
	return "", fmt.Errorf("profile: claim %s has no rule", f.Name)
}

// checkClaim validates s as claim key is defined.
func checkClaim(key, s string) (string, error) {
	var f reflect.StructField
	found := false
	_ = eachField(reflect.ValueOf(ClaimFields[string]{}), func(sf reflect.StructField, _ reflect.Value) error {
		if k, _, _ := strings.Cut(sf.Tag.Get("json"), ","); k == key {
			f, found = sf, true
		}
		return nil
	})
	if !found {
		return "", fmt.Errorf("profile: no claim %q", key)
	}
	return checkRule(f, s)
}

// checkURL takes an absolute http(s) URL: Applications show it as a link.
func checkURL(label, s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", nil
	}
	if !urlcheck.Valid(s, urlcheck.Policy{Schemes: []string{"https", "http"}, Host: true, NoSpace: true, MaxLen: 2048}) {
		return "", badRequest("%s须为 http(s) 地址", label)
	}
	return s, nil
}

// checkBirthdate takes YYYY-MM-DD, 0000-MM-DD (the year withheld) or YYYY
// (the year alone), as OIDC Core 5.1 has it.
func checkBirthdate(label, s string) (string, error) {
	s = strings.TrimSpace(s)
	bad := badRequest("%s须为 YYYY-MM-DD、0000-MM-DD 或 YYYY", label)
	switch {
	case s == "":
		return "", nil
	case len(s) == 4:
		if _, err := time.Parse("2006", s); err != nil || s == "0000" {
			return "", bad
		}
	case len(s) == 10:
		// 2000 is a leap year, so 0000-02-29 passes.
		if _, err := time.Parse(time.DateOnly, strings.Replace(s, "0000-", "2000-", 1)); err != nil {
			return "", bad
		}
	default:
		return "", bad
	}
	return s, nil
}

func checkZoneinfo(label, s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", nil
	}
	if _, err := time.LoadLocation(s); err != nil || s == "Local" {
		return "", badRequest("%s须为 IANA 时区,如 Asia/Shanghai", label)
	}
	return s, nil
}

// checkLocale takes a BCP 47 tag and keeps it in its canonical form.
func checkLocale(label, s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", nil
	}
	tag, err := language.Parse(s)
	if err != nil || tag == language.Und {
		return "", badRequest("%s须为 BCP 47 语言标签,如 zh-CN", label)
	}
	return tag.String(), nil
}

// SetAvatar takes an uploaded image, crops it to the centre square, and
// keeps it as a 512×512 JPEG (no EXIF) under a new key, deleting the old
// one. Audited as done by by.
func (s *Store) SetAvatar(ctx context.Context, sub string, upload io.Reader, by audit.Actor) error {
	jpg, err := Avatar(upload)
	if err != nil {
		return err
	}
	key := keyPrefix + rand.Text() // 128 bits
	return s.replaceAvatar(ctx, sub, key, func(store blob.Store) error {
		return store.Put(ctx, key, jpg, "image/jpeg")
	}, "user.avatar_updated", by)
}

// RemoveAvatar deletes the User's avatar; audited as done by by.
func (s *Store) RemoveAvatar(ctx context.Context, sub string, by audit.Actor) error {
	return s.replaceAvatar(ctx, sub, "", func(blob.Store) error { return nil }, "user.avatar_removed", by)
}

func (s *Store) replaceAvatar(ctx context.Context, sub, key string, put func(blob.Store) error, event string, by audit.Actor) error {
	return db.Retry(ctx, s.pool, func(tx pgx.Tx) error {
		q := s.q.WithTx(tx)
		store := blob.NewPG(q)
		old, err := q.UserAvatar(ctx, sub)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNoUser
		} else if err != nil {
			return err
		}
		if err := put(store); err != nil {
			return err
		}
		if n, err := q.SetAvatar(ctx, sqlc.SetAvatarParams{UserID: sub, Avatar: key, Old: old,
			DeliveryID: rand.Text(), DeliveryKind: "webhook", DeliveryAttempts: 0,
			DeliveryPayload: facts.UserUpdated(sub, "profile").Payload()}); err != nil {
			return err
		} else if n == 0 {
			return db.ErrConflict // replaced or deleted since UserAvatar; rolls back the new blob
		}
		if old != "" {
			if err := store.Delete(ctx, old); err != nil {
				return err
			}
		}
		return writeAudit(ctx, q, event, sub, by)
	})
}

// DeleteAvatar deletes the User's avatar blob within q's transaction, for a
// User about to be deleted.
func DeleteAvatar(ctx context.Context, q *sqlc.Queries, sub string) error {
	r, err := q.UserProfile(ctx, sub)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && r.Avatar == "" {
		return nil
	} else if err != nil {
		return err
	}
	return blob.NewPG(q).Delete(ctx, r.Avatar)
}

func writeAudit(ctx context.Context, q *sqlc.Queries, event, sub string, by audit.Actor) error {
	detail := by.Detail(nil)
	return q.Audit(ctx, sqlc.AuditParams{Event: event, Sub: pgtype.Text{String: sub, Valid: true}, Detail: detail})
}

// Avatar decodes a JPEG, PNG or WebP image, told apart by its content, and
// returns its centre square as a 512×512 JPEG. Re-encoding drops EXIF and
// anything else that rode along.
func Avatar(r io.Reader) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(r, MaxAvatarBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > MaxAvatarBytes {
		return nil, ErrImageTooLarge
	}
	var decode func(io.Reader) (image.Image, error)
	var config func(io.Reader) (image.Config, error)
	switch http.DetectContentType(raw) {
	case "image/jpeg":
		decode, config = jpeg.Decode, jpeg.DecodeConfig
	case "image/png":
		decode, config = png.Decode, png.DecodeConfig
	case "image/webp":
		decode, config = webp.Decode, webp.DecodeConfig
	default:
		return nil, ErrNotImage
	}
	if c, err := config(bytes.NewReader(raw)); err != nil || c.Width < 1 || c.Height < 1 || c.Width*c.Height > maxPixels {
		return nil, ErrNotImage
	}
	img, err := decode(bytes.NewReader(raw))
	if err != nil {
		return nil, ErrNotImage
	}
	b := img.Bounds()
	side := min(b.Dx(), b.Dy())
	x, y := b.Min.X+(b.Dx()-side)/2, b.Min.Y+(b.Dy()-side)/2
	dst := image.NewRGBA(image.Rect(0, 0, size, size))
	draw.CatmullRom.Scale(dst, dst.Bounds(), img, image.Rect(x, y, x+side, y+side), draw.Src, nil)
	var out bytes.Buffer
	if err := jpeg.Encode(&out, dst, &jpeg.Options{Quality: 85}); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// Register serves the avatars at /avatars/{key}: public, cached for good
// (a new upload is a new key).
func (s *Store) Register(mux *http.ServeMux) {
	blob.Public(mux, "GET /avatars/{key}", keyPrefix, blob.NewPG(s.q), nil)
}

var fetchClient = &http.Client{Timeout: 10 * time.Second}

// FetchAvatar downloads the image at rawURL, an avatar a Provider named, and
// re-encodes it as Avatar does; only https.
func FetchAvatar(ctx context.Context, rawURL string) ([]byte, error) {
	if !urlcheck.Valid(rawURL, urlcheck.Policy{Schemes: []string{"https"}}) {
		return nil, ErrNotImage
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := fetchClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close() //nolint:errcheck
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("avatar: %s", resp.Status)
	}
	return Avatar(resp.Body)
}

// Seed gives a User just signed up, within q's transaction, the name and the
// avatar (from FetchAvatar, nil for none) a Provider brought. A name that
// fails the checks is left out rather than failing the sign-up.
func Seed(ctx context.Context, q *sqlc.Queries, sub, name string, avatar []byte) error {
	if n, err := checkClaim("name", name); err == nil && n != "" {
		set, _ := json.Marshal(map[string]string{"name": n})
		if _, err := q.SetProfile(ctx, sqlc.SetProfileParams{UserID: sub, Set: set, Clear: []string{},
			DeliveryID: rand.Text(), DeliveryKind: "webhook", DeliveryAttempts: 0,
			DeliveryPayload: facts.UserUpdated(sub, "profile").Payload()}); err != nil {
			return err
		}
	}
	if avatar == nil {
		return nil
	}
	key := keyPrefix + rand.Text()
	if err := blob.NewPG(q).Put(ctx, key, avatar, "image/jpeg"); err != nil {
		return err
	}
	_, err := q.SetAvatar(ctx, sqlc.SetAvatarParams{UserID: sub, Avatar: key, Old: "",
		DeliveryID: rand.Text(), DeliveryKind: "webhook", DeliveryAttempts: 0,
		DeliveryPayload: facts.UserUpdated(sub, "profile").Payload()})
	return err
}
