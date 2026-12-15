package profile

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func ptr(s string) *string { return &s }

func TestPatchParams(t *testing.T) {
	arg, err := Patch{
		Name: ptr(" 王小明 "), GivenName: ptr(""), Website: ptr("https://example.com/me"),
		Birthdate: ptr("0000-02-29"), Zoneinfo: ptr("Asia/Shanghai"), Locale: ptr("zh-hans-cn"),
		Address: &Address{StreetAddress: "1 号\r\n2 室", Country: " CN "},
	}.params()
	if err != nil {
		t.Fatal(err)
	}
	var set map[string]any
	_ = json.Unmarshal(arg.Set, &set)
	addr, _ := set["address"].(map[string]any)
	if arg.SetNickname || set["name"] != "王小明" || set["website"] != "https://example.com/me" || set["birthdate"] != "0000-02-29" ||
		set["zoneinfo"] != "Asia/Shanghai" || set["locale"] != "zh-Hans-CN" ||
		addr["street_address"] != "1 号\n2 室" || addr["country"] != "CN" || len(addr) != 2 ||
		!slices.Equal(arg.Clear, []string{"given_name"}) {
		t.Errorf("%s %v", arg.Set, arg.Clear)
	}

	if arg, _ := (Patch{Nickname: ptr(""), Address: &Address{Locality: " "}}).params(); !arg.SetNickname || !slices.Equal(arg.Clear, []string{"address"}) {
		t.Errorf("clear: %+v", arg)
	}

	for name, p := range map[string]Patch{
		"long name":          {Name: ptr(strings.Repeat("名", 65))},
		"control":            {FamilyName: ptr("a\nb")},
		"javascript":         {Profile: ptr("javascript:alert(1)")},
		"relative":           {Website: ptr("/me")},
		"space in url":       {Website: ptr("https://a.com/ b")},
		"bad date":           {Birthdate: ptr("2000-02-30")},
		"year 0000":          {Birthdate: ptr("0000")},
		"month only":         {Birthdate: ptr("2000-02")},
		"zone":               {Zoneinfo: ptr("Mars/Olympus")},
		"local zone":         {Zoneinfo: ptr("Local")},
		"locale":             {Locale: ptr("not a tag!")},
		"long postal":        {Address: &Address{PostalCode: "12345678901234567"}},
		"control in country": {Address: &Address{Country: "C\nN"}},
	} {
		if _, err := p.params(); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// profile and website are http(s) URLs with a host, at most 2048 bytes and
// without whitespace or control characters; userinfo, query, fragment and
// localhost are allowed.
func TestProfileURLBoundaries(t *testing.T) {
	long := "https://a.example/" + strings.Repeat("a", 2048-len("https://a.example/"))
	for _, u := range []string{
		"https://a.example",
		"http://localhost:3000",
		"https://u:p@a.example/p?q=1#f",
		long,
		" ",
	} {
		if _, err := (Patch{Website: ptr(u)}).params(); err != nil {
			t.Errorf("accepted %q: %v", u, err)
		}
	}
	for _, u := range []string{
		"ftp://a.example",
		"https://",
		"/p",
		"javascript:alert(1)",
		long + "a",
		"https://a.example/ b",
		"https://a.example/\x00",
	} {
		if _, err := (Patch{Profile: ptr(u)}).params(); err == nil {
			t.Errorf("rejected %q accepted", u)
		}
	}
}

// Every claim refuses with the same message as before.
func TestPatchErrorMessages(t *testing.T) {
	for name, tc := range map[string]struct {
		p    Patch
		want string
	}{
		"nickname long":     {Patch{Nickname: ptr(strings.Repeat("x", 33))}, "昵称最多 32 个字符"},
		"nickname control":  {Patch{Nickname: ptr("a\nb")}, "昵称不能含控制字符"},
		"name long":         {Patch{Name: ptr(strings.Repeat("名", 65))}, "姓名最多 64 个字符"},
		"given name long":   {Patch{GivenName: ptr(strings.Repeat("名", 65))}, "名最多 64 个字符"},
		"family name long":  {Patch{FamilyName: ptr(strings.Repeat("名", 65))}, "姓最多 64 个字符"},
		"middle name long":  {Patch{MiddleName: ptr(strings.Repeat("名", 65))}, "中间名最多 64 个字符"},
		"profile url":       {Patch{Profile: ptr("not a url")}, "个人主页须为 http(s) 地址"},
		"website url":       {Patch{Website: ptr("/me")}, "网站须为 http(s) 地址"},
		"gender long":       {Patch{Gender: ptr(strings.Repeat("x", 33))}, "性别最多 32 个字符"},
		"birthdate":         {Patch{Birthdate: ptr("2000-02-30")}, "生日须为 YYYY-MM-DD、0000-MM-DD 或 YYYY"},
		"zoneinfo":          {Patch{Zoneinfo: ptr("Mars/Olympus")}, "时区须为 IANA 时区,如 Asia/Shanghai"},
		"locale":            {Patch{Locale: ptr("not a tag!")}, "语言须为 BCP 47 语言标签,如 zh-CN"},
		"address formatted": {Patch{Address: &Address{Formatted: strings.Repeat("x", 257)}}, "完整地址最多 256 个字符"},
		"address street":    {Patch{Address: &Address{StreetAddress: strings.Repeat("x", 257)}}, "街道地址最多 256 个字符"},
		"address locality":  {Patch{Address: &Address{Locality: strings.Repeat("x", 65)}}, "城市最多 64 个字符"},
		"address region":    {Patch{Address: &Address{Region: strings.Repeat("x", 65)}}, "省/州最多 64 个字符"},
		"address postal":    {Patch{Address: &Address{PostalCode: strings.Repeat("x", 17)}}, "邮编最多 16 个字符"},
		"address country":   {Patch{Address: &Address{Country: "C\nN"}}, "国家/地区不能含控制字符"},
	} {
		if _, err := tc.p.params(); err == nil || err.Error() != tc.want {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
}
