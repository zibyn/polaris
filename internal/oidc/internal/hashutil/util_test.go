package hashutil_test

import (
	"fmt"
	"testing"

	"github.com/zibyn/polaris/internal/oidc/internal/hashutil"
)

func TestThumbprint(t *testing.T) {
	// Given.
	testCases := []struct {
		input string
		want  string
	}{
		{
			input: "test",
			want:  "n4bQgYhMfWWaL-qgxVrQFaO_TxsrC4Is0V1sFbDwCgg",
		},
		{
			input: "test2",
			want:  "YDA64iuZiGG847KPM-7BvnWKITyGyTwHbb6fVYwRx1I",
		},
	}

	for i, testCase := range testCases {
		t.Run(fmt.Sprintf("case %d", i), func(t *testing.T) {
			// When.
			thumbprint := hashutil.Thumbprint(testCase.input)

			// Then.
			if thumbprint != testCase.want {
				t.Errorf("got %s, want %s", thumbprint, testCase.want)
			}
		})
	}
}
