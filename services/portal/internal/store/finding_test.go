package store

import "testing"

func TestDecodeRatings(t *testing.T) {
	cases := map[string]int{
		`[]`: 0,
		`[{"source":"nvd","scheme":"CVSSv3","version":"3.1","vector":"AV:N","score":9.8}]`: 1,
		`[{"source":"nvd","score":7.5},{"source":"osv","score":5}]`:                        2,
	}
	for raw, want := range cases {
		if got := decodeRatings(raw); len(got) != want {
			t.Fatalf("decodeRatings(%q) = %d ratings, want %d", raw, len(got), want)
		}
	}
}

func TestDecodeRatingsToleratesGarbage(t *testing.T) {
	if got := decodeRatings(""); got != nil {
		t.Fatalf("empty string must give nil, got %+v", got)
	}
	if got := decodeRatings("{broken"); got != nil {
		t.Fatalf("broken json must give nil, got %+v", got)
	}
}
