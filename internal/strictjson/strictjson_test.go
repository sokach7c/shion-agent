package strictjson

import (
	"strings"
	"testing"
)

func TestStrictBoundary(t *testing.T) {
	for _, raw := range []string{`{"known":1,"extra":2}`, `{"known":1} {}`, `{"known":1} trailing`, `{"known":"wrong"}`} {
		var value struct {
			Known int `json:"known"`
		}
		if Unmarshal([]byte(raw), &value) == nil {
			t.Fatalf("accepted %s", raw)
		}
	}
	var value struct {
		Known int `json:"known"`
	}
	if err := Decode(strings.NewReader(`{"known":1}`), 11, &value); err != nil || value.Known != 1 {
		t.Fatal(err, value)
	}
	if err := Decode(strings.NewReader(`{"known":1} `), 11, &value); err != ErrTooLarge {
		t.Fatal(err)
	}
}
