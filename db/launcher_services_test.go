package db

import "testing"

func TestIsLocalMobsfURL(t *testing.T) {
	cases := []struct {
		raw  string
		want bool
	}{
		{"", true},
		{"http://127.0.0.1:8100", true},
		{"http://localhost:8000", true},
		{"http://[::1]:8100", true},
		{"https://mobsf.example.com", false},
		{"http://192.168.1.20:8000", false},
		{"://bad-url", true},
	}
	for _, tc := range cases {
		if got := isLocalMobsfURL(tc.raw); got != tc.want {
			t.Errorf("isLocalMobsfURL(%q) = %v, want %v", tc.raw, got, tc.want)
		}
	}
}
