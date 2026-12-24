package main

import "testing"

func TestQueryCount(t *testing.T) {
	for _, c := range []struct {
		v     string
		smoke bool
		want  int
	}{
		{"", false, 50},
		{"", true, 50},
		{"50", false, 50},
		{"4", true, 4},
		{"1", true, 1},
	} {
		got, err := queryCount(c.v, c.smoke)
		if err != nil || got != c.want {
			t.Errorf("NQ=%q smoke=%v: %d, %v; want %d", c.v, c.smoke, got, err, c.want)
		}
	}
	for _, c := range []struct {
		v     string
		smoke bool
	}{
		{"4", false},
		{"0", true},
		{"51", true},
		{"-1", true},
		{"abc", true},
		{"4x", true},
		{" 4", true},
		{"04", true},
		{"+4", true},
		{"50.0", false},
	} {
		if n, err := queryCount(c.v, c.smoke); err == nil {
			t.Errorf("NQ=%q smoke=%v accepted as %d", c.v, c.smoke, n)
		}
	}
}
