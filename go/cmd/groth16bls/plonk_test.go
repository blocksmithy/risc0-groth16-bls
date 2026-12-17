package main

import (
	"slices"
	"testing"
)

func TestTakeFormat(t *testing.T) {
	for _, c := range []struct {
		in     []string
		format string
		rest   []string
	}{
		{nil, formatGroth16, nil},
		{[]string{"--seal", "s.bin"}, formatGroth16, []string{"--seal", "s.bin"}},
		{[]string{"--format", "groth16", "--dev"}, formatGroth16, []string{"--dev"}},
		{[]string{"--seal", "s.bin", "--format", "plonk", "--dev"}, formatPlonk, []string{"--seal", "s.bin", "--dev"}},
		{[]string{"--format=plonk"}, formatPlonk, nil},
		{[]string{"-format=plonk"}, formatPlonk, nil},
	} {
		format, rest, err := takeFormat(c.in)
		if err != nil || format != c.format || !slices.Equal(rest, c.rest) {
			t.Errorf("%q: got %q %q %v", c.in, format, rest, err)
		}
	}
	for _, in := range [][]string{
		{"--format"}, {"--format", ""}, {"--format="}, {"--format", "Plonk"}, {"--format", "stark"},
		{"--format", "plonk", "--format", "groth16"},
	} {
		if format, _, err := takeFormat(in); err == nil {
			t.Errorf("%q is accepted as %q", in, format)
		}
	}
}
