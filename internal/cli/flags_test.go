package cli

import (
	"reflect"
	"testing"

	"github.com/nikuleo/mdnsmap/internal/model"
)

func TestParsePortRanges(t *testing.T) {
	cases := []struct {
		in      string
		want    []model.PortRange
		wantErr bool
	}{
		{"5353", []model.PortRange{{Min: 5353, Max: 5353}}, false},
		{"5353,5380", []model.PortRange{{Min: 5353, Max: 5353}, {Min: 5380, Max: 5380}}, false},
		{"5353-5355", []model.PortRange{{Min: 5353, Max: 5355}}, false},
		{"1-1024,445,5000,8080-8090", []model.PortRange{{Min: 1, Max: 1024}, {Min: 445, Max: 445}, {Min: 5000, Max: 5000}, {Min: 8080, Max: 8090}}, false},
		{" 80 , 443 ", []model.PortRange{{Min: 80, Max: 80}, {Min: 443, Max: 443}}, false},
		{"0", nil, true},
		{"abc", nil, true},
		{"10-5", nil, true},
		{"", nil, true},
	}
	for _, tc := range cases {
		got, err := ParsePortRanges(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Errorf("%q: expected error, got nil", tc.in)
			}
			continue
		}
		if err != nil {
			t.Errorf("%q: unexpected error: %v", tc.in, err)
			continue
		}
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%q: got %+v, want %+v", tc.in, got, tc.want)
		}
	}
}
