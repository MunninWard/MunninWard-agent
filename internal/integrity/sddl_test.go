package integrity

import (
	"slices"
	"testing"
)

func TestUnexpectedTrustees(t *testing.T) {
	allowed := []string{"SY", "BA", "S-1-5-18", "S-1-5-32-544"}
	for _, tc := range []struct {
		name string
		sddl string
		want []string
	}{
		{"as installed", "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", nil},
		{"with the owner and group", "O:BAG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", nil},
		{"users may read", "D:(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)", []string{"BU"}},
		{"everyone", "D:(A;;FA;;;WD)", []string{"WD"}},
		{"a deny entry grants nothing", "D:(D;;FA;;;BU)(A;OICI;FA;;;SY)", nil},
		{"the audit list is not access", "D:(A;;FA;;;SY)S:(AU;SA;FA;;;WD)", nil},
		{"by SID", "D:(A;;FA;;;S-1-5-18)(A;;FA;;;S-1-5-21-1-2-3-1001)", []string{"S-1-5-21-1-2-3-1001"}},
		{"each trustee once", "D:(A;;FA;;;BU)(A;OICI;FR;;;BU)", []string{"BU"}},
		{"no discretionary list", "O:BA", nil},
		{"damaged", "D:(A;;FA", nil},
	} {
		got := UnexpectedTrustees(tc.sddl, allowed...)
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}
