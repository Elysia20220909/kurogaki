package containment

import "testing"

func TestInvalidLimitsRefuseStartup(t *testing.T) {
	for _, v := range []string{"0", "-1", "1001", "off"} {
		_, err := FromEnv(func(k string) string {
			if k == "LIMINWALL_CONTAINMENT_DENIALS" {
				return v
			}
			return ""
		})
		if err == nil {
			t.Errorf("accepted %q", v)
		}
	}
}
