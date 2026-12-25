package names

const (
	ClientMax = 36

	VerifyLen = 26
)

func ValidClientLabel(s string) bool {
	if len(s) == 0 || len(s) > ClientMax {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		alnum := c >= 'a' && c <= 'z' || c >= '0' && c <= '9'
		if !alnum && !(c == '-' && i != 0 && i != len(s)-1) {
			return false
		}
	}
	return true
}

func ValidVerifyLabel(s string) bool {
	if len(s) != VerifyLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= '2' && c <= '7') {
			return false
		}
	}
	return true
}
