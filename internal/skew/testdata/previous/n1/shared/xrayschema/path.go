package xrayschema

func ValidReleaseTag(s string) bool {
	if len(s) < 6 || len(s) > 32 || s[0] != 'v' {
		return false
	}
	dots := 0
	prevDigit := false
	for i := 1; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9':
			prevDigit = true
		case c == '.' && prevDigit && dots < 2:
			dots++
			prevDigit = false
		default:
			return false
		}
	}
	return dots == 2 && prevDigit
}

const MaxOutbounds = 8

func ValidPath(p string) bool {
	const head = "outbounds["
	if len(p) > MaxPathBytes || len(p) < len(head)+3 || p[:len(head)] != head {
		return false
	}
	i := len(head)
	if p[i] < '0' || p[i] >= '0'+MaxOutbounds || p[i+1] != ']' {
		return false
	}
	i += 2
	if i >= len(p) || p[i] != '.' {
		return false
	}
	for i < len(p) {
		switch p[i] {
		case '.':
			j := i + 1
			for j < len(p) && isKeyByte(p[j]) {
				j++
			}
			if j == i+1 {
				return false
			}
			i = j
		case '[':
			j := i + 1
			for j < len(p) && p[j] >= '0' && p[j] <= '9' {
				j++
			}
			if j == i+1 || j-i > 6 || j >= len(p) || p[j] != ']' {
				return false
			}
			i = j + 1
		default:
			return false
		}
	}
	return true
}

const MaxPathBytes = 256

func isKeyByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-'
}
