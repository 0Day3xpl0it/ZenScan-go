package text

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// unsafeRune reports C0/C1 controls (except tab and newline), surrogates and non-characters.
func unsafeRune(r rune) bool {
	switch {
	case r <= 0x08, r >= 0x0b && r <= 0x1f, r >= 0x7f && r <= 0x9f:
		return true
	case r >= 0xd800 && r <= 0xdfff, r == 0xfffe, r == 0xffff:
		return true
	}
	return false
}

// IsSpace matches Python's str.isspace, which also counts the separators U+001C to U+001F.
func IsSpace(r rune) bool {
	return unicode.IsSpace(r) || (r >= 0x1c && r <= 0x1f)
}

// Strip trims whitespace from both ends the way Python's str.strip does.
func Strip(value string) string {
	return strings.TrimFunc(value, IsSpace)
}

// Clean strips characters that break XML or turn text reports into binary files.
func Clean(value string) string {
	value = strings.ReplaceAll(value, "\r\n", "\n")
	return strings.Map(func(r rune) rune {
		if unsafeRune(r) {
			return -1
		}
		return r
	}, value)
}

// OneLine cleans a value that must not add lines or tab-separated fields to a report.
func OneLine(value string) string {
	return strings.Join(strings.FieldsFunc(Clean(value), IsSpace), " ")
}

// Decode turns network bytes into text like Python's decode("utf-8", errors="replace"):
// one U+FFFD for each maximal invalid sequence, not one for each bad byte.
func Decode(data []byte) string {
	var out strings.Builder
	for len(data) > 0 {
		r, size := utf8.DecodeRune(data)
		if r != utf8.RuneError || size > 1 {
			out.Write(data[:size])
			data = data[size:]
			continue
		}
		out.WriteRune(utf8.RuneError)
		data = data[invalidLength(data):]
	}
	return out.String()
}

// invalidLength returns how many bytes of a broken sequence one U+FFFD stands for.
func invalidLength(data []byte) int {
	first := data[0]
	low, high := byte(0x80), byte(0xbf)
	var need int
	switch {
	case first >= 0xc2 && first <= 0xdf:
		need = 1
	case first >= 0xe0 && first <= 0xef:
		need = 2
		if first == 0xe0 {
			low = 0xa0
		}
		if first == 0xed {
			high = 0x9f
		}
	case first >= 0xf0 && first <= 0xf4:
		need = 3
		if first == 0xf0 {
			low = 0x90
		}
		if first == 0xf4 {
			high = 0x8f
		}
	default:
		return 1
	}
	n := 1
	for n <= need && n < len(data) && data[n] >= low && data[n] <= high {
		n++
		low, high = 0x80, 0xbf
	}
	return n
}

// SplitLines breaks text where Python's str.splitlines does.
func SplitLines(value string) []string {
	var out []string
	start := 0
	skipLF := false
	for i, r := range value {
		if skipLF {
			skipLF = false
			if r == '\n' {
				start = i + 1
				continue
			}
		}
		switch r {
		case '\n', '\v', '\f', '\r', 0x1c, 0x1d, 0x1e, 0x85, 0x2028, 0x2029:
			out = append(out, value[start:i])
			start = i + len(string(r))
			skipLF = r == '\r'
		}
	}
	if start < len(value) {
		out = append(out, value[start:])
	}
	return out
}
