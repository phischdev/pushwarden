package web

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// maxLines also limits truncated text, or blank lines could push the buttons away as far as they like.
const maxLines = 120

// visible makes invisible and reversing characters visible, so the text on the page shows what will really run.
// limit is the maximum length in bytes, 0 means no limit.
func visible(s string, multiline bool, limit int) (out string, cut bool) {
	return render(s, foreignLetters(s, false), multiline, limit)
}

// render writes s with hidden characters made visible. foreign holds the positions of foreign letters, see
// foreignLetters.
func render(s string, foreign map[int]bool, multiline bool, limit int) (out string, cut bool) {
	var b strings.Builder
	var prev rune
	marks, lines := 0, 1
	for i := 0; i < len(s); {
		r, n := utf8.DecodeRuneInString(s[i:])
		piece := s[i : i+n]
		if unicode.Is(unicode.M, r) {
			marks++
		} else {
			marks = 0
		}
		switch {
		case r == utf8.RuneError && n == 1:
			piece = fmt.Sprintf("⟨Byte %02X⟩", s[i])
		case multiline && (r == '\n' || r == '\t'):
			if r == '\n' {
				lines++
			}
		case hidden(r, prev) || marks > 2: // stacked accents could paint over neighbouring lines
			piece = fmt.Sprintf("⟨U+%04X⟩", r)
		case foreign[i]:
			piece = fmt.Sprintf("⟨%c U+%04X⟩", r, r)
		}
		if limit > 0 && (b.Len()+len(piece) > limit || lines > maxLines) {
			return b.String(), true
		}
		b.WriteString(piece)
		prev = r
		i += n
	}
	return b.String(), false
}

func hidden(r, prev rune) bool {
	switch r {
	case '\ufe0f': // turns a symbol into an emoji, invisible otherwise
		return !unicode.Is(unicode.So, prev)
	case '\u2800', utf8.RuneError: // empty braille character; U+FFFD stands for characters already lost
		return true
	}
	return !unicode.IsPrint(r) || unicode.In(r, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector)
}

// short is for names and other single-line values.
func short(s string, limit int) string {
	out, cut := visible(s, false, limit)
	if cut {
		out += " … (truncated)"
	}
	return out
}

func mixedScripts(s string, escaped bool) bool { return len(foreignLetters(s, escaped)) > 0 }

// foreignLetters finds words that mix Latin with Cyrillic or Greek letters and returns the positions of the rarer
// script. So a Cyrillic а in “mail” stands out, but a Russian text does not. escaped: s is JSON, and the n in \n
// belongs to no word.
func foreignLetters(s string, escaped bool) map[int]bool {
	other := func(r rune) bool { return r >= 0x370 && unicode.In(r, unicode.Cyrillic, unicode.Greek) }
	if strings.IndexFunc(s, other) < 0 {
		return nil
	}
	out := map[int]bool{}
	var latin, foreign []int
	flush := func() {
		if len(latin) > 0 && len(foreign) > 0 {
			few := foreign
			if len(latin) < len(foreign) {
				few = latin
			}
			for _, i := range few {
				out[i] = true
			}
		}
		latin, foreign = latin[:0], foreign[:0]
	}
	skip := 0
	for i, r := range s {
		if i < skip {
			continue
		}
		switch {
		case escaped && r == '\\':
			flush()
			skip = i + 2
			if strings.HasPrefix(s[i+1:], "u") {
				skip = i + 6
			}
		case other(r):
			foreign = append(foreign, i)
		case unicode.Is(unicode.Latin, r):
			latin = append(latin, i)
		case r == '_' || unicode.In(r, unicode.M, unicode.Nd): // part of the word
		default:
			flush()
		}
	}
	flush()
	return out
}
