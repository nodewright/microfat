// Package duplcheck detects duplicated token sequences across Rust and Go source files.
package duplcheck

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// Language identifies a supported source language for tokenization.
type Language string

const (
	// LangRust identifies Rust (.rs) source files.
	LangRust Language = "rust"
	// LangGo identifies Go (.go) source files.
	LangGo Language = "go"

	sentinelBit uint32 = 1 << 31
	twoBytes           = 2
	threeBytes         = 3
)

type token struct {
	id   uint32
	line int
}

type tokenInterner struct {
	ids  map[string]uint32
	next uint32
}

func newTokenInterner() *tokenInterner {
	return &tokenInterner{
		ids:  make(map[string]uint32),
		next: 1,
	}
}

func (ti *tokenInterner) intern(lexeme string) uint32 {
	if id, ok := ti.ids[lexeme]; ok {
		return id
	}
	id := ti.next
	ti.next++
	ti.ids[lexeme] = id
	return id
}

func isSentinel(id uint32) bool {
	return (id & sentinelBit) != 0
}

// ParseLanguages parses a comma-separated list of supported languages.
func ParseLanguages(raw string) ([]Language, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return []Language{LangRust, LangGo}, nil
	}
	parts := strings.Split(trimmed, ",")
	seen := make(map[Language]bool, len(parts))
	langs := make([]Language, 0, len(parts))
	for _, part := range parts {
		lang := Language(strings.ToLower(strings.TrimSpace(part)))
		if lang != LangRust && lang != LangGo {
			return nil, fmt.Errorf("unsupported language %q (supported: rust, go)", strings.TrimSpace(part))
		}
		if !seen[lang] {
			seen[lang] = true
			langs = append(langs, lang)
		}
	}
	return langs, nil
}

func tokenize(lang Language, src []byte, intern *tokenInterner) []token {
	out := make([]token, 0, len(src)/threeBytes)
	line := 1
	i := 0
	for i < len(src) {
		if next, skipped := skipWhitespaceOrComment(lang, src, i, &line); skipped {
			i = next
			continue
		}
		tokLine := line
		next := lexNextToken(lang, src, i, &line)
		out = append(out, token{
			id:   intern.intern(string(src[i:next])),
			line: tokLine,
		})
		i = next
	}
	return out
}

func skipWhitespaceOrComment(lang Language, src []byte, i int, line *int) (int, bool) {
	b := src[i]
	if b == '\n' {
		*line++
		return i + 1, true
	}
	if b == ' ' || b == '\t' || b == '\r' || b == '\f' || b == '\v' {
		return i + 1, true
	}
	if b == '/' && i+1 < len(src) {
		if src[i+1] == '/' {
			return skipLineComment(src, i+twoBytes), true
		}
		if src[i+1] == '*' {
			return skipBlockComment(src, i+twoBytes, line, lang == LangRust), true
		}
	}
	return i, false
}

func skipLineComment(src []byte, i int) int {
	for i < len(src) && src[i] != '\n' {
		i++
	}
	return i
}

func skipBlockComment(src []byte, i int, line *int, nested bool) int {
	depth := 1
	for i < len(src) && depth > 0 {
		if src[i] == '\n' {
			*line++
			i++
			continue
		}
		if nested && src[i] == '/' && i+1 < len(src) && src[i+1] == '*' {
			depth++
			i += twoBytes
			continue
		}
		if src[i] == '*' && i+1 < len(src) && src[i+1] == '/' {
			depth--
			i += twoBytes
			continue
		}
		i++
	}
	return i
}

func lexNextToken(lang Language, src []byte, i int, line *int) int {
	if lang == LangRust {
		if next, ok := tryLexRustLiteral(src, i, line); ok {
			return next
		}
	} else if next, ok := tryLexGoLiteral(src, i, line); ok {
		return next
	}
	b := src[i]
	if isIdentStart(b) {
		return lexIdent(src, i)
	}
	if isDigit(b) {
		return lexNumber(src, i)
	}
	return lexOperatorOrPunct(src, i)
}

func tryLexGoLiteral(src []byte, i int, line *int) (int, bool) {
	switch src[i] {
	case '`':
		return lexRawBacktick(src, i+1, line), true
	case '"':
		return lexQuoted(src, i+1, '"', line), true
	case '\'':
		return lexQuoted(src, i+1, '\'', line), true
	default:
		return i, false
	}
}

func tryLexRustLiteral(src []byte, i int, line *int) (int, bool) {
	b := src[i]
	if b == '"' {
		return lexQuoted(src, i+1, '"', line), true
	}
	if b == '\'' {
		return lexRustSingleQuote(src, i, line), true
	}
	if b == 'r' {
		if next, ok := tryLexRustRawString(src, i, line); ok {
			return next, true
		}
	}
	if (b == 'b' || b == 'c') && i+1 < len(src) {
		return tryLexRustPrefixedLiteral(src, i, line)
	}
	return i, false
}

func tryLexRustPrefixedLiteral(src []byte, i int, line *int) (int, bool) {
	next := src[i+1]
	if next == '"' {
		return lexQuoted(src, i+twoBytes, '"', line), true
	}
	if next == '\'' && src[i] == 'b' {
		return lexRustSingleQuote(src, i+1, line), true
	}
	if next == 'r' {
		return tryLexRustRawString(src, i+1, line)
	}
	return i, false
}

func tryLexRustRawString(src []byte, start int, line *int) (int, bool) {
	pos := start + 1
	hashes := 0
	for pos < len(src) && src[pos] == '#' {
		hashes++
		pos++
	}
	if pos >= len(src) || src[pos] != '"' {
		return start, false
	}
	pos++
	for pos < len(src) {
		if src[pos] == '\n' {
			*line++
			pos++
			continue
		}
		if src[pos] == '"' && hasHashes(src, pos+1, hashes) {
			return pos + 1 + hashes, true
		}
		pos++
	}
	return len(src), true
}

func hasHashes(src []byte, pos, count int) bool {
	if pos+count > len(src) {
		return false
	}
	for k := range count {
		if src[pos+k] != '#' {
			return false
		}
	}
	return true
}

func lexRustSingleQuote(src []byte, start int, line *int) int {
	if start+1 >= len(src) {
		return start + 1
	}
	if src[start+1] == '\\' {
		return lexQuoted(src, start+1, '\'', line)
	}
	r, size := utf8.DecodeRune(src[start+1:])
	if !(r == utf8.RuneError && size == 1) && start+1+size < len(src) && src[start+1+size] == '\'' {
		return start + 1 + size + 1
	}
	if isIdentStart(src[start+1]) {
		return lexIdent(src, start+1)
	}
	return start + 1
}

func lexRawBacktick(src []byte, pos int, line *int) int {
	for pos < len(src) {
		if src[pos] == '\n' {
			*line++
		} else if src[pos] == '`' {
			return pos + 1
		}
		pos++
	}
	return len(src)
}

func lexQuoted(src []byte, pos int, quote byte, line *int) int {
	for pos < len(src) {
		b := src[pos]
		if b == '\\' {
			pos++
			if pos < len(src) {
				if src[pos] == '\n' {
					*line++
				}
				pos++
			}
			continue
		}
		if b == '\n' {
			*line++
		}
		if b == quote {
			return pos + 1
		}
		pos++
	}
	return len(src)
}

func lexIdent(src []byte, start int) int {
	pos := start + 1
	for pos < len(src) && isIdentPart(src[pos]) {
		pos++
	}
	return pos
}

func lexNumber(src []byte, start int) int {
	pos := start + 1
	isHex := false
	isBin := false
	isOct := false
	if src[start] == '0' && pos < len(src) {
		switch src[pos] {
		case 'x', 'X':
			isHex = true
			pos++
		case 'b', 'B':
			isBin = true
			pos++
		case 'o', 'O':
			isOct = true
			pos++
		}
	}
	seenDot := false
	seenExp := false
	seenSuffix := false
	for pos < len(src) {
		b := src[pos]
		if isIdentPart(b) {
			if !seenExp && !seenSuffix && isNumberExponent(b, isHex, isBin, isOct) {
				seenExp = true
				if pos+1 < len(src) && (src[pos+1] == '+' || src[pos+1] == '-') {
					pos += twoBytes
					continue
				}
				pos++
				continue
			}
			if !isNumberDigitOrSep(b, isHex, isBin, isOct, seenExp, seenSuffix) {
				seenSuffix = true
			}
			pos++
			continue
		}
		if isNumberDot(src, pos, isHex, isBin, isOct, seenDot, seenExp, seenSuffix) {
			seenDot = true
			pos++
			continue
		}
		break
	}
	return pos
}

func isNumberDot(src []byte, pos int, isHex, isBin, isOct, seenDot, seenExp, seenSuffix bool) bool {
	if src[pos] != '.' || seenDot || seenExp || seenSuffix || isBin || isOct || pos+1 >= len(src) {
		return false
	}
	next := src[pos+1]
	if isHex {
		return isHexDigit(next)
	}
	return isDigit(next)
}

func isNumberExponent(b byte, isHex, isBin, isOct bool) bool {
	if isHex {
		return b == 'p' || b == 'P'
	}
	if !isBin && !isOct {
		return b == 'e' || b == 'E'
	}
	return false
}

func isNumberDigitOrSep(b byte, isHex, isBin, isOct, seenExp, seenSuffix bool) bool {
	if seenSuffix {
		return false
	}
	if b == '_' {
		return true
	}
	if isBin && !seenExp {
		return b == '0' || b == '1'
	}
	if isOct && !seenExp {
		return b >= '0' && b <= '7'
	}
	if isHex && !seenExp {
		return isHexDigit(b)
	}
	return isDigit(b)
}

func isHexDigit(b byte) bool {
	return isDigit(b) || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

func lexOperatorOrPunct(src []byte, start int) int {
	rem := len(src) - start
	if rem >= threeBytes {
		switch string(src[start : start+threeBytes]) {
		case "..=", "<<=", ">>=", "...":
			return start + threeBytes
		}
	}
	if rem >= twoBytes {
		switch string(src[start : start+twoBytes]) {
		case "::", "->", "=>", ":=", "==", "!=", "<=", ">=",
			"&&", "||", "<<", ">>", "..", "+=", "-=", "*=",
			"/=", "%=", "&=", "|=", "^=", "&^":
			return start + twoBytes
		}
	}
	return start + 1
}

func isIdentStart(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_'
}

func isIdentPart(b byte) bool {
	return isIdentStart(b) || isDigit(b)
}

func isDigit(b byte) bool {
	return b >= '0' && b <= '9'
}
