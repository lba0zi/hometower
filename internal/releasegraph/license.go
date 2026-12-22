package releasegraph

import (
	"regexp"
	"strings"
)

// LicenseExpression holds a parsed license from the release policy's SPDX
// subset (identifiers, AND, OR and grouping). An invalid input is retained
// for diagnostics, but is never serialized as an SPDX license.
type LicenseExpression struct {
	text       string
	valid      bool
	precedence int
	allowed    bool
}

func (e LicenseExpression) String() string {
	if e.text == "" {
		return UnknownLicense
	}
	return e.text
}

func (e LicenseExpression) Valid() bool    { return e.valid }
func (e LicenseExpression) Compound() bool { return e.precedence != 0 }

var licenseID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]*$`)
var splitLicenseGroups = strings.NewReplacer("(", " ( ", ")", " ) ")

func ParseLicense(text string) LicenseExpression {
	text = strings.TrimSpace(text)
	if text == UnknownLicense {
		return LicenseExpression{}
	}
	tokens := strings.Fields(splitLicenseGroups.Replace(text))
	parsed, rest := parseLicense(tokens, 1)
	if !parsed.valid || len(rest) != 0 {
		return LicenseExpression{text: text}
	}
	return parsed
}

func licensePrecedence(token string) int {
	switch token {
	case "OR":
		return 1
	case "AND":
		return 2
	default:
		return 0
	}
}

func parseLicense(tokens []string, minPrecedence int) (LicenseExpression, []string) {
	if len(tokens) == 0 {
		return LicenseExpression{}, nil
	}
	token, rest := tokens[0], tokens[1:]
	var left LicenseExpression
	switch token {
	case "(":
		left, rest = parseLicense(rest, 1)
		if !left.valid || len(rest) == 0 || rest[0] != ")" {
			return LicenseExpression{}, nil
		}
		rest = rest[1:]
	case "AND", "OR", "WITH", "NONE", UnknownLicense:
		return LicenseExpression{}, nil
	default:
		if !licenseID.MatchString(token) {
			return LicenseExpression{}, nil
		}
		left = LicenseExpression{text: token, valid: true, allowed: allowedLicenses[token]}
	}
	for len(rest) > 0 && licensePrecedence(rest[0]) >= minPrecedence {
		operator := rest[0]
		precedence := licensePrecedence(operator)
		right, remaining := parseLicense(rest[1:], precedence+1)
		if !right.valid {
			return LicenseExpression{}, nil
		}
		left = LicenseExpression{
			text:       groupedLicense(left, precedence) + " " + operator + " " + groupedLicense(right, precedence),
			valid:      true,
			precedence: precedence,
			allowed:    left.allowed && right.allowed,
		}
		rest = remaining
	}
	return left, rest
}

func groupedLicense(e LicenseExpression, precedence int) string {
	if e.Compound() && e.precedence < precedence {
		return "(" + e.text + ")"
	}
	return e.text
}
