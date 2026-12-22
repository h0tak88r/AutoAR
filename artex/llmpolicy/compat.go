package llmpolicy

import (
	"errors"
	"regexp"
	"strconv"
	"strings"
)

// explicitHTTPStatus matches provider error prefixes that name an HTTP status
// (e.g. "status 503", "HTTP 400", "status_code=400", "HTTP/1.1 429").
var explicitHTTPStatus = regexp.MustCompile(`(?i)(?:status(?:[\s_]*code)?|http(?:/\d(?:\.\d)?)?(?:\s+status)?)["']?\s*[=:]?\s*["']?([1-5]\d\d)\b`)

// HTTPStatus returns the explicit HTTP status named in an error message, or 0
// when none is present. Shared by quota classification, failover and retry
// decisions so every status form is parsed the same way.
func HTTPStatus(message string) int {
	m := explicitHTTPStatus.FindStringSubmatch(message)
	if len(m) < 2 {
		return 0
	}
	code, err := strconv.Atoi(m[1])
	if err != nil {
		return 0
	}
	return code
}

func isTokenWordByte(b byte) bool {
	return b == '_' || (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

// findToken returns the first occurrence of token in s bounded by non-word
// characters, or -1. It keeps "between_tools" from matching "between_tools_v2".
func findToken(s, token string) int {
	for offset := 0; offset < len(s); {
		rel := strings.Index(s[offset:], token)
		if rel < 0 {
			return -1
		}
		start := offset + rel
		end := start + len(token)
		if (start == 0 || !isTokenWordByte(s[start-1])) && (end == len(s) || !isTokenWordByte(s[end])) {
			return start
		}
		offset = start + 1
	}
	return -1
}

func tokenIndexes(s, token string) []int {
	var out []int
	for offset := 0; offset < len(s); {
		rel := strings.Index(s[offset:], token)
		if rel < 0 {
			break
		}
		start := offset + rel
		end := start + len(token)
		if (start == 0 || !isTokenWordByte(s[start-1])) && (end == len(s) || !isTokenWordByte(s[end])) {
			out = append(out, start)
		}
		offset = start + 1
	}
	return out
}

// sentenceSplitRE splits provider error prose into instruction sentences while
// keeping dotted field names like thinking.type intact (a dot only ends a
// sentence when followed by whitespace or end of text).
var sentenceSplitRE = regexp.MustCompile(`(?:[,.!?](?:\s+|$)|[\n;]+)`)

// directiveVerbRE matches a command verb that can introduce a thinking-mode
// request ("send ... between_tools", "set thinking.type to between_tools").
var directiveVerbRE = regexp.MustCompile(`(?i)\b(?:send|use|set|pass|try|specify|configure)\b`)

// promptMustSetBetweenTools matches the "must be [set to] between_tools"
// instruction.
var promptMustSetBetweenTools = regexp.MustCompile(`(?i)\bmust\s+be\s+(?:set\s+to\s+|configured\s+to\s+)?[\\"']*\bbetween_tools\b`)

// unsupportedBetweenToolsRE matches a clause that states the mode is not
// supported, which must never be turned into a retry.
var unsupportedBetweenToolsRE = regexp.MustCompile(`(?i)\b(?:not\s+supported|unsupported|not\s+available|unavailable|not\s+allowed|disallowed|does\s+not\s+support|doesn't\s+support|isn't\s+supported|not\s+valid|invalid)\b`)

// negatedVerbChain matches a negation followed by zero or more directive verbs
// right before the current verb, covering "do not try using between_tools".
var negatedVerbChain = regexp.MustCompile(`(?i)(?:\bnot|n't|\bnever|\bwithout|\bavoid|\bcannot|\bcan't)\s+(?:(?:be|to|get|send|sending|use|using|set|setting|pass|passing|try|trying|specify|specifying|configure|configuring)\s+)*$`)

// excludedVerbChain rejects a nested directive introduced as an alternative to
// another mode ("instead of using thinking.type=between_tools").
var excludedVerbChain = regexp.MustCompile(`(?i)(?:\binstead\s+of|\brather\s+than)\s+(?:(?:be|to|get|send|sending|use|using|set|setting|pass|passing|try|trying|specify|specifying|configure|configuring)\s+)*$`)

// descriptiveVerbPrefix rejects descriptive/passive forms such as
// "thinking.type is set to between_tools" (a state report, not an instruction).
var descriptiveVerbPrefix = regexp.MustCompile(`(?i)(?:\b(?:is|are|was|were|gets?|got)\s+(?:currently\s+|already\s+|now\s+)?|\b(?:has|have|had)\s+(?:been\s+)?|\b(?:is|are|was|were)\s+being)\s*$`)

// conditionalBeforeRE rejects a directive inside a conditional/background
// clause ("When using between_tools ...", "anthropic: status 400: If you set
// thinking.type to between_tools ..."), including provider prefixes and
// JSON-wrapped messages, while allowing a later main-clause directive after a
// comma ("If you want to turn thinking off, set thinking.type to ...").
var conditionalBeforeRE = regexp.MustCompile(`(?i)\b(?:if|when|whenever|while|unless|once|after|before|since|because|until)\b`)

// purposePrefix rejects a purpose clause ("To use thinking.type=between_tools,
// provide at least one tool"), which is not a directive to the caller.
var purposePrefix = regexp.MustCompile(`(?i)^\s*(?:to|in\s+order\s+to|so\s+as\s+to)\s*$`)

// requiredOtherModeRE matches a required-mode clause whose target is another
// mode (e.g. "but must be disabled"), which invalidates a between_tools directive.
var requiredOtherModeRE = regexp.MustCompile(`(?i)\b(?:must|should|ought\s+to)\s+be\s+(?:set\s+to\s+|configured\s+to\s+)?[\\"']*\b(?:disabled|enabled)\b`)

// betweenToolsDisqualifierRE rejects a directive whose actual target is
// another mode or a received-value description ("must be set to disabled,
// received between_tools").
var betweenToolsDisqualifierRE = regexp.MustCompile(`(?i)(?:[,;]|\b(?:disabled|enabled|received|returned|given|got|if|when|whenever|while|unless|once|after|before|until|because|since)\b)`)

// betweenToolsExclusionRE matches negation/exclusion words between a directive
// verb and the between_tools target ("use disabled instead of between_tools",
// "set thinking.type to disabled rather than between_tools").
var betweenToolsExclusionRE = regexp.MustCompile(`(?i)\b(?:not|never|without|instead\s+of|rather\s+than|avoid)\b`)

// clauseRejectsBetweenTools reports whether an unsupported/unavailable clause
// actually refers to between_tools (not to another mode mentioned earlier).
func closestMode(clause string, from, to int) string {
	best, bestDist := "", 1<<30
	for _, mode := range []string{"between_tools", "disabled", "enabled"} {
		for _, start := range tokenIndexes(clause, mode) {
			end := start + len(mode)
			dist := 0
			switch {
			case end <= from:
				dist = from - end
			case start >= to:
				dist = start - to
			}
			if dist < bestDist {
				bestDist, best = dist, mode
			}
		}
	}
	return best
}

func clauseRejectsBetweenTools(clause string) bool {
	for _, loc := range unsupportedBetweenToolsRE.FindAllStringIndex(clause, -1) {
		// "Invalid request: ..." is a generic error prefix, not a statement
		// that between_tools itself is unsupported.
		if strings.EqualFold(clause[loc[0]:loc[1]], "invalid") {
			rest := strings.ToLower(clause[loc[0]:])
			if strings.HasPrefix(rest, "invalid request") {
				after := strings.TrimLeft(rest[len("invalid request"):], " \t\r\n\"'")
				if strings.HasPrefix(after, ":") {
					continue // generic "Invalid request: ..." error prefix
				}
			}
		}
		// A rejection/description before a later explicit correction
		// ("Invalid value for thinking.type: use between_tools instead") is
		// separated by a colon/semicolon and must not invalidate the correction.
		btAfter := -1
		if rest := clause[loc[1]:]; true {
			if rel := findToken(rest, "between_tools"); rel >= 0 {
				btAfter = loc[1] + rel
			}
		}
		if closestMode(clause, loc[0], loc[1]) == "between_tools" {
			if btAfter >= 0 {
				sepPart := clause[loc[1]:btAfter]
				if sep := strings.IndexAny(sepPart, ":;\n"); sep >= 0 {
					// Only let an earlier rejection description through when a
					// positive directive appears after the prose separator itself
					// (the first separator, not a JSON field colon later on).
					if positiveBetweenToolsInstruction(clause[loc[1]+sep+1:]) {
						continue
					}
				}
			}
			return true
		}
	}
	return false
}

// positiveBetweenToolsInstruction reports whether msg contains a positive
// instruction to use between_tools, evaluated sentence by sentence so a negated
// or unsupported clause cannot be combined with a later mention to look like an
// instruction, and a later positive sentence still counts after a negative one.
func positiveBetweenToolsInstruction(msg string) bool {
	for _, clause := range sentenceSplitRE.Split(msg, -1) {
		target := findToken(clause, "between_tools")
		if target < 0 {
			continue
		}
		if clauseRejectsBetweenTools(clause) {
			continue
		}
		if conditionalBeforeRE.MatchString(clause[:target]) {
			continue
		}
		if requiredOtherModeRE.MatchString(clause) && !promptMustSetBetweenTools.MatchString(clause) {
			continue
		}
		if promptMustSetBetweenTools.MatchString(clause) {
			return true
		}
		for _, loc := range directiveVerbRE.FindAllStringIndex(clause, -1) {
			if loc[0] >= target {
				continue // target precedes this directive verb
			}
			before := clause[:loc[0]]
			if negatedVerbChain.MatchString(before) || excludedVerbChain.MatchString(before) ||
				descriptiveVerbPrefix.MatchString(before) || conditionalBeforeRE.MatchString(before) ||
				purposePrefix.MatchString(before) {
				continue
			}
			between := clause[loc[1]:target]
			if betweenToolsExclusionRE.MatchString(between) || betweenToolsDisqualifierRE.MatchString(between) {
				continue
			}
			return true
		}
	}
	return false
}

// IsThinkingBetweenToolsError reports an Anthropic 400 telling the caller that
// the model rejects thinking.type="disabled" and requires "between_tools"
// instead (e.g. Claude Sonnet 5.5, #550).
//
// Quota exhaustion takes precedence: a message that mentions the compatibility
// keywords together with an exhausted balance/quota must follow the quota
// failover path, not trigger a thinking-mode retry.
func IsThinkingBetweenToolsError(err error) bool {
	if err == nil || IsQuotaExhaustedMessage(err.Error()) {
		return false
	}
	msg := strings.ToLower(err.Error())
	if findToken(msg, "between_tools") < 0 || findToken(msg, "thinking") < 0 {
		return false
	}
	if !positiveBetweenToolsInstruction(msg) {
		return false
	}
	// A genuine compatibility rejection is a 400. If the error names a different
	// HTTP status (503 overload, 429 rate limit, ...), treat it as that failure
	// so normal retry/failover behaviour applies.
	for _, m := range explicitHTTPStatus.FindAllStringSubmatch(msg, -1) {
		if len(m) > 1 && m[1] != "400" {
			return false
		}
	}
	return true
}

// ThinkingCompatibilityRetriedError marks a between_tools compatibility
// rejection that a provider layer already retried with the corrected thinking
// mode. Outer layers check this marker so they do not retry the same rejection
// again; bare providers (which never wrap the error) keep a fallback retry.
type ThinkingCompatibilityRetriedError struct{ Err error }

func (e *ThinkingCompatibilityRetriedError) Error() string { return e.Err.Error() }
func (e *ThinkingCompatibilityRetriedError) Unwrap() error { return e.Err }

// MarkThinkingCompatibilityRetried wraps err when it is a between_tools
// compatibility rejection that was already retried with the corrected mode.
func MarkThinkingCompatibilityRetried(err error) error {
	if errors.As(err, new(*ThinkingCompatibilityRetriedError)) || !IsThinkingBetweenToolsError(err) {
		return err
	}
	return &ThinkingCompatibilityRetriedError{Err: err}
}

// IsThinkingCompatibilityRetried reports whether err carries the marker.
func IsThinkingCompatibilityRetried(err error) bool {
	var target *ThinkingCompatibilityRetriedError
	return errors.As(err, &target)
}
