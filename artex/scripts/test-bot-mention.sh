#!/usr/bin/env bash
# Guards what the triage bot counts as a ping and what it then asks the model
# (.github/scripts/bot.sh, mention_question). Every bot reply ends with a
# footer that names the mention, so a reply by email, which quotes the
# notification, and a quote reply both carry the string. Matching it anywhere
# in the body made the bot answer comments that asked it nothing. Only a
# mention in the commenter's own words counts: outside quoted lines, fenced
# code blocks and code spans. The question is the whole comment, cut down
# around that mention when it is too long for the model's input.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

eval "$(sed -n '/^mention_question()/,/^}$/p' .github/scripts/bot.sh)"
[ "$(type -t mention_question)" = "function" ] || { echo "mention_question not found in bot.sh"; exit 1; }

# The size of the model's input the bot really uses.
MAX_CHARS=""
eval "$(grep '^MAX_CHARS=[0-9]*$' .github/scripts/bot.sh)"
[ -n "$MAX_CHARS" ] || { echo "MAX_CHARS not found in bot.sh"; exit 1; }

# The footer the bot really posts, so a change to its wording is tested too.
FOOTER=""
eval "$(sed -n "/^FOOTER='/,/'\$/p" .github/scripts/bot.sh)"
case "$FOOTER" in
  *@artex-bot*) ;;
  *) echo "FOOTER with the mention not found in bot.sh"; exit 1 ;;
esac

status=0
check() { # $1 = ping or skip, $2 = case name, $3 = comment body; for a comment too long for the model's input, $4 = the question the model must get, $5 = an input size other than the bot's
  local got=skip question want
  question=$(MAX_CHARS=${5:-$MAX_CHARS} mention_question <<<"$3") && got=ping
  [ "$got" = "$1" ] || { echo "$2: expected $1, got $got"; status=1; return; }
  want=${4-$(printf '%s' "$3")} # when it fits: the comment as written, less the newlines that end it
  [ "$1" = skip ] || [ "$question" = "$want" ] || { echo "$2: expected the question '$want', got '$question'"; status=1; }
}

# The commenter asks the bot.
check ping "mention first" '@artex-bot how do I rotate the runner token?'
check ping "mention after a greeting" 'Hi @artex-bot, where is the egress proxy configured?'
check ping "mention last" 'Where is the egress proxy configured? cc @artex-bot'
check ping "two mentions" '@artex-bot where is the port set? cc @artex-bot'
check ping "other capitalisation" '@Artex-Bot which file sets the port?'
check ping "question on the lines after the mention" $'@artex-bot two things:\n1. where is the port set?\n2. and the proxy?'
check ping "question on the lines before the mention" $'Two things:\n1. where is the port set?\n2. and the proxy?\n\ncc @artex-bot'
check ping "mention in a list item" $'- which file sets the port?\n- @artex-bot and the proxy?'
check ping "mention next to a code span" '`start.sh` fails on arm64, @artex-bot why?'
check ping "mention after the same mention in a code span" 'Is `@artex-bot` the right name? @artex-bot please confirm.'
check ping "line that starts with a three-backtick code span" '```start.sh``` fails on arm64, @artex-bot why?'
check ping "unpaired backtick before the mention" 'the ` key is broken, @artex-bot is that known?'
check ping "backtick runs of different lengths around the mention" 'The ``@artex-bot` text is literal.'
check ping "mention after a closed code block" $'```\nexit status 1\n```\n@artex-bot what does this mean?'
check ping "mention after a closed code block, CRLF line endings" $'```\r\nexit status 1\r\n```\r\n@artex-bot what does this mean?\r\n'
check ping "mention after a longer fence that holds a shorter one" $'````\n```\n````\n@artex-bot what does this mean?'
check ping "mention after a code block that opens a list item" $'- ```\n  echo hi\n  ```\n\n@artex-bot why?'
check ping "mention after a code block that opens a numbered step" $'1. ```\n   make up\n   ```\n2) Then it fails.\n\n@artex-bot why?'
check ping "mention after a code block that opens a list item and never closes" $'- ```\n  echo hi\n\n@artex-bot why?'
check ping "mention in the list item after such a code block" $'- ```\n  echo hi\n- @artex-bot why?'
check ping "mention in the list item after a nested one with such a code block" $'- a\n  - ```\n    echo hi\n  - @artex-bot why?'
check ping "own mention below a quoted bot reply" "$(sed 's/^/> /' <<<"$FOOTER")"$'\n\n@artex-bot and on Windows?'
check ping "own mention above the reply an email client quoted" $'@artex-bot and on Windows?\r\n\r\nOn Tue, 8 Dec 2026 at 10:03, the bot wrote:\r\n> Use start.sh.\r\n> Ping me in any comment with @artex-bot.\r\n'
check ping "own capitalised mention above a quoted footer" $'@Artex-Bot and on Windows?\n\n> Ping me in any comment with @artex-bot.'

# A comment the model's input has room for is sent whole, whatever is in it.
check ping "long comment that still fits the model's input" "$(printf '%05000d' 0)"$'\n```\nexit status 1\n```\n@artex-bot why?'
fits=$'```\n'"$(printf '%060d' 0)"$'\n```\n@artex-bot why?'
check ping "comment the model's input has just enough room for" "$fits" "$fits" $((${#fits} + 10))

# One that is too long is cut down to half of that input and keeps the mention
# and what is nearest to it. Quoted lines and code blocks go first, each run
# leaving a note, then the far ends.
log=$(printf '%0100d' 0)
check ping "the same comment, one character too long for it" "$fits" $'[code block left out]\n@artex-bot why?' $((${#fits} + 9))
check ping "question after a long log" $'```\n'"$(printf '%09000d' 0)"$'\n```\n@artex-bot what caused this?' $'[code block left out]\n@artex-bot what caused this?'
check ping "mention last, below a long quote and two long logs" "> $log"$'\n'"> $log"$'\n\n```\n'"$log"$'\n```\nthen\n```\n'"$log"$'\n```\nWhere is the proxy configured? cc @artex-bot' $'[quoted text left out]\n\n[code block left out]\nthen\n[code block left out]\nWhere is the proxy configured? cc @artex-bot' 240
check ping "question after a long log that is not in a code block" "$log"$'\n@artex-bot what caused this?' "[...]${log:0:26}"$'\n@artex-bot what caused this?' 120
check ping "long text after the mention" "@artex-bot $log" "@artex-bot ${log:0:24}[...]" 80
check ping "long text on both sides of the mention" "$log@artex-bot$log" "[...]${log:0:5}@artex-bot${log:0:15}[...]" 80
check ping "mention after a code span in a long comment" "\`$log\` and $log @artex-bot why?" "[...]${log:0:19} @artex-bot why?" 80
check ping "second mention on a later line of a long comment" "$log@artex-bot what?"$'\ncc @artex-bot' "[...]${log:0:25}@artex-bot what?"$'\ncc @artex-bot' 120
check ping "separator character in a long comment" $'a\037b @artex-bot '"$log" "ab @artex-bot ${log:0:21}[...]" 80
check ping "backslashes in a long comment" '@artex-bot see C:\tmp\new '"$log" '@artex-bot see C:\tmp\new '"${log:0:9}[...]" 80
check ping "long comment whose own words take exactly half the input" $'```\n'"$log"$'\n```\n@artex-bot why now' $'[code block left out]\n@artex-bot why now' 80

# The commenter does not: the string is there, but not in their words.
check skip "no mention" 'Thanks, that fixed it.'
check skip "quote reply to a bot comment" "$(sed 's/^/> /' <<<"$FOOTER")"$'\n\nThanks, that fixed it.'
check skip "reply by email, footer rewrapped without backticks" $'Thanks, that fixed it.\r\n\r\nOn Tue, 8 Dec 2026 at 10:03, the bot wrote:\r\n> A human maintainer reads everything.\r\n> Ping me in any comment with @artex-bot.\r\n'
check skip "footer pasted without the quote marks" "$FOOTER"
check skip "footer written as a code span" "The footer says \`\`${FOOTER##*$'\n'}\`\` under every reply."
check skip "quoted ping of another commenter" $'> @artex-bot how do I rotate the runner token?\n\nSame question here.'
check skip "indented quote" $'   > @artex-bot how do I rotate the runner token?\n\nSame question here.'
check skip "nested quote" $'> > Ping me in any comment with @artex-bot.\n>\n> I did, no answer.\n\nSame here.'
check skip "quote inside a list item" $'- > Ping me in any comment with @artex-bot.\n\nSame here.'
check skip "inside a code span" 'Write `@artex-bot` in a comment to ask it.'
check skip "inside a double-backtick code span" 'Write ``@artex-bot`` in a comment to ask it.'
check skip "inside a code span that holds backticks" 'Write ``echo `@artex-bot` `` in a comment.'
check skip "inside a fenced code block" $'The log:\n```\nreply to @artex-bot failed\n```\n'
check skip "inside a fenced code block that never closes" $'The log:\n```\nexit status 1\n\n@artex-bot why?'
check skip "inside an indented fenced code block" $'1. Run it:\n   ```\n   echo @artex-bot\n   ```\n'
check skip "inside a code block that opens a list item" $'- ```\n  echo @artex-bot\n  ```\n'
check skip "inside a code block that opens a list item and never closes" $'- ```\n  echo hi\n\n  @artex-bot is still code'
check skip "inside tab-indented code under a list item" $'- ```\n\techo @artex-bot\n\t```\n'
check skip "inside a tilde fence that holds a backtick fence" $'~~~\n```\n@artex-bot\n```\n~~~\n'
check skip "inside a longer fence that holds a shorter one" $'````\n```\n@artex-bot\n```\n````\n'

[ "$status" = 0 ] && echo "ok: the bot answers only a mention in the commenter's own words"
exit "$status"
