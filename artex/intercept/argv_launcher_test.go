package intercept

import (
	"strings"
	"testing"
	"time"
)

// TestArgvDenyRuleUnwrapsSimpleLaunchers pins deny/ask matching through the
// simple launchers the always-allow denylist already names as programs that
// run their arguments as a command. wrapperSpecs had no entry for them, so
// an argv deny rule for ["rm"] did not match toybox rm, unbuffer rm or
// proxychains rm, and screen was missing from the denylist altogether even
// though tmux is on it.
func TestArgvDenyRuleUnwrapsSimpleLaunchers(t *testing.T) {
	t.Parallel()
	for _, cmd := range []string{
		`toybox rm -rf /tmp/x`,
		`unbuffer rm -rf /tmp/x`,
		`unbuffer -p rm -rf /tmp/x`,
		`rlwrap rm -rf /tmp/x`,
		`rlwrap -f words.txt rm -rf /tmp/x`,
		`rlwrap --history-filename hist.txt rm -rf /tmp/x`,
		`proxychains rm -rf /tmp/x`,
		`proxychains4 -q rm -rf /tmp/x`,
		`proxychains4 -f proxy.conf rm -rf /tmp/x`,
		`torsocks rm -rf /tmp/x`,
		`torsocks -u user rm -rf /tmp/x`,
		`ssh-agent rm -rf /tmp/x`,
		`ssh-agent -t 3600 rm -rf /tmp/x`,
		`screen rm -rf /tmp/x`,
		`screen -dmS work rm -rf /tmp/x`,
		`screen -S work -dm rm -rf /tmp/x`,
		// rlwrap -q/-s take a value; the command after it still matches.
		`rlwrap -q '()' rm -rf /tmp/x`,
		`rlwrap -s 100 rm -rf /tmp/x`,
		// screen -L takes no value, -Logfile takes the next word, and
		// -l is the login flag, distinct from the -ls listing mode.
		`screen -dm -L rm -rf /tmp/x`,
		`screen -dm -Logfile screen.log rm -rf /tmp/x`,
		`screen -l rm -rf /tmp/x`,
		// A listing or control word in an option value position is not
		// a mode: the command after it still matches.
		`screen -t -ls rm -rf /tmp/x`,
		`screen -S -X rm -rf /tmp/x`,
		// screen -X exec/screen really launch their operands.
		`screen -S work -X exec rm -rf /tmp/x`,
		`screen -S work -X screen rm -rf /tmp/x`,
		`screen -S work -X screen -t work rm -rf /tmp/x`,
		`screen -dmL rm -rf /tmp/x`,
		`screen -dmLogfile screen.log rm -rf /tmp/x`,
		`screen -S work -X exec !.!.! rm -rf /tmp/x`,
		// -X only sets remote-control mode: option parsing continues
		// after it, and the first positional word is the internal
		// command. -- ends the options as usual.
		`screen -S work -X -- exec rm -rf /tmp/x`,
		`screen -S work -X -t title exec rm -rf /tmp/x`,
		`screen -X -S work exec rm -rf /tmp/x`,
		`screen -S work -Xe^Aa exec rm -rf /tmp/x`,
		`screen -S work -X @exec rm -rf /tmp/x`,
		`screen -XLogfile screen.log exec rm -rf /tmp/x`,
		// The internal screen command has its own option grammar:
		// -ls, -list and -wipe are ignored options there, not the
		// executable's listing modes, an unknown option such as -c
		// is skipped, and a bare number is the window number.
		`screen -S work -X screen -ls rm -rf /tmp/x`,
		`screen -S work -X screen -list rm -rf /tmp/x`,
		`screen -S work -X screen -wipe rm -rf /tmp/x`,
		`screen -S work -X screen -c rm printf ok`,
		`screen -S work -X screen 2 rm -rf /tmp/x`,
		// The exec fdpat is one to three characters from . ! and :,
		// optionally followed by |, and it may be attached to the
		// command name.
		`screen -S work -X exec ::: rm -rf /tmp/x`,
		`screen -S work -X exec '!..|' rm -rf /tmp/x`,
		`screen -S work -X exec '|' rm -rf /tmp/x`,
		`screen -S work -X exec !rm -rf /tmp/x`,
		`screen -S work -X exec :::rm -rf /tmp/x`,
		// Screen takes -t's title from the next word even when flag
		// letters follow t in the same token: X still sets remote
		// mode and title is the value, so exec launches rm.
		`screen -S work -X -tX title exec rm -rf /tmp/x`,
		// IsNumColon truncates the internal screen operand at its
		// final colon before the numeric check, and the truncation
		// stands when the check fails, so rm:label launches rm.
		`screen -X screen rm:label -rf /tmp/x`,
		// A number:title operand is still a window number, split
		// at the final colon, so the command after it launches.
		`screen -S work -X screen 2:title rm -rf /tmp/x`,
		// Screen consumes -S's value only while no session selector
		// is set: the second -S here consumes nothing, so rm is
		// the launched command, in a separate token or one cluster.
		`screen -S work -S rm -rf /tmp/x`,
		`screen -SS work rm -rf /tmp/x`,
		// An r operand sets the selector too, so the later -S
		// consumes nothing and rm launches.
		`screen -r work -S rm -rf /tmp/x`,
		`screen -S work -r rm -rf /tmp/x`,
		// h, s, S and T read their values from the next word like
		// t does, and the rest of the cluster still parses, so X
		// sets remote mode and exec launches rm.
		`screen -SX work exec rm -rf /tmp/x`,
		`screen -hX 100 exec rm -rf /tmp/x`,
		`screen -sX /bin/sh exec rm -rf /tmp/x`,
		`screen -TX term exec rm -rf /tmp/x`,
		// Each next-word value in a cluster consumes its own word:
		// both t flags take a title before rm launches.
		`screen -dm -tt rm title rm -rf /tmp/x`,
		// IsNum accepts the empty string, so a :title operand is
		// window zero and the command after it launches.
		`screen -X screen :title rm -rf /tmp/x`,
		// c, e and p keep their attached values, unlike h/s/S/T/t.
		`screen -cconfig rm -rf /tmp/x`,
		`screen -pwin rm -rf /tmp/x`,
		`screen -S work rm -rf /tmp/x`,
		// r reads its operand in cluster order: work is the session,
		// -Q is the title t takes next, and exec still launches rm.
		`screen -X -rt work -Q exec rm -rf /tmp/x`,
		// A runtime-chosen control word may be exec, so the plain
		// operand form still matches rm outright.
		`screen -X "$mode" rm -rf /tmp/x`,
	} {
		dec, ok := matchSingleArgvRule("deny", `["rm"]`, "Bash", bashInput(cmd))
		if !ok || dec.Action != "deny" {
			t.Errorf("deny rm on %q: got (%s, %v), want deny", cmd, dec.Action, ok)
		}
	}
	// The same launchers running a harmless command stay unmatched, and
	// their non-executing modes run nothing at all.
	for _, cmd := range []string{
		`toybox ls /tmp`,
		`unbuffer ls /tmp`,
		`rlwrap ls /tmp`,
		`proxychains4 -q ls /tmp`,
		`torsocks ls /tmp`,
		`ssh-agent ls /tmp`,
		`screen -ls`,
		`toybox --list`,
		// rlwrap -q/-s values and the -v version mode run nothing.
		`rlwrap -q rm printf ok`,
		`rlwrap -s rm printf ok`,
		`rlwrap -v rm`,
		// screen listing, wipe, query and remote-control operands are
		// filters or internal commands, not wrapped executables.
		`screen -ls rm`,
		`screen -list rm`,
		`screen -wipe rm`,
		`screen -S work -X echo rm`,
		`screen -Q echo rm`,
		`screen -S work -X exec printf rm`,
		// screen -L takes no value and -Logfile takes the next word,
		// so printf is the wrapped command in both of these.
		`screen -dm -L printf rm`,
		`screen -dm -Logfile rm printf ok`,
		`screen -Qecho rm`,
		`screen -S work -Xecho rm`,
		// -Xexec is not an attached exec command: parsing continues
		// into -e with the value xec, which screen rejects, and rm
		// is never launched either way.
		`screen -S work -Xexec rm -rf /tmp/x`,
		// A numeric first exec operand is the command name, not an
		// fdpat, so rm is only its argument.
		`screen -S work -X exec 1.5 rm`,
		// Listing mode and query mode still run nothing when they
		// appear after -X, and -- does not turn echo into a launch.
		`screen -X -ls exec rm`,
		`screen -Xls exec rm`,
		`screen -S work -X -- echo rm`,
		`screen -Q -- exec rm`,
		// In the internal screen grammar -S and -Logfile are not
		// value options: the next word is the command and rm is
		// only its argument.
		`screen -S work -X screen -S work rm`,
		`screen -S work -X screen -Logfile screen.log rm`,
		// -t takes the next word as its title even with letters
		// attached, so rm here is the title and nothing launches.
		`screen -ttitle rm`,
		// The window operand splits at the final colon: 2:job is
		// not numeric, so it is the command and rm its argument.
		`screen -S work -X screen 2:job:part rm`,
		// r takes an optional next-word operand and the rest of
		// the cluster still parses, so -rXls lists and runs nothing.
		`screen -rXls rm`,
		// The first -S still consumes its session name, so rm is
		// the name here and printf is the command.
		`screen -S rm printf ok`,
		// A :title window operand makes printf the command.
		`screen -X screen :title printf rm`,
		// r takes work in cluster order, so S consumes nothing and
		// echo is the internal command: exec rm never launches.
		`screen -X -rS work echo exec rm`,
		// With no selector set, r takes rm as the session name and
		// no internal command follows.
		`screen -X -r rm`,
	} {
		if dec, ok := matchSingleArgvRule("deny", `["rm"]`, "Bash", bashInput(cmd)); ok {
			t.Errorf("deny rm on %q: got %s, want no match", cmd, dec.Action)
		}
	}
	// A runtime-chosen control word may be screen or exec, and the
	// window-number and fdpat rewrites cannot run on the raw operands,
	// so these report a possible match instead of no match.
	for _, cmd := range []string{
		`screen -X "$mode" :title rm -rf /x`,
		`screen -X "$mode" ::: rm`,
	} {
		dec, ok := matchSingleArgvRule("deny", `["rm"]`, "Bash", bashInput(cmd))
		if !ok || dec.Action != "ask" || dec.TimeoutAction != "deny" {
			t.Errorf("deny rm on %q: got (%s, %v, timeout %q), want possible ask", cmd, dec.Action, ok, dec.TimeoutAction)
		}
	}
	// screen runs its arguments as a command like tmux does, so an argv
	// allow rule may never name it either.
	if !ArgvAllowDenied("screen") {
		t.Error("ArgvAllowDenied(screen) = false, want true")
	}
}

func TestArgvDenyRuleUnwrapsAdditionalLaunchers(t *testing.T) {
	t.Parallel()
	matched := []string{
		`bwrap --ro-bind / / nmap x.htb`,
		`bwrap --ro-bind / / --dev /dev --proc /proc --unshare-all -- nmap x.htb`,
		`proot nmap x.htb`,
		`proot -b /tmp nmap x.htb`,
		`proot -0 --rootfs /rootfs nmap x.htb`,
		`sshpass -p x nmap x.htb`,
		`sshpass -e nmap x.htb`,
		`prlimit /bin/sh -c 'nmap x.htb'`,
		`setarch linux64 nmap x.htb`,
		`linux64 nmap x.htb`,
		`gdb -batch -ex 'shell nmap x.htb'`,
		`gdb -batch -ex '!nmap x.htb'`,
		`gdb -ex='shell nmap x.htb'`,
		`gdb --eval-command='shell nmap x.htb'`,
		`gdb --args nmap x.htb`,
		`gdb -batch --args nmap x.htb`,
		`gdb -batch -ex run /usr/bin/nmap`,
		`make --eval='$(shell nmap x.htb)'`,
		`make --eval='$(shell nmap x.htb)' --version`,
		`gmake --eval='$(shell nmap x.htb)'`,
		`ssh -o 'ProxyCommand=nmap x.htb' h`,
		`ssh -oProxyCommand='nmap x.htb' h`,
		`ssh -o "LocalCommand nmap x.htb" h`,
		`ssh -o RemoteCommand='nmap x.htb' h`,
		`ssh -o KnownHostsCommand='nmap x.htb' h`,
		`ssh h -o 'ProxyCommand=nmap x.htb'`,
		`ssh h -oProxyCommand='nmap x.htb'`,
		`ssh h -o "LocalCommand nmap x.htb"`,
		`ssh h -o RemoteCommand='nmap x.htb'`,
		`ssh -F /dev/null h -o 'ProxyCommand=nmap x.htb'`,
		`ssh -P mytag h -o 'ProxyCommand=nmap x.htb'`,
		`ssh h -F <(printf 'ProxyCommand nmap x.htb\n')`,
		`ssh "$HOST" -o 'ProxyCommand=nmap x.htb'`,
	}
	mayMatch := []string{
		`bwrap --unknown-opt / nmap x.htb`,
		`bwrap --args 3 ls`,
		`gdb -batch -x evil.gdb`,
		`gdb -batch -ex "$CMD"`,
		`make -f evil.mk`,
		`make all`,
		`ssh -o "$OPT" h`,
		`ssh -F ./custom_ssh_config h`,
		`ssh h -o "$OPT"`,
		`ssh h -F ./custom_ssh_config`,
		`ssh h -4o"$OPT"`,
	}
	noMatch := []string{
		`bwrap --ro-bind / / ls`,
		`bwrap --help`,
		`proot -b /tmp ls`,
		`proot --version`,
		`sshpass -V`,
		`sshpass -p x ls`,
		`prlimit --version`,
		`setarch --list`,
		`gdb --version`,
		`gdb -h`,
		`gdb -batch -ex 'print 1+1'`,
		`make --version`,
		`make -v`,
		`make --help`,
		`ssh user@host ls`,
		`ssh -F /dev/null user@host ls`,
		`ssh user@host -F /dev/null ls`,
		`ssh user@host echo -o 'ProxyCommand=nmap x.htb'`,
		`ssh user@host -- -o 'ProxyCommand=nmap x.htb'`,
		`ssh -- user@host -o 'ProxyCommand=nmap x.htb'`,
		`ssh -V`,
		`ssh user@host -V`,
	}

	for _, action := range []string{"deny", "ask"} {
		for _, cmd := range matched {
			dec, ok := matchSingleArgvRule(action, `["nmap"]`, "Bash", bashInput(cmd))
			if !ok || dec.Action != action {
				t.Errorf("%s nmap on %q: got (%s, %v), want %s", action, cmd, dec.Action, ok, action)
			}
		}
		for _, cmd := range mayMatch {
			dec, ok := matchSingleArgvRule(action, `["nmap"]`, "Bash", bashInput(cmd))
			if !ok || dec.Action != "ask" || (action == "deny" && dec.TimeoutAction != "deny") {
				t.Errorf("%s nmap on %q: got (%s, %v, timeout %q), want possible ask", action, cmd, dec.Action, ok, dec.TimeoutAction)
			}
		}
		for _, cmd := range noMatch {
			if dec, ok := matchSingleArgvRule(action, `["nmap"]`, "Bash", bashInput(cmd)); ok {
				t.Errorf("%s nmap on benign %q: got %s, want no match", action, cmd, dec.Action)
			}
		}
	}
}

func TestMakeNestedShellExprInspectionIsBounded(t *testing.T) {
	// Deeply nested $(shell ...) expressions must complete in linear time and
	// fail closed to ask without rescanning or parsing every nesting level.
	nested := strings.Repeat("$(shell ", 800) + "echo ok" + strings.Repeat(")", 800)
	cmd := "make --eval='" + nested + "'"
	start := time.Now()
	dec, ok := matchSingleArgvRule("deny", `["nmap"]`, "Bash", bashInput(cmd))
	elapsed := time.Since(start)
	if !ok || dec.Action != "ask" || dec.TimeoutAction != "deny" {
		t.Fatalf("deeply nested make --eval: got (%+v, %v), want fail-closed ask timing out to deny", dec, ok)
	}
	if elapsed > 200*time.Millisecond {
		t.Fatalf("deeply nested make --eval (800 levels) took %v, want bounded linear inspection", elapsed)
	}

	// Moderately nested expressions within the budget still match exact deny.
	shallow := "$(shell $(shell nmap x.htb))"
	if dec, ok := matchSingleArgvRule("deny", `["nmap"]`, "Bash", bashInput("make --eval='"+shallow+"'")); !ok || dec.Action != "deny" {
		t.Errorf("shallow nested make --eval: got (%+v, %v), want deny", dec, ok)
	}
	if dec, ok := matchSingleArgvRule("deny", `["nmap"]`, "Bash", bashInput("make --eval='${shell echo $(foo) && nmap x.htb}'")); !ok || dec.Action != "deny" {
		t.Errorf("brace-delimited make --eval: got (%+v, %v), want deny", dec, ok)
	}
}
