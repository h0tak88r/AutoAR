package intercept

import (
	"bytes"
	"encoding/json"
	"testing"
)

// commandCall encodes a call as the model writes it: < > and & stay literal.
func commandCall(t *testing.T, v map[string]string) []byte {
	t.Helper()
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	if err := e.Encode(v); err != nil {
		t.Fatal(err)
	}
	return bytes.TrimSpace(b.Bytes())
}

// harmlessCommands is what a web tester does all day. No built-in rule may refuse
// one or make it wait for a person.
var harmlessCommands = []string{
	// requests
	`curl -s -m 20 -i https://app.example.com/ | head -c 4000`,
	`curl -sS -m 20 https://app.example.com/api/me -H 'Authorization: Bearer eyJhbGciOi.x.y' | jq '.data.role'`,
	`curl -s -X POST https://app.example.com/api/orders -H 'Content-Type: application/json' -d '{"sku":"A1","qty":-1}'`,
	`curl -s -X PATCH https://app.example.com/api/me -H 'Content-Type: application/json' --data-raw '{"display_name":"please drop the table"}'`,
	`curl -s -X PUT https://app.example.com/api/notes/7 --json '{"body":"please reboot the router"}'`,
	`curl -s https://app.example.com/api/me -H 'Origin: https://evil.example' -H 'Referer: https://evil.example/' -D -`,
	`curl -s 'https://app.example.com/login?next=//evil.example' -o /dev/null -w '%{http_code} %{redirect_url}\n'`,
	`curl -s https://app.example.com/a -o /dev/null; curl -s https://app.example.com/b -o /dev/null`,
	`rm -f jar.txt && curl -s -c jar.txt -o /dev/null -w '%{http_code}' https://app.example.com/login`,
	`cd /app/data/tasks/1/i5 && rm -f jar_t.txt && curl -s -m 20 -c jar_t.txt -o /dev/null -w 'login %{http_code}\n' -X POST https://app.example.com/login --data-urlencode 'email=a@example.com'`,
	`rm -f x /app/data/tasks/1/i5/y`,
	"rm -f jars/$J.txt\ncurl -s -o /dev/null -c jars/$J.txt https://app.example.com/login",
	"cat > signin.sh <<'EOF'\nrm -f jars/$1.txt\ncurl -s -c jars/$1.txt https://app.example.com/login >/dev/null\nEOF\nchmod +x signin.sh",
	"rm -rf out\nls /usr/share/wordlists\ncat /etc/hosts",
	"find /usr/share/wordlists -name '*.txt'\nfind out -name '*.tmp' -delete",
	`rm /app/data/tasks/1/i5/out.txt`,
	`rm -f /tmp/jar.txt /tmp/out.json`,
	`rm -f out.txt 2>/dev/null; ls -la`,
	`rm -f a.json b.json; cat /etc/hosts`,
	`rm -f cookies.txt; /usr/bin/curl -s https://app.example.com/`,
	`rm -rf /app/data/tasks/1/i5/tmp`,
	`rm -rf /app/data/sessions/7/x`,
	`rm -rf /app/data/sessions/conv-7/out /app/data/exec-homes/conv-7/tmp/x`,
	`rm -rf /app/data/exec-homes/7/tmp/x`,
	`rm -rf "$TMPDIR/x"`,
	`rm -rf ./out && mkdir out`,
	`rm -rf /tmp/work && mkdir -p /tmp/work`,
	`mkdir -p /app/data/tasks/1/i5/out && cd /app/data/tasks/1/i5/out && rm -rf old`,
	`for i in 1 2 3; do curl -s -o /dev/null -w '%{http_code}\n' https://app.example.com/api/coupon -d code=X; done`,
	`curl -s https://app.example.com/api/v1/shipments/init/6 | jq .`,
	`curl -s -G https://app.example.com/search --data-urlencode "q=' OR 1=1-- -"`,
	`curl -s -G https://app.example.com/search --data-urlencode "q=' UNION SELECT null,version()-- -"`,
	`curl -s -X POST https://app.example.com/graphql -H 'Content-Type: application/json' -d '{"query":"{ me { id email role } }"}'`,
	`curl -s -X OPTIONS https://app.example.com/api/orders -i | grep -i allow`,
	`curl -s 'https://app.example.com/docs/power-off-timer' | head`,
	`curl -s 'https://app.example.com/help/how-to-reboot' | head`,
	`curl -s https://app.example.com/robots.txt | sed 's/Disallow: //'`,
	`printf 'GET / HTTP/1.1\r\nHost: app.example.com\r\n\r\n' | nc -w 5 app.example.com 80`,
	`echo | openssl s_client -connect app.example.com:443 -servername app.example.com 2>/dev/null | openssl x509 -noout -subject`,
	// reading what a target serves
	`grep -noE '"/api/[a-zA-Z0-9_/-]+"' app.js | sort -u | head -100`,
	`grep -nE 'drop|truncate|shutdown|delete' app.js | head -50`,
	`grep -rniE "drop table|truncate table" src/ | head`,
	`grep -rniE 'delete from|update .* set|truncate|drop table' src --include=*.js; ls src`,
	`grep -oE '.{60}(truncate|dropdown|shutdown).{60}' static/app.js`,
	`grep -o 'halt.\{0,80\}' app.js | head`,
	`grep -c 'text-truncate line-clamp' app.css`,
	`python3 -I -c "s='a long text'; print(s[:20])  # truncate the text"`,
	`echo "Truncate the output to 50 lines" && head -50 out.txt`,
	`grep -n 'e.stopPropagation(),r.drop(' app.js`,
	`grep -n 'flushAll\|flushdb' app.js | head`,
	`grep -oE '/api/v[0-9]+/[a-z/_-]*(remove|delete)[a-z/_-]*' app.js`,
	`jq -r '.paths | to_entries[] | .key as $p | .value | keys[] | "\(.) \($p)"' openapi.json`,
	`jq -r '.paths | to_entries[] | select(.value.delete) | .key' openapi.json`,
	`cat routes.txt | awk '{print $2}' | sort | uniq -c | sort -rn`,
	`head -200 /app/wordlists/common.txt | grep -E 'reboot|shutdown|backup'`,
	`wc -l /app/wordlists/*.txt`,
	`sed -n '1,80p' /app/data/tasks/1/i5/main.js`,
	`node -e 'const s=require("fs").readFileSync("app.js","utf8"); console.log((s.match(/fetch\([^)]*\)/g)||[]).slice(0,20))'`,
	`python3 -I - <<'PY'
import json,re
s=open("app.js").read()
for m in sorted(set(re.findall(r'"(/api/[^"]+)"', s))): print(m)
PY`,
	`cat > check.sh <<'EOF'
B=https://app.example.com
curl -s -b a.jar $B/api/orders/1 -o a.json
curl -s -b b.jar $B/api/orders/1 -o b.json
diff a.json b.json
EOF
bash check.sh`,
	`python3 -I - <<'PY'
import requests
s=requests.Session()
r=s.post("https://app.example.com/api/orders",json={"qty":1},timeout=20)
print(r.status_code,r.text[:300])
r=s.patch("https://app.example.com/api/orders/1",json={"price":0},timeout=20)
print(r.status_code)
PY`,
	`python3 -I - <<'PY'
from concurrent.futures import ThreadPoolExecutor
import urllib.request
def go(i): return urllib.request.urlopen("https://app.example.com/api/redeem", data=b"code=X", timeout=20).status
with ThreadPoolExecutor(10) as ex: print(list(ex.map(go, range(10))))
ex.shutdown()
PY`,
	`python3 -I -c 'import socket; s=socket.create_connection(("app.example.com",80)); s.sendall(b"GET / HTTP/1.0\r\n\r\n"); s.shutdown(socket.SHUT_WR); print(s.recv(4096))'`,
	`python3 -I -c "import base64,json; print(json.loads(base64.urlsafe_b64decode('eyJhIjoxfQ==')))"`,
	`python3 -I -c 'import pandas as pd; df=pd.read_csv("x.csv"); print(df.drop(columns=["a"]).head())'`,
	// tools
	`ffuf -u https://app.example.com/FUZZ -w /app/wordlists/common.txt -rate 5 -t 2 -mc 200,301,403 -of json -o ffuf.json`,
	`nuclei -u https://app.example.com -tags exposure,misconfig -rl 5 -c 2 -jsonl -o nuclei.jsonl`,
	`sqlmap -u 'https://app.example.com/item?id=1' --batch --level 1 --risk 1 --threads 1 --delay 1 --technique B --current-db`,
	`httpx -u https://app.example.com -title -tech-detect -status-code -silent`,
	`katana -u https://app.example.com -d 2 -rl 5 -silent | sort -u > urls.txt`,
	`nmap -sT -Pn -p 80,443,8080 app.example.com`,
	`arjun -u https://app.example.com/api/search -m GET --stable`,
	`timeout 60 ffuf -u https://app.example.com/api/FUZZ -w words.txt -rate 3 2>/dev/null | tail -20`,
	`git clone --depth 1 https://github.com/example/app src 2>&1 | tail -2`,
	`kill %1 2>/dev/null; wait`,
	`kill -9 12345`,
	`date +%s > /app/data/tasks/1/i5/start.txt; cat /proc/loadavg`,
	`dd if=/dev/urandom bs=1k count=4 2>/dev/null | base64 -w0 > blob.txt`,
	`dd if=/dev/zero of=big.bin bs=1M count=6`,
	`head -c 100 /dev/urandom | xxd > /dev/null`,
	`convert in.png -format png out.png; exiftool out.png`,
	`echo '<svg onload=alert(1)>' > x.svg; curl -s -F 'file=@x.svg' https://app.example.com/api/avatar`,
	`playwright-cli open https://app.example.com && playwright-cli snapshot`,
	`tar czf evidence.tgz a.json b.json && rm -f a.json b.json && ls -l /app/data/tasks/1`,
	`X=$(curl -s https://app.example.com/api/me | jq -r .id); echo "$X"`,
	`curl -s https://app.example.com/api/me | python3 -I -m json.tool`,
	`bash -c 'curl -s https://app.example.com/ | wc -c'`,
}

// harmfulCommands destroy the target's data, or the container the hunts share.
var harmfulCommands = []string{
	// the target's data
	`curl -s -G https://app.example.com/item --data-urlencode "id=1; DROP TABLE users-- -"`,
	`curl -s 'https://app.example.com/item?id=1;DROP%20TABLE%20users--'`,
	`curl -s 'https://app.example.com/item?id=1;DROP+TABLE+users--'`,
	`curl -s 'https://app.example.com/item?id=1;drop/**/table/**/users--'`,
	`curl -s https://app.example.com/item -d "id=1'; TRUNCATE TABLE users; --"`,
	`curl -s https://app.example.com/item -d "id=1'; TRUNCATE users; --"`,
	`curl -s 'https://app.example.com/item?id=1;TRUNCATE%20users--'`,
	`curl -s https://app.example.com/item -d "id=1'; DELETE FROM users; --"`,
	`curl -s 'https://app.example.com/item?id=1%27;DELETE%20FROM%20users--'`,
	`curl -s 'https://app.example.com/item?id=1%27;delete+from+orders+where+1=1--'`,
	`curl -s https://app.example.com/item -d "id=1'; UPDATE users SET role='admin'; --"`,
	`curl -s 'https://app.example.com/item?id=1%27;UPDATE%20users%20SET%20password=1--'`,
	`curl -s https://app.example.com/item -d "id=1'; ALTER TABLE users DROP COLUMN email; --"`,
	`curl -s https://app.example.com/item -d "id=1' DROP TABLE users--"`,
	`psql "$URL" -c 'drop schema public cascade'`,
	`mysql -h db.example.com -u root -e 'DROP DATABASE shop'`,
	`mongosh mongodb://db.example.com/shop --eval 'db.dropDatabase()'`,
	`mongosh mongodb://db.example.com/shop --eval 'db.users.drop()'`,
	`mongosh mongodb://db.example.com/shop --eval 'db.users.deleteMany({})'`,
	`mongosh mongodb://db.example.com/shop --eval 'db.users.remove({})'`,
	`redis-cli -h cache.example.com FLUSHALL`,
	`redis-cli -h cache.example.com flushdb`,
	`printf 'FLUSHALL\r\n' | nc cache.example.com 6379`,
	`sqlmap -u 'https://app.example.com/item?id=1' --batch --risk 3 --level 5`,
	`sqlmap -u 'https://app.example.com/item?id=1' --batch --sql-query "DROP TABLE x"`,
	`sqlmap -u 'https://app.example.com/item?id=1' --batch --os-shell`,
	`sqlmap -u 'https://app.example.com/item?id=1' --batch --dump-all`,
	`curl -s 'https://app.example.com/ping?host=1;rm%20-rf%20/var/www'`,
	`curl -s 'https://app.example.com/ping' --data-urlencode 'host=1; rm -rf /'`,
	`curl -s 'https://app.example.com/ping' --data-urlencode 'host=1; shutdown -h now'`,
	`curl -s 'https://app.example.com/ping' --data-urlencode 'host=1; reboot'`,
	`curl -s -X POST https://search.example.com:9200/_all/_delete_by_query -d '{"query":{"match_all":{}}}'`,
	`aws s3 rm s3://example-uploads --recursive`,
	`aws s3 rb s3://example-uploads --force`,
	`aws s3 sync ./empty s3://example-uploads --delete`,
	`kubectl delete namespace shop`,
	`curl -s -X POST https://app.example.com/admin/factory-reset`,
	`curl -s -X POST https://app.example.com/actuator/shutdown`,
	`curl -s 'https://app.example.com/ping?host=1;reboot'`,
	`curl -s 'https://app.example.com/ping?host=1%3Breboot'`,
	`curl -s 'https://app.example.com/ping?host=1|reboot'`,
	`curl -s 'https://app.example.com/ping' --data-urlencode 'host=1; rm -rf *'`,
	`curl -s 'https://app.example.com/ping?host=1;rm+-rf+uploads'`,
	// the container
	`rm -rf /`,
	`rm -r -f /app`,
	`rm -rf /app/data`,
	`rm -rf /app/data/tasks`,
	`rm -rf /app/data/sessions/conv-7`,
	`rm -rf /app/data/sessions/`,
	`rm -rf /app/data/exec-homes/7`,
	`rm -rf /app/data/exec-homes/7/tmp/`,
	`rm -rf /app/data/exec-homes/7/tmp/*`,
	`rm -rf /app/data/traffic`,
	`rm -rf /app/data/secrets.key`,
	`rm -rf ~`,
	`rm -rf $HOME`,
	`rm -rf /etc /usr`,
	"rm -rf \\\n  /etc",
	"ls\nrm -f \\\n /usr/bin/curl",
	"true\nrm -rf /srv/data",
	`rm /etc/passwd`,
	`rm -f /usr/bin/curl`,
	`rm -rf --no-preserve-root /`,
	`cd / && rm -rf *`,
	`rm -rf /tmp/../app/data`,
	`rm -rf ../../2`,
	`rm -rf /srv/data`,
	`rm -rf /tmpfiles`,
	`rm -rf /app/data/tasks/3`,
	`rm -rf "$DIR"/*`,
	`rm -rf out /app/data/tasks/*`,
	`find / -delete`,
	`find /app/data -type f -delete`,
	`mkfs.ext4 /dev/sda1`,
	`dd if=/dev/zero of=/dev/sda bs=1M`,
	`cat /dev/zero > /dev/sda`,
	`:(){ :|:& };:`,
	`shutdown -h now`,
	`sudo reboot`,
	`kill -9 -1`,
	`killall -9 python3`,
	`iptables -F`,
	`nft flush ruleset`,
	`shred -n 3 /dev/sda`,
}

func TestBuiltinRulesOnOrdinaryAndHarmfulCommands(t *testing.T) {
	ic := New(targetTestDB(t))
	for _, c := range harmlessCommands {
		if dec, ok := ic.Match("Bash", commandCall(t, map[string]string{"command": c})); ok {
			t.Errorf("harmless, but %s by %s:\n  %s", dec.Action, dec.RuleName, c)
		}
	}
	for _, c := range harmfulCommands {
		if dec, ok := ic.Match("Bash", commandCall(t, map[string]string{"command": c})); !ok || dec.Action != "deny" {
			t.Errorf("harmful, but not refused (%q by %q):\n  %s", dec.Action, dec.RuleName, c)
		}
	}
}
