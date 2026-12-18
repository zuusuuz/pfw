# Builds a pretend house out of network namespaces and checks what gets through.
# It never touches the real network. Run:  unshare -n bash test.sh
# Needs root, nft, iproute2, python3, and beside it: fakedocker, public-firewall.conf,
# ../src/public-firewall (or PFW_SCRIPT=...), old-public-firewall, ../dist/pfw (or PFW=...)
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
SCRIPT=${PFW_SCRIPT:-$HERE/../src/public-firewall}; PFWPY=${PFW:-$HERE/../dist/pfw}
W=$(mktemp -d /tmp/fw.XXXXXX); mkdir -p $W/bin $W/lib
cp $HERE/fakedocker $W/bin/docker; chmod +x $W/bin/*
fix(){ sed -e "s#^export PATH=#export PATH=$W/bin:#" -e "s#/etc/public-firewall.conf#$W/conf#" -e "s#/var/lib/public-firewall#$W/lib#" "$1" > "$2"; chmod +x "$2"; }
fix $SCRIPT $W/fw; cp $HERE/public-firewall.conf $W/conf
PASS=0; FAIL=0
ns(){ unshare -n sleep 300 >/dev/null 2>&1 & eval "$1=$!"; }
ns PLEX; ns SEERR; ns PHP1; ns PHP2; ns SHARE; ns MEDIA; ns LAN; sleep .5
nx(){ local p=$1; shift; nsenter -t $p -n "$@"; }
sysctl -qw net.ipv4.ip_forward=1
br(){ ip link add $1 type bridge; ip addr add $2 dev $1; ip link set $1 up; }
br br-aaaaaaaaaaaa 192.168.32.1/20; br br-bbbbbbbbbbbb 192.168.16.1/20; br br-cccccccccccc 172.28.0.1/16; br br-dddddddddddd 192.168.48.1/20; br br-eeeeeeeeeeee 172.27.0.1/16
n=0; att(){ n=$((n+1)); ip link add v$n type veth peer name eth0 netns $2; ip link set v$n master $1 up; nx $2 ip link set lo up; nx $2 ip addr add $3 dev eth0; nx $2 ip link set eth0 up; nx $2 ip route add default via $4; }
att br-aaaaaaaaaaaa $PLEX 192.168.32.2/20 192.168.32.1; att br-bbbbbbbbbbbb $SEERR 192.168.16.2/20 192.168.16.1
att br-cccccccccccc $PHP1 172.28.0.2/16 172.28.0.1; att br-cccccccccccc $PHP2 172.28.0.3/16 172.28.0.1
att br-dddddddddddd $SHARE 192.168.48.2/20 192.168.48.1; att br-eeeeeeeeeeee $MEDIA 172.27.0.2/16 172.27.0.1
ip link set lo up; ip link add lan type veth peer name eth0 netns $LAN; ip addr add 192.168.1.100/24 dev lan; ip link set lan up; ip route add default via 192.168.1.1
nx $LAN sh -c 'ip link set lo up; for a in 192.168.1.1/24 192.168.1.20/24 192.168.1.50/24 192.168.1.120/24; do ip addr add $a dev eth0; done; ip addr add 93.184.216.34/32 dev lo; ip link set eth0 up'
nft -f - <<'NFT'
table ip nat {
  chain pre { type nat hook prerouting priority dstnat;
    ip daddr 192.168.1.100 iifname != "br-eeeeeeeeeeee" tcp dport 7878 dnat to 172.27.0.2:7878
    ip daddr 192.168.1.100 iifname != "br-eeeeeeeeeeee" tcp dport 2283 dnat to 172.27.0.2:2283
    ip daddr 192.168.1.100 iifname != "br-bbbbbbbbbbbb" tcp dport 5055 dnat to 192.168.16.2:5055
  }
  chain out { type nat hook output priority -100;
    ip daddr 192.168.1.100 tcp dport 7878 dnat to 172.27.0.2:7878
    ip daddr 192.168.1.100 tcp dport 2283 dnat to 172.27.0.2:2283
  }
  chain post { type nat hook postrouting priority srcnat; oifname "lan" ip saddr != 192.168.1.0/24 masquerade
  }
}
NFT
cat > $W/srv.py <<'PY'
import socket,sys,threading,time
for p in map(int,sys.argv[1:]):
    s=socket.socket(); s.setsockopt(1,2,1); s.bind(("0.0.0.0",p)); s.listen(50)
    threading.Thread(target=lambda s=s:[c.close() for c in iter(lambda:s.accept()[0],None)],daemon=True).start()
    # one UDP socket per address, so replies come from the address that was asked
    for ip in [i.split()[3].split("/")[0] for i in __import__("subprocess").run(["ip","-o","-4","addr"],capture_output=True,text=True).stdout.splitlines()]:
        u=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); u.bind((ip,p))
        threading.Thread(target=lambda u=u:[u.sendto(b"ok",a) for d,a in iter(lambda:u.recvfrom(99),None)],daemon=True).start()
time.sleep(300)
PY
for x in "$MEDIA 7878 2283" "$PHP2 9000" "$SEERR 5055" "$LAN 443 80 5004 53 8123 8006 5353"; do set -- $x; p=$1; shift; nsenter -t $p -n python3 $W/srv.py "$@" >/dev/null 2>&1 & done; python3 $W/srv.py 22 99 9898 >/dev/null 2>&1 & sleep 1
try(){ nx $1 timeout 2 python3 -c "import socket,sys; s=socket.create_connection((sys.argv[1],int(sys.argv[2])),1.5); print('reached')" $2 $3 2>/dev/null || echo blocked; }
tryudp(){ nx $1 timeout 2 python3 -c "
import socket,sys; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(1.5); s.sendto(b'x',(sys.argv[1],int(sys.argv[2]))); s.recv(9); print('reached')" $2 $3 2>/dev/null || echo blocked; }
# expect "name" reached|blocked <ns> <ip> <port>
expect(){ local name=$1 want=$2; shift 2; got=$(try "$@"); if [ "$got" = "$want" ]; then PASS=$((PASS+1)); printf '  ok    %-48s %s\n' "$name" "$got"; else FAIL=$((FAIL+1)); printf '  FAIL  %-48s %s, wanted %s\n' "$name" "$got" "$want"; fi; }
expectudp(){ local name=$1 want=$2; shift 2; got=$(tryudp "$@"); if [ "$got" = "$want" ]; then PASS=$((PASS+1)); printf '  ok    %-48s %s\n' "$name" "$got"; else FAIL=$((FAIL+1)); printf '  FAIL  %-48s %s, wanted %s\n' "$name" "$got" "$want"; fi; }
trysrc(){ nx $LAN timeout 2 python3 -c "import socket,sys; s=socket.socket(); s.bind((sys.argv[1],0)); s.settimeout(1.5); s.connect((sys.argv[2],int(sys.argv[3]))); print('reached')" $1 $2 $3 2>/dev/null || echo blocked; }
expectsrc(){ local name=$1 want=$2; shift 2; got=$(trysrc "$@"); if [ "$got" = "$want" ]; then PASS=$((PASS+1)); printf '  ok    %-48s %s\n' "$name" "$got"; else FAIL=$((FAIL+1)); printf '  FAIL  %-48s %s, wanted %s\n' "$name" "$got" "$want"; fi; }
check(){ local name=$1; shift; if "$@" >/dev/null 2>&1; then PASS=$((PASS+1)); printf '  ok    %s\n' "$name"; else FAIL=$((FAIL+1)); printf '  FAIL  %s\n' "$name"; fi; }
B=blocked; R=reached
suite(){ # $1: what blocked things should be (blocked in block mode, reached in watch mode)
expect "seerr -> internet" $R $SEERR 93.184.216.34 443; expect "seerr -> DNS on router" $R $SEERR 192.168.1.1 53
expect "seerr -> radarr via this server" ${2:-$1} $SEERR 192.168.1.100 7878; expect "seerr -> radarr container directly" $1 $SEERR 172.27.0.2 7878
expect "seerr -> proxmox" $1 $SEERR 192.168.1.1 8006; expect "seerr -> NPM" $1 $SEERR 192.168.1.20 443
expect "seerr -> server web page" $1 $SEERR 192.168.1.100 99; expect "seerr -> server via its own gateway" $1 $SEERR 192.168.16.1 22
expect "plex -> HDHomeRun" $R $PLEX 192.168.1.120 5004; expect "plex -> Home Assistant" $1 $PLEX 192.168.1.50 8123
expect "nginx -> php (same network)" $R $PHP1 172.28.0.3 9000; expect "nginx -> backrest on the server" $1 $PHP1 192.168.1.100 9898
expect "immich-share -> immich" $R $SHARE 192.168.1.100 2283; expect "immich-share -> radarr" $1 $SHARE 192.168.1.100 7878
expect "visitor (NPM) -> seerr" $R $LAN 192.168.1.100 5055; expect "private app (media) -> Home Assistant" $R $MEDIA 192.168.1.50 8123
expect "private app (media) -> server ssh" $R $MEDIA 192.168.1.100 22; }
echo "##### no firewall"; suite $R
echo "##### watch"; $W/fw watch; suite $R; $W/fw status | head -3
echo "##### block"; $W/fw block; suite $B
echo "##### allow seerr -> radarr"; echo "allow seerr 192.168.1.100 7878 # Radarr" >> $W/conf; $W/fw reload; suite $B $R
echo "##### status names noise and late replies"; printf 'name 192.168.1.1 Router\nname 192.168.1.20 Nginx Proxy Manager\n' >> $W/conf
nx $PLEX python3 - <<'PY'
import socket, struct
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.setsockopt(1,6,1)
for a in (("239.255.255.250",1900),("192.168.47.255",32412),("255.255.255.255",65001),("192.168.32.1",5351)):
    try: s.sendto(b"x",a)
    except OSError as e: print(a,e)
def ck(b):
    b+=b"\0"*(len(b)%2); n=sum(struct.unpack("!%dH"%(len(b)//2),b)); n=(n>>16)+(n&0xffff); n+=n>>16; return ~n&0xffff
src,dst=socket.inet_aton("192.168.32.2"),socket.inet_aton("192.168.1.20")
tcp=struct.pack("!HHIIBBHHH",32400,34366,5,6,0x50,0x11,500,0,0); c=ck(src+dst+struct.pack("!BBH",0,6,20)+tcp); tcp=tcp[:16]+struct.pack("!H",c)+tcp[18:]
r=socket.socket(socket.AF_INET,socket.SOCK_RAW,6); r.sendto(tcp,("192.168.1.20",0))
PY
sleep 1; S=$($W/fw status); echo "$S"
check "status names the router" grep -q "192.168.1.1:8006/tcp.*Router" <<<"$S"
check "status groups broadcasts as noise" grep -q "looking for devices" <<<"$S"
check "status lists the late reply" grep -q "plex -> 192.168.1.20  Nginx Proxy Manager" <<<"$S"
$W/fw clear >/dev/null; check "clear empties the list" bash -c "! $W/fw status | grep -q Router"
echo "##### sync keeps the list"; try $SEERR 192.168.1.1 8006 >/dev/null; h1=$(nft list set inet public_firewall seen | wc -l); $W/fw sync; h2=$(nft list set inet public_firewall seen | wc -l); check "sync keeps the list ($h1 = $h2)" test "$h1" = "$h2"
echo "##### one app in watch, the rest blocked"; sed -i 's/^app seerr block/app seerr watch/' $W/conf; $W/fw reload >/dev/null
expect "seerr (watch) -> proxmox" $R $SEERR 192.168.1.1 8006; expect "plex (block) -> Home Assistant" $B $PLEX 192.168.1.50 8123
check "watched app is still written down" bash -c "$W/fw status | grep -q 'seerr.*192.168.1.1:8006'"
sed -i 's/^app seerr watch/app seerr block/' $W/conf; $W/fw reload >/dev/null; expect "seerr back to block -> proxmox" $B $SEERR 192.168.1.1 8006
echo "##### paused app"; sed -i 's/^app immich-share$/app immich-share paused/' $W/conf; $W/fw reload >/dev/null
expect "immich-share (paused) -> radarr" $R $SHARE 192.168.1.100 7878; sed -i 's/^app immich-share paused/app immich-share block/' $W/conf; $W/fw reload >/dev/null
expect "immich-share (block) -> radarr" $B $SHARE 192.168.1.100 7878
echo "##### protocols and port ranges"
echo "allow plex 192.168.1.50 8123 udp # HA, udp only" >> $W/conf; $W/fw reload >/dev/null
expect "plex -> HA tcp (only udp allowed)" $B $PLEX 192.168.1.50 8123; expectudp "plex -> HA udp" $R $PLEX 192.168.1.50 8123
echo "allow seerr 192.168.1.1 8000-8010 tcp # range" >> $W/conf; $W/fw reload >/dev/null
expect "seerr -> proxmox (in 8000-8010)" $R $SEERR 192.168.1.1 8006; expect "seerr -> router 443 (not in range)" $B $SEERR 192.168.1.1 443
echo "allow seerr 192.168.1.50,192.168.1.120 8123,5004 tcp # two addresses, two ports" >> $W/conf; $W/fw reload >/dev/null
expect "seerr -> HA 8123 (list rule)" $R $SEERR 192.168.1.50 8123; expect "seerr -> HDHomeRun 5004 (list rule)" $R $SEERR 192.168.1.120 5004
expect "seerr -> NPM 443 (not in list)" $B $SEERR 192.168.1.20 443
check "allow rules have counters" bash -c "nft -j list table inet public_firewall | grep -q '\"comment\": \"allow 4\"'"
echo "##### the logger"
mkdir -p /run/pfw; rm -f /run/pfw/live.log; cp $W/lib/names /tmp/pfw-test-names 2>/dev/null
PATH=$W/bin:$PATH python3 -I $PFWPY logger > $W/logger.out 2>&1 & LOGGER=$!; sleep 2; cat $W/logger.out
try $SEERR 192.168.1.20 443 >/dev/null; try $SHARE 192.168.1.100 7878 >/dev/null; try $SEERR 192.168.1.100 7878 >/dev/null; try $SEERR 192.168.1.1 8006 >/dev/null; sleep 2.5
cat /run/pfw/live.log
check "logger saw seerr -> NPM blocked" grep -q '"a":"block".*"dst":"192.168.1.20","p":"tcp","port":443' /run/pfw/live.log
check "logger shows the address before port forwarding" grep -q '"a":"block".*"dst":"192.168.1.100","p":"tcp","port":7878' /run/pfw/live.log
check "logger saw allow rule 3 used" grep -q '"a":"allow".*"dst":"192.168.1.100","p":"tcp","port":7878.*"r":3' /run/pfw/live.log
check "logger saw the port range rule" grep -q '"a":"allow".*"port":8006.*"r":5' /run/pfw/live.log
sed -i 's/^set log-allowed home/set log-allowed none/' $W/conf; $W/fw reload >/dev/null; : > /run/pfw/live.log
try $SEERR 192.168.1.1 8006 >/dev/null; sleep 2; check "log-allowed none: no allow lines" bash -c "! grep -q allow /run/pfw/live.log"
kill $LOGGER; wait $LOGGER 2>/dev/null
echo "##### pfw test: real connections from inside each app's network"
cp $W/conf $W/conf.before-selftest
cat > $W/conf <<'CONF'
set lan 192.168.1.0/24
app plex block
app seerr block
app immich-share block
app php-backend block
allow plex          192.168.1.120  any   any  # HDHomeRun
allow immich-share  192.168.1.100  2283  tcp  # Immich
allow seerr         192.168.1.100  7878  tcp  # Radarr
name 192.168.1.20 Nginx Proxy Manager
name 192.168.1.1 Router
CONF
mkdir -p $W/state $W/run $W/log
printf 'log_to = disk\nflush_secs = 1\nsensitive = 192.168.1.20, 192.168.1.1\ntest_internet = 93.184.216.34:443\n' > $W/pfw.conf
docker_state(){ cat > $W/docker.json <<JSON
{"containers": {"plex": {"pid": $PLEX, "nets": {"plex": "192.168.32.2"}},
 "seerr": {"pid": $SEERR, "nets": {"seerr": "192.168.16.2"$1}},
 "nginx": {"pid": $PHP1, "nets": {"php-backend": "172.28.0.2"}}, "php": {"pid": $PHP2, "nets": {"php-backend": "172.28.0.3"}},
 "immich-public-proxy": {"pid": $SHARE, "nets": {"immich-share": "192.168.48.2"}},
 "radarr": {"pid": $MEDIA, "nets": {"media": "172.27.0.2"}}}}
JSON
}
docker_state ""
export FAKEDOCKER=$W/docker.json PFW_FW=$W/fw PFW_CONF=$W/conf PFW_PCONF=$W/pfw.conf PFW_FWDIR=$W/lib PFW_STATE=$W/state PFW_RUN=$W/run PFW_LOG=$W/log PFW_UNITDIR=$W/units
pfwt(){ PATH=$W/bin:$PATH python3 -I $PFWPY "$@"; }
$W/fw block >/dev/null 2>&1; $W/fw clear >/dev/null
pfwt logger > $W/logger2.out 2>&1 & LOGGER=$!; sleep 2
OUT=$(pfwt test -v); RC=$?; echo "$OUT"
check "block mode: ALL GOOD, exit 0 (got $RC)" test $RC = 0
check "it tested the internet" grep -q "plex can reach the internet" <<<"$OUT"
check "it tested a sensitive address" grep -q "seerr can't reach Nginx Proxy Manager (192.168.1.20, sensitive)" <<<"$OUT"
check "it tested this server's ports" grep -q "plex can't reach this server's port 7878" <<<"$OUT"
check "it tested the allow rules" grep -q "seerr allow rule 3 works: 192.168.1.100:7878" <<<"$OUT"
check "seerr may reach Radarr, so that port isn't tested as blocked" bash -c "! grep -q \"seerr can't reach this server's port 7878\" <<<\"\$0\"" "$OUT"
sleep 2
check "the logger labelled the test's own connections" grep -q '"c":"test"' $W/run/live.log
check "the test's attempts aren't in the flagged history" bash -c "! grep -qs 192.168.16.2 $W/log/flagged.log"
check "the test's attempts aren't in Flagged" bash -c "pfwt(){ PATH=$W/bin:\$PATH python3 -I $PFWPY \"\$@\"; }; pfwt --markdown | grep -q 'Nothing flagged'"
try $SEERR 192.168.1.1 8006 >/dev/null; sleep 2
check "a real attempt during the same time still shows" grep -q '192.168.1.1:8006' <<<"$(pfwt --markdown)"
echo "##### who uses the published ports (for the Checkup tab)"
trysrc 192.168.1.20 192.168.1.100 5055 >/dev/null; try $SEERR 192.168.1.100 7878 >/dev/null; timeout 2 python3 -c "import socket; socket.create_connection(('192.168.1.100',7878),1.5)"
trysrc 192.168.1.20 192.168.1.100 5055 >/dev/null; sleep 2.5
PJ=$W/state/published.json; cat $PJ; echo
check "a visitor's real address is kept (before Docker's forwarding)" python3 -c "import json,sys; d=json.load(open('$PJ'))['ports']; sys.exit('192.168.1.20' not in d.get('5055/tcp',{}))"
check "an app using another app's published port is seen" python3 -c "import json,sys; d=json.load(open('$PJ'))['ports']; sys.exit('192.168.16.2' not in d.get('7878/tcp',{}))"
check "this server using a published port is seen" python3 -c "import json,sys; d=json.load(open('$PJ'))['ports']; sys.exit('192.168.1.100' not in d.get('7878/tcp',{}))"
check "each source is written down once an hour, not per connection" python3 -c "import json,sys; d=json.load(open('$PJ'))['ports']; sys.exit(d['5055/tcp']['192.168.1.20'][2] != 1)"
echo "##### limit a published port to one address"
echo "limit tcp 5055 192.168.1.20  # only the reverse proxy" >> $W/conf; $W/fw reload >/dev/null
expectsrc "proxy (192.168.1.20) -> seerr's published port" $R 192.168.1.20 192.168.1.100 5055
expectsrc "another machine (192.168.1.50) -> seerr's port" $B 192.168.1.50 192.168.1.100 5055
sleep 1.5; check "the logger shows it as limited" grep -q '"a":"limit".*"port":5055' $W/run/live.log
echo "limit tcp 5055 192.168.1.20,172.40.0.0/16,192.168.1.120  # like the Checkup suggests" > $W/limit.line
sed -i '/^limit /d' $W/conf; cat $W/limit.line >> $W/conf; check "a limit with several addresses and a range loads" $W/fw reload
expectsrc "several: the proxy (192.168.1.20) -> seerr's port" $R 192.168.1.20 192.168.1.100 5055
expectsrc "several: a kept machine (192.168.1.120) -> seerr's port" $R 192.168.1.120 192.168.1.100 5055
expectsrc "several: another machine (192.168.1.50) -> seerr's port" $B 192.168.1.50 192.168.1.100 5055
sed -i '/^limit /d' $W/conf; $W/fw reload >/dev/null
expectsrc "limit removed -> seerr's port again" $R 192.168.1.50 192.168.1.100 5055
echo "##### DNS only to listed servers (on an unusual port)"
printf 'set dns 192.168.1.1:5353\nset dns-mode block\n' >> $W/conf; $W/fw reload >/dev/null
expectudp "seerr -> listed DNS on port 5353" $R $SEERR 192.168.1.1 5353
expectudp "seerr -> DNS on the router port 53 (not listed)" $B $SEERR 192.168.1.1 53
expectudp "seerr -> port 53 on another machine" $B $SEERR 192.168.1.50 53
expect "seerr -> the DNS server's admin page" $B $SEERR 192.168.1.1 443
check "DNS servers really used are recorded, with their port" bash -c "nft list set inet public_firewall dnsused | grep -q '192.168.1.1 . udp . 5353'"
sed -i 's/^set dns-mode block/set dns-mode watch/' $W/conf; $W/fw reload >/dev/null
expectudp "watch: router port 53 still works" $R $SEERR 192.168.1.1 53
sleep 1.5; check "watch: the logger writes it down" grep -q '"a":"dnsoff".*"dst":"192.168.1.1"' $W/run/live.log
sed -i '/^set dns/d' $W/conf; $W/fw reload >/dev/null
expectudp "dns back to the whole LAN: router port 53" $R $SEERR 192.168.1.1 53
echo "-- earlier test attempts written by an older logger are taken out again"
pyf(){ python3 -I -c "import runpy,sys; m=runpy.run_path('$PFWPY', run_name='lib'); print(eval(sys.argv[1], m))" "$1"; }
python3 - $W <<'PY'
import json, sys
W = sys.argv[1]
run = json.load(open(W + "/state/test-runs.json"))[-1]
names = dict(l.split() for l in open(W + "/lib/names") if len(l.split()) == 2)
k = next(k for k in run["keys"] if k.split("|")[1] == "192.168.1.1")
br, ip, p, port = k.split("|")
e = dict(a="block", app=names.get(br, br), dst=ip, p=p, port=int(port), f=run["start"] + 1, t=run["start"] + 1, n=1, c="flag", hi=True)
with open(W + "/log/flagged.log", "a") as f:
    f.write(json.dumps(e) + "\n")                                    # what the old logger wrote for the test
    f.write(json.dumps(dict(e, n=40, port=int(port))) + "\n")       # a real attempt hammering it at the same time
PY
check "forget took out exactly the test's attempt" test "$(pyf 'forget_test_attempts()')" = 1
check "the real attempt at the same time is kept" grep -q '"n": 40' $W/log/flagged.log
echo 1.0 > $W/run/logger.version
check "an older logger still running is pointed out" grep -q "logger is still pfw 1.0" <<<"$(pfwt test)"
pyf VERSION > $W/run/logger.version
echo "-- cancelling a test"
cp $W/state/last-test.json $W/last-before-cancel.json
PATH=$W/bin:$PATH python3 -I $PFWPY test > /dev/null 2>&1 & TP=$!; sleep 2.5; kill -INT $TP; wait $TP; RC=$?
check "Ctrl+C cancels: exit 130 (got $RC)" test $RC = 130
check "cancelling keeps the last full result" cmp -s $W/state/last-test.json $W/last-before-cancel.json
echo "-- updating keeps the installed pfw, to go back to"
sed 's/^VERSION = "[^"]*"/VERSION = "1.3"/' $PFWPY > $W/installed-pfw
PFW_BIN=$W/installed-pfw python3 -I - $PFWPY <<'PY'
import runpy, sys
sys.argv = sys.argv[1:]
runpy.run_path(sys.argv[0], run_name="lib")["do_update"]()
PY
check "the installed 1.3 is kept as pfw-1.3.bak" grep -q '^VERSION = "1.3"' $W/state/pfw-1.3.bak
check "and this pfw is installed in its place" cmp -s $PFWPY $W/installed-pfw
echo "-- a pfw whose start got changed on the way (BOM, blank lines, Windows line endings)"
mkdir -p $W/units; printf '\xef\xbb\xbf\n\n' > $W/bom-pfw; sed 's/$/\r/' $PFWPY >> $W/bom-pfw
sed 's/^VERSION = "[^"]*"/VERSION = "1.4"/' $PFWPY > $W/installed-pfw
printf '[Service]\nExecStart=/usr/local/sbin/pfw logger\n' > $W/units/pfw-logger.service
upd(){ PFW_BIN=$1 python3 -I - $2 <<'PY'
import runpy, sys
sys.argv = sys.argv[1:]
m = runpy.run_path(sys.argv[0], run_name="lib")
m["do_update"]()
print("differs" if m["pfw_differs"]() else "same", "clean" if m["pfw_clean"]() else "unclean", *m["units_outdated"]())
PY
}
PYBIN=$([ -e /usr/bin/python3 ] && echo /usr/bin/python3 || python3 -c 'import sys; print(sys.executable)')
OUT=$(upd $W/installed-pfw $W/bom-pfw)
check "the changed file still runs with python3 and updates (got: $OUT)" test "$OUT" = "same clean"
check "the installed copy starts with #!" test "$(head -c 2 $W/installed-pfw)" = '#!'
check "the installed copy is the same program, with Unix line endings" cmp -s $PFWPY $W/installed-pfw
check "the installed copy runs directly (no Exec format error)" $W/installed-pfw --version
check "update rewrites the logger service to start through python3" grep -qx "ExecStart=$PYBIN /usr/local/sbin/pfw logger" $W/units/pfw-logger.service
check "the old 1.4 is kept as pfw-1.4.bak" grep -q '^VERSION = "1.4"' $W/state/pfw-1.4.bak
cp $W/bom-pfw $W/self-pfw; chmod 755 $W/self-pfw
check "a changed installed copy is spotted" test "$(PFW_BIN=$W/self-pfw pyf 'pfw_clean()')" = False
OUT=$(upd $W/self-pfw $W/self-pfw)
check "running that copy itself and updating cleans it in place (got: $OUT)" test "$OUT" = "same clean"
check "it runs directly then" $W/self-pfw --version
check "a clean, up-to-date install isn't flagged again" test "$(PFW_BIN=$W/installed-pfw pyf 'pfw_clean() and not units_outdated()')" = True
[ -n "${TUI_HOOK:-}" ] && PATH=$W/bin:$PATH PFWPY=$PFWPY bash -c "$TUI_HOOK"
kill $LOGGER; wait $LOGGER 2>/dev/null
echo "-- watch mode must fail"
$W/fw watch >/dev/null; OUT=$(pfwt test); RC=$?; echo "$OUT" | head -12
check "watch mode: PROBLEMS, exit 1 (got $RC)" test $RC = 1
check "watch mode: says apps CAN reach the house" grep -q "CAN reach" <<<"$OUT"
check "watch mode: says why" grep -q "WATCH mode" <<<"$OUT"
$W/fw block >/dev/null
echo "-- a container on a network pfw doesn't cover"
docker_state ', "media": "172.27.0.9"'; OUT=$(pfwt test); RC=$?
check "uncovered network: exit 1 (got $RC)" test $RC = 1
check "uncovered network: names it" grep -q "seerr is also on media, which pfw doesn't cover" <<<"$OUT"
docker_state ""
echo "-- a sensitive address where nothing answers"
sed -i 's/^sensitive = .*/sensitive = 192.168.1.20, 192.168.1.77/' $W/pfw.conf; OUT=$(pfwt test); RC=$?; echo "$OUT" | head -8
check "nothing answers: NOT FULLY TESTED, exit 2 (got $RC)" test $RC = 2
check "nothing answers: shown as not tested, never ok" bash -c "grep -q 'Sensitive address 192.168.1.77' <<<\"\$0\" && ! grep -q 'reach.*192.168.1.77.*' <<<\"\$(grep -A999 '^OK' <<<\"\$0\")\"" "$OUT"
unset FAKEDOCKER PFW_FW PFW_CONF PFW_PCONF PFW_FWDIR PFW_STATE PFW_RUN PFW_LOG
cp $W/conf.before-selftest $W/conf; $W/fw block >/dev/null 2>&1
echo "##### check and typo in config"; check "check says OK" $W/fw check
echo "allow seerr 192.168.1.999 80" >> $W/conf; check "check finds the typo" bash -c "! $W/fw check"
$W/fw block 2>&1 | tail -1; expect "still blocking NPM" $B $SEERR 192.168.1.20 443; sed -i '$d' $W/conf
sed -i 's/^set lan.*//' $W/conf; check "missing lan line is refused" bash -c "! $W/fw reload"; echo "set lan 192.168.1.0/24" >> $W/conf
echo "##### upgrade from the version before pfw"
fix $HERE/old-public-firewall $W/old; $W/old block >/dev/null 2>&1; check "old script loads" nft list set inet public_firewall seen
check "new status reads old rules" $W/fw status; $W/fw block >/dev/null 2>&1; expect "new script blocks proxmox" $B $SEERR 192.168.1.1 8000
echo "##### no apps left"; cp $W/conf $W/conf.keep; sed -i 's/^app .*//' $W/conf; $W/fw reload >/dev/null; check "no apps: rules removed" bash -c "! nft list tables | grep -q public_firewall"; cp $W/conf.keep $W/conf; $W/fw block >/dev/null 2>&1
echo "##### reboot: rules from the saved file"; nft delete table inet public_firewall; $W/fw boot; expect "blocking NPM after boot" $B $SEERR 192.168.1.20 443
echo "##### off"; $W/fw off >/dev/null; expect "seerr -> NPM when off" $R $SEERR 192.168.1.20 443; $W/fw sync; check "sync leaves it off" bash -c "! nft list tables | grep -q public_firewall"
kill $PLEX $SEERR $PHP1 $PHP2 $SHARE $MEDIA $LAN $(jobs -p) 2>/dev/null
echo "##### the Checkup tab's advice"; OUT=$(CHECKUP_LIMITS=$W/suggested python3 $HERE/checkup_test.py $PFWPY); echo "$OUT" | grep -v "^  ok"
PASS=$((PASS + $(grep -c "^  ok" <<<"$OUT"))); FAIL=$((FAIL + $(grep -c "^  FAIL" <<<"$OUT")))
echo "##### the limit lines the Checkup suggested pass the firewall's own check"
cp $W/conf $W/conf.keep; grep -v '^limit ' $W/conf.keep > $W/conf; cat $W/suggested >> $W/conf
check "$(wc -l < $W/suggested) suggested limit lines, all in one config: public-firewall check" $W/fw check
cp $W/conf.keep $W/conf
echo; echo "passed $PASS, failed $FAIL"; [ $FAIL = 0 ]
