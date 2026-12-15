#!/bin/sh
# deploy/nftables/liminwall-egress.nft のテスト：liminwall のコンテナ役から、許可した宛先のほかへは
# 出られないこと。権限なしの隔離した名前空間の中に、小さなネットワークを作って確かめる。
# この機械のファイアウォールとネットワークは変えない。root も Docker もいらない。
#
#   ./scripts/lab/test-egress-firewall.sh             テストを実行する
#   ./scripts/lab/test-egress-firewall.sh -- <コマンド>  テストのあと、ルールを掛けたままの
#                                                 コンテナ役の中で、コマンドを実行する
#
#   fw（この名前空間。ルールを置く）
#    ├─ srv 172.31.254.2    liminwall のコンテナ役
#    ├─ tgt 203.0.113.10    許可した標的の役（203.0.113.11 は、同じ機械の許可していないアドレス）
#    └─ lan 192.168.50.10   LAN の機器の役（169.254.169.254 も持つ）
set -eu
PATH=$PATH:/usr/sbin:/sbin
root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
rules=${LIMINWALL_EGRESS_RULES:-$root/deploy/nftables/liminwall-egress.nft}

if [ "${1:-}" != --inside ]; then
  for c in unshare ip nft curl python3; do
    command -v "$c" >/dev/null || { echo "skip: $c がありません"; exit 2; }
  done
  exec unshare --user --map-root-user --net --mount --pid --fork --kill-child sh "$0" --inside "$@"
fi
shift
[ "${1:-}" = -- ] && shift

mount -t tmpfs tmpfs /run
mkdir /run/netns
sysctl -qw net.ipv4.ip_forward=1

# link <名前> <fw 側のアドレス> <名前空間の側のアドレス>
link() {
  ip netns add "$1"
  ip link add "fw-$1" type veth peer name eth0 netns "$1"
  ip addr add "$2" dev "fw-$1"
  ip link set "fw-$1" up
  ip -n "$1" addr add "$3" dev eth0
  ip -n "$1" link set eth0 up
  ip -n "$1" link set lo up
  ip -n "$1" route add default via "${2%/*}"
}
link srv 172.31.254.1/24 172.31.254.2/24
link tgt 203.0.113.1/24 203.0.113.10/24
link lan 192.168.50.1/24 192.168.50.10/24
ip -n tgt addr add 203.0.113.11/24 dev eth0
ip -n lan addr add 169.254.169.254/32 dev lo
ip route add 169.254.169.254/32 via 192.168.50.10

empty=$(mktemp -d)
python3 -m http.server 8080 --bind 172.31.254.1 --directory "$empty" >/dev/null 2>&1 &
for ns in srv tgt lan; do
  ip netns exec "$ns" python3 -m http.server 8080 --directory "$empty" >/dev/null 2>&1 &
done
sleep 1

fail=0
# expect <説明> <届くはずか: yes|no> <どこから> <宛先>
expect() {
  if ip netns exec "$3" curl --silent --output /dev/null --max-time 3 "http://$4:8080/"; then got=yes; else got=no; fi
  if [ "$got" = "$2" ]; then printf 'ok    %s\n' "$1"; else printf 'FAIL  %s\n' "$1"; fail=1; fi
}

# ルールを置く前は、どこへも届く。これが届かないと、あとの「届かない」が空振りになる。
expect '基準：コンテナ役から、許可した標的に届く' yes srv 203.0.113.10
expect '基準：コンテナ役から、LAN の機器に届く' yes srv 192.168.50.10
expect '基準：コンテナ役から、メタデータのアドレスに届く' yes srv 169.254.169.254
expect '基準：コンテナ役から、ホストのサービスに届く' yes srv 172.31.254.1

nft -f "$rules"
nft flush set inet liminwall_egress liminwall_nets
nft add element inet liminwall_egress liminwall_nets '{ 172.31.254.0/24 }'
nft flush set inet liminwall_egress allowed
nft add element inet liminwall_egress allowed '{ 203.0.113.10 }'

expect 'コンテナ役から、許可した標的に届く' yes srv 203.0.113.10
expect 'コンテナ役から、許可していないアドレスに届かない' no srv 203.0.113.11
expect 'コンテナ役から、LAN の機器に届かない' no srv 192.168.50.10
expect 'コンテナ役から、メタデータのアドレスに届かない' no srv 169.254.169.254
expect 'コンテナ役から、ホストのサービスに届かない' no srv 172.31.254.1
expect '外からコンテナ役への接続は、返事まで通る' yes tgt 172.31.254.2
expect 'ほかの機器どうしの通信は、変わらない' yes lan 203.0.113.10

if [ $# -gt 0 ]; then
  echo "--- コンテナ役の中で実行: $*"
  ip netns exec srv "$@" || fail=1
fi
exit $fail
