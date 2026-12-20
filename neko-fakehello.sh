#!/usr/bin/env bash
# neko-fakehello v1.0 - VLESS REALITY độc lập (không CDN) có gói ClientHello giả gửi trước gói thật.
# Chạy riêng, KHÔNG đụng neko-setup: dịch vụ, cổng, khoá và UUID riêng.
# Cần Xray có FinalMask (header-custom). Chạy: sudo bash neko-fakehello.sh   (xem -h)
set -Eeuo pipefail
trap 'echo "Lỗi ở dòng $LINENO (lệnh: $BASH_COMMAND)" >&2' ERR

VERSION="1.0"
SVC=neko-fakehello
DIR=/usr/local/etc/neko-fakehello
CONF=$DIR/config.json
ENVF=/root/neko-fakehello.env
LINKF=/root/neko-fakehello-link.txt
CLIENTF=/root/neko-fakehello-client.json
UNIT=/etc/systemd/system/$SVC.service

if [ -t 1 ]; then C_R=$'\033[31m'; C_G=$'\033[32m'; C_Y=$'\033[33m'; C_B=$'\033[1m'; C_0=$'\033[0m'; else C_R=; C_G=; C_Y=; C_B=; C_0=; fi
die()  { echo "${C_R}✗${C_0} $*" >&2; exit 1; }
ok()   { echo "  ${C_G}✔${C_0} $*"; }
warn() { echo "  ${C_Y}!${C_0} $*" >&2; }
info() { echo "  $*"; }

usage() {
  cat << EOF
neko-fakehello v$VERSION

  sudo bash neko-fakehello.sh              cài (hỏi vài mục, Enter = giá trị mặc định)
  sudo bash neko-fakehello.sh link         in lại link vless:// và đường dẫn JSON cho app
  sudo bash neko-fakehello.sh status       xem dịch vụ
  sudo bash neko-fakehello.sh test         tự kiểm tra: gói giả có đi trước gói thật và vẫn lên mạng được không
  sudo bash neko-fakehello.sh sni <tên>    đổi SNI của gói giả (vd www.speedtest.net), tạo lại link
  sudo bash neko-fakehello.sh uninstall    gỡ hoàn toàn

Biến môi trường (bỏ qua câu hỏi): NEKO_FH_ADDR, NEKO_FH_PORT, NEKO_FH_REAL_SNI, NEKO_FH_FAKE_SNI, NEKO_FH_NAME
EOF
}

# ------------------------------------------------------------------ Python dùng chung
# Một chương trình, nhiều lệnh con: hello | render | testcfg | relay
IFS= read -r -d '' PY <<'PYEOF' || true
import json, os, struct, sys, socket, threading, time, urllib.parse

def u16(n): return struct.pack(">H", n)
def u24(n): return struct.pack(">I", n)[1:]
def ext(t, body): return u16(t) + u16(len(body)) + body

def build_hello(sni, pad_to=517):
    rnd, sid, key = os.urandom(32), os.urandom(32), os.urandom(32)
    ciphers = [0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035]
    cs = b"".join(u16(c) for c in ciphers)
    name = sni.encode("ascii")
    e = [ext(0x0000, u16(len(name) + 3) + b"\x00" + u16(len(name)) + name),
         ext(0x0017, b""), ext(0xff01, b"\x00"),
         ext(0x000a, u16(8) + u16(0x001d) + u16(0x0017) + u16(0x0018) + u16(0x0019)),
         ext(0x000b, b"\x01\x00"), ext(0x0023, b"")]
    alpn = b"\x02h2" + b"\x08http/1.1"
    e.append(ext(0x0010, u16(len(alpn)) + alpn))
    e.append(ext(0x0005, b"\x01\x00\x00\x00\x00"))
    sb = b"".join(u16(s) for s in [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601])
    e.append(ext(0x000d, u16(len(sb)) + sb))
    e.append(ext(0x0012, b""))
    ks = u16(0x001d) + u16(32) + key
    e.append(ext(0x0033, u16(len(ks)) + ks))
    e.append(ext(0x002d, b"\x01\x01"))
    e.append(ext(0x002b, b"\x04\x03\x04\x03\x03"))
    body_noext = b"\x03\x03" + rnd + bytes([32]) + sid + u16(len(cs)) + cs + b"\x01\x00"
    exts = b"".join(e)
    total = 5 + 4 + len(body_noext) + 2 + len(exts)
    if total < pad_to - 4:
        exts += ext(0x0015, b"\x00" * (pad_to - total - 4))
    body = body_noext + u16(len(exts)) + exts
    hs = b"\x01" + u24(len(body)) + body
    return b"\x16\x03\x01" + u16(len(hs)) + hs

def sni_of(data, off=0):
    """(sni, độ dài record) của ClientHello bắt đầu ở off; (None, n) nếu record khác; (None, 0) nếu hỏng."""
    d = data[off:]
    if len(d) < 5 or d[0] != 0x16: return None, 0
    n = struct.unpack(">H", d[3:5])[0]
    rec = d[5:5 + n]
    if len(rec) < n: return None, 0
    if len(rec) < 4 or rec[0] != 1: return None, 5 + n
    try:
        p = 4 + 2 + 32
        p += 1 + rec[p]
        p += 2 + struct.unpack(">H", rec[p:p + 2])[0]
        p += 1 + rec[p]
        el = struct.unpack(">H", rec[p:p + 2])[0]; p += 2
        end = p + el
        while p + 4 <= end:
            t, l = struct.unpack(">HH", rec[p:p + 4]); p += 4
            if t == 0 and l >= 5:
                nl = struct.unpack(">H", rec[p + 3:p + 5])[0]
                return rec[p + 5:p + 5 + nl].decode("ascii", "replace"), 5 + n
            p += l
    except Exception:
        pass
    return None, 5 + n

def load_env(path):
    c = {}
    for line in open(path, encoding="utf-8"):
        line = line.rstrip("\n")
        if "=" in line and not line.startswith("#"):
            k, v = line.split("=", 1); c[k] = v
    return c

def finalmask(c):
    return {"tcp": [{"type": "header-custom", "settings": {"clients": [[{"delay": 0, "type": "hex", "packet": c["FAKE_HEX"]}]]}}]}

def stream(c):
    return {"network": "tcp", "security": "reality", "finalmask": finalmask(c)}

def server_cfg(c):
    st = stream(c)
    st["realitySettings"] = {"target": c["TARGET"], "serverNames": [c["REAL_SNI"]], "privateKey": c["PRIV"], "shortIds": [c["SID"]]}
    private = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10", "::1/128", "fc00::/7", "fe80::/10"]
    return {"log": {"loglevel": "warning"},
            "inbounds": [{"tag": "fh-reality", "listen": "0.0.0.0", "port": int(c["PORT"]), "protocol": "vless",
                          "settings": {"clients": [{"id": c["UUID"], "flow": "xtls-rprx-vision", "level": 0}], "decryption": "none"},
                          "streamSettings": st}],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}, {"tag": "block", "protocol": "blackhole"}],
            "routing": {"domainStrategy": "IPIfNonMatch", "rules": [{"type": "field", "ip": private, "outboundTag": "block"}]}}

def client_out(c, addr, port):
    st = stream(c)
    st["realitySettings"] = {"serverName": c["REAL_SNI"], "fingerprint": "chrome", "publicKey": c["PUB"], "shortId": c["SID"]}
    return {"tag": "proxy", "protocol": "vless",
            "settings": {"vnext": [{"address": addr, "port": int(port), "users": [{"id": c["UUID"], "encryption": "none", "flow": "xtls-rprx-vision"}]}]},
            "streamSettings": st}

def client_cfg(c):
    return {"log": {"loglevel": "warning"},
            "inbounds": [{"tag": "socks", "listen": "127.0.0.1", "port": 10808, "protocol": "socks", "settings": {"udp": True},
                          "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"], "routeOnly": True}},
                         {"tag": "http", "listen": "127.0.0.1", "port": 10809, "protocol": "http"}],
            "outbounds": [client_out(c, c["ADDR"], c["PORT"]), {"tag": "direct", "protocol": "freedom"}, {"tag": "block", "protocol": "blackhole"}],
            "routing": {"domainStrategy": "IPIfNonMatch", "rules": [{"type": "field", "ip": ["geoip:private"], "outboundTag": "direct"}]}}

def link(c):
    fm = json.dumps(finalmask(c), separators=(",", ":"))
    q = [("encryption", "none"), ("flow", "xtls-rprx-vision"), ("security", "reality"), ("sni", c["REAL_SNI"]), ("fp", "chrome"),
         ("pbk", c["PUB"]), ("sid", c["SID"]), ("type", "tcp"), ("headerType", "none"), ("fm", fm)]
    qs = "&".join(k + "=" + urllib.parse.quote(v, safe="") for k, v in q)
    return "vless://%s@%s:%s?%s#%s" % (c["UUID"], c["ADDR"], c["PORT"], qs, urllib.parse.quote(c["NAME"], safe=""))

def wr(path, text, mode):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w", encoding="utf-8") as f: f.write(text)
    os.chmod(path, mode)

def relay(listen_port, target_port, secs, outfile):
    """Chuyển tiếp TCP và ghi lại các ClientHello đầu tiên mà client gửi (theo thứ tự trên dây)."""
    state = {"conns": 0}
    def analyse(buf):
        seen, off = [], 0
        while off < len(buf) and len(seen) < 3:
            s, n = sni_of(buf, off)
            if n == 0: break
            seen.append({"sni": s, "bytes": n}); off += n
        return seen
    def pump(a, b, first):
        buf = b""
        try:
            while True:
                d = a.recv(65536)
                if not d: break
                b.sendall(d)
                if first and len(buf) < 8192:
                    buf += d
                    wr(outfile, json.dumps(analyse(buf)), 0o600)
        except Exception:
            pass
        finally:
            for s in (a, b):
                try: s.shutdown(socket.SHUT_RDWR)
                except Exception: pass
    def handle(cs):
        state["conns"] += 1; first = state["conns"] == 1
        try: ss = socket.create_connection(("127.0.0.1", target_port), timeout=5)
        except Exception: cs.close(); return
        threading.Thread(target=pump, args=(cs, ss, first), daemon=True).start()
        threading.Thread(target=pump, args=(ss, cs, False), daemon=True).start()
    ls = socket.socket(); ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind(("127.0.0.1", listen_port)); ls.listen(16); ls.settimeout(1)
    end = time.time() + secs
    while time.time() < end:
        try: cs, _ = ls.accept()
        except socket.timeout: continue
        handle(cs)

cmd = sys.argv[1]
if cmd == "hello":
    sni = sys.argv[2]
    h = build_hello(sni)
    assert sni_of(h)[0] == sni
    print(h.hex())
elif cmd == "render":
    c, out = load_env(sys.argv[2]), sys.argv[3]
    wr(out + "/config.json", json.dumps(server_cfg(c), indent=2, ensure_ascii=False) + "\n", 0o640)
    wr(out + "/client.json", json.dumps(client_cfg(c), indent=2, ensure_ascii=False) + "\n", 0o600)
    wr(out + "/link.txt", link(c) + "\n", 0o600)
elif cmd == "testcfg":
    c, out, relay_port, socks_port = load_env(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5]
    cfg = {"log": {"loglevel": "warning"},
           "inbounds": [{"tag": "socks", "listen": "127.0.0.1", "port": int(socks_port), "protocol": "socks", "settings": {"udp": False}}],
           "outbounds": [client_out(c, "127.0.0.1", relay_port)]}
    wr(out, json.dumps(cfg, indent=2) + "\n", 0o600)
elif cmd == "relay":
    relay(int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4]), sys.argv[5])
PYEOF
py() { python3 -I -c "$PY" "$@"; }

# ------------------------------------------------------------------ tiện ích
need_root() { [ "$(id -u)" = 0 ] || die "Hãy chạy bằng root (sudo bash $0)"; }
have_tty() { (: </dev/tty) 2>/dev/null; }
ask() {   # ask <biến> <câu hỏi> <mặc định> : env NEKO_FH_* đã đặt thì không hỏi
  local var=$1 q=$2 def=$3 ans=""
  if [ -n "${!var:-}" ]; then return 0; fi
  if have_tty; then read -r -p "  ▸ $q [$def]: " ans </dev/tty || ans=""; fi
  ans=${ans#"${ans%%[![:space:]]*}"}; ans=${ans%"${ans##*[![:space:]]}"}
  printf -v "$var" '%s' "${ans:-$def}"
}
valid_host() { [[ $1 =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ && $1 == *.* ]]; }
xray_bin() {
  local b; b=$(command -v xray 2>/dev/null || true)
  [ -n "$b" ] || for b in /usr/local/bin/xray /usr/bin/xray; do [ -x "$b" ] && break; b=""; done
  printf '%s' "$b"
}
XOUT=""
xray_test() {   # xray_test <xray> <cấu hình>: 0 nếu hợp lệ, XOUT giữ lỗi
  local out
  if out=$("$1" run -test -config "$2" 2>&1); then return 0; fi
  if grep -qiE 'unknown (command|flag)|flag provided but not defined' <<< "$out"; then
    if out=$("$1" -test -config "$2" 2>&1); then return 0; fi
  fi
  XOUT=$out; return 1
}
envget() { grep -m1 "^$1=" "$ENVF" 2>/dev/null | cut -d= -f2- || true; }
port_free() { [ -z "$(ss -ltnH "sport = :$1" 2>/dev/null || true)" ]; }
svc_state() { systemctl is-active "$SVC" 2>/dev/null || true; }

# ------------------------------------------------------------------ cài đặt
do_install() {
  need_root
  command -v python3 >/dev/null || die "Cần python3 (apt install python3)"
  command -v openssl >/dev/null || die "Cần openssl (apt install openssl)"
  command -v curl    >/dev/null || die "Cần curl (apt install curl)"
  if [ -f "$ENVF" ]; then die "Đã cài rồi ($ENVF). Xem link: $0 link | gỡ: $0 uninstall"; fi
  local xb; xb=$(xray_bin)
  if [ -z "$xb" ]; then
    warn "Chưa có Xray trên VPS này."
    local a=""; if have_tty; then read -r -p "  ▸ Cài Xray bằng trình cài chính thức của XTLS? Gõ y để cài: " a </dev/tty || a=""; fi
    case ${a,,} in y|yes) ;; *) die "Cần Xray. Cài bằng neko-setup (nekomenu > 9) hoặc chạy lại và gõ y." ;; esac
    local t; t=$(mktemp)
    curl -fsSL -m 60 -o "$t" https://github.com/XTLS/Xray-install/raw/main/install-release.sh || { rm -f "$t"; die "Không tải được trình cài Xray"; }
    bash "$t" install >/dev/null 2>&1 || { rm -f "$t"; die "Trình cài Xray báo lỗi"; }
    rm -f "$t"; xb=$(xray_bin); [ -n "$xb" ] || die "Cài Xray xong nhưng không tìm thấy lệnh xray"
  fi
  ok "Xray: $("$xb" version 2>/dev/null | head -1 | awk '{print $1" "$2}')"

  echo; echo "${C_B}Thông tin cấu hình${C_0} (Enter = giữ mặc định)"
  local pubip=""
  pubip=$(curl -4fsS -m 8 https://api.ipify.org 2>/dev/null || true)
  ask NEKO_FH_ADDR "Địa chỉ (IP hoặc tên miền mây XÁM) khách sẽ kết nối" "${pubip:-nhập IP của VPS}"
  ask NEKO_FH_PORT "Cổng" "8443"
  ask NEKO_FH_REAL_SNI "SNI/trang đích của REALITY (phải là trang thật hỗ trợ TLS 1.3 và h2)" "www.microsoft.com"
  ask NEKO_FH_FAKE_SNI "SNI của gói GIẢ (trang 'sạch' mà DPI cho qua)" "www.speedtest.net"
  ask NEKO_FH_NAME "Tên cấu hình hiện trong app" "Neko FakeHello"
  [[ $NEKO_FH_PORT =~ ^[0-9]{2,5}$ ]] && [ "$NEKO_FH_PORT" -ge 1 ] && [ "$NEKO_FH_PORT" -le 65535 ] || die "Cổng không hợp lệ"
  port_free "$NEKO_FH_PORT" || die "Cổng $NEKO_FH_PORT đang được dùng (xem: ss -ltnp | grep :$NEKO_FH_PORT). Chọn cổng khác."
  valid_host "$NEKO_FH_REAL_SNI" || die "SNI REALITY không hợp lệ: $NEKO_FH_REAL_SNI"
  valid_host "$NEKO_FH_FAKE_SNI" || die "SNI gói giả không hợp lệ: $NEKO_FH_FAKE_SNI"
  [[ $NEKO_FH_ADDR =~ ^[A-Za-z0-9.:-]+$ ]] || die "Địa chỉ không hợp lệ: $NEKO_FH_ADDR"
  [[ $NEKO_FH_NAME != *$'\n'* && $NEKO_FH_NAME != *=* ]] || die "Tên không được có dấu = hoặc xuống dòng"

  local rt
  rt=$(timeout 10 openssl s_client -connect "$NEKO_FH_REAL_SNI:443" -servername "$NEKO_FH_REAL_SNI" -tls1_3 -alpn h2 </dev/null 2>/dev/null || true)
  [[ $rt == *"TLSv1.3"* ]] || warn "$NEKO_FH_REAL_SNI không bắt tay được TLS 1.3 từ VPS này, REALITY sẽ lỗi. Nên chọn trang khác."
  [[ ${rt,,} == *"alpn protocol: h2"* ]] || warn "$NEKO_FH_REAL_SNI không báo h2, nên chọn trang có hỗ trợ h2."

  local keys priv pub uuid sid hex
  keys=$("$xb" x25519)
  priv=$(awk -F': *' '/^Private ?[Kk]ey/{print $2}' <<< "$keys")
  pub=$(awk -F': *' '/Public ?[Kk]ey|^Password/{print $2}' <<< "$keys" | head -1)
  [ -n "$priv" ] && [ -n "$pub" ] || die "Không đọc được khoá x25519 từ '$xb x25519'"
  uuid=$("$xb" uuid 2>/dev/null || cat /proc/sys/kernel/random/uuid)
  sid=$(openssl rand -hex 8)
  hex=$(py hello "$NEKO_FH_FAKE_SNI")

  local work; work=$(mktemp -d); chmod 700 "$work"
  # shellcheck disable=SC2064
  trap "rm -rf '$work'" EXIT
  ( umask 077
    { printf 'ADDR=%s\nPORT=%s\nREAL_SNI=%s\nTARGET=%s:443\nFAKE_SNI=%s\nNAME=%s\n' "$NEKO_FH_ADDR" "$NEKO_FH_PORT" "$NEKO_FH_REAL_SNI" "$NEKO_FH_REAL_SNI" "$NEKO_FH_FAKE_SNI" "$NEKO_FH_NAME"
      printf 'UUID=%s\nPRIV=%s\nPUB=%s\nSID=%s\nFAKE_HEX=%s\n' "$uuid" "$priv" "$pub" "$sid" "$hex"; } > "$work/env"
  )
  py render "$work/env" "$work"
  if ! xray_test "$xb" "$work/config.json"; then
    echo "${C_R}✗ Xray không nhận cấu hình:${C_0}" >&2; printf '%s\n' "$XOUT" | tail -n 8 | sed 's/^/    /' >&2
    die "Có thể Xray quá cũ (chưa có FinalMask header-custom). Cập nhật: nekomenu > 10, hoặc cài bản mới nhất từ github.com/XTLS/Xray-core. Chưa cài gì."
  fi
  ok "Xray chấp nhận cấu hình (kiểm tra xray -test)"

  local grp=nogroup; getent group nogroup >/dev/null || grp=nobody
  install -d -m 750 -o root -g "$grp" "$DIR"
  install -m 640 -o root -g "$grp" "$work/config.json" "$CONF"
  install -m 600 "$work/env" "$ENVF"
  install -m 600 "$work/client.json" "$CLIENTF"
  install -m 600 "$work/link.txt" "$LINKF"
  cat > "$UNIT" << UNITEOF
[Unit]
Description=Neko FakeHello (Xray VLESS REALITY, gói ClientHello giả)
After=network-online.target
Wants=network-online.target

[Service]
User=nobody
Group=$grp
ExecStart=$xb run -config $CONF
Restart=on-failure
RestartSec=3
LimitNOFILE=1048576
NoNewPrivileges=true
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
UNITEOF
  systemctl daemon-reload
  systemctl enable --now "$SVC" >/dev/null 2>&1 || true
  sleep 2
  if [ "$(svc_state)" != active ]; then
    echo "${C_R}✗ Dịch vụ không chạy:${C_0}" >&2; journalctl -u "$SVC" -n 15 --no-pager 2>&1 | sed 's/^/    /' >&2
    die "Xem lỗi ở trên. Gỡ để làm lại: sudo bash $0 uninstall"
  fi
  ok "Dịch vụ $SVC đang chạy (cổng $NEKO_FH_PORT)"
  if command -v ufw >/dev/null && [[ $(ufw status 2>/dev/null || true) == *"Status: active"* ]]; then
    ufw allow "$NEKO_FH_PORT/tcp" comment "$SVC" >/dev/null 2>&1 && ok "Đã mở cổng $NEKO_FH_PORT/tcp trong ufw"
  else
    info "Nhớ mở cổng $NEKO_FH_PORT/tcp ở tường lửa của nhà cung cấp VPS (nếu có)."
  fi
  print_result
}

print_result() {
  echo
  echo "${C_B}===== LINK CHO APP =====${C_0}"
  cat "$LINKF"
  echo
  echo "Gói giả: SNI $(envget FAKE_SNI) | REALITY: SNI $(envget REAL_SNI) | cổng $(envget PORT)"
  echo "JSON đầy đủ cho app nhập cấu hình tay (v2rayNG: Cấu hình tuỳ chỉnh): $CLIENTF"
  echo "${C_Y}Link có tham số fm (FinalMask). App không đọc fm sẽ kết nối thất bại vì server bắt buộc gói giả: dùng file JSON hoặc app lõi Xray mới.${C_0}"
  echo "Kiểm tra trên VPS: sudo bash $0 test"
}

# ------------------------------------------------------------------ test
do_test() {
  need_root
  [ -f "$ENVF" ] || die "Chưa cài. Chạy: sudo bash $0"
  local xb port rp sp tmp rc pid rpid code
  xb=$(xray_bin); [ -n "$xb" ] || die "Không tìm thấy xray"
  [ "$(svc_state)" = active ] || die "Dịch vụ $SVC không chạy (systemctl status $SVC)"
  port=$(envget PORT)
  rp=$((20000 + RANDOM % 20000)); sp=$((rp + 1))
  tmp=$(mktemp -d); chmod 700 "$tmp"
  py testcfg "$ENVF" "$tmp/client.json" "$rp" "$sp"
  info "Dựng đường thử: app giả lập -> bộ ghi gói (cổng $rp) -> server $SVC (cổng $port)"
  py relay "$rp" "$port" 40 "$tmp/seen.json" > /dev/null 2>&1 & rpid=$!
  "$xb" run -config "$tmp/client.json" > "$tmp/client.log" 2>&1 & pid=$!
  sleep 3
  code=$(curl -sS -m 20 -o /dev/null -w '%{http_code}' -x "socks5h://127.0.0.1:$sp" https://www.gstatic.com/generate_204 2>"$tmp/curl.err" || true)
  sleep 1
  kill "$pid" "$rpid" 2>/dev/null || true
  wait "$pid" "$rpid" 2>/dev/null || true
  rc=0
  if [ -s "$tmp/seen.json" ]; then
    echo "  Các ClientHello đầu tiên client gửi lên dây, theo thứ tự:"
    python3 -I -c 'import json,sys
for i, x in enumerate(json.load(open(sys.argv[1])), 1): print("    #%d  SNI = %s  (%d byte)" % (i, x["sni"], x["bytes"]))' "$tmp/seen.json"
    local first; first=$(python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d[0]["sni"] if d else "")' "$tmp/seen.json")
    if [ "$first" = "$(envget FAKE_SNI)" ]; then ok "Gói đầu tiên trên dây mang SNI giả ($first)"
    else echo "  ${C_R}✗${C_0} Gói đầu tiên KHÔNG phải SNI giả (là '$first')"; rc=1; fi
  else
    echo "  ${C_R}✗${C_0} Không bắt được gói nào: client không kết nối tới được bộ ghi"; rc=1
  fi
  if [ "$code" = 204 ]; then ok "Đi qua server và ra internet được (HTTP 204)"
  else
    echo "  ${C_R}✗${C_0} Không ra được internet qua server (mã '$code')"; rc=1
    echo "    Nhật ký client thử:"; tail -n 6 "$tmp/client.log" 2>/dev/null | sed 's/^/      /'
    echo "    Nhật ký server:";   journalctl -u "$SVC" -n 6 --no-pager 2>&1 | sed 's/^/      /'
    echo "    Gợi ý: Xray quá cũ hoặc không hỗ trợ header-custom ở phía server; trang đích REALITY không vào được từ VPS; cổng bị chặn."
  fi
  rm -rf "$tmp"
  [ "$rc" = 0 ] && echo "${C_G}ĐẠT${C_0}: server bỏ gói giả và vẫn phục vụ bình thường." || echo "${C_R}CHƯA ĐẠT${C_0}"
  return "$rc"
}

do_status() {
  [ -f "$ENVF" ] || die "Chưa cài. Chạy: sudo bash $0"
  echo "  Dịch vụ : $(svc_state) ($SVC)"
  echo "  Cổng    : $(envget PORT)   Địa chỉ: $(envget ADDR)"
  echo "  SNI gói giả: $(envget FAKE_SNI)   SNI REALITY: $(envget REAL_SNI)"
  local xb; xb=$(xray_bin); [ -z "$xb" ] || echo "  Xray    : $("$xb" version 2>/dev/null | head -1 | awk '{print $1" "$2}')"
  echo "  Link    : $LINKF   JSON: $CLIENTF"
}

do_link() { [ -f "$LINKF" ] || die "Chưa cài. Chạy: sudo bash $0"; print_result; }

do_sni() {
  need_root
  [ -f "$ENVF" ] || die "Chưa cài. Chạy: sudo bash $0"
  local sni=${1:-}; valid_host "$sni" || die "Dùng: $0 sni <tên miền>, ví dụ: $0 sni www.speedtest.net"
  local xb work hex grp=nogroup; xb=$(xray_bin); getent group nogroup >/dev/null || grp=nobody
  [ -n "$xb" ] || die "Không tìm thấy xray"
  work=$(mktemp -d); chmod 700 "$work"
  # shellcheck disable=SC2064
  trap "rm -rf '$work'" EXIT
  hex=$(py hello "$sni")
  ( umask 077; grep -v '^FAKE_SNI=\|^FAKE_HEX=' "$ENVF" > "$work/env"; printf 'FAKE_SNI=%s\nFAKE_HEX=%s\n' "$sni" "$hex" >> "$work/env" )
  py render "$work/env" "$work"
  xray_test "$xb" "$work/config.json" || { printf '%s\n' "$XOUT" | tail -n 6 >&2; die "Xray không nhận cấu hình mới, giữ nguyên bản cũ"; }
  install -m 640 -o root -g "$grp" "$work/config.json" "$CONF"
  install -m 600 "$work/env" "$ENVF"; install -m 600 "$work/client.json" "$CLIENTF"; install -m 600 "$work/link.txt" "$LINKF"
  systemctl restart "$SVC"; sleep 2
  [ "$(svc_state)" = active ] && ok "Đã đổi SNI gói giả sang $sni, dịch vụ chạy lại. Khách cần nhập link mới." || die "Dịch vụ không chạy lại được: journalctl -u $SVC -n 20"
  print_result
}

do_uninstall() {
  need_root
  local a=""
  if have_tty; then read -r -p "  ▸ Gỡ $SVC và xoá khoá, UUID, link? Gõ y để gỡ: " a </dev/tty || a=""; else a=y; fi
  case ${a,,} in y|yes) ;; *) echo "  Đã huỷ"; return 0 ;; esac
  local port; port=$(envget PORT)
  systemctl disable --now "$SVC" >/dev/null 2>&1 || true
  rm -f "$UNIT"; systemctl daemon-reload || true
  if [[ $port =~ ^[0-9]+$ ]] && command -v ufw >/dev/null; then ufw delete allow "$port/tcp" >/dev/null 2>&1 || true; fi
  rm -f "$CONF" "$ENVF" "$LINKF" "$CLIENTF"
  rmdir "$DIR" 2>/dev/null || true
  ok "Đã gỡ $SVC. Xray và neko-setup không bị đụng tới."
}

case ${1:-install} in
  install|"") do_install ;;
  link)       do_link ;;
  status)     do_status ;;
  test)       do_test ;;
  sni)        do_sni "${2:-}" ;;
  uninstall)  do_uninstall ;;
  -h|--help|help) usage ;;
  *) usage; exit 1 ;;
esac
