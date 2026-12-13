#!/usr/bin/env bash
#
# xray-defense.sh — единый центр управления защитой VLESS-ноды.
#
#   Разделы:
#     1) CrowdSec Xray protection (парсер + сценарии флуда/спама)
#     2) SYN guard (iptables hashlimit) — с проверкой и автовосстановлением
#     3) XDP SYN guard (eBPF) — с проверкой сетевой карты и режимом native/generic
#     4) Сводка блокировок
#     5) SSH brute-force (CrowdSec)
#     6) conntrack-лимит на IP (L4)
#     7) GeoIP — блокировка стран (L3 + L7)
#     8) Antiscanner (сканеры/гос-сети)
#     9) Логи дропов / топ атакующих
#    10) Общий белый список (Whitelist) — действует на ВСЕ модули выше
#    11) Защищаемые порты (TCP) — единый список для всех L3/L4-модулей
#    12) Обновление скрипта с GitHub
#    13) Полное удаление xray-defense
#
# Запуск:  sudo bash xray-defense.sh  (после первого запуска: xray-defense)
#
set -uo pipefail   # НЕ -e: меню должно переживать ошибки отдельных команд

# ============================ КОНФИГ ========================================
SCRIPT_VERSION="3.4.0"
UPDATE_REPO="highAnge/xray-defense"
UPDATE_BRANCH="main"
UPDATE_URL="https://raw.githubusercontent.com/${UPDATE_REPO}/${UPDATE_BRANCH}/xray-defense.sh"

CONFIG_DIR="/opt/xray-defense"
INSTALLED_SCRIPT="$CONFIG_DIR/xray-defense.sh"
BIN_WRAPPER="/usr/local/bin/xray-defense"
CONFIG_FILE="$CONFIG_DIR/menu.conf"
WHITELIST_FILE="$CONFIG_DIR/whitelist.txt"
WL_HELPER="$CONFIG_DIR/whitelist-ipset.sh"
PORTS_HELPER="$CONFIG_DIR/ports-iptables.sh"
CS_WL_FILE="/etc/crowdsec/parsers/s02-enrich/xray-whitelist.yaml"

XDP_DIR="$CONFIG_DIR/xdp-synguard"
IPT_DIR="$CONFIG_DIR/syn-guard"
CONNLIMIT_DIR="$CONFIG_DIR/connlimit"
GEOIP_DIR="$CONFIG_DIR/geoip-l3"
SCANNER_DIR="$CONFIG_DIR/scanner-guard"
LOG_PATH="/var/log/remnanode/access.log"

# значения по умолчанию (перекрываются из CONFIG_FILE)
PORTS="443"               # защищаемые TCP-порты через запятую (напр. 443,8443)
PORT="443"                # устаревшее поле (синхронизируется с первым портом из PORTS)
IPT_THRESHOLD=50          # iptables: SYN/сек на один IP
IPT_BURST=200
XDP_THRESHOLD=100         # XDP: SYN/сек на один IP
XRAY_FLOOD_CAP=700        # capacity для xray-target-flood
XRAY_SMTP_CAP=5           # capacity для xray-smtp-abuse
GEOBLOCK_COUNTRIES=""     # ISO-коды стран для блокировки, через запятую (напр. CN,IN)
CONNLIMIT=400             # макс одновременных соединений с одного IP (conntrack)
SCANNER_LISTS=""          # включённые блок-листы сканеров: antiscanner,gov
DROP_LOG=0                # логировать дропы firewall-слоёв (geo/antiscanner)

IFACE="$(ip -4 route show default 2>/dev/null | awk '{print $5; exit}')"
[[ -z "$IFACE" ]] && IFACE="$(ip route get 1.1.1.1 2>/dev/null | grep -oP 'dev \K\S+' | head -1 || true)"
[[ -z "$IFACE" ]] && IFACE="ens3"

# ============================ ЦВЕТА/УТИЛИТЫ ==================================
B="\033[1m"; G="\033[1;32m"; R="\033[1;31m"; Y="\033[1;33m"; C="\033[1;36m"; N="\033[0m"

trap 'echo; echo -e "${R}Прервано пользователем.${N}"; exit 130' INT

die()   { echo -e "${R}ОШИБКА:${N} $*" >&2; }
ok()    { echo -e "${G}✔${N} $*"; }
warn()  { echo -e "${Y}!${N} $*"; }
pause() { echo; read -rp "Нажми Enter, чтобы вернуться в меню..."; }
confirm() { local p="${1:-Продолжить?}"; read -rp "$p [y/N] " a; [[ "$a" =~ ^[Yy]$ ]]; }

# валидированный ввод числа: read_num "промпт" "$текущее" [макс] ; результат в $NUM
NUM=""
read_num() {
    local v
    read -rp "$1 [$2]: " v
    if [[ -z "$v" ]]; then NUM="$2"; return 0; fi
    if [[ "$v" =~ ^[0-9]+$ ]] && (( 10#$v >= 1 && 10#$v <= ${3:-4294967295} )); then
        NUM="$((10#$v))"; return 0
    fi
    warn "некорректное значение «$v» — оставлено $2"; NUM="$2"; return 1
}

valid_port() {
    [[ "$1" =~ ^[0-9]+$ ]] && (( 10#$1 >= 1 && 10#$1 <= 65535 ))
}

normalize_ports() {
    local raw="${1:-}" out="" tok p
    local -a toks=()
    raw="${raw//,/ }"
    read -ra toks <<< "$raw"
    (( ${#toks[@]} == 0 )) && return 0
    for tok in "${toks[@]}"; do
        tok="${tok%\"}"; tok="${tok#\"}"
        tok="${tok%\'}"; tok="${tok#\'}"
        valid_port "$tok" || continue
        p="$((10#$tok))"
        [[ ",$out," == *",$p,"* ]] && continue
        out="${out:+$out,}$p"
    done
    echo "$out"
}

ports_count() {
    local -a arr=()
    IFS=',' read -ra arr <<< "$PORTS"
    echo "${#arr[@]}"
}

ports_has() {
    local target="$1"
    valid_port "$target" || return 1
    [[ ",$PORTS," == *",$((10#$target)),"* ]]
}

detect_ssh_ports() {
    local p=""
    local -a raw=()
    if [[ -n "${SSH_CONNECTION:-}" ]]; then
        p="$(awk '{print $4}' <<< "$SSH_CONNECTION" 2>/dev/null || true)"
        valid_port "$p" && raw+=("$((10#$p))")
    fi
    if [[ -f /etc/ssh/sshd_config ]]; then
        while read -r p; do
            valid_port "$p" && raw+=("$((10#$p))")
        done < <(grep -hEi '^[[:space:]]*Port[[:space:]]+[0-9]+' \
            /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null | awk '{print $2}')
    fi
    (( ${#raw[@]} == 0 )) && raw=(22)
    printf '%s\n' "${raw[@]}" | sort -un
}

confirm_ssh_ports() {
    local new_csv="$1" old_csv="$2" sp
    local -a ssh_ports=() risky=()
    while read -r sp; do
        [[ -n "$sp" ]] && ssh_ports+=("$sp")
    done < <(detect_ssh_ports)
    if (( ${#ssh_ports[@]} > 0 )); then
        for sp in "${ssh_ports[@]}"; do
            if [[ ",$new_csv," == *",$sp,"* && ",$old_csv," != *",$sp,"* ]]; then
                risky+=("$sp")
            fi
        done
    fi
    (( ${#risky[@]} == 0 )) && return 0
    warn "Порт(ы) ${risky[*]} используются для SSH — GeoIP L3 / Antiscanner / connlimit могут отрезать доступ."
    warn "Перед добавлением убедись, что твой IP внесён в общий белый список (п. 10)."
    confirm "Точно добавить SSH-порт(ы) ${risky[*]} в общий список?"
}

# валидированный ввод списка TCP-портов: read_ports_prompt "промпт" "$текущие" ; результат в $PORTS_RES
PORTS_RES=""
read_ports_prompt() {
    local prompt="$1" current="$2" raw out="" tok p
    local -a toks=()
    read -rp "$prompt [$current]: " raw
    if [[ -z "$raw" ]]; then
        PORTS_RES="$current"
        return 0
    fi
    raw="${raw//,/ }"
    read -ra toks <<< "$raw"
    if (( ${#toks[@]} > 0 )); then
        for tok in "${toks[@]}"; do
            if ! valid_port "$tok"; then
                warn "некорректный порт — пропущен: $tok"
                continue
            fi
            p="$((10#$tok))"
            [[ ",$out," == *",$p,"* ]] && continue
            out="${out:+$out,}$p"
        done
    fi
    if [[ -z "$out" ]]; then
        warn "не указано ни одного корректного порта — оставлено $current"
        PORTS_RES="$current"
        return 1
    fi
    if ! confirm_ssh_ports "$out" "$current"; then
        warn "изменение портов отменено — оставлено $current"
        PORTS_RES="$current"
        return 1
    fi
    PORTS_RES="$out"
    return 0
}

ensure_syncookies() {
    local f=/etc/sysctl.d/99-syn-hardening.conf
    if [[ ! -f "$f" ]]; then
        cat > "$f" <<EOF
# --- SYN-flood защита ---
net.ipv4.tcp_syncookies = 1
net.ipv4.tcp_max_syn_backlog = 4096
net.ipv4.tcp_synack_retries = 2
net.ipv4.tcp_syn_retries = 3
# Очередь принятых, но не обработанных соединений
net.core.somaxconn = 4096
net.core.netdev_max_backlog = 16384
# Быстрее освобождать отмершие соединения
net.ipv4.tcp_fin_timeout = 15
EOF
        sysctl --system >/dev/null 2>&1
        ok "syncookies включены и зафиксированы в $f (защита от спуфнутого SYN-флуда)"
    elif [[ "$(sysctl -n net.ipv4.tcp_syncookies 2>/dev/null)" != "1" ]]; then
        sysctl --system >/dev/null 2>&1
        ok "syncookies переприменены из $f"
    fi
}

# безопасная проверка конфига CrowdSec через временный файл с уникальным именем (анти-symlink)
cs_test() {
    local t rc
    t="$(mktemp /tmp/cs-test.XXXXXX)" || return 1
    if crowdsec -t >"$t" 2>&1; then rc=0; else rc=1; cat "$t" >&2; fi
    rm -f "$t"
    return $rc
}

# строгая валидация IPv4 (октеты <=255, маска 1..32) и IPv6 (маска 1..128)
valid_ip() {
    local ip="$1" o n pfx
    if [[ "$ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}(/[0-9]{1,2})?$ ]]; then
        IFS='./' read -ra o <<< "$ip"
        for n in "${o[@]:0:4}"; do (( 10#$n <= 255 )) || return 1; done
        if [[ -n "${o[4]:-}" ]]; then
            (( 10#${o[4]} >= 1 && 10#${o[4]} <= 32 )) || return 1
        fi
        return 0
    fi
    if [[ "$ip" == *:* && "$ip" =~ ^[0-9a-fA-F:]+(/[0-9]{1,3})?$ ]]; then
        if [[ "$ip" == */* ]]; then
            pfx="${ip#*/}"
            (( 10#$pfx >= 1 && 10#$pfx <= 128 )) || return 1
        fi
        return 0
    fi
    return 1
}

is_ipv4() {
    [[ "$1" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}(/[0-9]{1,2})?$ ]]
}

need_root() {
    if [[ $EUID -ne 0 ]]; then die "Запусти от root:  sudo bash $0"; exit 1; fi
}

load_conf() {
    [[ -f "$CONFIG_FILE" ]] || return 0
    local key val has_ports=0 has_port=0 raw_ports="" raw_port=""
    while IFS='=' read -r key val; do
        key="${key// /}"
        [[ -z "$key" || "$key" == \#* ]] && continue
        case "$key" in
            PORTS|PORT|IPT_THRESHOLD|IPT_BURST|XDP_THRESHOLD|XRAY_FLOOD_CAP|XRAY_SMTP_CAP|IFACE|GEOBLOCK_COUNTRIES|CONNLIMIT|SCANNER_LISTS|DROP_LOG) ;;
            *) continue ;;
        esac
        val="${val%\"}"; val="${val#\"}"
        if [[ "$key" == "PORTS" ]]; then
            has_ports=1; raw_ports="$val"
        elif [[ "$key" == "PORT" ]]; then
            has_port=1; raw_port="$val"
        else
            printf -v "$key" '%s' "$val"
        fi
    done < "$CONFIG_FILE"

    local norm=""
    if (( has_ports == 1 )); then
        norm="$(normalize_ports "$raw_ports")"
    fi
    if [[ -z "$norm" ]] && (( has_port == 1 )); then
        norm="$(normalize_ports "$raw_port")"
    fi
    PORTS="${norm:-443}"
    PORT="${PORTS%%,*}"
}

save_conf() {
    local norm
    norm="$(normalize_ports "$PORTS")"
    PORTS="${norm:-443}"
    PORT="${PORTS%%,*}"
    mkdir -p "$CONFIG_DIR"; chmod 700 "$CONFIG_DIR"
    cat > "$CONFIG_FILE" <<EOF
PORTS="$PORTS"
PORT="$PORT"
IPT_THRESHOLD="$IPT_THRESHOLD"
IPT_BURST="$IPT_BURST"
XDP_THRESHOLD="$XDP_THRESHOLD"
XRAY_FLOOD_CAP="$XRAY_FLOOD_CAP"
XRAY_SMTP_CAP="$XRAY_SMTP_CAP"
IFACE="$IFACE"
GEOBLOCK_COUNTRIES="$GEOBLOCK_COUNTRIES"
CONNLIMIT="$CONNLIMIT"
SCANNER_LISTS="$SCANNER_LISTS"
DROP_LOG="$DROP_LOG"
EOF
    chmod 600 "$CONFIG_FILE"
}

# ============================ ОБЩИЙ БЕЛЫЙ СПИСОК =============================
write_whitelist_helper() {
    mkdir -p "$CONFIG_DIR"; chmod 700 "$CONFIG_DIR"
    cat > "$WL_HELPER" <<'WLH_EOF'
#!/usr/bin/env bash
# Атомарная синхронизация /opt/xray-defense/whitelist.txt -> ipset xray_whitelist (IPv4)
set -uo pipefail
WL_FILE="/opt/xray-defense/whitelist.txt"
command -v ipset >/dev/null 2>&1 || exit 0
exec 9>/run/xray-defense-wl.lock
flock -w 10 9 || true
{
    echo "create xray_whitelist hash:net family inet"
    echo "create xray_whitelist_tmp hash:net family inet"
    echo "flush xray_whitelist_tmp"
    if [[ -f "$WL_FILE" ]]; then
        sed 's/#.*//' "$WL_FILE" | awk '{print $1}' \
          | grep -E '^[0-9]{1,3}(\.[0-9]{1,3}){3}(/[0-9]{1,2})?$' \
          | while read -r ip; do
              echo "add xray_whitelist_tmp $ip"
            done
    fi
    echo "swap xray_whitelist_tmp xray_whitelist"
    echo "destroy xray_whitelist_tmp"
} | ipset restore -exist
WLH_EOF
    chmod 700 "$WL_HELPER"
}

init_whitelist() {
    mkdir -p "$CONFIG_DIR"; chmod 700 "$CONFIG_DIR"
    write_whitelist_helper
    if [[ ! -f "$WHITELIST_FILE" ]]; then
        cat > "$WHITELIST_FILE" <<'EOF'
# Общий белый список xray-defense (действует на все разделы защиты)
# Формат: по одному IP или CIDR на строку, можно с комментарием:
#   1.2.3.4 # Мой домашний IP
#   10.0.0.0/8 # Внутренняя сеть
EOF
        chmod 600 "$WHITELIST_FILE"
        # Миграция из старого CrowdSec whitelist (без плейсхолдеров 203.0.113.x)
        if [[ -f "$CS_WL_FILE" ]]; then
            local ip
            while read -r ip; do
                [[ -z "$ip" || "$ip" == 203.0.113.* ]] && continue
                if valid_ip "$ip" && ! whitelist_has "$ip"; then
                    echo "$ip # migrated" >> "$WHITELIST_FILE"
                fi
            done < <(grep -oP '(?<=- ")[0-9a-fA-F.:/]+(?=")' "$CS_WL_FILE" 2>/dev/null || true)
        fi
    fi
}

# Возвращает чистые валидные IP/CIDR из WHITELIST_FILE (по одному на строку)
whitelist_entries() {
    [[ -f "$WHITELIST_FILE" ]] || return 0
    local ip
    while read -r ip; do
        [[ -z "$ip" ]] && continue
        valid_ip "$ip" && echo "$ip"
    done < <(sed 's/#.*//' "$WHITELIST_FILE" | awk '{print $1}')
}

whitelist_count() {
    whitelist_entries | wc -l | tr -d ' '
}

whitelist_has() {
    local target="$1" ip
    while read -r ip; do
        [[ "$ip" == "$target" ]] && return 0
    done < <(whitelist_entries)
    return 1
}

sync_whitelist_crowdsec() {
    command -v cscli >/dev/null 2>&1 || return 0
    [[ -d /etc/crowdsec ]] || return 0
    mkdir -p /etc/crowdsec/parsers/s02-enrich

    local ips=() cidrs=() entry
    while read -r entry; do
        [[ -z "$entry" ]] && continue
        if [[ "$entry" == */* ]]; then
            cidrs+=("$entry")
        else
            ips+=("$entry")
        fi
    done < <(whitelist_entries)

    if (( ${#ips[@]} == 0 && ${#cidrs[@]} == 0 )); then
        if [[ -f "$CS_WL_FILE" ]]; then
            rm -f "$CS_WL_FILE"
            cs_test >/dev/null 2>&1 && (systemctl reload crowdsec 2>/dev/null || systemctl restart crowdsec 2>/dev/null)
        fi
        return 0
    fi

    {
        echo 'name: custom/xray-whitelist'
        echo 'description: "Global whitelist managed by xray-defense.sh"'
        echo 'whitelist:'
        echo '  reason: "xray-defense global whitelist"'
        if (( ${#ips[@]} > 0 )); then
            echo '  ip:'
            for entry in "${ips[@]}"; do echo "    - \"$entry\""; done
        fi
        if (( ${#cidrs[@]} > 0 )); then
            echo '  cidr:'
            for entry in "${cidrs[@]}"; do echo "    - \"$entry\""; done
        fi
    } > "$CS_WL_FILE"

    if cs_test; then
        systemctl reload crowdsec 2>/dev/null || systemctl restart crowdsec 2>/dev/null
        return 0
    else
        warn "CrowdSec: ошибка проверки конфига после обновления whitelist"
        return 1
    fi
}

unban_in_crowdsec() {
    command -v cscli >/dev/null 2>&1 || return 0
    local entry="$1"
    if [[ "$entry" == */* ]]; then
        cscli decisions delete -r "$entry" >/dev/null 2>&1 || true
    else
        cscli decisions delete -i "$entry" >/dev/null 2>&1 || true
    fi
}

sync_whitelist_xdp() {
    [[ "$(xdp_mode)" == "off" ]] && return 0
    if [[ -x "$XDP_DIR/xdp_wl_sync" ]]; then
        local rc=0
        "$XDP_DIR/xdp_wl_sync" "$WHITELIST_FILE" || rc=$?
        if (( rc == 0 )); then
            return 0
        elif (( rc == 2 )); then
            warn "XDP загружен без карты whitelist (старая сборка) — пересобери XDP в разделе 3 → 2!"
            return 2
        else
            warn "XDP: не удалось обновить карту wl_v4"
            return 1
        fi
    else
        warn "XDP активен, но собран старой версией без поддержки whitelist — переустанови/пересобери в разделе 3 → 2!"
        return 2
    fi
}

# Синхронизирует белый список со ВСЕМИ активными модулями защиты
sync_whitelist_all() {
    local verbose="${1:-1}"
    write_whitelist_helper

    # 1) Общий ipset (покрывает GeoIP L3, Antiscanner, а также SYN_GUARD и CONNLIMIT_GUARD при наличии ipset)
    if command -v ipset >/dev/null 2>&1; then
        "$WL_HELPER"
        [[ "$verbose" == "1" ]] && ok "ipset (xray_whitelist): синхронизирован"
    fi

    # 2) CrowdSec (Xray + SSH brute-force + GeoIP L7)
    if command -v cscli >/dev/null 2>&1; then
        if sync_whitelist_crowdsec; then
            [[ "$verbose" == "1" ]] && ok "CrowdSec (Xray / SSH / GeoIP L7): синхронизирован"
        fi
    fi

    # 3) iptables SYN-guard (обновляем цепочку, если нет ipset или цепочка старого формата без xray_whitelist)
    if ipt_active; then
        if ! command -v ipset >/dev/null 2>&1 || ! iptables -S SYN_GUARD 2>/dev/null | grep -q 'xray_whitelist'; then
            write_ipt_files
            "$IPT_DIR/syn-guard-init.sh"
        fi
        [[ "$verbose" == "1" ]] && ok "iptables SYN-guard: синхронизирован"
    fi

    # 4) conntrack-лимит
    if connlimit_active; then
        if ! command -v ipset >/dev/null 2>&1 || ! iptables -S CONNLIMIT_GUARD 2>/dev/null | grep -q 'xray_whitelist'; then
            write_connlimit_files
            "$CONNLIMIT_DIR/connlimit.sh" apply
        fi
        [[ "$verbose" == "1" ]] && ok "conntrack-лимит: синхронизирован"
    fi

    # 5) GeoIP L3
    if geoip_l3_active; then
        if ! iptables -S GEO_BLOCK 2>/dev/null | grep -q 'xray_whitelist'; then
            write_geoip_files
            "$GEOIP_DIR/geoip-l3.sh" apply
        fi
        [[ "$verbose" == "1" ]] && ok "GeoIP L3: синхронизирован"
    fi

    # 6) Antiscanner
    if scanner_active; then
        if ! iptables -S SCANNER_GUARD 2>/dev/null | grep -q 'xray_whitelist'; then
            write_scanner_files
            "$SCANNER_DIR/scanner-guard.sh" apply
        fi
        [[ "$verbose" == "1" ]] && ok "Antiscanner: синхронизирован"
    fi

    # 7) XDP (eBPF)
    if [[ "$(xdp_mode)" != "off" ]]; then
        if sync_whitelist_xdp; then
            [[ "$verbose" == "1" ]] && ok "XDP SYN-guard (eBPF): карта wl_v4 обновлена на лету"
        fi
    fi
}

# ============================ ОБЩИЙ СПИСОК ПОРТОВ ============================
write_ports_helper() {
    mkdir -p "$CONFIG_DIR"; chmod 700 "$CONFIG_DIR"
    cat > "$PORTS_HELPER" <<'PH_EOF'
#!/usr/bin/env bash
# Управление TCP-переходами iptables по общему списку PORTS из /opt/xray-defense/menu.conf
set -uo pipefail
CONF="/opt/xray-defense/menu.conf"

get_conf() { grep -E "^$1=" "$CONF" 2>/dev/null | head -1 | cut -d= -f2- | tr -d "\"'"; }

read_ports() {
    local raw norm
    raw="$(get_conf PORTS)"
    [[ -z "$raw" ]] && raw="$(get_conf PORT)"
    norm="$(printf '%s\n' "$raw" | awk '{
        gsub(/[, \t\r]+/, "\n")
        n = split($0, a, "\n")
        for (i = 1; i <= n; i++) {
            if (a[i] ~ /^[0-9]+$/) {
                p = a[i] + 0
                if (p >= 1 && p <= 65535 && !(p in seen)) {
                    seen[p] = 1
                    out = (out == "" ? p : out "," p)
                }
            }
        }
    } END { print out }')"
    echo "${norm:-443}"
}

flush_jumps() {
    local chain="$1" line
    while IFS= read -r line; do
        [[ -z "$line" ]] && continue
        printf '%s\n' "$line" | xargs -r iptables -t filter 2>/dev/null || true
    done < <(iptables -t filter -S INPUT 2>/dev/null | awk -v c="$chain" '
        $1 == "-A" {
            for (i = 2; i < NF; i++) {
                if ($i == "-j" && $(i+1) == c) {
                    sub(/^-A /, "-D ")
                    print
                    break
                }
            }
        }
    ')
}

insert_jumps() {
    local mode="$1" chain="$2" is_syn="${3:-}"
    local ports_csv p csv i=0
    local -a plist=() chunk=() syn_arg=()
    [[ "$is_syn" == "syn" ]] && syn_arg=(--syn)
    ports_csv="$(read_ports)"
    IFS=',' read -ra plist <<< "$ports_csv"
    (( ${#plist[@]} == 0 )) && return 0

    if (( ${#plist[@]} == 1 )); then
        p="${plist[0]}"
        if [[ "$mode" == "ensure" ]]; then
            iptables -C INPUT -p tcp ${syn_arg[@]+"${syn_arg[@]}"} --dport "$p" -j "$chain" 2>/dev/null \
              || iptables -I INPUT 1 -p tcp ${syn_arg[@]+"${syn_arg[@]}"} --dport "$p" -j "$chain"
        else
            iptables -I INPUT 1 -p tcp ${syn_arg[@]+"${syn_arg[@]}"} --dport "$p" -j "$chain"
        fi
        return 0
    fi

    while (( i < ${#plist[@]} )); do
        chunk=("${plist[@]:i:15}")
        csv="$(IFS=','; echo "${chunk[*]}")"
        if [[ "$mode" == "ensure" ]]; then
            if ! iptables -C INPUT -p tcp ${syn_arg[@]+"${syn_arg[@]}"} -m multiport --dports "$csv" -j "$chain" 2>/dev/null; then
                if ! iptables -I INPUT 1 -p tcp ${syn_arg[@]+"${syn_arg[@]}"} -m multiport --dports "$csv" -j "$chain" 2>/dev/null; then
                    for p in "${chunk[@]}"; do
                        iptables -C INPUT -p tcp ${syn_arg[@]+"${syn_arg[@]}"} --dport "$p" -j "$chain" 2>/dev/null \
                          || iptables -I INPUT 1 -p tcp ${syn_arg[@]+"${syn_arg[@]}"} --dport "$p" -j "$chain"
                    done
                fi
            fi
        else
            if ! iptables -I INPUT 1 -p tcp ${syn_arg[@]+"${syn_arg[@]}"} -m multiport --dports "$csv" -j "$chain" 2>/dev/null; then
                for p in "${chunk[@]}"; do
                    iptables -I INPUT 1 -p tcp ${syn_arg[@]+"${syn_arg[@]}"} --dport "$p" -j "$chain"
                done
            fi
        fi
        (( i += 15 ))
    done
}

case "${1:-}" in
    read)
        read_ports ;;
    flush|apply|ensure)
        command -v iptables >/dev/null 2>&1 || exit 0
        [[ -n "${2:-}" ]] || { echo "Usage: $0 $1 CHAIN [syn]" >&2; exit 1; }
        exec 8>/run/xray-defense-ports.lock
        flock -w 10 8 || true
        case "$1" in
            flush)  flush_jumps "$2" ;;
            apply)  flush_jumps "$2"; insert_jumps apply "$2" "${3:-}" ;;
            ensure) insert_jumps ensure "$2" "${3:-}" ;;
        esac ;;
    *)
        echo "Usage: $0 {read|flush|apply|ensure} [CHAIN] [syn]" >&2
        exit 1 ;;
esac
PH_EOF
    chmod 700 "$PORTS_HELPER"
}

init_ports() {
    mkdir -p "$CONFIG_DIR"; chmod 700 "$CONFIG_DIR"
    write_ports_helper
}

sync_ports_xdp() {
    [[ "$(xdp_mode)" == "off" ]] && return 0
    if [[ -x "$XDP_DIR/xdp_ports_sync" ]]; then
        local rc=0
        "$XDP_DIR/xdp_ports_sync" "$PORTS" || rc=$?
        if (( rc == 0 )); then
            return 0
        elif (( rc == 2 )); then
            warn "XDP загружен без карты target_ports (старая сборка) — пересобери XDP в разделе 3 → 2!"
            return 2
        else
            warn "XDP: не удалось обновить карту target_ports"
            return 1
        fi
    else
        warn "XDP активен, но собран старой версией без поддержки нескольких портов — пересобери XDP в разделе 3 → 2!"
        return 2
    fi
}

# Синхронизирует PORTS со всеми активными L3/L4-модулями ($2 — опциональный модуль для пропуска)
sync_ports_all() {
    local verbose="${1:-1}" skip="${2:-}" synced=0
    write_ports_helper

    if [[ "$skip" != "ipt" ]] && ipt_active; then
        write_ipt_files
        "$IPT_DIR/syn-guard-init.sh"
        [[ "$verbose" == "1" ]] && ok "iptables SYN-guard: порты $PORTS применены"
        ((synced++))
    fi

    if [[ "$skip" != "connlimit" ]] && connlimit_active; then
        write_connlimit_files
        "$CONNLIMIT_DIR/connlimit.sh" apply
        [[ "$verbose" == "1" ]] && ok "conntrack-лимит: порты $PORTS применены"
        ((synced++))
    fi

    if [[ "$skip" != "geoip" ]] && geoip_l3_active; then
        write_geoip_files
        "$GEOIP_DIR/geoip-l3.sh" apply
        [[ "$verbose" == "1" ]] && ok "GeoIP L3: порты $PORTS применены"
        ((synced++))
    fi

    if [[ "$skip" != "scanner" ]] && scanner_active; then
        write_scanner_files
        "$SCANNER_DIR/scanner-guard.sh" apply
        [[ "$verbose" == "1" ]] && ok "Antiscanner: порты $PORTS применены"
        ((synced++))
    fi

    if [[ "$skip" != "xdp" && "$(xdp_mode)" != "off" ]]; then
        if sync_ports_xdp; then
            [[ "$verbose" == "1" ]] && ok "XDP SYN-guard (eBPF): карта target_ports обновлена на лету ($PORTS)"
            ((synced++))
        fi
    fi

    if [[ "$verbose" == "1" && -z "$skip" && "$synced" == "0" ]]; then
        warn "Список портов сохранён ($PORTS). Активных L3/L4-модулей нет — применится при установке."
    fi
}

# ============================ ДЕТЕКТОРЫ СОСТОЯНИЯ ============================
xray_installed() { [[ -f /etc/crowdsec/scenarios/xray-target-flood.yaml ]]; }

ipt_active() { iptables -t filter -L SYN_GUARD -n >/dev/null 2>&1; }

xdp_mode() {
    local m
    m="$(ip -d link show "$IFACE" 2>/dev/null | grep -o 'xdp[a-z]*' | head -1)"
    case "$m" in
        xdp|xdpdrv) echo "native" ;;
        xdpgeneric) echo "generic" ;;
        *)          echo "off" ;;
    esac
}

# ============================ СТАТИСТИКА ====================================
xray_blocked() {
    if command -v cscli >/dev/null 2>&1; then
        cscli decisions list -o human 2>/dev/null \
            | grep -iE 'xray|dos|spam' | wc -l
    else
        echo "0"
    fi
}

ipt_blocked() {
    iptables -t filter -L SYN_GUARD -n -v -x 2>/dev/null \
        | awk '/DROP/{print $1; found=1} END{if(!found)print "0"}' | head -1
}

xdp_blocked() {
    ethtool -S "$IFACE" 2>/dev/null \
        | awk -F: '/xdp_drops/{gsub(/ /,"",$2); s+=$2} END{print s+0}'
}

# ============================ XRAY: УСТАНОВКА ===============================
write_xray_files() {
    mkdir -p /etc/crowdsec/acquis.d /etc/crowdsec/parsers/s01-parse \
             /etc/crowdsec/parsers/s02-enrich /etc/crowdsec/scenarios

    cat > /etc/crowdsec/acquis.d/xray.yaml <<EOF
filenames:
  - $LOG_PATH
labels:
  type: xray
EOF

    cat > /etc/crowdsec/parsers/s01-parse/xray-logs.yaml <<'PARSER_EOF'
filter: "evt.Line.Labels.type == 'xray'"
onsuccess: next_stage
name: custom/xray-logs
description: "Parse Xray access logs (source IP + destination + email)"
nodes:
  - grok:
      pattern: 'from %{IP:source_ip}:%{NUMBER:src_port} %{WORD:action} %{NOTSPACE:destination}'
      apply_on: Line.Raw
  - grok:
      pattern: 'email: %{NOTSPACE:email}'
      apply_on: Line.Raw
statics:
  - meta: source_ip
    expression: "evt.Parsed.source_ip"
  - meta: destination
    expression: "evt.Parsed.destination"
  - meta: user_email
    expression: "evt.Parsed.email"
  - meta: log_type
    value: "xray-access"
PARSER_EOF

    cat > /etc/crowdsec/scenarios/xray-target-flood.yaml <<EOF
type: leaky
name: custom/xray-target-flood
description: "One client flooding a single destination through the proxy"
filter: "evt.Meta.log_type == 'xray-access'"
groupby: "evt.Meta.source_ip + '/' + evt.Meta.destination"
capacity: $XRAY_FLOOD_CAP
leakspeed: 1s
blackhole: 5m
labels:
  type: dos
  remediation: true
EOF

    cat > /etc/crowdsec/scenarios/xray-smtp-abuse.yaml <<EOF
type: leaky
name: custom/xray-smtp-abuse
description: "Client sending mail through proxy on port 25 (spam abuse)"
filter: "evt.Meta.log_type == 'xray-access' && evt.Meta.destination endsWith ':25'"
groupby: "evt.Meta.source_ip"
capacity: $XRAY_SMTP_CAP
leakspeed: 30s
blackhole: 10m
labels:
  type: spam
  remediation: true
EOF
}

install_xray() {
    if ! command -v cscli >/dev/null 2>&1; then
        die "CrowdSec не установлен на этой ноде. Сначала поставь crowdsec."; pause; return
    fi
    echo -e "${C}Установка CrowdSec Xray protection${N}"
    read_num "capacity для флуда по одной цели" "$XRAY_FLOOD_CAP"; XRAY_FLOOD_CAP="$NUM"
    read_num "capacity для спама на :25" "$XRAY_SMTP_CAP"; XRAY_SMTP_CAP="$NUM"
    read -rp "путь к access.log [$LOG_PATH]: " v; [[ -n "$v" ]] && LOG_PATH="$v"

    write_xray_files
    save_conf
    rm -f /etc/crowdsec/scenarios/xray-flood.yaml 2>/dev/null

    sync_whitelist_crowdsec

    echo "Проверяю конфиг..."
    if cs_test; then
        systemctl restart crowdsec && ok "CrowdSec перезапущен, сценарии активны"
    else
        die "конфиг не прошёл проверку, рестарт отменён"
    fi

    if [[ ! -r "$LOG_PATH" ]]; then
        warn "$LOG_PATH не читается — проверь bind-mount лога remnanode на хост"
    fi
    if (( $(whitelist_count) == 0 )); then
        warn "Общий белый список пока пуст — добавь свои IP в пункте 10 главного меню."
    fi
    pause
}

uninstall_xray() {
    confirm "Удалить xray-парсер и сценарии (общий whitelist оставим)?" || { pause; return; }
    rm -f /etc/crowdsec/scenarios/xray-target-flood.yaml \
          /etc/crowdsec/scenarios/xray-smtp-abuse.yaml \
          /etc/crowdsec/parsers/s01-parse/xray-logs.yaml \
          /etc/crowdsec/acquis.d/xray.yaml
    systemctl restart crowdsec 2>/dev/null
    ok "Xray-защита удалена (общий whitelist сохранён)"; pause
}

# ============================ IPTABLES SYN GUARD ===========================
write_ipt_files() {
    mkdir -p "$IPT_DIR"; chmod 700 "$IPT_DIR"
    write_whitelist_helper
    write_ports_helper

    # WATCH: идемпотентно и БЕЗ флуша — не сбрасывает состояние hashlimit
    cat > "$IPT_DIR/syn-guard-watch.sh" <<EOF
#!/usr/bin/env bash
set -uo pipefail
RATE=$IPT_THRESHOLD
BURST=$IPT_BURST
WL_HELPER="$WL_HELPER"
PORTS_HELPER="$PORTS_HELPER"

iptables -N SYN_GUARD 2>/dev/null || true
if command -v ipset >/dev/null 2>&1 && [[ -x "\$WL_HELPER" ]]; then
    ipset list -n xray_whitelist >/dev/null 2>&1 || "\$WL_HELPER"
    iptables -C SYN_GUARD -m set --match-set xray_whitelist src -j RETURN 2>/dev/null \\
      || iptables -I SYN_GUARD 1 -m set --match-set xray_whitelist src -j RETURN
fi
iptables -C SYN_GUARD -m hashlimit --hashlimit-name synflood \\
  --hashlimit-mode srcip --hashlimit-above \${RATE}/sec --hashlimit-burst \${BURST} -j DROP 2>/dev/null \\
  || iptables -A SYN_GUARD -m hashlimit --hashlimit-name synflood \\
       --hashlimit-mode srcip --hashlimit-above \${RATE}/sec --hashlimit-burst \${BURST} -j DROP
[[ -x "\$PORTS_HELPER" ]] && "\$PORTS_HELPER" ensure SYN_GUARD syn
EOF
    chmod +x "$IPT_DIR/syn-guard-watch.sh"

    # INIT: один раз создаёт чистую цепочку с whitelist RETURN + DROP и обновляет переходы по PORTS
    cat > "$IPT_DIR/syn-guard-init.sh" <<EOF
#!/usr/bin/env bash
set -uo pipefail
RATE=$IPT_THRESHOLD
BURST=$IPT_BURST
WL_FILE="$WHITELIST_FILE"
WL_HELPER="$WL_HELPER"
PORTS_HELPER="$PORTS_HELPER"

iptables -N SYN_GUARD 2>/dev/null || true
iptables -F SYN_GUARD
if command -v ipset >/dev/null 2>&1 && [[ -x "\$WL_HELPER" ]]; then
    "\$WL_HELPER"
    iptables -A SYN_GUARD -m set --match-set xray_whitelist src -j RETURN
elif [[ -f "\$WL_FILE" ]]; then
    sed 's/#.*//' "\$WL_FILE" | awk '{print \$1}' \\
      | grep -E '^[0-9]{1,3}(\\.[0-9]{1,3}){3}(/[0-9]{1,2})?\$' \\
      | while read -r ip; do
          iptables -A SYN_GUARD -s "\$ip" -j RETURN
        done
fi
iptables -A SYN_GUARD -m hashlimit --hashlimit-name synflood \\
  --hashlimit-mode srcip --hashlimit-above \${RATE}/sec --hashlimit-burst \${BURST} -j DROP
[[ -x "\$PORTS_HELPER" ]] && "\$PORTS_HELPER" apply SYN_GUARD syn
EOF
    chmod +x "$IPT_DIR/syn-guard-init.sh"

    cat > /etc/systemd/system/syn-guard.service <<EOF
[Unit]
Description=SYN flood guard init (iptables)
After=network-online.target docker.service
Wants=network-online.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$IPT_DIR/syn-guard-init.sh
[Install]
WantedBy=multi-user.target
EOF

    cat > /etc/systemd/system/syn-guard-watch.service <<EOF
[Unit]
Description=Ensure SYN guard jump exists (no flush)
[Service]
Type=oneshot
ExecStart=$IPT_DIR/syn-guard-watch.sh
EOF
    cat > /etc/systemd/system/syn-guard-watch.timer <<EOF
[Unit]
Description=Recheck SYN guard jump periodically
[Timer]
OnBootSec=2min
OnUnitActiveSec=1min
[Install]
WantedBy=timers.target
EOF
}

install_ipt() {
    local old_ports="$PORTS"
    echo -e "${C}Установка iptables SYN-guard${N}"
    read_ports_prompt "защищаемые TCP-порты (через запятую)" "$PORTS" || true
    PORTS="$PORTS_RES"
    read_num "лимит SYN/сек на IP" "$IPT_THRESHOLD"; IPT_THRESHOLD="$NUM"
    save_conf
    ensure_syncookies
    write_ipt_files
    systemctl daemon-reload
    systemctl enable --now syn-guard.service >/dev/null 2>&1
    systemctl enable --now syn-guard-watch.timer >/dev/null 2>&1
    "$IPT_DIR/syn-guard-init.sh"
    ok "SYN-guard активен на портах $PORTS (лимит $IPT_THRESHOLD/сек, общий whitelist подключён)"
    if [[ "$PORTS" != "$old_ports" ]]; then
        echo
        echo "Синхронизирую новый список портов ($PORTS) с остальными активными модулями..."
        sync_ports_all 1 ipt
    fi
    pause
}

change_ipt_threshold() {
    read_num "новый лимит SYN/сек на IP" "$IPT_THRESHOLD"; IPT_THRESHOLD="$NUM"
    read_num "новый burst" "$IPT_BURST"; IPT_BURST="$NUM"
    save_conf
    write_ipt_files
    systemctl restart syn-guard.service
    ok "лимит обновлён: $IPT_THRESHOLD/сек, burst $IPT_BURST"; pause
}

uninstall_ipt() {
    confirm "Удалить iptables SYN-guard?" || { pause; return; }
    systemctl disable --now syn-guard.service syn-guard-watch.timer >/dev/null 2>&1
    remove_ipt_chain SYN_GUARD
    rm -f /etc/systemd/system/syn-guard*.service /etc/systemd/system/syn-guard-watch.timer
    systemctl daemon-reload
    ok "SYN-guard удалён"; pause
}

# ============================ XDP / eBPF ====================================
check_nic() {
    echo -e "${C}Проверка сетевой карты для native XDP${N}"
    local drv queues kver
    drv="$(ethtool -i "$IFACE" 2>/dev/null | awk -F': ' '/^driver/{print $2}')"
    queues="$(ethtool -l "$IFACE" 2>/dev/null | awk '/Current/{f=1} f&&/Combined/{print $2; exit}')"
    kver="$(uname -r)"
    echo "  интерфейс : $IFACE"
    echo "  драйвер   : ${drv:-неизвестно}"
    echo "  очереди   : ${queues:-n/a}"
    echo "  ядро      : $kver"
    local xdpcnt
    xdpcnt="$(ethtool -S "$IFACE" 2>/dev/null | grep -c xdp || echo 0)"

    echo
    case "$drv" in
        virtio_net)
            if [[ "${queues:-1}" =~ ^[0-9]+$ ]] && (( queues >= 2 )) && (( xdpcnt > 0 )); then
                ok "virtio_net + $queues очереди + xdp-счётчики → native ВЕРОЯТЕН"
            else
                warn "virtio_net, но очередей <2 или нет xdp-счётчиков → скорее всего GENERIC"
            fi ;;
        ena|gve|mlx*|i40e|ixgbe|bnxt_en)
            ok "$drv → native XDP поддерживается" ;;
        e1000|vmxnet3|"")
            warn "$drv → native XDP НЕ поддерживается, будет только generic" ;;
        *)
            warn "$drv → неизвестно, проверим по факту при загрузке" ;;
    esac
    echo
    echo "Финальный вердикт даёт только реальная загрузка (пункт «Установить»)."
}

write_xdp_files() {
    mkdir -p "$XDP_DIR"; chmod 700 "$XDP_DIR"
    write_ports_helper
    cat > "$XDP_DIR/xdp_synguard.c" <<'XDP_C_EOF'
// xdp_synguard.c — per-source-IP TCP SYN rate limiter at the XDP layer
// with dynamic target_ports hash map and LPM IPv4 whitelist.
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/in.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define THRESHOLD   __THRESH__
#define WINDOW_NS   1000000000ULL

struct rate_t { __u64 window_ns; __u64 count; };

struct lpm_v4_key {
    __u32 prefixlen;
    __u32 addr;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, __u16);
    __type(value, __u8);
    __uint(max_entries, 256);
} target_ports SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __type(key, struct lpm_v4_key);
    __type(value, __u8);
    __uint(max_entries, 4096);
    __uint(map_flags, BPF_F_NO_PREALLOC);
} wl_v4 SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, __u32);
    __type(value, struct rate_t);
    __uint(max_entries, 1000000);
} syn_rate SEC(".maps");

SEC("xdp")
int synguard(struct xdp_md *ctx)
{
    void *data     = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) return XDP_PASS;
    if (eth->h_proto != bpf_htons(ETH_P_IP)) return XDP_PASS;

    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end) return XDP_PASS;
    if (ip->protocol != IPPROTO_TCP) return XDP_PASS;

    __u32 ihl = ip->ihl * 4;
    if (ihl < sizeof(struct iphdr) || ihl > 60) return XDP_PASS;

    struct tcphdr *tcp = (void *)ip + ihl;
    if ((void *)(tcp + 1) > data_end) return XDP_PASS;
    if (!tcp->syn || tcp->ack) return XDP_PASS;

    // Проверяем порт назначения по динамической карте target_ports (host byte order)
    __u16 dport = bpf_ntohs(tcp->dest);
    if (!bpf_map_lookup_elem(&target_ports, &dport))
        return XDP_PASS;

    __u32 saddr = ip->saddr;

    // Глобальный белый список (IPv4 / CIDR): всегда пропускаем
    struct lpm_v4_key wkey = { .prefixlen = 32, .addr = saddr };
    if (bpf_map_lookup_elem(&wl_v4, &wkey))
        return XDP_PASS;

    __u64 now = bpf_ktime_get_ns();
    struct rate_t *r = bpf_map_lookup_elem(&syn_rate, &saddr);
    if (!r) {
        struct rate_t init = { .window_ns = now, .count = 1 };
        bpf_map_update_elem(&syn_rate, &saddr, &init, BPF_ANY);
        return XDP_PASS;
    }
    if (now - r->window_ns > WINDOW_NS) {
        r->window_ns = now; r->count = 1; return XDP_PASS;
    }
    __u64 c = __sync_fetch_and_add(&r->count, 1) + 1;
    if (c > THRESHOLD) return XDP_DROP;
    return XDP_PASS;
}
char _license[] SEC("license") = "GPL";
XDP_C_EOF

    sed -i "s/__THRESH__/$XDP_THRESHOLD/" "$XDP_DIR/xdp_synguard.c"

    cat > "$XDP_DIR/xdp_wl_sync.c" <<'XDP_WL_C_EOF'
// xdp_wl_sync.c — sync IPv4 IPs/CIDRs from whitelist.txt into active XDP map "wl_v4".
// Exit codes: 0 = synced, 2 = map wl_v4 not found, 1 = error.
#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <ctype.h>
#include <errno.h>
#include <linux/bpf.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

struct lpm_v4_key {
    uint32_t prefixlen;
    uint32_t addr;
};

struct entry_list {
    struct lpm_v4_key *items;
    size_t count;
    size_t cap;
};

static int add_entry(struct entry_list *list, uint32_t prefixlen, uint32_t addr) {
    for (size_t i = 0; i < list->count; i++) {
        if (list->items[i].prefixlen == prefixlen && list->items[i].addr == addr)
            return 0;
    }
    if (list->count == list->cap) {
        size_t ncap = list->cap ? list->cap * 2 : 64;
        struct lpm_v4_key *ni = realloc(list->items, ncap * sizeof(*ni));
        if (!ni) return -1;
        list->items = ni;
        list->cap = ncap;
    }
    list->items[list->count].prefixlen = prefixlen;
    list->items[list->count].addr = addr;
    list->count++;
    return 0;
}

static int contains_entry(const struct entry_list *list, const struct lpm_v4_key *k) {
    for (size_t i = 0; i < list->count; i++) {
        if (list->items[i].prefixlen == k->prefixlen && list->items[i].addr == k->addr)
            return 1;
    }
    return 0;
}

static int load_file(const char *path, struct entry_list *list) {
    FILE *f = fopen(path, "r");
    if (!f) return (errno == ENOENT) ? 0 : -1;
    char line[512];
    while (fgets(line, sizeof(line), f)) {
        char *hash = strchr(line, '#');
        if (hash) *hash = '\0';
        char *p = line;
        while (*p && isspace((unsigned char)*p)) p++;
        char *end = p + strlen(p);
        while (end > p && isspace((unsigned char)end[-1])) *--end = '\0';
        if (*p == '\0') continue;
        if (strchr(p, ':')) continue; // IPv6 пропускаем (XDP фильтрует только IPv4)

        uint32_t prefix = 32;
        char *slash = strchr(p, '/');
        if (slash) {
            *slash = '\0';
            char *ep = NULL;
            unsigned long v = strtoul(slash + 1, &ep, 10);
            if (!ep || *ep != '\0' || v < 1 || v > 32) continue;
            prefix = (uint32_t)v;
        }
        struct in_addr in;
        if (inet_pton(AF_INET, p, &in) != 1) continue;
        uint32_t mask = htonl((uint32_t)(~0U) << (32 - prefix));
        uint32_t net = in.s_addr & mask;
        if (add_entry(list, prefix, net) != 0) {
            fclose(f);
            return -1;
        }
    }
    fclose(f);
    return 0;
}

static int sync_map_fd(int fd, const struct entry_list *desired) {
    uint8_t val = 1;
    for (size_t i = 0; i < desired->count; i++) {
        if (bpf_map_update_elem(fd, &desired->items[i], &val, BPF_ANY) != 0)
            return -1;
    }

    struct entry_list stale = {0};
    struct lpm_v4_key cur, next;
    struct lpm_v4_key *prev = NULL;
    while (bpf_map_get_next_key(fd, prev, &next) == 0) {
        if (!contains_entry(desired, &next)) {
            if (add_entry(&stale, next.prefixlen, next.addr) != 0) {
                free(stale.items);
                return -1;
            }
        }
        cur = next;
        prev = &cur;
    }
    for (size_t i = 0; i < stale.count; i++) {
        bpf_map_delete_elem(fd, &stale.items[i]);
    }
    free(stale.items);
    return 0;
}

int main(int argc, char **argv) {
    const char *path = (argc > 1) ? argv[1] : "/opt/xray-defense/whitelist.txt";
    struct entry_list desired = {0};
    if (load_file(path, &desired) != 0) {
        fprintf(stderr, "xdp_wl_sync: failed to read %s\n", path);
        free(desired.items);
        return 1;
    }

    uint32_t id = 0;
    int found = 0;
    int err = 0;
    while (bpf_map_get_next_id(id, &id) == 0) {
        int fd = bpf_map_get_fd_by_id(id);
        if (fd < 0) continue;
        struct bpf_map_info info;
        uint32_t len = sizeof(info);
        memset(&info, 0, sizeof(info));
        if (bpf_obj_get_info_by_fd(fd, &info, &len) == 0) {
            if (strcmp(info.name, "wl_v4") == 0) {
                found++;
                if (sync_map_fd(fd, &desired) != 0) err = 1;
            }
        }
        close(fd);
    }
    free(desired.items);
    if (!found) return 2;
    return err ? 1 : 0;
}
XDP_WL_C_EOF

    cat > "$XDP_DIR/xdp_ports_sync.c" <<'XDP_PORTS_C_EOF'
// xdp_ports_sync.c — sync TCP ports CSV into active XDP map "target_ports".
// Exit codes: 0 = synced, 2 = map target_ports not found, 1 = error.
#include <bpf/bpf.h>
#include <ctype.h>
#include <errno.h>
#include <linux/bpf.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

struct port_list {
    uint16_t *items;
    size_t count;
    size_t cap;
};

static int add_port(struct port_list *list, uint16_t port) {
    for (size_t i = 0; i < list->count; i++) {
        if (list->items[i] == port) return 0;
    }
    if (list->count == list->cap) {
        size_t ncap = list->cap ? list->cap * 2 : 16;
        uint16_t *ni = realloc(list->items, ncap * sizeof(*ni));
        if (!ni) return -1;
        list->items = ni;
        list->cap = ncap;
    }
    list->items[list->count++] = port;
    return 0;
}

static int contains_port(const struct port_list *list, uint16_t port) {
    for (size_t i = 0; i < list->count; i++) {
        if (list->items[i] == port) return 1;
    }
    return 0;
}

static int parse_ports_str(const char *s, struct port_list *list) {
    const char *p = s;
    while (*p) {
        while (*p && (*p == ',' || isspace((unsigned char)*p) || *p == '"' || *p == '\'')) p++;
        if (!*p) break;
        char *ep = NULL;
        errno = 0;
        unsigned long v = strtoul(p, &ep, 10);
        if (ep == p) {
            while (*p && *p != ',' && !isspace((unsigned char)*p)) p++;
            continue;
        }
        if (errno == 0 && v >= 1 && v <= 65535 &&
            (*ep == '\0' || *ep == ',' || isspace((unsigned char)*ep) || *ep == '"' || *ep == '\'')) {
            if (add_port(list, (uint16_t)v) != 0) return -1;
        }
        p = ep;
        while (*p && *p != ',' && !isspace((unsigned char)*p)) p++;
    }
    return 0;
}

static int sync_map_fd(int fd, const struct port_list *desired) {
    uint8_t val = 1;
    for (size_t i = 0; i < desired->count; i++) {
        if (bpf_map_update_elem(fd, &desired->items[i], &val, BPF_ANY) != 0)
            return -1;
    }

    struct port_list stale = {0};
    uint16_t cur = 0, next = 0;
    uint16_t *prev = NULL;
    while (bpf_map_get_next_key(fd, prev, &next) == 0) {
        if (!contains_port(desired, next)) {
            if (add_port(&stale, next) != 0) {
                free(stale.items);
                return -1;
            }
        }
        cur = next;
        prev = &cur;
    }
    for (size_t i = 0; i < stale.count; i++) {
        bpf_map_delete_elem(fd, &stale.items[i]);
    }
    free(stale.items);
    return 0;
}

int main(int argc, char **argv) {
    const char *csv = (argc > 1) ? argv[1] : "443";
    struct port_list desired = {0};
    if (parse_ports_str(csv, &desired) != 0) {
        fprintf(stderr, "xdp_ports_sync: memory allocation failed\n");
        free(desired.items);
        return 1;
    }

    uint32_t id = 0;
    int found = 0;
    int err = 0;
    while (bpf_map_get_next_id(id, &id) == 0) {
        int fd = bpf_map_get_fd_by_id(id);
        if (fd < 0) continue;
        struct bpf_map_info info;
        uint32_t len = sizeof(info);
        memset(&info, 0, sizeof(info));
        if (bpf_obj_get_info_by_fd(fd, &info, &len) == 0) {
            if (strcmp(info.name, "target_ports") == 0) {
                found++;
                if (sync_map_fd(fd, &desired) != 0) err = 1;
            }
        }
        close(fd);
    }
    free(desired.items);
    if (!found) return 2;
    return err ? 1 : 0;
}
XDP_PORTS_C_EOF

    cat > "$XDP_DIR/Makefile" <<'MK_EOF'
CLANG    ?= clang
CC       ?= gcc
ARCH     := $(shell uname -m)
INCLUDES := -I/usr/include/$(ARCH)-linux-gnu

all: xdp_synguard.o xdp_wl_sync xdp_ports_sync

xdp_synguard.o: xdp_synguard.c
	$(CLANG) -O2 -g -Wall -target bpf $(INCLUDES) -c $< -o $@

xdp_wl_sync: xdp_wl_sync.c
	$(CC) -O2 -Wall $< -o $@ -lbpf

xdp_ports_sync: xdp_ports_sync.c
	$(CC) -O2 -Wall $< -o $@ -lbpf

clean:
	rm -f xdp_synguard.o xdp_wl_sync xdp_ports_sync
.PHONY: all clean
MK_EOF

    cat > "$XDP_DIR/synguard-xdp.sh" <<EOF
#!/usr/bin/env bash
set -uo pipefail
IFACE="\${IFACE:-$IFACE}"
OBJ="$XDP_DIR/xdp_synguard.o"
WLSYNC="$XDP_DIR/xdp_wl_sync"
PORTSYNC="$XDP_DIR/xdp_ports_sync"
WLFILE="$WHITELIST_FILE"
PORTS_HELPER="$PORTS_HELPER"
detach(){ ip link set dev "\$IFACE" xdpdrv off 2>/dev/null||true
          ip link set dev "\$IFACE" xdpgeneric off 2>/dev/null||true
          ip link set dev "\$IFACE" xdp off 2>/dev/null||true; }
read_ports(){
  if [[ -x "\$PORTS_HELPER" ]]; then "\$PORTS_HELPER" read
  else echo "443"; fi
}
sync_maps(){
  [[ -x "\$WLSYNC" ]] && "\$WLSYNC" "\$WLFILE" >/dev/null 2>&1 || true
  [[ -x "\$PORTSYNC" ]] && "\$PORTSYNC" "\$(read_ports)" >/dev/null 2>&1 || true
}
case "\${1:-load}" in
  load)
    [[ -f "\$OBJ" ]] || { echo "OBJ нет, сделай make" >&2; exit 1; }
    detach
    if ip link set dev "\$IFACE" xdpdrv obj "\$OBJ" sec xdp 2>/dev/null; then
        sync_maps
        echo "NATIVE"
    elif ip link set dev "\$IFACE" xdpgeneric obj "\$OBJ" sec xdp; then
        sync_maps
        echo "GENERIC"
    else echo "FAIL" >&2; exit 1; fi ;;
  off) detach; echo "OFF" ;;
esac
EOF
    chmod +x "$XDP_DIR/synguard-xdp.sh"

    cat > /etc/systemd/system/synguard-xdp.service <<EOF
[Unit]
Description=XDP SYN guard (eBPF)
After=network-online.target
Wants=network-online.target
[Service]
Type=oneshot
RemainAfterExit=yes
Environment=IFACE=$IFACE
ExecStart=$XDP_DIR/synguard-xdp.sh load
ExecStop=$XDP_DIR/synguard-xdp.sh off
[Install]
WantedBy=multi-user.target
EOF
}

install_xdp() {
    local old_ports="$PORTS"
    echo -e "${C}Установка XDP/eBPF SYN-guard${N}"
    if ! command -v clang >/dev/null 2>&1 || ! command -v make >/dev/null 2>&1 || ! command -v gcc >/dev/null 2>&1; then
        warn "нет тулчейна (clang/gcc/make)."
        if confirm "Установить clang llvm libbpf-dev linux-headers сейчас?"; then
            apt update && apt install -y clang llvm libbpf-dev linux-headers-"$(uname -r)" make gcc \
                || { die "не удалось установить тулчейн"; pause; return; }
        else pause; return; fi
    fi
    read_ports_prompt "защищаемые TCP-порты (через запятую)" "$PORTS" || true
    PORTS="$PORTS_RES"
    read_num "лимит SYN/сек на IP" "$XDP_THRESHOLD"; XDP_THRESHOLD="$NUM"
    save_conf
    if [[ "$PORTS" != "$old_ports" ]]; then
        echo "Синхронизирую новый список портов ($PORTS) с остальными активными модулями..."
        sync_ports_all 1 xdp
    fi
    ensure_syncookies

    write_xdp_files
    echo "Сборка..."
    if ! ( cd "$XDP_DIR" && make -B ) ; then
        die "сборка не удалась (см. вывод выше)"; pause; return
    fi
    ok "собрано: $XDP_DIR/xdp_synguard.o + xdp_wl_sync + xdp_ports_sync"

    warn "ВНИМАНИЕ: на virtio возможен сабсекундный обрыв сети. Держи консоль хостера наготове!"
    confirm "Загружаю XDP на $IFACE (порты: $PORTS)?" || { pause; return; }

    local mode
    mode="$( IFACE="$IFACE" "$XDP_DIR/synguard-xdp.sh" load )"
    echo
    if [[ "$mode" == "NATIVE" ]]; then
        ok "Загружено в NATIVE режиме — реальный line-rate дроп (порты: $PORTS, whitelist синхронизирован)."
        if confirm "Включить автозагрузку при старте системы?"; then
            systemctl daemon-reload; systemctl enable synguard-xdp.service >/dev/null 2>&1
            ok "автозагрузка включена"
        fi
    elif [[ "$mode" == "GENERIC" ]]; then
        warn "Загружено в GENERIC режиме — выигрыша над iptables НЕТ."
        if confirm "Неудовлетворительно — выгрузить XDP обратно?"; then
            IFACE="$IFACE" "$XDP_DIR/synguard-xdp.sh" off >/dev/null
            ok "XDP выгружен. Остаёшься на iptables-guard + syncookies."
        else
            warn "Оставлен в generic. Автозагрузку НЕ включаю."
        fi
    else
        die "не удалось загрузить XDP"
    fi
    pause
}

change_xdp_threshold() {
    [[ -f "$XDP_DIR/xdp_synguard.c" ]] || { warn "XDP ещё не установлен"; pause; return; }
    read_num "новый лимит SYN/сек на IP" "$XDP_THRESHOLD"; XDP_THRESHOLD="$NUM"
    save_conf
    write_xdp_files
    echo "Пересборка..."
    if ( cd "$XDP_DIR" && make -B ); then
        IFACE="$IFACE" "$XDP_DIR/synguard-xdp.sh" load
        ok "XDP перезагружен с лимитом $XDP_THRESHOLD/сек (порты: $PORTS, whitelist синхронизирован)"
    else die "сборка не удалась"; fi
    pause
}

uninstall_xdp() {
    confirm "Выгрузить и удалить XDP-guard?" || { pause; return; }
    systemctl disable --now synguard-xdp.service >/dev/null 2>&1
    [[ -x "$XDP_DIR/synguard-xdp.sh" ]] && IFACE="$IFACE" "$XDP_DIR/synguard-xdp.sh" off >/dev/null 2>&1
    rm -f /etc/systemd/system/synguard-xdp.service
    systemctl daemon-reload
    ok "XDP-guard выгружен и удалён (исходники в $XDP_DIR оставлены)"; pause
}

# ======================= SSH brute-force ====================================
sshd_installed() { command -v cscli >/dev/null 2>&1 && cscli scenarios list 2>/dev/null | grep -qiE 'ssh-bf|ssh-slow'; }
sshd_blocked()   { command -v cscli >/dev/null 2>&1 && (cscli decisions list -o human 2>/dev/null | grep -ciE 'ssh' || echo 0) || echo 0; }

install_sshd() {
    if ! command -v cscli >/dev/null 2>&1; then die "CrowdSec не установлен"; pause; return; fi
    echo -e "${C}Защита SSH от брутфорса (CrowdSec)${N}"
    echo "Ставлю коллекцию crowdsecurity/sshd (парсер + сценарии ssh-bf)..."
    cscli collections install crowdsecurity/sshd 2>/dev/null || warn "не удалось поставить коллекцию (нет интернета к хабу?)"

    if ! grep -rqs -e 'auth.log' -e 'ssh.service' /etc/crowdsec/acquis.yaml /etc/crowdsec/acquis.d/ 2>/dev/null; then
        cat > /etc/crowdsec/acquis.d/sshd.yaml <<'EOF'
source: journalctl
journalctl_filter:
  - "_SYSTEMD_UNIT=ssh.service"
labels:
  type: syslog
EOF
        ok "добавлен источник логов SSH (journald)"
    else
        ok "источник ssh-логов уже настроен — пропускаю"
    fi

    sync_whitelist_crowdsec

    if cs_test; then
        systemctl restart crowdsec && ok "SSH-защита включена (общий whitelist активен)"
    else
        die "конфиг не прошёл проверку"
    fi
    pause
}

uninstall_sshd() {
    confirm "Отключить SSH-защиту (убрать источник логов)?" || { pause; return; }
    rm -f /etc/crowdsec/acquis.d/sshd.yaml
    systemctl restart crowdsec 2>/dev/null
    ok "источник ssh-логов убран (коллекция оставлена в хабе)"; pause
}

menu_sshd() {
    while true; do
        clear
        echo -e "${B}═══ SSH brute-force (CrowdSec) ═══${N}"
        if sshd_installed; then
            echo -e "Статус: ${G}сценарии установлены${N}   ssh-банов: ${C}$(sshd_blocked)${N}"
        else
            echo -e "Статус: ${R}не установлено${N}"
        fi
        echo -e "${G}Общий белый список (п. 10) защищает IP от SSH-бана.${N}"
        echo
        echo "  1) Включить (поставить коллекцию + источник логов)"
        echo "  2) Показать ssh-баны"
        echo "  3) Отключить"
        echo "  0) Назад"
        read -rp "> " c
        case "$c" in
            1) install_sshd ;;
            2) cscli decisions list -o human 2>/dev/null | grep -iE 'ssh' || echo "нет ssh-банов"; pause ;;
            3) uninstall_sshd ;;
            0) return ;;
        esac
    done
}

# ======================= conntrack-лимит ====================================
connlimit_active() { iptables -S INPUT 2>/dev/null | grep -q 'CONNLIMIT_GUARD'; }
connlimit_blocked() {
    iptables -L CONNLIMIT_GUARD -n -v -x 2>/dev/null | awk '/connlimit/{print $1; f=1} END{if(!f)print 0}' | head -1
}

write_connlimit_files() {
    mkdir -p "$CONNLIMIT_DIR"; chmod 700 "$CONNLIMIT_DIR"
    write_whitelist_helper
    write_ports_helper
    cat > "$CONNLIMIT_DIR/connlimit.sh" <<EOF
#!/usr/bin/env bash
set -uo pipefail
LIMIT=$CONNLIMIT
WL_FILE="$WHITELIST_FILE"
WL_HELPER="$WL_HELPER"
PORTS_HELPER="$PORTS_HELPER"
case "\${1:-apply}" in
  apply)
    iptables -N CONNLIMIT_GUARD 2>/dev/null || true
    iptables -F CONNLIMIT_GUARD
    if command -v ipset >/dev/null 2>&1 && [[ -x "\$WL_HELPER" ]]; then
        "\$WL_HELPER"
        iptables -A CONNLIMIT_GUARD -m set --match-set xray_whitelist src -j RETURN
    elif [[ -f "\$WL_FILE" ]]; then
        sed 's/#.*//' "\$WL_FILE" | awk '{print \$1}' \\
          | grep -E '^[0-9]{1,3}(\\.[0-9]{1,3}){3}(/[0-9]{1,2})?\$' \\
          | while read -r ip; do
              iptables -A CONNLIMIT_GUARD -s "\$ip" -j RETURN
            done
    fi
    iptables -A CONNLIMIT_GUARD -p tcp -m connlimit --connlimit-above \${LIMIT} --connlimit-mask 32 -j REJECT --reject-with tcp-reset
    [[ -x "\$PORTS_HELPER" ]] && "\$PORTS_HELPER" apply CONNLIMIT_GUARD syn ;;
  off)
    [[ -x "\$PORTS_HELPER" ]] && "\$PORTS_HELPER" flush CONNLIMIT_GUARD
    iptables -F CONNLIMIT_GUARD 2>/dev/null || true
    iptables -X CONNLIMIT_GUARD 2>/dev/null || true ;;
esac
EOF
    chmod +x "$CONNLIMIT_DIR/connlimit.sh"
    cat > /etc/systemd/system/connlimit.service <<EOF
[Unit]
Description=Per-IP conntrack connection limit (iptables)
After=network-online.target docker.service
Wants=network-online.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$CONNLIMIT_DIR/connlimit.sh apply
ExecStop=$CONNLIMIT_DIR/connlimit.sh off
[Install]
WantedBy=multi-user.target
EOF
}

install_connlimit() {
    local old_ports="$PORTS"
    echo -e "${C}conntrack-лимит одновременных соединений с одного IP${N}"
    warn "ОСТОРОЖНО: это L4-лимит ОДНОВРЕМЕННЫХ соединений. Тяжёлый юзер"
    warn "(торрент, много вкладок) держит десятки-сотни коннектов — ставь порог ВЫСОКО."
    read_num "макс одновременных соединений с IP" "$CONNLIMIT"; CONNLIMIT="$NUM"
    read_ports_prompt "защищаемые TCP-порты (через запятую)" "$PORTS" || true
    PORTS="$PORTS_RES"
    save_conf
    write_connlimit_files
    systemctl daemon-reload
    systemctl enable --now connlimit.service >/dev/null 2>&1
    "$CONNLIMIT_DIR/connlimit.sh" apply
    ok "лимит $CONNLIMIT одновременных соединений с IP на портах $PORTS (общий whitelist подключён)"
    if [[ "$PORTS" != "$old_ports" ]]; then
        echo
        echo "Синхронизирую новый список портов ($PORTS) с остальными активными модулями..."
        sync_ports_all 1 connlimit
    fi
    warn "Понаблюдай счётчик пару дней — если режет живых, подними порог."
    pause
}

change_connlimit() {
    read_num "новый лимит одновременных соединений с IP" "$CONNLIMIT"; CONNLIMIT="$NUM"
    save_conf
    write_connlimit_files
    "$CONNLIMIT_DIR/connlimit.sh" apply
    ok "лимит обновлён: $CONNLIMIT"; pause
}

uninstall_connlimit() {
    confirm "Удалить conntrack-лимит?" || { pause; return; }
    systemctl disable --now connlimit.service >/dev/null 2>&1
    [[ -x "$CONNLIMIT_DIR/connlimit.sh" ]] && "$CONNLIMIT_DIR/connlimit.sh" off
    remove_ipt_chain CONNLIMIT_GUARD
    rm -f /etc/systemd/system/connlimit.service "$CONNLIMIT_DIR/connlimit.sh"
    systemctl daemon-reload
    ok "conntrack-лимит удалён"; pause
}

menu_connlimit() {
    while true; do
        clear
        echo -e "${B}═══ conntrack-лимит на IP (L4) ═══${N}"
        if connlimit_active; then
            echo -e "Статус: ${G}активен${N}  порты ${C}$PORTS${N}  лимит ${C}$CONNLIMIT${N} одновр. соединений"
            echo -e "Отклонено пакетов (накопительно): ${C}$(connlimit_blocked)${N}"
        else
            echo -e "Статус: ${R}не активен${N}  порты (по умолчанию): ${C}$PORTS${N}"
        fi
        echo -e "${G}Общий белый список (п. 10) пропускается. Порты меняются в п. 11.${N}"
        echo
        echo "  1) Установить"
        echo "  2) Изменить лимит"
        echo "  3) Показать правило и счётчик"
        echo "  4) Удалить"
        echo "  0) Назад"
        read -rp "> " c
        case "$c" in
            1) install_connlimit ;;
            2) change_connlimit ;;
            3) iptables -L CONNLIMIT_GUARD -n -v 2>/dev/null || echo "цепочка не создана"
               echo
               echo "Переходы в INPUT:"
               iptables -S INPUT 2>/dev/null | grep -i CONNLIMIT_GUARD || echo "  нет"
               pause ;;
            4) uninstall_connlimit ;;
            0) return ;;
        esac
    done
}

# ======================= GeoIP блокировка стран =============================
COUNTRY_TABLE=(
 "RU|Россия" "UA|Украина" "BY|Беларусь" "KZ|Казахстан" "GE|Грузия"
 "AM|Армения" "AZ|Азербайджан" "MD|Молдова" "UZ|Узбекистан" "CN|Китай"
 "HK|Гонконг" "TW|Тайвань" "JP|Япония" "KR|Юж.Корея" "KP|Сев.Корея"
 "IN|Индия" "PK|Пакистан" "BD|Бангладеш" "VN|Вьетнам" "TH|Таиланд"
 "ID|Индонезия" "PH|Филиппины" "MY|Малайзия" "SG|Сингапур" "IR|Иран"
 "IQ|Ирак" "TR|Турция" "IL|Израиль" "SA|СаудовскаяАравия" "AE|ОАЭ"
 "EG|Египет" "NG|Нигерия" "ZA|ЮАР" "MA|Марокко" "US|США"
 "CA|Канада" "MX|Мексика" "BR|Бразилия" "AR|Аргентина" "CO|Колумбия"
 "DE|Германия" "NL|Нидерланды" "FR|Франция" "GB|Великобритания" "IT|Италия"
 "ES|Испания" "PL|Польша" "RO|Румыния" "BG|Болгария" "RS|Сербия"
 "SE|Швеция" "FI|Финляндия" "NO|Норвегия" "CH|Швейцария" "AT|Австрия"
 "CZ|Чехия" "AU|Австралия"
)

geoblock_array() {
    local out="" c
    IFS=',' read -ra arr <<< "$GEOBLOCK_COUNTRIES"
    for c in "${arr[@]}"; do
        c="${c// /}"; c="${c^^}"
        [[ -n "$c" ]] && out+="'$c',"
    done
    echo "${out%,}"
}

write_geoblock() {
    local arr; arr="$(geoblock_array)"
    if [[ -z "$arr" ]]; then
        rm -f /etc/crowdsec/scenarios/xray-geoblock.yaml
        return
    fi
    cat > /etc/crowdsec/scenarios/xray-geoblock.yaml <<EOF
type: trigger
name: custom/xray-geoblock
description: "Block proxy connections from selected countries (whitelist-exempt)"
filter: "evt.Meta.log_type == 'xray-access' && evt.Enriched.IsoCode in [$arr]"
groupby: "evt.Meta.source_ip"
blackhole: 1m
labels:
  type: geoblock
  remediation: true
EOF
}

pick_countries() {
    clear
    echo -e "${B}Список стран (номер — ISO — название):${N}"
    local i=1 e
    for e in "${COUNTRY_TABLE[@]}"; do
        printf "  ${C}%2d${N}) %-3s — %s\n" "$i" "${e%%|*}" "${e#*|}"
        ((i++))
    done
    echo
    echo -e "Текущий блок-лист: ${Y}${GEOBLOCK_COUNTRIES:-(пусто)}${N}"
    echo "Введи НОМЕРА через запятую (напр. 10,16,35) и/или ISO-коды (напр. CN,BR)."
    echo "Это ПЕРЕЗАпишет блок-лист. Пусто = отмена."
    read -rp "> " sel
    [[ -z "$sel" ]] && return 1
    local result="" p idx
    IFS=',' read -ra parts <<< "$sel"
    for p in "${parts[@]}"; do
        p="${p// /}"
        if [[ "$p" =~ ^[0-9]+$ ]]; then
            idx=$((p-1))
            if (( idx >= 0 && idx < ${#COUNTRY_TABLE[@]} )); then
                e="${COUNTRY_TABLE[$idx]}"; result+="${e%%|*},"
            else warn "номер $p вне списка — пропущен"; fi
        elif [[ "$p" =~ ^[A-Za-z]{2}$ ]]; then
            result+="${p^^},"
        else
            warn "«$p» не номер и не ISO-код — пропущен"
        fi
    done
    GEOBLOCK_COUNTRIES="${result%,}"
    return 0
}

geoip_l3_active() { iptables -S INPUT 2>/dev/null | grep -q 'GEO_BLOCK'; }

ensure_ipset() {
    if command -v ipset >/dev/null 2>&1; then
        command -v curl >/dev/null 2>&1 || apt install -y curl >/dev/null 2>&1
        return 0
    fi
    warn "для L3-гео нужен ipset (и curl для загрузки диапазонов)."
    confirm "Установить ipset + curl?" || return 1
    apt update >/dev/null 2>&1 && apt install -y ipset curl >/dev/null 2>&1 \
        && { ok "ipset установлен"; return 0; }
    die "не удалось установить ipset"; return 1
}

write_geoip_files() {
    mkdir -p "$GEOIP_DIR/zones"; chmod 700 "$GEOIP_DIR"
    write_whitelist_helper
    write_ports_helper
    cat > "$GEOIP_DIR/geoip-l3.sh" <<'GEOIP_EOF'
#!/usr/bin/env bash
# L3 GeoIP блок: ipset (диапазоны стран) + iptables DROP до сетевого стека.
# Общий белый список: ipset xray_whitelist. Порты: PORTS из /opt/xray-defense/menu.conf.
set -uo pipefail
CONF="/opt/xray-defense/menu.conf"
WL_HELPER="/opt/xray-defense/whitelist-ipset.sh"
PORTS_HELPER="/opt/xray-defense/ports-iptables.sh"
CACHE="/opt/xray-defense/geoip-l3/zones"
get_conf() { grep -E "^$1=" "$CONF" 2>/dev/null | head -1 | cut -d= -f2- | tr -d '"'; }
COUNTRIES="$(get_conf GEOBLOCK_COUNTRIES)"
DROP_LOG="$(get_conf DROP_LOG)"; DROP_LOG="${DROP_LOG:-0}"
mkdir -p "$CACHE"

build_sets() {
    [[ -x "$WL_HELPER" ]] && "$WL_HELPER"
    { echo "create geo_block hash:net family inet"
      echo "flush geo_block"
      IFS=',' read -ra arr <<< "$COUNTRIES"
      for cc in "${arr[@]}"; do
          cc="${cc// /}"; cc="${cc,,}"
          [[ -f "$CACHE/$cc.zone" ]] && awk '/^[0-9]{1,3}(\.[0-9]{1,3}){3}(\/[0-9]{1,2})?$/{print "add geo_block "$1}' "$CACHE/$cc.zone"
      done
    } | ipset restore -exist
}

ensure_logdrop() {
    iptables -N XRAY_LOGDROP 2>/dev/null || true
    iptables -F XRAY_LOGDROP
    iptables -A XRAY_LOGDROP -m limit --limit 10/min --limit-burst 20 -j LOG --log-prefix "XRAY-DROP: " --log-level 4
    iptables -A XRAY_LOGDROP -j DROP
}

apply_rules() {
    local tgt=DROP
    if [[ "$DROP_LOG" == "1" ]]; then ensure_logdrop; tgt=XRAY_LOGDROP; fi
    iptables -N GEO_BLOCK 2>/dev/null || true
    iptables -F GEO_BLOCK
    iptables -A GEO_BLOCK -m set --match-set xray_whitelist src -j RETURN
    iptables -A GEO_BLOCK -m set --match-set geo_block src -j "$tgt"
    [[ -x "$PORTS_HELPER" ]] && "$PORTS_HELPER" apply GEO_BLOCK
    ipset destroy geo_allow 2>/dev/null || true
}

case "${1:-apply}" in
  update)
    IFS=',' read -ra arr <<< "$COUNTRIES"
    for cc in "${arr[@]}"; do
        cc="${cc// /}"; cc="${cc,,}"; [[ -z "$cc" ]] && continue
        url="https://www.ipdeny.com/ipblocks/data/aggregated/${cc}-aggregated.zone"
        if curl -fsS --max-time 30 -o "$CACHE/$cc.zone.tmp" "$url"; then
            mv "$CACHE/$cc.zone.tmp" "$CACHE/$cc.zone"
            echo "  $cc: $(wc -l < "$CACHE/$cc.zone") подсетей"
        else
            rm -f "$CACHE/$cc.zone.tmp"; echo "  $cc: загрузка не удалась, использую кэш"
        fi
    done
    build_sets; apply_rules
    echo "geo_block: $(ipset list geo_block 2>/dev/null | grep -c '/') подсетей загружено" ;;
  apply)
    build_sets; apply_rules ;;
  off)
    [[ -x "$PORTS_HELPER" ]] && "$PORTS_HELPER" flush GEO_BLOCK
    iptables -F GEO_BLOCK 2>/dev/null || true
    iptables -X GEO_BLOCK 2>/dev/null || true
    ipset destroy geo_block 2>/dev/null || true
    ipset destroy geo_allow 2>/dev/null || true
    echo "L3 гео-фильтр снят" ;;
esac
GEOIP_EOF
    chmod +x "$GEOIP_DIR/geoip-l3.sh"

    cat > /etc/systemd/system/geoip-l3.service <<EOF
[Unit]
Description=GeoIP L3 country block (ipset/iptables)
After=network-online.target docker.service
Wants=network-online.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$GEOIP_DIR/geoip-l3.sh apply
ExecStop=$GEOIP_DIR/geoip-l3.sh off
[Install]
WantedBy=multi-user.target
EOF
}

apply_geoblock() {
    save_conf
    # ---- L7 (CrowdSec) ----
    if command -v cscli >/dev/null 2>&1; then
        write_geoblock
        sync_whitelist_crowdsec
        if cs_test; then
            systemctl restart crowdsec
        else
            die "L7: конфиг не прошёл проверку"
        fi
    fi
    # ---- L3 (ipset/iptables) ----
    if [[ -n "$GEOBLOCK_COUNTRIES" ]]; then
        if ensure_ipset; then
            write_geoip_files
            systemctl daemon-reload
            systemctl enable geoip-l3.service >/dev/null 2>&1
            echo "Загружаю диапазоны стран (ipdeny.com, может занять минуту)..."
            "$GEOIP_DIR/geoip-l3.sh" update
            ok "гео-блок активен: ${GEOBLOCK_COUNTRIES} (порты L3: $PORTS)"
            echo -e "  ${C}L3${N} (firewall) — дроп пакета до стека, первая линия"
            echo -e "  ${C}L7${N} (CrowdSec) — бэкстоп, если L3 пробьют"
            echo -e "  ${G}общий whitelist не затрагивается на обоих уровнях${N}"
        else
            warn "L3 пропущен — работает только L7 (CrowdSec)"
        fi
    else
        [[ -x "$GEOIP_DIR/geoip-l3.sh" ]] && "$GEOIP_DIR/geoip-l3.sh" off >/dev/null 2>&1
        remove_ipt_chain GEO_BLOCK
        systemctl disable geoip-l3.service >/dev/null 2>&1
        ok "гео-блок очищен (сняты L3 и L7)"
    fi
}

menu_geoblock() {
    while true; do
        clear
        echo -e "${B}═══ GeoIP — блокировка стран (L3 + L7) ═══${N}"
        if [[ -n "$GEOBLOCK_COUNTRIES" ]]; then
            echo -e "Блокируются: ${Y}$GEOBLOCK_COUNTRIES${N}   Порты L3: ${C}$PORTS${N}"
            local l3 l7
            geoip_l3_active && l3="${G}on${N}" || l3="${R}off${N}"
            [[ -f /etc/crowdsec/scenarios/xray-geoblock.yaml ]] && l7="${G}on${N}" || l7="${R}off${N}"
            echo -e "  L3 (firewall, дроп до стека): $l3     L7 (CrowdSec, бэкстоп): $l7"
            echo -e "  гео-банов L7: ${C}$(cscli decisions list -o human 2>/dev/null | grep -ci geoblock || echo 0)${N}"
        else
            echo -e "Статус: ${R}блок-лист пуст${N}   Порты L3: ${C}$PORTS${N}"
        fi
        echo -e "${G}Общий белый список (п. 10) не затрагивается. Порты меняются в п. 11.${N}"
        echo
        echo "  1) Выбрать страны (применяется к L3 и L7)"
        echo "  2) Очистить блок-лист (снять L3 и L7)"
        echo "  3) Обновить диапазоны IP (L3, перекачать с ipdeny)"
        echo "  4) Показать гео-баны и L3-правило"
        echo "  0) Назад"
        read -rp "> " c
        case "$c" in
            1) if pick_countries; then apply_geoblock; fi; pause ;;
            2) GEOBLOCK_COUNTRIES=""; apply_geoblock; pause ;;
            3) if [[ -n "$GEOBLOCK_COUNTRIES" && -x "$GEOIP_DIR/geoip-l3.sh" ]]; then
                   "$GEOIP_DIR/geoip-l3.sh" update
               else warn "сначала выбери страны (пункт 1)"; fi; pause ;;
            4) echo -e "${C}L7 (CrowdSec) баны:${N}"
               cscli decisions list -o human 2>/dev/null | grep -i geoblock || echo "  нет"
               echo; echo -e "${C}L3 (firewall) правило:${N}"
               iptables -S INPUT 2>/dev/null | grep -i GEO_BLOCK || echo "  нет"
               echo "  geo_block подсетей: $(ipset list geo_block 2>/dev/null | grep -c '/' || echo 0)"
               echo "  xray_whitelist (IPv4) записей: $(ipset list xray_whitelist 2>/dev/null | grep -c '\.' || echo 0)"
               pause ;;
            0) return ;;
        esac
    done
}

# ======================= Antiscanner (блок-листы) ===========================
scanner_active() { iptables -S INPUT 2>/dev/null | grep -q 'SCANNER_GUARD'; }
scanner_count()  { ipset list scanner_block 2>/dev/null | grep -c '\.' || echo 0; }

write_scanner_files() {
    mkdir -p "$SCANNER_DIR/lists"; chmod 700 "$SCANNER_DIR"
    write_whitelist_helper
    write_ports_helper
    cat > "$SCANNER_DIR/scanner-guard.sh" <<'SCAN_EOF'
#!/usr/bin/env bash
# Блок известных сканерных/гос-сетей: ipset + iptables DROP до стека.
# Общий белый список: ipset xray_whitelist. Порты: PORTS из /opt/xray-defense/menu.conf.
set -uo pipefail
CONF="/opt/xray-defense/menu.conf"
WL_HELPER="/opt/xray-defense/whitelist-ipset.sh"
PORTS_HELPER="/opt/xray-defense/ports-iptables.sh"
CACHE="/opt/xray-defense/scanner-guard/lists"
get_conf() { grep -E "^$1=" "$CONF" 2>/dev/null | head -1 | cut -d= -f2- | tr -d '"'; }
LISTS="$(get_conf SCANNER_LISTS)"
DROP_LOG="$(get_conf DROP_LOG)"; DROP_LOG="${DROP_LOG:-0}"
mkdir -p "$CACHE"

declare -A URL=(
  [antiscanner]="https://raw.githubusercontent.com/shadow-netlab/traffic-guard-lists/refs/heads/main/public/antiscanner.list"
  [gov]="https://raw.githubusercontent.com/shadow-netlab/traffic-guard-lists/refs/heads/main/public/government_networks.list"
)

ensure_logdrop() {
    iptables -N XRAY_LOGDROP 2>/dev/null || true
    iptables -F XRAY_LOGDROP
    iptables -A XRAY_LOGDROP -m limit --limit 10/min --limit-burst 20 -j LOG --log-prefix "XRAY-DROP: " --log-level 4
    iptables -A XRAY_LOGDROP -j DROP
}

build_sets() {
    [[ -x "$WL_HELPER" ]] && "$WL_HELPER"
    { echo "create scanner_block hash:net family inet"
      echo "flush scanner_block"
      IFS=',' read -ra arr <<< "$LISTS"
      for k in "${arr[@]}"; do
          k="${k// /}"; [[ -z "$k" ]] && continue
          [[ -f "$CACHE/$k.list" ]] && awk '/^[0-9]{1,3}(\.[0-9]{1,3}){3}(\/[0-9]{1,2})?$/{print "add scanner_block "$1}' "$CACHE/$k.list"
      done
    } | ipset restore -exist
}

apply_rules() {
    local tgt=DROP
    if [[ "$DROP_LOG" == "1" ]]; then ensure_logdrop; tgt=XRAY_LOGDROP; fi
    iptables -N SCANNER_GUARD 2>/dev/null || true
    iptables -F SCANNER_GUARD
    iptables -A SCANNER_GUARD -m set --match-set xray_whitelist src -j RETURN
    iptables -A SCANNER_GUARD -m set --match-set scanner_block src -j "$tgt"
    [[ -x "$PORTS_HELPER" ]] && "$PORTS_HELPER" apply SCANNER_GUARD
    ipset destroy scanner_allow 2>/dev/null || true
}

case "${1:-apply}" in
  update)
    IFS=',' read -ra arr <<< "$LISTS"
    for k in "${arr[@]}"; do
        k="${k// /}"; [[ -z "$k" ]] && continue
        u="${URL[$k]:-}"; [[ -z "$u" ]] && continue
        if curl -fsS --max-time 30 -o "$CACHE/$k.list.tmp" "$u"; then
            mv "$CACHE/$k.list.tmp" "$CACHE/$k.list"
            echo "  $k: $(grep -cE '^[0-9]' "$CACHE/$k.list") записей"
        else rm -f "$CACHE/$k.list.tmp"; echo "  $k: загрузка не удалась, использую кэш"; fi
    done
    build_sets; apply_rules
    echo "scanner_block: $(ipset list scanner_block 2>/dev/null | grep -c '\.') записей" ;;
  apply) build_sets; apply_rules ;;
  off)
    [[ -x "$PORTS_HELPER" ]] && "$PORTS_HELPER" flush SCANNER_GUARD
    iptables -F SCANNER_GUARD 2>/dev/null || true
    iptables -X SCANNER_GUARD 2>/dev/null || true
    ipset destroy scanner_block 2>/dev/null || true
    ipset destroy scanner_allow 2>/dev/null || true
    echo "antiscanner снят" ;;
esac
SCAN_EOF
    chmod +x "$SCANNER_DIR/scanner-guard.sh"

    cat > /etc/systemd/system/scanner-guard.service <<EOF
[Unit]
Description=Antiscanner block (ipset/iptables)
After=network-online.target docker.service
Wants=network-online.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$SCANNER_DIR/scanner-guard.sh apply
ExecStop=$SCANNER_DIR/scanner-guard.sh off
[Install]
WantedBy=multi-user.target
EOF
}

apply_scanner() {
    save_conf
    if [[ -n "$SCANNER_LISTS" ]]; then
        if ensure_ipset; then
            write_scanner_files
            systemctl daemon-reload
            systemctl enable scanner-guard.service >/dev/null 2>&1
            echo "Загружаю списки сканеров (может занять минуту)..."
            "$SCANNER_DIR/scanner-guard.sh" update
            ok "antiscanner активен: $SCANNER_LISTS"
            echo -e "  ${G}общий whitelist не затрагивается${N} (дроп до стека на портах $PORTS)"
        else warn "пропущено — нет ipset"; fi
    else
        [[ -x "$SCANNER_DIR/scanner-guard.sh" ]] && "$SCANNER_DIR/scanner-guard.sh" off >/dev/null 2>&1
        remove_ipt_chain SCANNER_GUARD
        systemctl disable scanner-guard.service >/dev/null 2>&1
        ok "antiscanner снят"
    fi
}

toggle_list() {
    local k="$1"
    if [[ ",$SCANNER_LISTS," == *",$k,"* ]]; then
        SCANNER_LISTS="$(echo "$SCANNER_LISTS" | tr ',' '\n' | grep -vx "$k" | paste -sd, -)"
    else
        [[ -n "$SCANNER_LISTS" ]] && SCANNER_LISTS="$SCANNER_LISTS,$k" || SCANNER_LISTS="$k"
    fi
}

menu_scanner() {
    while true; do
        clear
        echo -e "${B}═══ Antiscanner — блок сканерных/гос-сетей ═══${N}"
        local a g
        [[ ",$SCANNER_LISTS," == *",antiscanner,"* ]] && a="${G}вкл${N}" || a="${R}выкл${N}"
        [[ ",$SCANNER_LISTS," == *",gov,"* ]] && g="${G}вкл${N}" || g="${R}выкл${N}"
        if scanner_active; then
            echo -e "Статус: ${G}активен${N}   порты: ${C}$PORTS${N}   подсетей в блоке: ${C}$(scanner_count)${N}"
        else
            echo -e "Статус: ${R}не активен${N}   порты: ${C}$PORTS${N}"
        fi
        echo -e "  antiscanner (Censys/Shodan/сканеры): $a    government (гос-сети РФ): $g"
        echo -e "${G}Общий белый список (п. 10) не затрагивается. Порты меняются в п. 11.${N}"
        echo
        echo "  1) Вкл/выкл список antiscanner (рекомендуется)"
        echo "  2) Вкл/выкл список government (осторожно — может задеть юзеров)"
        echo "  3) Обновить списки (перекачать)"
        echo "  4) Показать топ блока / правило"
        echo "  5) Выключить antiscanner полностью"
        echo "  0) Назад"
        read -rp "> " c
        case "$c" in
            1) toggle_list antiscanner; apply_scanner; pause ;;
            2) toggle_list gov; apply_scanner; pause ;;
            3) if [[ -n "$SCANNER_LISTS" && -x "$SCANNER_DIR/scanner-guard.sh" ]]; then
                   "$SCANNER_DIR/scanner-guard.sh" update
               else warn "сначала включи хотя бы один список"; fi; pause ;;
            4) echo "Правило INPUT:"; iptables -S INPUT 2>/dev/null | grep -i SCANNER_GUARD || echo "  нет"
               echo "scanner_block подсетей: $(scanner_count)"; pause ;;
            5) SCANNER_LISTS=""; apply_scanner; pause ;;
            0) return ;;
        esac
    done
}

# ======================= Логирование дропов =================================
DROPLOG_FILE="/var/log/xray-defense-drops.log"

reapply_fw_layers() {
    [[ -n "$GEOBLOCK_COUNTRIES" && -x "$GEOIP_DIR/geoip-l3.sh" ]] && "$GEOIP_DIR/geoip-l3.sh" apply >/dev/null 2>&1
    [[ -n "$SCANNER_LISTS" && -x "$SCANNER_DIR/scanner-guard.sh" ]] && "$SCANNER_DIR/scanner-guard.sh" apply >/dev/null 2>&1
}

enable_drop_logging() {
    DROP_LOG=1; save_conf
    cat > /etc/rsyslog.d/30-xray-defense.conf <<EOF
:msg, contains, "XRAY-DROP: " $DROPLOG_FILE
& stop
EOF
    cat > /etc/logrotate.d/xray-defense <<EOF
$DROPLOG_FILE {
  weekly
  rotate 4
  compress
  missingok
  notifempty
}
EOF
    systemctl restart rsyslog 2>/dev/null
    reapply_fw_layers
    ok "логирование дропов включено → $DROPLOG_FILE"
    echo "  (логируются слои GeoIP и Antiscanner, с rate-limit чтобы не топить диск)"
}

disable_drop_logging() {
    DROP_LOG=0; save_conf
    rm -f /etc/rsyslog.d/30-xray-defense.conf
    systemctl restart rsyslog 2>/dev/null
    reapply_fw_layers
    iptables -F XRAY_LOGDROP 2>/dev/null; iptables -X XRAY_LOGDROP 2>/dev/null
    ok "логирование дропов выключено"
}

top_attackers() {
    if [[ ! -s "$DROPLOG_FILE" ]]; then
        echo "лог пуст (логирование выключено или дропов ещё не было)"; return
    fi
    echo -e "${C}Топ-20 источников дропов:${N}"
    grep -oP 'SRC=\K[0-9.]+' "$DROPLOG_FILE" | sort | uniq -c | sort -rn | head -20
    echo
    echo -e "${C}Последние 12 событий (время — источник — порт):${N}"
    tail -12 "$DROPLOG_FILE" | awk '{ts=$1" "$2" "$3; s="";d="";
        for(i=1;i<=NF;i++){if($i~/^SRC=/)s=$i; if($i~/^DPT=/)d=$i} print ts"  "s"  "d}'
}

menu_droplog() {
    while true; do
        clear
        echo -e "${B}═══ Логи дропов / топ атакующих ═══${N}"
        local st sz
        [[ "$DROP_LOG" == "1" ]] && st="${G}включено${N}" || st="${R}выключено${N}"
        sz="$( [[ -f "$DROPLOG_FILE" ]] && du -h "$DROPLOG_FILE" 2>/dev/null | awk '{print $1}' || echo 0 )"
        echo -e "Логирование: $st    файл: ${C}$DROPLOG_FILE${N} (${sz})"
        echo "Покрывает firewall-слои GeoIP и Antiscanner (даёт время + источник дропа)."
        echo
        echo "  1) Включить логирование дропов"
        echo "  2) Выключить логирование"
        echo "  3) Топ атакующих + последние события"
        echo "  4) Live-лог (Ctrl+C — назад)"
        echo "  0) Назад"
        read -rp "> " c
        case "$c" in
            1) enable_drop_logging; pause ;;
            2) disable_drop_logging; pause ;;
            3) top_attackers; pause ;;
            4) echo "(Ctrl+C — назад)"; trap ':' INT; tail -F "$DROPLOG_FILE"
               trap 'echo; echo -e "${R}Прервано пользователем.${N}"; exit 130' INT ;;
            0) return ;;
        esac
    done
}

# ======================= МЕНЮ ОБЩЕГО БЕЛОГО СПИСКА ==========================
whitelist_add_interactive() {
    echo -e "${C}Добавление IP / подсети в общий белый список${N}"
    echo "Можно указать один или несколько адресов через запятую или пробел."
    echo "Примеры: 1.2.3.4   или   1.2.3.4, 198.51.100.0/24"
    read -rp "IP / CIDR: " raw
    [[ -z "$raw" ]] && return
    read -rp "Комментарий (необязательно): " note

    local added=0 tok
    local -a toks=()
    raw="${raw//,/ }"
    read -ra toks <<< "$raw"
    for tok in "${toks[@]}"; do
        [[ -z "$tok" ]] && continue
        if ! valid_ip "$tok"; then
            warn "некорректный IP/CIDR — пропущен: $tok"
            continue
        fi
        if whitelist_has "$tok"; then
            warn "уже есть в белом списке: $tok"
            continue
        fi
        if [[ -n "$note" ]]; then
            echo "$tok # $note" >> "$WHITELIST_FILE"
        else
            echo "$tok" >> "$WHITELIST_FILE"
        fi
        unban_in_crowdsec "$tok"
        ok "добавлен: $tok"
        ((added++))
    done

    if (( added > 0 )); then
        echo
        sync_whitelist_all 1
    fi
}

whitelist_add_ssh_ip() {
    local ssh_ip="${SSH_CONNECTION:-}"
    ssh_ip="${ssh_ip%% *}"
    if [[ -z "$ssh_ip" ]]; then
        ssh_ip="${SSH_CLIENT:-}"
        ssh_ip="${ssh_ip%% *}"
    fi
    if [[ -z "$ssh_ip" ]] || ! valid_ip "$ssh_ip"; then
        warn "не удалось определить текущий SSH IP (запущено не по SSH?)"
        return
    fi
    if whitelist_has "$ssh_ip"; then
        ok "твой текущий SSH IP ($ssh_ip) уже в белом списке"
        return
    fi
    if confirm "Добавить текущий SSH IP ($ssh_ip) в общий белый список?"; then
        echo "$ssh_ip # SSH admin" >> "$WHITELIST_FILE"
        unban_in_crowdsec "$ssh_ip"
        ok "добавлен: $ssh_ip"
        echo
        sync_whitelist_all 1
    fi
}

whitelist_remove_interactive() {
    local items=() line ip
    while IFS= read -r line; do
        ip="$(echo "$line" | sed 's/#.*//' | awk '{print $1}')"
        [[ -n "$ip" ]] && valid_ip "$ip" && items+=("$ip")
    done < "$WHITELIST_FILE"

    if (( ${#items[@]} == 0 )); then
        warn "белый список пуст"
        return
    fi

    read -rp "Введи номер или IP/CIDR для удаления (пусто = отмена): " sel
    [[ -z "$sel" ]] && return
    local target=""
    if [[ "$sel" =~ ^[0-9]+$ ]] && (( sel >= 1 && sel <= ${#items[@]} )); then
        target="${items[$((sel-1))]}"
    else
        target="$sel"
    fi

    if ! whitelist_has "$target"; then
        warn "«$target» не найден в белом списке"
        return
    fi

    local tmp
    tmp="$(mktemp "$CONFIG_DIR/wl.XXXXXX")" || return
    while IFS= read -r line; do
        ip="$(echo "$line" | sed 's/#.*//' | awk '{print $1}')"
        [[ "$ip" == "$target" ]] && continue
        printf '%s\n' "$line"
    done < "$WHITELIST_FILE" > "$tmp"
    mv "$tmp" "$WHITELIST_FILE"
    chmod 600 "$WHITELIST_FILE"

    ok "удалён из белого списка: $target"
    echo
    sync_whitelist_all 1
}

whitelist_edit_manual() {
    "${EDITOR:-nano}" "$WHITELIST_FILE"
    chmod 600 "$WHITELIST_FILE"
    local ip bad=0
    while read -r ip; do
        [[ -z "$ip" ]] && continue
        if ! valid_ip "$ip"; then
            warn "некорректная строка в файле (проигнорирована): $ip"
            ((bad++))
        fi
    done < <(sed 's/#.*//' "$WHITELIST_FILE" | awk '{print $1}')
    (( bad > 0 )) && warn "проверь отмеченные строки в $WHITELIST_FILE"
    echo
    sync_whitelist_all 1
}

menu_whitelist() {
    while true; do
        clear
        echo -e "${B}═══ Общий белый список (Whitelist) ═══${N}"
        echo -e "Файл: ${C}$WHITELIST_FILE${N}"
        echo -e "${G}IP из этого списка никогда не блокируются ни в одном разделе скрипта:${N}"
        echo "  CrowdSec (Xray / SSH / GeoIP L7) • iptables SYN-guard • XDP (eBPF)"
        echo "  conntrack-лимит • GeoIP L3 • Antiscanner"
        echo
        echo -e "${C}Текущие записи:${N}"
        local i=0 line ip comment
        while IFS= read -r line; do
            ip="$(echo "$line" | sed 's/#.*//' | awk '{print $1}')"
            [[ -z "$ip" ]] && continue
            valid_ip "$ip" || continue
            ((i++))
            comment=""
            [[ "$line" == *#* ]] && comment="${line#*#}"
            if [[ -n "$comment" ]]; then
                printf "  ${C}%2d${N}) %-22s ${Y}#%s${N}\n" "$i" "$ip" "$comment"
            else
                printf "  ${C}%2d${N}) %s\n" "$i" "$ip"
            fi
        done < "$WHITELIST_FILE"
        (( i == 0 )) && echo -e "  ${Y}(список пуст)${N}"

        echo
        echo "  1) Добавить IP / подсеть"
        echo "  2) Добавить мой текущий SSH IP"
        echo "  3) Удалить IP / подсеть"
        echo "  4) Редактировать файл вручную (${EDITOR:-nano})"
        echo "  5) Принудительно синхронизировать со всеми модулями"
        echo "  0) Назад"
        read -rp "> " c
        case "$c" in
            1) whitelist_add_interactive; pause ;;
            2) whitelist_add_ssh_ip; pause ;;
            3) whitelist_remove_interactive; pause ;;
            4) whitelist_edit_manual; pause ;;
            5) sync_whitelist_all 1; pause ;;
            0) return ;;
        esac
    done
}

# ======================= МЕНЮ ЗАЩИЩАЕМЫХ ПОРТОВ ==============================
ports_add_interactive() {
    echo -e "${C}Добавление TCP-портов в общий список${N}"
    echo "Можно указать один или несколько портов через запятую или пробел (напр. 8443 или 8443, 2053)."
    read -rp "Порт(ы): " raw
    [[ -z "$raw" ]] && return

    local candidate="$PORTS" tok p added=0
    local -a toks=() new_list=()
    raw="${raw//,/ }"
    read -ra toks <<< "$raw"
    for tok in "${toks[@]}"; do
        if ! valid_port "$tok"; then
            warn "некорректный порт — пропущен: $tok"
            continue
        fi
        p="$((10#$tok))"
        if [[ ",$candidate," == *",$p,"* ]]; then
            warn "уже есть в списке: $p"
            continue
        fi
        candidate="${candidate:+$candidate,}$p"
        new_list+=("$p")
        ((added++))
    done

    (( added == 0 )) && return
    confirm_ssh_ports "$candidate" "$PORTS" || { warn "добавление отменено"; return; }

    PORTS="$candidate"
    save_conf
    ok "добавлены порт(ы): ${new_list[*]} (итого: $PORTS)"
    echo
    sync_ports_all 1
}

ports_remove_interactive() {
    if (( $(ports_count) <= 1 )); then
        warn "в списке остался один порт ($PORTS) — нельзя оставить список пустым"
        return
    fi
    echo -e "${C}Удаление TCP-портов из общего списка${N}"
    echo "Укажи именно номера портов через запятую или пробел (напр. 8443)."
    read -rp "Порт(ы) для удаления: " raw
    [[ -z "$raw" ]] && return

    local tok p removed=0 drop_csv="" next_csv=""
    local -a toks=() cur_arr=() rem_list=()
    raw="${raw//,/ }"
    read -ra toks <<< "$raw"
    for tok in "${toks[@]}"; do
        if ! valid_port "$tok"; then
            warn "некорректный порт — пропущен: $tok"
            continue
        fi
        p="$((10#$tok))"
        if ! ports_has "$p"; then
            warn "порт $p не найден в списке"
            continue
        fi
        [[ ",$drop_csv," == *",$p,"* ]] && continue
        drop_csv="${drop_csv:+$drop_csv,}$p"
        rem_list+=("$p")
        ((removed++))
    done

    (( removed == 0 )) && return
    IFS=',' read -ra cur_arr <<< "$PORTS"
    for p in "${cur_arr[@]}"; do
        [[ ",$drop_csv," == *",$p,"* ]] && continue
        next_csv="${next_csv:+$next_csv,}$p"
    done
    if [[ -z "$next_csv" ]]; then
        warn "нельзя удалить все порты — должен остаться хотя бы один"
        return
    fi

    PORTS="$next_csv"
    save_conf
    ok "удалены порт(ы): ${rem_list[*]} (остались: $PORTS)"
    echo
    sync_ports_all 1
}

ports_set_interactive() {
    local old_ports="$PORTS"
    echo -e "${C}Задать список TCP-портов целиком${N}"
    echo "Это перезапишет текущий список. Пример: 443,8443,2053"
    read_ports_prompt "TCP-порты" "$PORTS" || return
    if [[ "$PORTS_RES" == "$old_ports" ]]; then
        ok "список портов не изменился ($PORTS)"
        return
    fi
    PORTS="$PORTS_RES"
    save_conf
    ok "список портов обновлён: $PORTS"
    echo
    sync_ports_all 1
}

menu_ports() {
    while true; do
        clear
        echo -e "${B}═══ Защищаемые порты (TCP) ═══${N}"
        echo -e "Конфиг: ${C}$CONFIG_FILE${N}  (${C}PORTS=\"$PORTS\"${N})"
        echo -e "${G}Действует на все L3/L4-модули защиты:${N}"
        echo "  iptables SYN-guard • XDP (eBPF, карта target_ports — на лету)"
        echo "  conntrack-лимит • GeoIP L3 • Antiscanner"
        echo "  (CrowdSec Xray и SSH brute-force читают логи и к портам не привязаны)"
        echo
        echo -e "${C}Текущие порты:${N}"
        local i=0 p
        local -a arr=()
        IFS=',' read -ra arr <<< "$PORTS"
        for p in "${arr[@]}"; do
            ((i++))
            printf "  ${C}%2d${N}) %s/tcp\n" "$i" "$p"
        done

        echo
        echo "  1) Добавить порт(ы)"
        echo "  2) Удалить порт(ы)"
        echo "  3) Задать список целиком (перезаписать)"
        echo "  4) Принудительно синхронизировать со всеми модулями"
        echo "  0) Назад"
        read -rp "> " c
        case "$c" in
            1) ports_add_interactive; pause ;;
            2) ports_remove_interactive; pause ;;
            3) ports_set_interactive; pause ;;
            4) sync_ports_all 1; pause ;;
            0) return ;;
        esac
    done
}

# ======================= автоустановка и команда ============================
write_wrapper() {
    [[ -f "$INSTALLED_SCRIPT" ]] || return 0
    local cur_target=""
    if [[ -f "$BIN_WRAPPER" ]]; then
        cur_target="$(grep -m1 '^TARGET=' "$BIN_WRAPPER" 2>/dev/null | cut -d= -f2- | tr -d '"' || true)"
    fi
    if [[ "$cur_target" != "$INSTALLED_SCRIPT" || ! -x "$BIN_WRAPPER" ]]; then
        cat > "$BIN_WRAPPER" <<EOF
#!/usr/bin/env bash
TARGET="$INSTALLED_SCRIPT"
if [[ \$EUID -eq 0 ]]; then exec "\$TARGET" "\$@"
elif command -v sudo >/dev/null 2>&1; then exec sudo "\$TARGET" "\$@"
else exec "\$TARGET" "\$@"; fi
EOF
        chmod 755 "$BIN_WRAPPER"
        ok "Команда настроена: запускай из любой папки просто ${C}xray-defense${N}"
        sleep 1
    fi
}

self_install() {
    mkdir -p "$CONFIG_DIR"
    chmod 700 "$CONFIG_DIR"

    if [[ -f "$0" && ! -p "$0" && "$0" != "bash" && "$0" != "-bash" ]]; then
        local self old_target=""
        self="$(readlink -f "$0")"

        if [[ -f "$BIN_WRAPPER" ]]; then
            old_target="$(grep -m1 '^TARGET=' "$BIN_WRAPPER" 2>/dev/null | cut -d= -f2- | tr -d '"' || true)"
        fi

        if [[ "$self" != "$INSTALLED_SCRIPT" && ! "$self" -ef "$INSTALLED_SCRIPT" ]]; then
            local action="установлен"
            [[ -f "$INSTALLED_SCRIPT" ]] && action="обновлён"

            if [[ ! -f "$INSTALLED_SCRIPT" ]] || ! cmp -s "$self" "$INSTALLED_SCRIPT"; then
                if install -m 700 "$self" "${INSTALLED_SCRIPT}.tmp" \
                   && mv -f "${INSTALLED_SCRIPT}.tmp" "$INSTALLED_SCRIPT"; then
                    ok "Скрипт $action: $INSTALLED_SCRIPT"
                else
                    rm -f "${INSTALLED_SCRIPT}.tmp"
                    die "Не удалось скопировать скрипт в $INSTALLED_SCRIPT"
                    exit 1
                fi
            else
                ok "В $INSTALLED_SCRIPT уже установлена актуальная версия"
            fi

            write_wrapper

            if [[ -n "$old_target" && "$old_target" != "$INSTALLED_SCRIPT" && "$old_target" != "$self" && -f "$old_target" ]]; then
                warn "Раньше xray-defense указывал на $old_target — старую копию можно удалить вручную."
            fi

            if confirm "Удалить исходный файл ($self) сейчас?"; then
                rm -f "$self" && ok "Исходный файл удалён: $self"
            else
                echo "  Исходный файл оставлен; позже его можно удалить: rm -f '$self'"
            fi
            sleep 1

            if [[ -z "${XRAY_DEFENSE_REEXEC:-}" ]]; then
                XRAY_DEFENSE_REEXEC=1 exec "$INSTALLED_SCRIPT" "$@"
            fi
        fi
    fi

    write_wrapper
}

migrate_legacy_dirs() {
    local names=(xdp-synguard syn-guard connlimit geoip-l3 scanner-guard)
    local found=() moved=() m src dst
    for m in "${names[@]}"; do
        [[ -d "/opt/$m" && ! -L "/opt/$m" ]] && found+=("$m")
    done
    (( ${#found[@]} == 0 )) && return 0

    echo
    warn "Найдены каталоги модулей от старой версии в /opt:"
    for m in "${found[@]}"; do
        echo "  • /opt/$m  →  $CONFIG_DIR/$m"
    done
    if ! confirm "Перенести их в $CONFIG_DIR/ и обновить пути в systemd-юнитах (без сброса правил)?"; then
        warn "Перенос пропущен — старые каталоги оставлены на месте (пункт 13 всё равно их удалит)."
        sleep 1
        return 0
    fi

    local watch_was_active=0
    if systemctl is-active --quiet syn-guard-watch.timer 2>/dev/null; then
        watch_was_active=1
        systemctl stop syn-guard-watch.timer syn-guard-watch.service 2>/dev/null || true
    fi

    mkdir -p "$CONFIG_DIR"
    chmod 700 "$CONFIG_DIR"
    for m in "${found[@]}"; do
        src="/opt/$m"
        dst="$CONFIG_DIR/$m"
        if [[ ! -e "$dst" ]]; then
            if mv "$src" "$dst"; then
                chmod 700 "$dst" 2>/dev/null || true
                moved+=("$m")
                ok "перенесено: $src → $dst"
            else
                warn "не удалось перенести $src"
            fi
        else
            warn "$dst уже существует — $src оставлен без изменений (проверь вручную)"
        fi
    done

    if (( ${#moved[@]} > 0 )); then
        for m in "${moved[@]}"; do
            case "$m" in
                syn-guard)
                    if [[ -f /etc/systemd/system/syn-guard.service || -f /etc/systemd/system/syn-guard-watch.service ]]; then
                        write_ipt_files
                    fi ;;
                connlimit)
                    [[ -f /etc/systemd/system/connlimit.service ]] && write_connlimit_files ;;
                geoip-l3)
                    if [[ -f /etc/systemd/system/geoip-l3.service ]]; then
                        write_geoip_files
                    elif [[ -f "$GEOIP_DIR/geoip-l3.sh" ]]; then
                        sed -i "s|/opt/geoip-l3|$GEOIP_DIR|g" "$GEOIP_DIR/geoip-l3.sh"
                    fi ;;
                scanner-guard)
                    if [[ -f /etc/systemd/system/scanner-guard.service ]]; then
                        write_scanner_files
                    elif [[ -f "$SCANNER_DIR/scanner-guard.sh" ]]; then
                        sed -i "s|/opt/scanner-guard|$SCANNER_DIR|g" "$SCANNER_DIR/scanner-guard.sh"
                    fi ;;
                xdp-synguard)
                    [[ -f "$XDP_DIR/synguard-xdp.sh" ]] && sed -i "s|/opt/xdp-synguard|$XDP_DIR|g" "$XDP_DIR/synguard-xdp.sh"
                    [[ -f /etc/systemd/system/synguard-xdp.service ]] && sed -i "s|/opt/xdp-synguard|$XDP_DIR|g" /etc/systemd/system/synguard-xdp.service ;;
            esac
        done
        systemctl daemon-reload 2>/dev/null || true
        ok "скрипты и systemd-юниты обновлены на пути внутри $CONFIG_DIR"
    fi

    if (( watch_was_active == 1 )); then
        systemctl start syn-guard-watch.timer 2>/dev/null || true
    fi
    read -rp "Нажми Enter, чтобы открыть меню..."
}

# ============================ ПОДМЕНЮ =======================================
menu_xray() {
    while true; do
        clear
        echo -e "${B}═══ CrowdSec Xray protection ═══${N}"
        if xray_installed; then
            echo -e "Статус: ${G}установлено${N}   Активных xray-банов: ${C}$(xray_blocked)${N}"
        else
            echo -e "Статус: ${R}не установлено${N}"
        fi
        echo "  (история со временем — на главном сервере: cscli alerts list)"
        echo
        echo "  1) Установить / переустановить"
        echo "  2) Показать статус (cscli ... | grep xray)"
        echo "  3) Показать активные xray-баны"
        echo "  4) Общий белый список (Whitelist)"
        echo "  5) Удалить"
        echo "  0) Назад"
        read -rp "> " c
        case "$c" in
            1) install_xray ;;
            2) cscli parsers list 2>/dev/null | grep -i xray; cscli scenarios list 2>/dev/null | grep -i xray; pause ;;
            3) cscli decisions list -o human 2>/dev/null | grep -iE 'xray|dos|spam' || echo "нет активных"; pause ;;
            4) menu_whitelist ;;
            5) uninstall_xray ;;
            0) return ;;
        esac
    done
}

menu_ipt() {
    while true; do
        clear
        echo -e "${B}═══ SYN guard (iptables) ═══${N}"
        if ipt_active; then
            echo -e "Статус: ${G}активен${N}  порты ${C}$PORTS${N}  лимит ${C}$IPT_THRESHOLD/сек${N}"
            echo -e "Дропнуто пакетов (с момента запуска правила): ${C}$(ipt_blocked)${N}"
        else
            echo -e "Статус: ${R}не активен${N}  порты (по умолчанию): ${C}$PORTS${N}"
        fi
        echo -e "${G}Общий белый список (п. 10) пропускается. Порты меняются в п. 11.${N}"
        echo
        echo "  1) Установить"
        echo "  2) Изменить лимит"
        echo "  3) Показать правило и счётчик"
        echo "  4) Удалить"
        echo "  0) Назад"
        read -rp "> " c
        case "$c" in
            1) install_ipt ;;
            2) change_ipt_threshold ;;
            3) iptables -L SYN_GUARD -n -v 2>/dev/null || echo "цепочка не создана"
               echo
               echo "Переходы в INPUT:"
               iptables -L INPUT -n --line-numbers 2>/dev/null | grep -E '^num|SYN_GUARD' || echo "  нет"
               pause ;;
            4) uninstall_ipt ;;
            0) return ;;
        esac
    done
}

menu_xdp() {
    while true; do
        clear
        local m; m="$(xdp_mode)"
        echo -e "${B}═══ XDP SYN guard (eBPF) ═══${N}"
        case "$m" in
            native)  echo -e "Статус: ${G}NATIVE${N}  порты ${C}$PORTS${N}  лимит ${C}$XDP_THRESHOLD/сек${N}" ;;
            generic) echo -e "Статус: ${Y}GENERIC${N} (без выигрыша над iptables)  порты ${C}$PORTS${N}" ;;
            off)     echo -e "Статус: ${R}выключен${N}  порты (по умолчанию): ${C}$PORTS${N}" ;;
        esac
        [[ "$m" != "off" ]] && echo -e "Дропнуто пакетов XDP (накопительно): ${C}$(xdp_blocked)${N}"
        echo -e "${G}Whitelist (п. 10, wl_v4) и порты (п. 11, target_ports) обновляются на лету.${N}"
        echo
        echo "  1) Проверить сетевую карту (native?)"
        echo "  2) Установить / пересобрать (сборка + загрузка)"
        echo "  3) Изменить лимит"
        echo "  4) Статус: режим + карты target_ports и syn_rate"
        echo "  5) Выключить / удалить"
        echo "  0) Назад"
        read -rp "> " c
        case "$c" in
            1) check_nic; pause ;;
            2) install_xdp ;;
            3) change_xdp_threshold ;;
            4) echo "режим: $(xdp_mode)"; echo "xdp_drops: $(xdp_blocked)"; echo
               echo "Карта защищаемых портов (target_ports):"
               bpftool map dump name target_ports 2>/dev/null || echo "карта не загружена (пересобери XDP в п. 2)"
               echo
               echo "Топ отслеживаемых IP (текущее окно):"
               bpftool map dump name syn_rate 2>/dev/null | head -20 || echo "карта пуста/не загружена"
               pause ;;
            5) uninstall_xdp ;;
            0) return ;;
        esac
    done
}

stats_dashboard() {
    clear
    echo -e "${B}═══ Сводка блокировок ═══${N}"
    echo
    echo -e "${C}CrowdSec (xray):${N} с историей по времени"
    if command -v cscli >/dev/null 2>&1; then
        cscli decisions list -o human 2>/dev/null | grep -iE 'xray|dos|spam' | head -15 \
            || echo "  нет активных xray-банов"
        echo "  (полная история: cscli alerts list — на главном сервере)"
    fi
    echo
    echo -e "${C}iptables SYN-guard:${N} накопительный счётчик, без времени"
    if ipt_active; then echo "  дропнуто пакетов: $(ipt_blocked)"; else echo "  не активен"; fi
    echo
    echo -e "${C}XDP:${N} накопительный счётчик, без времени"
    if [[ "$(xdp_mode)" != "off" ]]; then echo "  xdp_drops: $(xdp_blocked)"; else echo "  выключен"; fi
    pause
}

# ============================ ОБНОВЛЕНИЕ СКРИПТА ============================
UPDATE_STATE="unknown"   # ok | available | ahead | error | unknown
REMOTE_VERSION=""
UPDATE_ERR=""

extract_script_version() {
    tr -d '\r' | sed -nE "s/^SCRIPT_VERSION=[\"']?v?([0-9]+(\.[0-9]+){1,3})[\"']?[[:space:]]*(#.*)?$/\1/p" | awk 'NR==1{print}'
}

# Возвращает 0, если версия $1 строго больше $2 (напр. 3.10.0 > 3.9.0)
ver_gt() {
    local a="${1#v}" b="${2#v}"
    [[ "$a" =~ ^[0-9]+(\.[0-9]+)*$ && "$b" =~ ^[0-9]+(\.[0-9]+)*$ ]] || return 1
    [[ "$a" == "$b" ]] && return 1
    local IFS='.'
    local -a va=($a) vb=($b)
    local max=${#va[@]} i x y
    (( ${#vb[@]} > max )) && max=${#vb[@]}
    for (( i = 0; i < max; i++ )); do
        x=$(( 10#${va[i]:-0} ))
        y=$(( 10#${vb[i]:-0} ))
        (( x > y )) && return 0
        (( x < y )) && return 1
    done
    return 1
}

check_update() {
    local cto="${1:-2}" mto="${2:-4}"
    UPDATE_STATE="unknown"
    REMOTE_VERSION=""
    UPDATE_ERR=""

    if ! command -v curl >/dev/null 2>&1; then
        UPDATE_STATE="error"
        UPDATE_ERR="не установлен curl"
        return 1
    fi

    local resp http_code head_data curl_rc=0
    resp="$(curl -sSL --connect-timeout "$cto" --max-time "$mto" \
        -H 'Cache-Control: no-cache' -r 0-4095 \
        -w '\n%{http_code}' "$UPDATE_URL" 2>/dev/null)" || curl_rc=$?

    if (( curl_rc != 0 )); then
        UPDATE_STATE="error"
        UPDATE_ERR="нет связи с GitHub"
        return 1
    fi

    http_code="${resp##*$'\n'}"
    head_data="${resp%$'\n'*}"
    if [[ "$http_code" != "200" && "$http_code" != "206" ]]; then
        UPDATE_STATE="error"
        UPDATE_ERR="HTTP $http_code"
        return 1
    fi

    REMOTE_VERSION="$(printf '%s\n' "$head_data" | extract_script_version)"
    if [[ -z "$REMOTE_VERSION" ]]; then
        UPDATE_STATE="error"
        UPDATE_ERR="не найдена SCRIPT_VERSION"
        return 1
    fi

    if ver_gt "$REMOTE_VERSION" "$SCRIPT_VERSION"; then
        UPDATE_STATE="available"
    elif ver_gt "$SCRIPT_VERSION" "$REMOTE_VERSION"; then
        UPDATE_STATE="ahead"
    else
        UPDATE_STATE="ok"
    fi
    return 0
}

update_script() {
    clear
    echo -e "${B}═══ Обновление xray-defense ═══${N}"
    echo -e "Текущая версия : ${C}v${SCRIPT_VERSION}${N}"
    echo -e "Источник       : ${C}${UPDATE_URL}${N}"
    echo -e "Путь установки : ${C}${INSTALLED_SCRIPT}${N}"
    echo
    echo "Проверяю версию на GitHub..."
    check_update 5 10 || true

    case "$UPDATE_STATE" in
        available)
            echo -e "${Y}Доступна новая версия: v${REMOTE_VERSION} (установлена: v${SCRIPT_VERSION})${N}"
            echo "Настройки, белый список и активные модули в $CONFIG_DIR сохранятся."
            echo
            confirm "Скачать и установить v${REMOTE_VERSION}?" || { pause; return; }
            ;;
        ok)
            echo -e "${G}Обновление не требуется — установлена актуальная версия v${SCRIPT_VERSION}.${N}"
            echo "  (кэш raw.githubusercontent.com обновляется до 5 минут после git push)"
            echo
            confirm "Принудительно переустановить файл с GitHub?" || { pause; return; }
            ;;
        ahead)
            echo -e "${G}Обновление не требуется — локальная версия v${SCRIPT_VERSION} новее GitHub (v${REMOTE_VERSION}).${N}"
            echo "  (кэш raw.githubusercontent.com обновляется до 5 минут после git push)"
            echo
            confirm "Всё равно перезаписать версией v${REMOTE_VERSION} с GitHub?" || { pause; return; }
            ;;
        *)
            die "Не удалось проверить обновление: ${UPDATE_ERR:-неизвестная ошибка}"
            echo "  Проверь интернет, доступность raw.githubusercontent.com и что репозиторий публичный."
            pause
            return
            ;;
    esac

    local tmp err_file
    tmp="$(mktemp /tmp/xray-defense-upd.XXXXXX)" || { die "Не удалось создать временный файл"; pause; return; }

    echo "Скачиваю скрипт..."
    if ! curl -fsSL --connect-timeout 5 --max-time 30 -H 'Cache-Control: no-cache' "$UPDATE_URL" -o "$tmp" || [[ ! -s "$tmp" ]]; then
        rm -f "$tmp"
        die "Ошибка загрузки файла с GitHub — текущая версия не затронута"
        pause
        return
    fi

    if grep -q $'\r' "$tmp"; then
        warn "В скачанном файле найдены переносы CRLF — конвертирую в LF"
        sed -i 's/\r$//' "$tmp"
    fi

    local first_line=""
    IFS= read -r first_line < "$tmp" || true
    if [[ "$first_line" != "#!/usr/bin/env bash" && "$first_line" != "#!/bin/bash" ]]; then
        rm -f "$tmp"
        die "Скачанный файл не похож на bash-скрипт (первая строка: ${first_line:0:60})"
        pause
        return
    fi

    if ! grep -q '^SCRIPT_VERSION=' "$tmp"; then
        rm -f "$tmp"
        die "В скачанном файле отсутствует SCRIPT_VERSION — обновление отменено"
        pause
        return
    fi

    err_file="$(mktemp /tmp/xray-defense-err.XXXXXX)" || { rm -f "$tmp"; die "Не удалось создать временный файл"; pause; return; }
    if ! bash -n "$tmp" 2>"$err_file"; then
        die "Ошибка синтаксиса в скачанном файле — обновление отменено:"
        cat "$err_file" >&2
        rm -f "$tmp" "$err_file"
        pause
        return
    fi
    rm -f "$err_file"

    if [[ -f "$INSTALLED_SCRIPT" ]] && cmp -s "$tmp" "$INSTALLED_SCRIPT"; then
        rm -f "$tmp"
        ok "Содержимое файла совпадает с установленным — перезапись не требуется"
        pause
        return
    fi

    local new_ver
    new_ver="$(extract_script_version < "$tmp")"
    [[ -z "$new_ver" ]] && new_ver="${REMOTE_VERSION:-unknown}"

    mkdir -p "$CONFIG_DIR"
    chmod 700 "$CONFIG_DIR"
    if [[ -f "$INSTALLED_SCRIPT" ]]; then
        cp -a "$INSTALLED_SCRIPT" "${INSTALLED_SCRIPT}.prev" 2>/dev/null || true
        chmod 600 "${INSTALLED_SCRIPT}.prev" 2>/dev/null || true
    fi

    if install -m 700 -o root -g root "$tmp" "${INSTALLED_SCRIPT}.tmp" \
       && mv -f "${INSTALLED_SCRIPT}.tmp" "$INSTALLED_SCRIPT"; then
        rm -f "$tmp"
        write_wrapper
        ok "Скрипт обновлён: v${SCRIPT_VERSION} → v${new_ver} ($INSTALLED_SCRIPT)"
        [[ -f "${INSTALLED_SCRIPT}.prev" ]] && echo "  Резервная копия прошлой версии: ${INSTALLED_SCRIPT}.prev"
        if [[ -f /usr/local/sbin/xray-defense.sh ]]; then
            warn "Обнаружена старая копия /usr/local/sbin/xray-defense.sh — её можно удалить вручную (rm -f /usr/local/sbin/xray-defense.sh)"
        fi
        echo
        read -rp "Нажми Enter, чтобы перезапустить меню в новой версии..."
        unset XRAY_DEFENSE_REEXEC
        exec "$INSTALLED_SCRIPT"
    else
        rm -f "$tmp" "${INSTALLED_SCRIPT}.tmp"
        die "Не удалось записать $INSTALLED_SCRIPT — текущая версия не затронута"
        pause
    fi
}

# ============================ ПОЛНОЕ УДАЛЕНИЕ ===============================
remove_ipt_chain() {
    local chain="$1" line
    command -v iptables >/dev/null 2>&1 || return 0
    while IFS= read -r line; do
        [[ -z "$line" ]] && continue
        printf '%s\n' "$line" | xargs -r iptables -t filter 2>/dev/null || true
    done < <(iptables -t filter -S 2>/dev/null | awk -v c="$chain" '
        $1 == "-A" {
            for (i = 2; i < NF; i++) {
                if ($i == "-j" && $(i+1) == c) {
                    sub(/^-A /, "-D ")
                    print
                    break
                }
            }
        }
    ')
    iptables -t filter -F "$chain" 2>/dev/null || true
    iptables -t filter -X "$chain" 2>/dev/null || true
}

detach_xdp_synguard() {
    local dev desc
    while IFS= read -r dev; do
        [[ -z "$dev" ]] && continue
        dev="${dev%@*}"
        desc="$(ip -d link show dev "$dev" 2>/dev/null || true)"
        if grep 'prog/xdp.*name synguard' <<< "$desc" >/dev/null \
           || { [[ "$dev" == "$IFACE" && ( -f "$XDP_DIR/xdp_synguard.o" || -f "/opt/xdp-synguard/xdp_synguard.o" ) ]] && grep 'prog/xdp' <<< "$desc" >/dev/null; }; then
            ip link set dev "$dev" xdpdrv off 2>/dev/null || true
            ip link set dev "$dev" xdpgeneric off 2>/dev/null || true
            ip link set dev "$dev" xdp off 2>/dev/null || true
            ok "XDP synguard выгружен с интерфейса $dev"
        fi
    done < <(ip -o link show 2>/dev/null | awk -F': ' '{print $2}')
}

uninstall_all() {
    clear
    local self
    self="$(readlink -f "$0" 2>/dev/null || true)"

    echo -e "${R}═══ Полное удаление xray-defense ═══${N}"
    echo "Будут остановлены и полностью удалены:"
    echo "  • systemd-юниты, таймеры и симлинки всех модулей"
    echo "  • XDP-фильтр synguard (eBPF) на всех интерфейсах"
    echo "  • цепочки iptables: SYN_GUARD, CONNLIMIT_GUARD, GEO_BLOCK, SCANNER_GUARD, XRAY_LOGDROP"
    echo "  • списки ipset: xray_whitelist, geo_block, scanner_block (и временные/старые)"
    echo "  • конфиги и сценарии xray-defense в /etc/crowdsec"
    echo "  • rsyslog/logrotate, логи дропов, /etc/sysctl.d/99-syn-hardening.conf и lock-файлы"
    echo "  • каталог $CONFIG_DIR (включая все модули и скрипт) и команда $BIN_WRAPPER"
    echo
    echo -e "${G}НЕ будут затронуты:${N} UFW, Docker, сам CrowdSec (и CROWDSEC_CHAIN), apt-пакеты."
    echo

    local ack
    read -rp "Для подтверждения введи DELETE (любой другой ввод — отмена): " ack
    [[ "$ack" == "DELETE" ]] || { warn "удаление отменено"; pause; return; }
    echo

    if (( $(whitelist_count) > 0 )) && confirm "Сохранить копию whitelist.txt в /root/xray-defense-whitelist.bak?"; then
        cp -a "$WHITELIST_FILE" /root/xray-defense-whitelist.bak
        chmod 600 /root/xray-defense-whitelist.bak
        ok "копия сохранена: /root/xray-defense-whitelist.bak"
    fi

    # 1) Таймеры и сервисы systemd (таймер первым, чтобы исключить гонку с iptables)
    local units=(
        syn-guard-watch.timer
        syn-guard-watch.service
        syn-guard.service
        synguard-xdp.service
        connlimit.service
        geoip-l3.service
        scanner-guard.service
    )
    local u
    for u in "${units[@]}"; do
        systemctl stop "$u" 2>/dev/null || true
        systemctl disable "$u" 2>/dev/null || true
    done
    for u in "${units[@]}"; do
        rm -f "/etc/systemd/system/$u"
        find /etc/systemd/system -name "$u" -type l -delete 2>/dev/null || true
    done
    find /etc/systemd/system \
        \( -name 'syn-guard*' -o -name 'synguard-xdp*' -o -name 'connlimit*' -o -name 'geoip-l3*' -o -name 'scanner-guard*' \) \
        -xtype l -delete 2>/dev/null || true
    systemctl daemon-reload 2>/dev/null || true
    for u in "${units[@]}"; do
        systemctl reset-failed "$u" 2>/dev/null || true
    done
    ok "systemd-юниты, таймеры и симлинки удалены"

    # 2) Выгрузка XDP
    detach_xdp_synguard

    # 3) Цепочки iptables (все ссылки из таблицы filter, независимо от порта)
    local ch
    for ch in SYN_GUARD CONNLIMIT_GUARD GEO_BLOCK SCANNER_GUARD XRAY_LOGDROP; do
        remove_ipt_chain "$ch"
    done
    ok "цепочки iptables удалены"

    # 4) Списки ipset (строго после удаления правил iptables)
    if command -v ipset >/dev/null 2>&1; then
        local s
        for s in xray_whitelist xray_whitelist_tmp geo_block geo_allow scanner_block scanner_allow; do
            if ipset list -n "$s" >/dev/null 2>&1; then
                ipset destroy "$s" 2>/dev/null \
                    || warn "ipset «$s» не удалён — на него ссылается стороннее правило"
            fi
        done
        ok "списки ipset удалены"
    fi

    # 5) Конфиги CrowdSec, созданные этим скриптом
    local cs_changed=0 f
    local cs_files=(
        /etc/crowdsec/acquis.d/xray.yaml
        /etc/crowdsec/acquis.d/sshd.yaml
        /etc/crowdsec/parsers/s01-parse/xray-logs.yaml
        /etc/crowdsec/scenarios/xray-target-flood.yaml
        /etc/crowdsec/scenarios/xray-smtp-abuse.yaml
        /etc/crowdsec/scenarios/xray-flood.yaml
        /etc/crowdsec/scenarios/xray-geoblock.yaml
        "$CS_WL_FILE"
    )
    for f in "${cs_files[@]}"; do
        if [[ -f "$f" ]]; then
            rm -f "$f"
            cs_changed=1
        fi
    done
    if command -v cscli >/dev/null 2>&1 && sshd_installed; then
        if confirm "Удалить также коллекцию CrowdSec crowdsecurity/sshd? (могла ставиться отдельно)"; then
            cscli collections remove crowdsecurity/sshd >/dev/null 2>&1 \
                && { ok "коллекция crowdsecurity/sshd удалена"; cs_changed=1; } \
                || warn "не удалось удалить коллекцию crowdsecurity/sshd"
        fi
    fi
    if (( cs_changed == 1 )) && command -v crowdsec >/dev/null 2>&1; then
        if cs_test; then
            if systemctl is-active --quiet crowdsec 2>/dev/null; then
                systemctl restart crowdsec && ok "CrowdSec перезапущен без конфигов xray-defense"
            else
                ok "конфиги CrowdSec удалены (сервис crowdsec не запущен)"
            fi
        else
            warn "CrowdSec: проверка crowdsec -t не прошла — проверь конфиг вручную"
        fi
    fi

    # 6) Логи дропов, rsyslog, logrotate, sysctl и lock-файлы
    rm -f /etc/rsyslog.d/30-xray-defense.conf /etc/logrotate.d/xray-defense
    rm -f "${DROPLOG_FILE}" "${DROPLOG_FILE}".*
    if systemctl is-active --quiet rsyslog 2>/dev/null; then
        systemctl restart rsyslog 2>/dev/null || warn "не удалось перезапустить rsyslog"
    fi
    if [[ -f /etc/sysctl.d/99-syn-hardening.conf ]]; then
        rm -f /etc/sysctl.d/99-syn-hardening.conf
        sysctl --system >/dev/null 2>&1 || true
        ok "удалён /etc/sysctl.d/99-syn-hardening.conf (значения ядра полностью вернутся к дефолтным после ребута)"
    fi
    rm -f /run/xray-defense-wl.lock /run/xray-defense-ports.lock
    ok "логи дропов, конфиги rsyslog/logrotate и lock-файлы удалены"

    # 7) Каталог xray-defense (включая старые пути в /opt, если остались) и короткая команда
    local d
    for d in "$CONFIG_DIR" /opt/xdp-synguard /opt/syn-guard /opt/connlimit /opt/geoip-l3 /opt/scanner-guard; do
        [[ -n "$d" && "$d" == /opt/* ]] && rm -rf "$d"
    done
    rm -f "$BIN_WRAPPER"
    ok "каталог $CONFIG_DIR (и остатки старых путей в /opt) и команда $BIN_WRAPPER удалены"

    # 8) Итоговая самопроверка на хвосты (включая сохранённые правила до ребута)
    echo
    echo -e "${C}Итоговая проверка:${N}"
    local issues=0
    local pat="SYN_GUARD|CONNLIMIT_GUARD|GEO_BLOCK|SCANNER_GUARD|XRAY_LOGDROP|xray_whitelist|geo_block|geo_allow|scanner_block|scanner_allow"

    if find /etc/systemd/system \
        \( -name 'syn-guard*' -o -name 'synguard-xdp*' -o -name 'connlimit*' -o -name 'geoip-l3*' -o -name 'scanner-guard*' \) \
        2>/dev/null | grep . >/dev/null; then
        warn "в /etc/systemd/system остались файлы или ссылки модулей"
        (( ++issues ))
    fi
    if ip -d link show 2>/dev/null | grep 'prog/xdp.*name synguard' >/dev/null; then
        warn "XDP-программа synguard всё ещё привязана к интерфейсу"
        (( ++issues ))
    fi
    if command -v iptables >/dev/null 2>&1 && iptables -t filter -S 2>/dev/null | grep -E "$pat" >/dev/null; then
        warn "в iptables остались упоминания цепочек или ipset"
        (( ++issues ))
    fi
    if command -v ipset >/dev/null 2>&1 && ipset list -n 2>/dev/null | grep -E '^(xray_whitelist|xray_whitelist_tmp|geo_block|geo_allow|scanner_block|scanner_allow)$' >/dev/null; then
        warn "в ipset остались списки xray-defense"
        (( ++issues ))
    fi
    if grep -rnE "$pat" /etc/ufw/*.rules /etc/iptables/rules.v* 2>/dev/null; then
        warn "найдены ссылки в сохранённых правилах фаервола выше — убери их до перезагрузки!"
        (( ++issues ))
    fi

    if [[ -d "$CONFIG_DIR" ]]; then
        warn "каталог $CONFIG_DIR не был удалён полностью"
        (( ++issues ))
    fi

    if (( issues == 0 )); then
        ok "хвостов xray-defense не обнаружено"
    fi

    echo
    if [[ -n "$self" && -f "$self" ]] && confirm "Удалить сам файл скрипта ($self)?"; then
        rm -f "$self" && ok "скрипт удалён: $self"
    fi
    echo "Если пакеты сборки XDP больше не нужны: apt autoremove --purge clang llvm libbpf-dev"
    exit 0
}

# ============================ ГЛАВНОЕ МЕНЮ ==================================
main_menu() {
    while true; do
        clear
        echo -e "${B}╔══════════════════════════════════════════╗${N}"
        echo -e "${B}║   Защита VLESS-ноды — центр управления    ║${N}"
        echo -e "${B}╚══════════════════════════════════════════╝${N}"
        echo -e " Интерфейс: ${C}$IFACE${N}   Порты: ${C}$PORTS${N}   Версия: ${C}v$SCRIPT_VERSION${N}"
        local up
        case "$UPDATE_STATE" in
            available)
                echo -e " ${Y}Доступно обновление: v${REMOTE_VERSION} (п. 12)${N}"
                up="${Y}→ v${REMOTE_VERSION}${N}" ;;
            ok)
                echo -e " ${G}Обновление не требуется (актуальная версия)${N}"
                up="${G}актуально${N}" ;;
            ahead)
                echo -e " ${G}Обновление не требуется (локальная новее v${REMOTE_VERSION})${N}"
                up="${G}v${SCRIPT_VERSION}${N}" ;;
            *)
                echo -e " ${R}!${N} Не удалось проверить обновления (${UPDATE_ERR:-ошибка})"
                up="${R}ошибка${N}" ;;
        esac
        echo
        local xs is xm
        xray_installed && xs="${G}on${N}" || xs="${R}off${N}"
        ipt_active && is="${G}on${N}" || is="${R}off${N}"
        case "$(xdp_mode)" in native) xm="${G}native${N}";; generic) xm="${Y}generic${N}";; *) xm="${R}off${N}";; esac
        local ssh cl gb
        sshd_installed && ssh="${G}on${N}" || ssh="${R}off${N}"
        connlimit_active && cl="${G}on${N}" || cl="${R}off${N}"
        [[ -n "$GEOBLOCK_COUNTRIES" ]] && gb="${Y}$GEOBLOCK_COUNTRIES${N}" || gb="${R}off${N}"
        local sc dl wlc wls ps
        scanner_active && sc="${G}on${N}" || sc="${R}off${N}"
        [[ "$DROP_LOG" == "1" ]] && dl="${G}on${N}" || dl="${R}off${N}"
        wlc="$(whitelist_count)"
        (( wlc > 0 )) && wls="${G}${wlc} IP${N}" || wls="${Y}пусто${N}"
        if (( ${#PORTS} <= 18 )); then
            ps="${C}${PORTS}${N}"
        else
            ps="${C}$(ports_count) порт.${N}"
        fi

        echo -e "  1) CrowdSec Xray protection      [$xs]"
        echo -e "  2) SYN guard (iptables)          [$is]  dropped: $(ipt_active && ipt_blocked || echo -)"
        echo -e "  3) XDP SYN guard (eBPF)          [$xm]  dropped: $([[ $(xdp_mode) != off ]] && xdp_blocked || echo -)"
        echo -e "  4) Сводка блокировок"
        echo -e "  ─────────────────────────────────────────"
        echo -e "  5) SSH brute-force (CrowdSec)    [$ssh]"
        echo -e "  6) conntrack-лимит на IP         [$cl]"
        echo -e "  7) GeoIP — блокировка стран      [$gb]"
        echo -e "  8) Antiscanner (сканеры/гос-сети)[$sc]"
        echo -e "  9) Логи дропов / топ атакующих    [$dl]"
        echo -e "  ─────────────────────────────────────────"
        echo -e " 10) Общий белый список (Whitelist)[$wls]"
        echo -e " 11) Защищаемые порты (TCP)        [$ps]"
        echo -e " 12) Обновить скрипт               [$up]"
        echo -e " ${R}13) Удалить xray-defense полностью${N}"
        echo -e "  0) Выход"
        echo
        read -rp "> " c
        case "$c" in
            1) menu_xray ;;
            2) menu_ipt ;;
            3) menu_xdp ;;
            4) stats_dashboard ;;
            5) menu_sshd ;;
            6) menu_connlimit ;;
            7) menu_geoblock ;;
            8) menu_scanner ;;
            9) menu_droplog ;;
            10) menu_whitelist ;;
            11) menu_ports ;;
            12) update_script ;;
            13) uninstall_all ;;
            0) clear; exit 0 ;;
        esac
    done
}

# ============================ СТАРТ =========================================
need_root
self_install "$@"
load_conf
init_whitelist
init_ports
migrate_legacy_dirs
echo -ne "Проверяю обновления..."
check_update 2 4 || true
echo -ne "\r\033[K"
main_menu