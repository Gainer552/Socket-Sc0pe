#!/usr/bin/env bash
# socket_sc0pe — Why is this listening?

set -euo pipefail

NOW="$(date '+%Y-%m-%d_%H-%M-%S')"
LOGFILE="./socket_sc0pe_${NOW}.txt"
MAXVAL=180

# Colors
CLR_RESET=$'\033[0m'
CLR_BLUE=$'\033[34m'
CLR_YELLOW=$'\033[33m'
CLR_RED=$'\033[31m'
CLR_DIM=$'\033[2m'

SEV_NORMAL="Normal"
SEV_ANOM="Anomaly"
SEV_THREAT="Threat"

have() { command -v "$1" >/dev/null 2>&1; }

clamp() {
  local s="$1" max="${2:-$MAXVAL}"
  ((${#s} > max)) && printf "%s…(%d)" "${s:0:max}" "$(( ${#s} - max ))" || printf "%s" "$s"
}

sev_color() {
  case "$1" in
    "$SEV_THREAT") printf "%s%s%s" "$CLR_RED" "$1" "$CLR_RESET" ;;
    "$SEV_ANOM")   printf "%s%s%s" "$CLR_YELLOW" "$1" "$CLR_RESET" ;;
    *)             printf "%s%s%s" "$CLR_BLUE" "$1" "$CLR_RESET" ;;
  esac
}

log_row() {
  local l="$1" f="$2" v="$3" s="$4"
  printf "| %-24s | %-18s | %-*s | %-7s |\n" "$l" "$f" "$MAXVAL" "$v" "$s" >>"$LOGFILE"
}

print_row() {
  local l="$1" f="$2" v="$3" s="$4"
  printf "| %-24s | %-18s | %-*s | %-7s |\n" \
    "$(clamp "$l" 24)" "$(clamp "$f" 18)" "$MAXVAL" "$(clamp "$v")" "$(sev_color "$s")"
  log_row "$l" "$f" "$v" "$s"
}

sep() {
  local d; d="$(printf '%*s' "$((MAXVAL+2))" '' | tr ' ' '-')"
  printf "+--------------------------+--------------------+%s+---------+\n" "$d"
  printf "+--------------------------+--------------------+%s+---------+\n" "$d" >>"$LOGFILE"
}

header() {
  : >"$LOGFILE"
  sep
  print_row "LISTENER" "FIELD" "VALUE" "SEVERITY"
  sep
}

# Allow-lists
is_allowed_process() {
  case "$1" in
    NetworkManager|gvfsd*|wsdd|firefox*|vivaldi*|chrome*|chromium*) return 0 ;;
    *) return 1 ;;
  esac
}

classify() {
  local proto="$1" state="$2" port="$3" pid="$4" exe="$5" comm="$6" deleted="$7" env="$8"
  local sev="$SEV_NORMAL"

  # Kernel / ephemeral UDP remains normal
  if [[ "$proto" == "udp" && "$port" == "0" ]]; then
    echo "$SEV_NORMAL"; return
  fi

  # ---- STRICT LISTENER THREAT RULES (focus on exposed services) ----
  # Treat any LISTEN socket with strong compromise indicators as Threat.
  if [[ "$state" == "LISTEN" ]]; then
    # Listener from volatile paths = Threat
    if [[ "$exe" == /tmp/* || "$exe" == /dev/shm/* ]]; then
      echo "$SEV_THREAT"; return
    fi

    # Listener with deleted executable = Threat
    if [[ "$deleted" == "yes" ]]; then
      echo "$SEV_THREAT"; return
    fi

    # Listener with injection env = Threat
    if [[ "$env" != "none_detected" ]]; then
      echo "$SEV_THREAT"; return
    fi

    # Listener with no PID attribution (kernel/hidden) = Threat
    if [[ -z "$pid" || "$pid" == "-" ]]; then
      echo "$SEV_THREAT"; return
    fi

    # Non-allowlisted LISTEN sockets are at least Anomaly (strict stance)
    if ! is_allowed_process "$comm"; then
      echo "$SEV_ANOM"; return
    fi

    # Allowlisted LISTEN sockets remain Normal
    echo "$SEV_NORMAL"; return
  fi

  # ---- ANOMALY RULES (non-LISTEN listeners / UDP exposure) ----

  # Kernel UDP wildcard bind
  if [[ "$proto" == "udp" && ( -z "$pid" || "$pid" == "-" ) ]]; then
    echo "$SEV_ANOM"; return
  fi

  # Volatile-path execution (non-LISTEN)
  if [[ "$exe" == /tmp/* || "$exe" == /dev/shm/* ]]; then
    echo "$SEV_ANOM"; return
  fi

  # Env injection (non-LISTEN)
  if [[ "$env" != "none_detected" ]]; then
    echo "$SEV_ANOM"; return
  fi

  # Allow-listed processes remain Normal
  if is_allowed_process "$comm"; then
    echo "$SEV_NORMAL"; return
  fi

  echo "$sev"
}

header

# Host context
print_row "(host)" "timestamp" "$(date -Is)" "$SEV_NORMAL"
print_row "(host)" "hostname" "$(hostname)" "$SEV_NORMAL"
print_row "(host)" "kernel" "$(uname -r)" "$SEV_NORMAL"
sep

declare -A SEEN

{
  ss -H -lntp -e -n 2>/dev/null || true
  ss -H -lnup -e -n 2>/dev/null || true
} | while IFS= read -r line; do
  [[ -z "$line" ]] && continue

  # Robustly extract proto, state, and local-address token without assuming fixed columns.
  # ss generally prints: <netid> <state> <recvq> <sendq> <local> <peer> ...
  # But we locate <state> by matching known states and then take local at +3 fields.
  read -r proto state localf < <(
    awk '
      {
        st=""; si=0;
        for (i=1;i<=NF;i++) {
          if ($i ~ /^(LISTEN|UNCONN|ESTAB|CLOSE-WAIT|FIN-WAIT-1|FIN-WAIT-2|TIME-WAIT|CLOSE|SYN-SENT|SYN-RECV|LAST-ACK|CLOSING)$/) {
            st=$i; si=i; break;
          }
        }
        if (st=="") { st=$2; si=2; }
        lf=$(si+3);
        print $1, st, lf;
      }
    ' <<<"$line"
  )

  # If local token missing, skip
  [[ -z "${localf:-}" ]] && continue

  # IPv6-safe split of local address/port
  if [[ "$localf" =~ ^\[(.*)\]:(.*)$ ]]; then
    addr="${BASH_REMATCH[1]}"
    port="${BASH_REMATCH[2]}"
  else
    addr="${localf%:*}"
    port="${localf##*:}"
  fi

  [[ "$addr" == "*" ]] && addr="0.0.0.0"

  inode="$(grep -oE 'ino:[0-9]+' <<<"$line" | head -n1 | cut -d: -f2 || true)"
  pid="$(grep -oE 'pid=[0-9]+' <<<"$line" | head -n1 | cut -d= -f2 || true)"
  comm="$(grep -oE '\("([^"]+)"' <<<"$line" | head -n1 | cut -d\" -f2 || true)"

  key="${inode:-none}:${pid:-none}:${proto}:${port}:${state}"
  [[ -n "${SEEN[$key]:-}" ]] && continue
  SEEN[$key]=1

  exe="-" env="-" deleted="no"
  [[ -n "${pid:-}" && -e "/proc/$pid/exe" ]] && exe="$(readlink "/proc/$pid/exe" 2>/dev/null || echo unreadable)"
  [[ "$exe" == *"(deleted)"* ]] && deleted="yes"

  [[ -n "${pid:-}" && -r "/proc/$pid/environ" ]] && \
    env="$(tr '\0' '\n' </proc/$pid/environ 2>/dev/null | grep -E 'LD_PRELOAD|LD_LIBRARY_PATH' | tr '\n' ';' || true)"
  [[ -z "$env" ]] && env="none_detected"

  sev="$(classify "$proto" "$state" "$port" "${pid:-"-"}" "$exe" "${comm:-""}" "$deleted" "$env")"

  listener="${addr}:${port}/${state}"

  print_row "$listener" "protocol" "$proto" "$sev"
  print_row "$listener" "process" "${comm:-kernel}" "$sev"
  print_row "$listener" "pid" "${pid:-kernel}" "$sev"
  print_row "$listener" "exe" "$exe" "$sev"
  print_row "$listener" "deleted_exe" "$deleted" "$([[ "$deleted" == yes ]] && echo "$SEV_ANOM" || echo "$sev")"
  print_row "$listener" "env_flags" "$env" "$([[ "$env" != none_detected ]] && echo "$SEV_ANOM" || echo "$sev")"
  sep
done

echo -e "${CLR_DIM}Log written to: $LOGFILE${CLR_RESET}"

if have chattr && chattr +i "$LOGFILE" 2>/dev/null; then
  echo -e "${CLR_DIM}Log file made immutable.${CLR_RESET}"
else
  echo -e "${CLR_YELLOW}WARN: Could not make log immutable (try sudo chattr +i).${CLR_RESET}"
fi