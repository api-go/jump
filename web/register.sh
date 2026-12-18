#!/bin/sh
set -eu
umask 077

fail() { printf '%s\n' "$*" >&2; exit 1; }

group=
if [ "$#" -eq 1 ]; then
  group=$1
  [ -n "$group" ] || fail 'Expected a nonempty temporary group ID.'
  shift
fi
origin=${1:-https://__JUMP_HOST__}
alias=${2:-$(hostname -s | tr '[:upper:]_' '[:lower:]-' | cut -c1-63)}
case "$alias" in [a-z]*) ;; *) alias=$(printf 'node-%.58s' "$alias") ;; esac
token=${3:-}
prefix=${4-__JUMP_PREFIX__}
if [ "$#" -gt 0 ] && [ "$#" -lt 4 ]; then prefix=; fi
case "$prefix" in ""|/admin-inner) ;; *) fail "Invalid management path." ;; esac
printf '%s\n' "$origin" | grep -Eq '^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?$' ||
  fail 'Expected the HTTPS origin of the jump administrator.'
printf '%s\n' "$alias" | grep -Eq '^[a-z][a-z0-9-]{0,62}$' || fail 'Invalid node alias.'
[ -z "$token" ] || printf '%s\n' "$token" | grep -Eq '^[a-f0-9]{64}$' || fail 'Invalid enrollment token.'
account=$(id -un)
[ "$(id -u)" -ne 0 ] || fail 'Run this as the ordinary account that operators will use.'
[ -n "${HOME:-}" ] && [ -d "$HOME" ] || fail 'A writable home directory is required.'
programs="curl ssh ssh-keygen"
if [ -n "$group" ]; then programs="$programs flock"; else programs="$programs systemctl loginctl"; fi
for program in $programs; do
  command -v "$program" >/dev/null || fail "Required command: $program"
done

host_key_file=${JUMP_SSHD_HOST_KEY_FILE:-/etc/ssh/ssh_host_ed25519_key.pub}
sshd_port=${JUMP_SSHD_PORT:-22}
printf '%s\n' "$sshd_port" | grep -Eq '^[0-9]{1,5}$' || fail 'Invalid local SSH port.'
[ "$sshd_port" -ge 1 ] && [ "$sshd_port" -le 65535 ] || fail 'Invalid local SSH port.'
[ -r "$host_key_file" ] || fail 'The local sshd host public key is missing.'
mkdir -p "$HOME/.ssh"
auth_file=$HOME/.ssh/authorized_keys
if [ -n "$group" ]; then
  node_dir=$(mktemp -d "$HOME/.ssh/.jump.XXXXXXXX")
  selector="groupId=$group"
  marker=
  cleanup() {
    if [ -n "$marker" ] && [ -f "$auth_file" ]; then
      (
        flock -x 9
        awk -v tag="$marker" '$NF != tag' "$auth_file" > "$node_dir/remaining" &&
          mv "$node_dir/remaining" "$auth_file"
      ) 9>"$HOME/.ssh/.jump-lock"
    fi
    rm -rf "$node_dir"
  }
  trap cleanup EXIT
  trap 'exit 1' HUP INT TERM
else
  selector="alias=$alias"
  systemctl --user show-environment >/dev/null 2>&1 || fail 'Log in as the target account with a systemd user session.'
  if [ "$(loginctl show-user "$account" -p Linger --value)" != yes ]; then
    loginctl enable-linger "$account" ||
      fail "An administrator must enable systemd linger for $account before retrying."
  fi

  node_dir=$HOME/.ssh/jump-$alias
  unit_dir=${XDG_CONFIG_HOME:-"$HOME/.config"}/systemd/user
  mkdir -p "$node_dir" "$unit_dir"
fi
chmod 700 "$HOME/.ssh" "$node_dir"
if [ ! -f "$node_dir/registration" ]; then
  ssh-keygen -q -t ed25519 -N '' -C "jump-node-$alias" -f "$node_dir/registration"
fi
# Rebuild the public key from the local private key so retries use the same identity.
ssh-keygen -y -f "$node_dir/registration" > "$node_dir/registration.pub"

temp=$(mktemp -d "$node_dir/.install.XXXXXXXX")
[ -n "$group" ] || trap 'rm -rf "$temp"' EXIT HUP INT TERM
: > "$temp/curl.conf"
[ -z "$token" ] || printf 'header = "Authorization: Bearer %s"\n' "$token" > "$temp/curl.conf"
unset token
curl --proto '=https' --fail-with-body --silent --show-error --max-time 30   --config "$temp/curl.conf"   --data-urlencode "$selector" --data-urlencode "account=$account"   --data-urlencode "registrationKey@$node_dir/registration.pub"   --data-urlencode "hostKey@$host_key_file"   --output "$temp/response" "$origin$prefix/api/enroll" ||
  fail 'Node enrollment failed. Check the hostname and registered identity.'
rm -f "$temp/curl.conf"

{
  IFS= read -r enrolled_alias
  IFS= read -r ssh_port
  IFS= read -r forward_port
  IFS= read -r jump_host_key
  IFS= read -r jump_login_key
} < "$temp/response"
if [ -n "$group" ]; then
  printf '%s' "$enrolled_alias" | grep -Eq '^[a-zA-Z0-9]{12}$' || fail 'Invalid temporary alias.'
  alias=$enrolled_alias
fi
[ "$enrolled_alias" = "$alias" ] || fail 'Enrollment response contained a different alias.'
for port in "$ssh_port" "$forward_port"; do
  printf '%s\n' "$port" | grep -Eq '^[0-9]{1,5}$' || fail 'Invalid port in enrollment response.'
  [ "$port" -ge 1 ] && [ "$port" -le 65535 ] || fail 'Invalid port in enrollment response.'
done
for key in "$jump_host_key" "$jump_login_key"; do
  printf '%s\n' "$key" | grep -Eq '^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)) [A-Za-z0-9+/=]+$' ||
    fail 'Invalid public key in enrollment response.'
done

host=${origin#https://}
host=${host%%:*}
if [ "$ssh_port" = 22 ]; then
  known_host=$host
  port_option=
else
  known_host="[$host]:$ssh_port"
  port_option="-p $ssh_port "
fi
printf '%s %s\n' "$known_host" "$jump_host_key" > "$temp/known_hosts"
mv "$temp/known_hosts" "$node_dir/known_hosts"

auth_entry="from=\"127.0.0.1\",restrict,pty $jump_login_key jump-managed"
if [ -n "$group" ]; then
  [ ! -L "$auth_file" ] || fail 'Temporary registration requires a regular authorized_keys file.'
  marker="jump-temp-$alias"
  (
    flock -x 9
    if [ -s "$auth_file" ] && [ -n "$(tail -c 1 "$auth_file")" ]; then printf '\n' >> "$auth_file"; fi
    printf '%s %s\n' "${auth_entry% jump-managed}" "$marker" >> "$auth_file"
    chmod 600 "$auth_file"
  ) 9>"$HOME/.ssh/.jump-lock"
  # With -f and ExitOnForwardFailure OpenSSH waits for jump to accept -R
  # before forking. Keep every descriptor of the background jobs off the pipe.
  cd "$node_dir"
  if ! ssh -F /dev/null -fMNT -S ./control -o ConnectTimeout=15 -o BatchMode=yes -o IdentitiesOnly=yes -o ExitOnForwardFailure=yes \
    -o StrictHostKeyChecking=yes -o GlobalKnownHostsFile=/dev/null \
    -o "UserKnownHostsFile=$node_dir/known_hosts" -i "$node_dir/registration" \
    -o ServerAliveInterval=30 -o ServerAliveCountMax=3 -p "$ssh_port" \
    -R "127.0.0.1:$forward_port:127.0.0.1:$sshd_port" "$alias@$host" </dev/null >ssh.log 2>&1; then
    cat ssh.log >&2
    fail 'Reverse SSH forwarding failed.'
  fi
  check_master() { ssh -F /dev/null -S ./control -O check "$alias@$host"; }
  check_master >/dev/null 2>&1 || fail 'Reverse SSH connection closed.'
  trap '' HUP
  (
    trap cleanup EXIT
    trap 'exit 1' INT TERM
    while [ -S ./control ]; do
      sleep 2
      [ ! -S ./control ] || check_master || break
    done
  ) </dev/null >/dev/null 2>&1 &
  trap - EXIT INT TERM
  printf 'ssh %s%s@%s\n' "$port_option" "$alias" "$host"
  exit 0
fi
if ! grep -qxF "$auth_entry" "$auth_file" 2>/dev/null; then
  printf '\n%s\n' "$auth_entry" >> "$auth_file"
fi
chmod 600 "$auth_file"

cat > "$temp/ssh_config" <<CONFIG
Host jump-service
    HostName $host
    Port $ssh_port
    User $alias
    IdentityFile %d/.ssh/jump-$alias/registration
    UserKnownHostsFile %d/.ssh/jump-$alias/known_hosts
    GlobalKnownHostsFile /dev/null
    StrictHostKeyChecking yes
    BatchMode yes
    IdentitiesOnly yes
    ExitOnForwardFailure yes
    ServerAliveInterval 30
    ServerAliveCountMax 3
    RemoteForward 127.0.0.1:$forward_port 127.0.0.1:$sshd_port
CONFIG
mv "$temp/ssh_config" "$node_dir/ssh_config"

unit=jump-node-$alias.service
cat > "$temp/service" <<UNIT
[Unit]
Description=SSH jump registration for $alias
StartLimitIntervalSec=0

[Service]
ExecStart=ssh -F %h/.ssh/jump-$alias/ssh_config -NT jump-service
Restart=always
RestartSec=5s

[Install]
WantedBy=default.target
UNIT
mv "$temp/service" "$unit_dir/$unit"
systemctl --user daemon-reload
systemctl --user enable "$unit"
systemctl --user restart "$unit"
printf 'Started %s. Check with: systemctl --user status %s\n' "$unit" "$unit"
