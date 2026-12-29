# The first configuration of Arx on a lab machine, in one place. Sourced by the labs; it runs nothing by itself.
#
#   arx_setup KEY [RUN…]     RUN is how the lab reaches its machine and hands it the standard input (`v`,
#                            `lxc exec NAME --`); without it, this one.
#
# It creates the superadmin `labadmin` with KEY (12 characters or more) and returns what `arx setup` returned, or 1 if
# no configuration was written. The answers travel through the standard input and stay on disk only while it runs.
arx_setup() {
    local key=$1; shift
    printf '{"lang": "en", "admin_name": "labadmin", "admin_key": "%s", "baseline_days": 1, "tier": "core", "min_sev": "high", "ip_response": "block", "require_key": false}\n' "$key" \
        | "$@" bash -c 'umask 077; a=/root/.arx-lab-answers.json; cat > "$a"; arx setup --answers "$a"; rc=$?
                        rm -f "$a"; [ "$rc" != 0 ] || [ -s /etc/arx/config.json ] || rc=1; exit "$rc"'
}
