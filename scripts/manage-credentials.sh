#!/usr/bin/env bash
# Creates and edits the prox-em-all credentials file, encrypted for systemd: the CA whose
# certificates are presented to the clients, and the credentials replacing the placeholders of
# their requests. See "Credential injection" in README.md.
#
# Usage: scripts/manage-credentials.sh
#
# The file belongs to root: the script asks for sudo. While it runs, the file is decrypted in a
# private directory in memory (/dev/shm), shredded on exit. Credential values are never displayed.
set -euo pipefail

CREDENTIALS_FILE=/etc/prox-em-all/credentials.cred
PUBLIC_CA_FILE=/etc/prox-em-all/ca.crt
TRUSTED_CA_FILE=/usr/local/share/ca-certificates/prox-em-all.crt
SERVICE=prox-em-all
CA_VALIDITY_DAYS=3650

work=""         # private directory holding the decrypted file
file=""         # the decrypted credentials file, in $work
changed=false   # whether the file was changed since it was loaded

# Set by ask_replacement.
header=""
placeholder=""
value=""

info() { gum style --foreground 6 "$*"; }
warn() { gum style --foreground 3 --bold "$*"; }

check_requirements() {
    local missing=()
    command -v gum >/dev/null || missing+=("gum: https://github.com/charmbracelet/gum#installation")
    # The Python yq, a jq wrapper, has the same name but another syntax.
    yq --version 2>/dev/null | grep -q mikefarah ||
        missing+=("yq v4 by Mike Farah, not the Python yq: https://github.com/mikefarah/yq#install")
    command -v openssl >/dev/null || missing+=("openssl: sudo apt install openssl")
    command -v systemd-creds >/dev/null || missing+=("systemd-creds: comes with systemd 250 or later")
    if ((${#missing[@]})); then
        echo "This script needs:" >&2
        printf '  - %s\n' "${missing[@]}" >&2
        exit 1
    fi
}

open_work_directory() {
    umask 077
    work=$(mktemp -d -p /dev/shm prox-em-all.XXXXXX)
    trap close_work_directory EXIT
    file="$work/credentials.yaml"
}

close_work_directory() {
    find "$work" -type f -exec shred -u {} +
    rm -rf "$work"
}

load_credentials() {
    if sudo test -e "$CREDENTIALS_FILE"; then
        # The decrypted file belongs to the user running the script, in its private directory.
        # shellcheck disable=SC2024
        sudo systemd-creds decrypt --name=credentials "$CREDENTIALS_FILE" - >"$file"
        info "Loaded $CREDENTIALS_FILE."
    else
        echo 'servers: []' >"$file"
        info "There is no $CREDENTIALS_FILE yet: let's create the CA first."
    fi
    while [[ $(yq '.caCertificate // ""' "$file") == "" ]]; do
        if ! create_ca; then
            warn "A CA is required."
            gum confirm "Try again?" || exit 0
        fi
    done
}

# --- CA ---

# ca_certificate prints the CA certificate, in PEM.
ca_certificate() {
    printf '%s\n' "$(yq '.caCertificate' "$file")"
}

# ca_domains prints the domains the CA may sign for, one per line: nothing if it has no name
# constraints.
ca_domains() {
    ca_certificate | openssl x509 -noout -ext nameConstraints 2>/dev/null | grep -o 'DNS:[^, ]*' | cut -d: -f2 || true
}

# ca_permits reports whether the CA may sign for host. As in X.509, the constraint
# "example.com" permits example.com and its subdomains, ".example.com" its subdomains only.
ca_permits() {
    local host=$1 domains domain
    domains=$(ca_domains)
    [[ -n $domains ]] || return 0
    while read -r domain; do
        if [[ $domain == .* ]]; then
            [[ $host == *"$domain" ]] && return 0
        else
            [[ $host == "$domain" || $host == *".$domain" ]] && return 0
        fi
    done <<<"$domains"
    return 1
}

# create_ca makes a new CA, limited by name constraints to the domains asked for, so that its key
# cannot impersonate other sites, and puts it in the file.
create_ca() {
    local domains domain constraints=""
    if [[ $(yq '.caCertificate // ""' "$file") != "" ]]; then
        warn "Every client trusting the current CA must then trust the new one: this host (done on save), and each container image."
        gum confirm "Replace the CA?" || return 1
    fi
    domains=$(gum input --width 80 --header "Domains the CA may sign for, separated by spaces. A domain covers its subdomains: example.com covers jenkins.example.com." \
        --placeholder "example.com github.com" --value "$(ca_domains | tr '\n' ' ')") || return 1
    for domain in $domains; do
        if [[ ! $domain =~ ^\.?[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ ]]; then
            warn "Invalid domain: $domain"
            return 1
        fi
        # openssl wants one "permitted;" per name: "permitted;DNS:a;DNS:b" would be one odd name.
        constraints+="${constraints:+,}permitted;DNS:${domain,,}"
    done
    if [[ -z $constraints ]]; then
        warn "No domain given: the CA is not changed."
        return 1
    fi
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days "$CA_VALIDITY_DAYS" \
        -subj "/CN=prox-em-all credentials CA" \
        -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" \
        -addext "nameConstraints=critical,$constraints" \
        -keyout "$work/ca.key" -out "$work/ca.crt" 2>/dev/null || { warn "openssl could not create the CA."; return 1; }
    CERTIFICATE="$work/ca.crt" KEY="$work/ca.key" yq -i '
        .caCertificate = load_str(strenv(CERTIFICATE)) | .caCertificate style="literal" |
        .caKey = load_str(strenv(KEY)) | .caKey style="literal"' "$file" || return 1
    shred -u "$work/ca.key"
    changed=true
    info "New CA created, for: $domains"
    warn_about_hosts_outside_ca
}

show_ca() {
    ca_certificate | openssl x509 -noout -subject -enddate -ext nameConstraints
}

# warn_about_hosts_outside_ca lists the servers the CA cannot sign for, and fails if there are.
warn_about_hosts_outside_ca() {
    local host outside=()
    for host in $(yq '.servers[].host' "$file"); do
        ca_permits "$host" || outside+=("$host")
    done
    ((${#outside[@]} == 0)) && return 0
    warn "The CA cannot sign for: ${outside[*]}. Their clients will reject the connections: create a new CA including their domains."
    return 1
}

# --- Servers ---

server_count() {
    yq '.servers | length' "$file"
}

# server_name prints "host:port" for the server at index.
server_name() {
    I=$1 yq '.servers[env(I)].host + ":" + (.servers[env(I)].port // 443 | tostring)' "$file"
}

show_summary() {
    local i n
    n=$(server_count)
    echo
    gum style --bold "CA for: $(ca_domains | tr '\n' ' ')"
    if ((n == 0)); then
        echo "No servers yet."
    fi
    for ((i = 0; i < n; i++)); do
        gum style --bold "$(server_name "$i")"
        I=$i yq '.servers[env(I)].replacements[] | "  " + .header + ": " + .placeholder' "$file"
    done
    echo
}

# choose_server asks for a server and prints its index.
choose_server() {
    local i n names=() choice
    n=$(server_count)
    if ((n == 0)); then
        warn "No servers yet."
        return 1
    fi
    for ((i = 0; i < n; i++)); do
        names+=("$((i + 1)). $(server_name "$i")")
    done
    choice=$(gum choose --header "Server" "${names[@]}") || return 1
    echo $((${choice%%.*} - 1))
}

# ask_replacement asks for a request header, the placeholder the clients send in it, and the real
# value replacing it, into the variables header, placeholder and value.
ask_replacement() {
    local host=$1 kind user token_placeholder real suggested
    suggested="PLACEHOLDER_$(tr 'a-z.-' 'A-Z__' <<<"${host%%.*}")"
    header=$(gum input --header "Request header holding the credential" --value Authorization) || return 1
    kind=$(gum choose --header "Kind of credential" \
        "Token or other secret: the placeholder is replaced wherever it appears in the header" \
        "Basic authentication: a user name and a password or API token" \
        "Basic authentication with a token as the user name and an empty password, as SonarQube") || return 1
    case $kind in
    "Basic authentication:"*)
        # The header carries base64("user:password"): the placeholder and the value must be
        # encoded the same way. The clients are given the user and the placeholder password,
        # and encode them themselves.
        user=$(gum input --header "User name" --placeholder "$USER") || return 1
        token_placeholder=$(gum input --header "Placeholder password, given to the clients" --value "$suggested") || return 1
        real=$(gum input --password --header "Real password or API token") || return 1
        placeholder=$(printf '%s:%s' "$user" "$token_placeholder" | base64 -w0)
        value=$(printf '%s:%s' "$user" "$real" | base64 -w0)
        info "Give the clients the user $user and the password $token_placeholder."
        ;;
    "Basic authentication with a token"*)
        # The header carries base64("token:"): the secret is in the user name, so the other
        # kind of Basic authentication, keeping the user name, cannot replace it.
        token_placeholder=$(gum input --header "Placeholder token, given to the clients as the user name" --value "$suggested") || return 1
        real=$(gum input --password --header "Real token") || return 1
        if [[ -z $token_placeholder || -z $real ]]; then
            warn "The placeholder and the token are both required."
            return 1
        fi
        placeholder=$(printf '%s:' "$token_placeholder" | base64 -w0)
        value=$(printf '%s:' "$real" | base64 -w0)
        info "Give the clients the user $token_placeholder and an empty password."
        ;;
    *)
        placeholder=$(gum input --header "Placeholder, given to the clients instead of the secret" --value "$suggested") || return 1
        value=$(gum input --password --header "Real secret") || return 1
        if [[ ${header,,} == authorization ]]; then
            info "Give the clients $placeholder: they send \"$header: Bearer $placeholder\"."
        else
            info "Give the clients $placeholder: they send \"$header: $placeholder\"."
        fi
        ;;
    esac
    if [[ -z $header || -z $placeholder || -z $value ]]; then
        warn "Header, placeholder and value are all required."
        return 1
    fi
}

add_server() {
    local host port
    host=$(gum input --header "Server name, as the clients ask for it (TLS SNI)" --placeholder "jenkins.example.com") || return 1
    host=${host,,}
    if [[ ! $host =~ ^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$ ]]; then
        warn "Invalid server name: $host"
        return 1
    fi
    port=$(gum input --header "Port (it must be in proxyPorts)" --value 443) || return 1
    if [[ ! $port =~ ^[0-9]+$ ]] || ((port < 1 || port > 65535)); then
        warn "Invalid port: $port"
        return 1
    fi
    if [[ $(H=$host P=$port yq '[.servers[] | select(.host == strenv(H) and (.port // 443) == env(P))] | length' "$file") != 0 ]]; then
        warn "$host:$port is already configured: edit it instead."
        return 1
    fi
    if ! ca_permits "$host"; then
        warn "The CA cannot sign for $host: its clients would reject the connections."
        if gum confirm "Create a new CA including its domain?"; then
            create_ca || return 1
        fi
    fi
    ask_replacement "$host" || return 1
    H=$host P=$port HEADER=$header PLACEHOLDER=$placeholder VALUE=$value yq -i '.servers += [{
        "host": strenv(H), "port": env(P),
        "replacements": [{"header": strenv(HEADER), "placeholder": strenv(PLACEHOLDER), "value": strenv(VALUE)}]}]' "$file" || return 1
    changed=true
}

edit_server() {
    local i action
    i=$(choose_server) || return 1
    action=$(gum choose --header "$(server_name "$i")" "Add a credential" "Change a credential" "Remove a credential") || return 1
    case $action in
    "Add a credential")
        ask_replacement "$(I=$i yq '.servers[env(I)].host' "$file")" || return 1
        I=$i HEADER=$header PLACEHOLDER=$placeholder VALUE=$value yq -i '.servers[env(I)].replacements += [{
            "header": strenv(HEADER), "placeholder": strenv(PLACEHOLDER), "value": strenv(VALUE)}]' "$file" || return 1
        ;;
    "Change a credential")
        local j
        j=$(choose_replacement "$i") || return 1
        ask_replacement "$(I=$i yq '.servers[env(I)].host' "$file")" || return 1
        I=$i J=$j HEADER=$header PLACEHOLDER=$placeholder VALUE=$value yq -i '.servers[env(I)].replacements[env(J)] = {
            "header": strenv(HEADER), "placeholder": strenv(PLACEHOLDER), "value": strenv(VALUE)}' "$file" || return 1
        ;;
    "Remove a credential")
        local j
        if [[ $(I=$i yq '.servers[env(I)].replacements | length' "$file") == 1 ]]; then
            warn "This is the server's only credential: remove the server instead."
            return 1
        fi
        j=$(choose_replacement "$i") || return 1
        I=$i J=$j yq -i 'del(.servers[env(I)].replacements[env(J)])' "$file" || return 1
        ;;
    esac
    changed=true
}

# choose_replacement asks for one of the credentials of the server at index, and prints its index.
choose_replacement() {
    local choice
    choice=$(I=$1 yq '.servers[env(I)].replacements | to_entries | .[] | (.key + 1 | tostring) + ". " + .value.header + ": " + .value.placeholder' "$file" |
        gum choose --header "Credential") || return 1
    echo $((${choice%%.*} - 1))
}

remove_server() {
    local i
    i=$(choose_server) || return 1
    gum confirm "Remove $(server_name "$i") and its credentials?" || return 1
    I=$i yq -i 'del(.servers[env(I)])' "$file" || return 1
    changed=true
}

# --- Saving ---

save() {
    if ! warn_about_hosts_outside_ca; then
        gum confirm "Save anyway?" || return 1
    fi
    if sudo test -e "$CREDENTIALS_FILE"; then
        sudo cp -p "$CREDENTIALS_FILE" "$CREDENTIALS_FILE.previous" || return 1
    fi
    if ! sudo systemd-creds encrypt --name=credentials "$file" "$CREDENTIALS_FILE"; then
        warn "Could not save $CREDENTIALS_FILE: nothing was changed."
        return 1
    fi
    changed=false
    info "Saved $CREDENTIALS_FILE (the previous version is $CREDENTIALS_FILE.previous)."
    publish_ca || warn "Could not install the CA certificate: run the script again to retry."
    check_service
    if gum confirm "Restart $SERVICE to load the credentials?"; then
        restart_service
    fi
}

# publish_ca installs the CA certificate where the clients find it, when it changed: in the host's
# trust store, and as a copy to give to containers.
publish_ca() {
    ca_certificate >"$work/ca.crt" || return 1
    if ! sudo cmp -s "$work/ca.crt" "$TRUSTED_CA_FILE"; then
        sudo install -m 0644 "$work/ca.crt" "$TRUSTED_CA_FILE" || return 1
        sudo update-ca-certificates >/dev/null || return 1
        info "The host now trusts the CA ($TRUSTED_CA_FILE)."
    fi
    if ! sudo cmp -s "$work/ca.crt" "$PUBLIC_CA_FILE"; then
        sudo install -m 0644 "$work/ca.crt" "$PUBLIC_CA_FILE" || return 1
        warn "The CA certificate changed: copy $TRUSTED_CA_FILE into the container images that use the intercepted servers."
    fi
}

# check_service warns when the service does not load the credentials file.
check_service() {
    local unit
    if ! unit=$(systemctl cat "$SERVICE" 2>/dev/null); then
        warn "There is no $SERVICE service: install prox-em-all.service from the repository."
        return
    fi
    if ! grep -q "^LoadCredentialEncrypted=credentials:$CREDENTIALS_FILE" <<<"$unit"; then
        warn "The $SERVICE service does not load the credentials. Add this line to its [Service] section (sudo systemctl edit --full $SERVICE):"
        echo "LoadCredentialEncrypted=credentials:$CREDENTIALS_FILE"
    fi
    if grep -q "docker run" <<<"$unit" && ! grep -q "CREDENTIALS_DIRECTORY" <<<"$unit"; then
        warn "The $SERVICE service runs prox-em-all with docker: add these options to its docker run command:"
        echo "-v %d:/run/credentials:ro -e CREDENTIALS_DIRECTORY=/run/credentials"
    fi
}

restart_service() {
    local since
    since=$(date '+%Y-%m-%d %H:%M:%S')
    sudo systemctl restart "$SERVICE"
    sleep 2
    journalctl -u "$SERVICE" --since "$since" --no-pager -o cat | grep -i -E "credentials|clients will reject|error" ||
        warn "No credentials message in the log yet: journalctl -u $SERVICE"
}

main() {
    check_requirements
    sudo -v # asks for the password before the menus
    open_work_directory
    load_credentials
    local choice
    while true; do
        show_summary
        choice=$(gum choose --header "What do you want to do?" \
            "Add a server" "Edit a server's credentials" "Remove a server" "Show the CA" "Create a new CA" \
            "Save" "Quit") || choice=Quit
        case $choice in
        "Add a server") add_server || true ;;
        "Edit a server's credentials") edit_server || true ;;
        "Remove a server") remove_server || true ;;
        "Show the CA") show_ca ;;
        "Create a new CA") create_ca || true ;;
        "Save") save && return 0 ;;
        "Quit")
            if $changed && ! gum confirm "Quit without saving your changes?"; then
                continue
            fi
            return 0
            ;;
        esac
    done
}

# Sourcing the script only defines its functions.
if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
    main "$@"
fi
