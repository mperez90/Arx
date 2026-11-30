# Ordinary activity on a self-hosted Docker server. Sourced by lab/field-lab.sh; nothing here is an attack.
# Every action is logged with its time, so each alert can be matched to what was happening.

FIELD_DIR=${FIELD_DIR:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)}

workload_start() {
    if ! command -v docker >/dev/null 2>&1; then
        log "docker not found: installing docker.io"
        apt-get install -y -qq docker.io >/dev/null 2>&1
    fi
    systemctl is-active -q docker || systemctl start docker
    log "long-running containers: web (8080), db (postgres), cache (redis)"
    docker run -d --name web --restart unless-stopped -p 8080:80 nginx:alpine >/dev/null
    docker run -d --name db --restart unless-stopped -e POSTGRES_PASSWORD=field-lab postgres:16-alpine >/dev/null
    docker run -d --name cache --restart unless-stopped redis:7-alpine >/dev/null
}

# One ordinary action, chosen by its step number, so a run is reproducible.
workload_step() {
    local n=$1 a
    a=$((n % 15))
    case $a in
        0) log "step $n: pull images"
           docker pull -q busybox:latest >/dev/null; docker pull -q alpine:3.20 >/dev/null ;;
        1) log "step $n: container fetches a package and a web page"
           docker run --rm alpine:3.20 sh -c 'apk add --no-cache curl >/dev/null && curl -fsS https://example.com >/dev/null' ;;
        2) log "step $n: compose stack up"
           docker compose -f "$FIELD_DIR/compose.yml" -p fieldlab up -d >/dev/null 2>&1 ;;
        3) log "step $n: query the database"
           docker exec db sh -c 'until pg_isready -U postgres -q; do sleep 1; done; psql -U postgres -c "select 1" >/dev/null' ;;
        4) log "step $n: restart the web container"
           docker restart web >/dev/null ;;
        5) log "step $n: build an image"
           printf 'FROM alpine:3.20\nRUN echo build-%s > /built\n' "$n" | docker build -q -t "fieldlab/app:$n" - >/dev/null ;;
        6) log "step $n: compose stack down"
           docker compose -f "$FIELD_DIR/compose.yml" -p fieldlab down >/dev/null 2>&1 ;;
        7) log "step $n: host talks to the containers"
           curl -fsS http://127.0.0.1:8080 >/dev/null; docker exec cache redis-cli ping >/dev/null ;;
        8) log "step $n: a new container publishes port 9090"
           docker run -d --name "tmpweb-$n" -p 9090:80 nginx:alpine >/dev/null ;;
        9) log "step $n: remove the temporary containers"
           docker ps -aq --filter name=tmpweb- | xargs -r docker rm -f >/dev/null ;;
        10) log "step $n: create and remove a network and a volume"
            docker network create "fl-net-$n" >/dev/null && docker network rm "fl-net-$n" >/dev/null
            docker volume create "fl-vol-$n" >/dev/null && docker volume rm "fl-vol-$n" >/dev/null ;;
        11) log "step $n: apt update and a small package"
            apt-get update -qq >/dev/null 2>&1
            if dpkg -s jq >/dev/null 2>&1; then apt-get remove -y -qq jq >/dev/null 2>&1
            else apt-get install -y -qq jq >/dev/null 2>&1; fi ;;
        12) log "step $n: host-network container listens on 8765 for a minute"
            docker run -d --rm --network host --name "hostnet-$n" python:3.12-alpine \
                timeout 60 python -m http.server 8765 >/dev/null ;;
        13) log "step $n: prune unused images"
            docker image prune -f >/dev/null ;;
        14) log "step $n: shell into a container"
            docker exec web sh -c 'nginx -t >/dev/null 2>&1; ls /etc/nginx >/dev/null' ;;
    esac
}
