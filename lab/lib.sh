# Contenedores del mini-lab de Arx — los usan docker-lab.sh y demo.sh.
#   · víctima  (ubuntu:22.04 privilegiada, sin ufw → ejercita nftables; sshd+rsyslog)
#   · atacante (ubuntu:22.04 con nmap/sshpass/curl/nc y un C2 de laboratorio en 4444)
#   · segundo receptor de vacunas: otro host, solo con lo justo para validarlas por su cuenta
# Todo es efímero: la red y los contenedores se destruyen al salir.

SUF=$$
NET=arxlab-$SUF
VIC=arxv-$SUF
ATT=arxa-$SUF
VIC2=arxb-$SUF

cleanup() {
  docker rm -f "$VIC" "$ATT" "$VIC2" >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
}

lab_up() {
  docker network create "$NET" >/dev/null
  # el índice de apt, el del snapshot fijado con los digests (scripts/ci-apt)
  export APT_PIN; APT_PIN=$(scripts/ci-apt prelude)
  local apt_args; read -r -a apt_args <<< "$(scripts/ci-apt docker-args)"

  docker run -d --name "$VIC" --privileged --network "$NET" --network-alias victim "${apt_args[@]}" -e APT_PIN \
    -v "$PWD":/src:ro "$(scripts/ci-image ubuntu2204)" bash -c '
      export DEBIAN_FRONTEND=noninteractive
      sh -c "$APT_PIN" >>/tmp/setup.log 2>&1
      apt-get -o Acquire::Retries=5 update -qq >>/tmp/setup.log 2>&1
      apt-get -o Acquire::Retries=5 install -y -qq python3 nftables netcat-openbsd procps iproute2 \
        openssh-server rsyslog >>/tmp/setup.log 2>&1
      ssh-keygen -A >/dev/null 2>&1
      mkdir -p /run/sshd /work/labcfg /work/labstate
      echo root:arxlab | chpasswd
      sed -i "s/^#\?PermitRootLogin.*/PermitRootLogin yes/" /etc/ssh/sshd_config
      rsyslogd 2>/dev/null || true
      /usr/sbin/sshd
      # listeners señuelo 9001-9012: HAN de nacer en el entrypoint (docker exec mata el
      # árbol de procesos al terminar la sesión — B7). Dan al escaneo algo que tocar.
      for p in $(seq 9001 9012); do nc -k -l $p </dev/null >/dev/null 2>&1 & done
      touch /ready
      sleep infinity' >/dev/null

  # El C2 usa `nc` y no `ncat`: con stdin cerrado, ncat cierra cada conexión al instante.
  # La FIFO permite enviar órdenes al reverse shell y comprobar si llegan o no.
  docker run -d --name "$ATT" --cap-add NET_ADMIN --network "$NET" --network-alias attacker "${apt_args[@]}" -e APT_PIN \
    "$(scripts/ci-image ubuntu2204)" bash -c '
      export DEBIAN_FRONTEND=noninteractive
      sh -c "$APT_PIN" >>/tmp/setup.log 2>&1
      apt-get -o Acquire::Retries=5 update -qq >>/tmp/setup.log 2>&1
      apt-get -o Acquire::Retries=5 install -y -qq nmap netcat-openbsd sshpass curl python3 iproute2 >>/tmp/setup.log 2>&1
      mkfifo /tmp/c2in
      (tail -f /tmp/c2in | nc -lk 4444 >/tmp/c2out 2>&1) &
      mkfifo /tmp/c2in2
      (tail -f /tmp/c2in2 | nc -lk 4445 >/tmp/c2out2 2>&1) &   # W3: C2 de la reverse shell en Python
      touch /ready
      sleep infinity' >/dev/null

  # el archivo de Ubuntu a veces tarda minutos (CI, 2026-12-09: tres fallos mudos a los 180 s): más margen y, si aun así
  # no está listo, el registro de apt de ese contenedor en vez de salir sin decir nada
  local c
  for c in "$VIC" "$ATT"; do
    if ! docker exec "$c" bash -c 'for i in $(seq 600); do [ -f /ready ] && exit 0; sleep 1; done; exit 1'; then
      echo "[FAIL] $c no quedó listo en 10 min; su apt:"; docker exec "$c" tail -25 /tmp/setup.log || true
      return 1
    fi
  done

  ATTACKER_IP=$(docker exec "$VIC" python3 -c "import socket; print(socket.gethostbyname('attacker'))")
}

# Envía una orden al reverse shell a través del C2 del atacante.
c2_send() { docker exec "$ATT" bash -c "echo '$1' > /tmp/c2in"; }
c2_send2() { docker exec "$ATT" bash -c "echo '$1' > /tmp/c2in2"; }
