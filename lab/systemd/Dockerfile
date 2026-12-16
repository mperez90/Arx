# Víctima con systemd de verdad como PID 1: lo que el mini-lab no puede probar (el servicio, su
# endurecimiento, journald, logind). Solo parte de la imagen oficial y de los paquetes de Ubuntu.
FROM ubuntu:22.04@sha256:b000e69a50ff940390233025e7a337fb8469b509e2334fa4d018ac30f3e18cdb
ENV DEBIAN_FRONTEND=noninteractive
# el índice de apt, el del snapshot fijado con los digests: lab/systemd/lib.sh pasa el trozo de scripts/ci-apt y el
# almacén de CA del host como secreto (legible para todos: apt descarga como el usuario _apt)
ARG APT_PIN=
# el espejo de apt falla a veces en la CI (exit 100): tres intentos antes de darlo por roto
RUN --mount=type=secret,id=arx-ci-ca,target=/etc/arx-ci/ca.crt,mode=0444 sh -c "$APT_PIN" && for i in 1 2 3; do \
      apt-get update -qq && apt-get install -y -qq --no-install-recommends -o Acquire::Retries=3 \
        systemd systemd-sysv dbus python3 nftables ufw iptables netcat-openbsd procps \
        openssh-server rsyslog cron sudo tmux logrotate auditd && break; \
      [ $i = 3 ] && exit 100; sleep 15; \
    done \
    && rm -f /etc/systemd/system/multi-user.target.wants/{e2scrub_reap,systemd-resolved}.service \
    # auditd es dependencia de Arx; en un contenedor el núcleo no lo deja arrancar
    && systemctl mask auditd \
    && systemctl mask systemd-udevd systemd-modules-load systemd-firstboot \
       sys-kernel-debug.mount sys-kernel-tracing.mount getty@tty1.service console-getty.service
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
