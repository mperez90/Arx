# Las imágenes de contenedor de la CI, fijadas por digest (revisión 0.1.2, 05-A8). Este fichero no se construye: es la
# lista que Dependabot (ecosistema docker, .github/dependabot.yml) mantiene al día, etiqueta y digest, y de la que cada
# job lee la referencia exacta con scripts/ci-image <nombre>. Una etiqueta sola («fedora:latest») cambia de contenido
# sin que nadie lo revise; un digest no. Cambiar de versión mayor (Fedora 46, Rocky 10) es a mano, aquí.
# El índice de apt de las imágenes de Debian y Ubuntu, fijado también: lo que instalan sale de los snapshots de esta
# fecha (scripts/ci-apt), no del archivo del día. Se sube a la vez que los digests, nunca a una fecha anterior a la de
# una imagen (scripts/ci-apt lo comprueba en cada contenedor).
ARG APT_SNAPSHOT=20261216T000000Z
FROM node:24-slim@sha256:115c0283a4266dd3efe6c0cd3841738842d8fd66fb8b4fd2eebbaee2ff7d27b8 AS node
FROM rockylinux/rockylinux:9@sha256:bb5755f96bec05ff26165e779ec843d7167544be9e50770508f307019a6d05c4 AS rocky9
FROM almalinux:10@sha256:ccf217024b3d5e268cc208d1edb384a1edee6359370cf6ea1ecbc42254e57375 AS alma10
FROM fedora:45@sha256:a7d72ba2745b100a3351087472e5ee7b2450af7cf331e7673007e3817612839c AS fedora
FROM amazonlinux:2023@sha256:0b8460a39462f1efd41152593a6aa68e48b6a203fe45784196656c0792bba11f AS al2023
FROM ubuntu:22.04@sha256:b000e69a50ff940390233025e7a337fb8469b509e2334fa4d018ac30f3e18cdb AS ubuntu2204
FROM ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391 AS ubuntu2404
FROM debian:12@sha256:1d04200c2ece1d4d75a2a6f8e11ebce7d86a2ae28b34bb2c9cbb3ee9f4953e75 AS debian12
FROM debian:13@sha256:3cda3ca472ce45507a5109c6a3907093e24d9ae67d55954c9a07a45665dafba2 AS debian13
FROM wazuh/wazuh-manager:4.14.11@sha256:5294323d7623bc9e20a80f89332a9c8553e21e99fb31a69a91377fa2dec013d2 AS wazuh
FROM crowdsecurity/crowdsec:v1.8.3@sha256:37c8e8120838a18e1e27e1cd175764018143121972f3934ae801129fcc3c3c42 AS crowdsec
# el constructor de los paquetes (packaging/in-builder.sh): build-package y reproducible construyen en el mismo, fijado
FROM ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391 AS builder
FROM debian:13@sha256:3cda3ca472ce45507a5109c6a3907093e24d9ae67d55954c9a07a45665dafba2 AS second_builder
# los labs que son puerta de la release (S-H12)
FROM debian:stable-slim@sha256:a64d9dbf633e2a2503afac76be521dc25d9b5765150b30d31a3914d4ae969cab AS debian_slim
FROM nginx:alpine@sha256:25a0ee122bb000ec1286aa01f6dd34c8e01fb1a2c730e723398c513093cdc2c8 AS nginx_alpine
FROM alpine:3.20@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc AS alpine320
