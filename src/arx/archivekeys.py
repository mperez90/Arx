"""Arx · archivekeys: las llaves oficiales con que cada distribución soportada firma sus archivos (0.1.3, U2).

Van dentro del paquete firmado de Arx, no se leen del disco: los llaveros que trae la distribución (y lo que dpkg o rpm
guardan de ellos) los puede reescribir root antes de instalar Arx. Antes del primer sello de los paquetes (pkgseal), solo
valen estos firmantes; después, para eximir un set-uid hace falta que su paquete lo firme una de estas llaves (o una
que haya añadido después un paquete de llaves de la distribución ya verificado: la rotación de cada versión).

Cada huella es la de la llave primaria (40 hex; 64 en las de OpenPGP v6), sacada de la llave publicada por la
distribución y comprobada a mano. Con la ceremonia de llaves y con cada versión de Arx se revisan (la lista de tareas
de publicación de DevelopDocs). Una distribución que no está aquí queda en «sin comprobar», con su texto.
"""
from __future__ import annotations

from arx.textio import textlines

OFFICIAL: dict[str, dict[str, str]] = {
    # https://ftp-master.debian.org/keys.html (archive-key-NN, archive-key-NN-security, release-NN)
    "debian": {
        "80D15823B7FD1561F9F7BCDDDC30D7C23CBBABEE": "Debian Archive Automatic Signing Key (10/buster)",
        "5E61B217265DA9807A23C5FF4DFAB270CAA96DFA": "Debian Security Archive Automatic Signing Key (10/buster)",
        "6D33866EDD8FFA41C0143AEDDCC9EFBF77E11517": "Debian Stable Release Key (10/buster)",
        "1F89983E0081FDE018F3CC9673A4F27B8DD47936": "Debian Archive Automatic Signing Key (11/bullseye)",
        "AC530D520F2F3269F5E98313A48449044AAD5C5D": "Debian Security Archive Automatic Signing Key (11/bullseye)",
        "A4285295FC7B1A81600062A9605C66F00D6C9793": "Debian Stable Release Key (11/bullseye)",
        "B8B80B5B623EAB6AD8775C45B7C5D7D6350947F8": "Debian Archive Automatic Signing Key (12/bookworm)",
        "05AB90340C0C5E797F44A8C8254CF3B5AEC0A8F0": "Debian Security Archive Automatic Signing Key (12/bookworm)",
        "4D64FEC119C2029067D6E791F8D2585B8783D481": "Debian Stable Release Key (12/bookworm)",
        "04B54C3CDCA79751B16BC6B5225629DF75B188BD": "Debian Archive Automatic Signing Key (13/trixie)",
        "5E04A1E3223A19A20706E20F9904613D4CCE68C6": "Debian Security Archive Automatic Signing Key (13/trixie)",
        "41587F7DB8C774BCCF131416762F67A0B2C39DE4": "Debian Stable Release Key (13/trixie)",
    },
    # ubuntu-keyring (ubuntu-archive-keyring.gpg; comprobado con el paquete de Debian y keyserver.ubuntu.com) y las de
    # Ubuntu Pro (github.com/canonical/ubuntu-pro-client, keyrings/)
    "ubuntu": {
        "790BC7277767219C42C86F933B4FE6ACC0B21F32": "Ubuntu Archive Automatic Signing Key (2012)",
        "F6ECB3762474EDA9D21B7022871920D1991BC93C": "Ubuntu Archive Automatic Signing Key (2018)",
        "E8A443CE358113D187BEE0E6AB01A101DB53907B": "Ubuntu Pro ESM Apps",
        "56F7650A24C9E9ECF87C4D8D4067E40313CB4B13": "Ubuntu Pro ESM Infra",
        "E23341B2A1467EDBF07057D6C1997C40EDE22758": "Ubuntu Pro FIPS",
        "E08191B355E9A0701FCD0E60EBA0EF82EF4E64CE": "Ubuntu Pro FIPS Preview",
    },
    # https://access.redhat.com/security/team/key
    "rhel": {
        "567E347AD0044ADE55BA8A5F199E2F91FD431D51": "Red Hat, Inc. (release key 2)",
        "7E4624258C406535D56D6F135054E4A45A6340B3": "Red Hat, Inc. (auxiliary key 3)",
        "FCD355B305707A62DA143AB6E422397E50FE8467A2A95343D246D6276AFEDF8F": "Red Hat, Inc. (release key 4)",
    },
    # https://dl.rockylinux.org/pub/rocky/RPM-GPG-KEY-Rocky-{8,9,10}
    "rocky": {
        "7051C470A929F454CEBE37B715AF5DAC6D745A60": "Rocky Linux 8 (Release Engineering)",
        "21CB256AE16FC54C6E652949702D426D350D275D": "Rocky Enterprise Software Foundation - Release key 2022",
        "FC226859C0860BF0DDB95B085B106C736FEDFC85": "Release Engineering (Rocky Linux 10)",
    },
    # https://repo.almalinux.org/almalinux/RPM-GPG-KEY-AlmaLinux-{8,9,10} (la de 8, la de 2021 y la de 2024)
    "almalinux": {
        "5E9B8F5617B5066CE92057C3488FCF7C3ABB34F8": "AlmaLinux OS 8 (2021)",
        "BC5EDDCADF502C077F1582882AE81E8ACED7258B": "AlmaLinux OS 8",
        "BF18AC2876178908D6E71267D36CB86CB86B3716": "AlmaLinux OS 9",
        "EE6DB7B98F5BF5EDD9DA0DE5DEE5C11CC2A1E572": "AlmaLinux OS 10",
    },
    # https://fedoraproject.org/fedora.gpg y src.fedoraproject.org/rpms/fedora-repos (RPM-GPG-KEY-fedora-NN-primary): las
    # de las versiones con soporte y las anteriores (un paquete que vino de la versión de antes conserva su firma)
    "fedora": {
        "6A51BBABBA3D5467B6171221809A8D7CEB10B464": "Fedora (38)",
        "E8F23996F23218640CB44CBE75CF5AC418B8E74C": "Fedora (39)",
        "115DF9AEF857853EE8445D0A0727707EA15B79CC": "Fedora (40)",
        "466CF2D8B60BC3057AA9453ED0622462E99D6AD1": "Fedora (41)",
        "B0F4950458F69E1150C6C5EDC8AC4916105EF944": "Fedora (42)",
        "C6E7F081CF80E13146676E88829B606631645531": "Fedora (43)",
        "36F612DCF27F7D1A48A835E4DBFCF71C6D9F90A6": "Fedora (44)",
        "4F50A6114CD5C6976A7F1179655A4B02F577861E": "Fedora (45)",
        "D924B10D3E810DABDD8B56B596E7E91491211FCE": "Fedora (46)",
    },
    # RPM-GPG-KEY-amazon-linux-2 y -2023 (distribution-gpg-keys, el paquete firmado de Debian)
    "amzn": {
        "99E617FE5DB527C0D8BD5F8E11CF1F95C87F5B1A": "Amazon Linux 2",
        "B21C50FA44A99720EAA72F7FE951904AD832C631": "Amazon Linux 2023",
    },
}

# los paquetes de llaves de cada distribución: una llave nueva que trae uno de ellos, ya verificado contra la firma
# (pkgseal la fija como «package:<paquete>»), vale como oficial (la rotación entre dos versiones de Arx)
KEYRING_PACKAGES: dict[str, tuple[str, ...]] = {
    "debian": ("debian-archive-keyring",),
    "ubuntu": ("ubuntu-keyring", "ubuntu-pro-client"),
    "rhel": ("redhat-release",),
    "rocky": ("rocky-gpg-keys", "rocky-release"),
    "almalinux": ("almalinux-gpg-keys", "almalinux-release"),
    "fedora": ("fedora-gpg-keys",),
    "amzn": ("system-release", "amazon-linux-repo-cdn", "amazon-linux-repo-s3"),
}

_ALIASES = {"redhat": "rhel", "rocky": "rocky", "almalinux": "almalinux", "alma": "almalinux"}


def host_distro(root: str = "") -> str | None:
    """La distribución de este servidor (el ID de /etc/os-release), si es una de las que Arx trae llaves; None si no."""
    for path in (f"{root}/etc/os-release", f"{root}/usr/lib/os-release"):
        try:
            with open(path, encoding="utf-8", errors="replace", newline="\n") as fh:
                text = fh.read(65536)
        except OSError:
            continue
        for line in textlines(text):
            k, sep, v = line.partition("=")
            if sep and k.strip() == "ID":
                d = v.strip().strip("\"'").lower()
                d = _ALIASES.get(d, d)
                return d if d in OFFICIAL else None
        return None
    return None


def official(fpr: str | None, distro: str | None) -> bool:
    """¿Es `fpr` una llave oficial de los archivos de `distro`?"""
    return bool(fpr and distro) and fpr.upper() in OFFICIAL.get(distro, {})


def label(fpr: str) -> str | None:
    f = (fpr or "").upper()
    return next((names[f] for names in OFFICIAL.values() if f in names), None)


def keyring_package(name: str | None, distro: str | None) -> bool:
    return bool(name and distro) and name in KEYRING_PACKAGES.get(distro, ())


