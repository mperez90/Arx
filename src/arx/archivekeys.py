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
        "8783C0C396EAD8CAFD2D3CEF4FBD3CB7AE80FF02": "Ubuntu Pro Anbox Cloud",
        "9F912DADD99EE1CC6BFFFF243A186E733F491C46": "Ubuntu Pro CC EAL",
        "9332399C20CC94E700E604DC81CF06E53F2C513A": "Ubuntu Pro USG (CIS)",
        "08FE5643EC69FE8117B13990F6D1E58F4DCD9F91": "Ubuntu Pro Real-time Kernel",
        "CDA6B23806726AEFB24BBFA5853874C8B0F10896": "Ubuntu Pro ROS",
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

# Las oficiales cuyas autofirmas son SHA-1 (las de Ubuntu Pro, de ubuntu-pro-client): además de por su huella, fijadas por
# el SHA-256 de su material público (lo que resume la huella v4, con SHA-256: openpgp.material_sha256), y con eso se
# cargan aunque su autofirma sea SHA-1. Sus subllaves, igual: por su SHA-256, o no cuentan. Las firmas de datos (índices,
# paquetes) con SHA-1 no valen nunca. Sacadas de ubuntu-pro-client 38ubuntu0~24.04 (noble-updates, verificado contra el
# índice firmado de Ubuntu), idénticas a github.com/canonical/ubuntu-pro-client (keyrings/).
# {huella: (SHA-256 de la primaria, (SHA-256 de cada subllave, …))}
MATERIAL_SHA256: dict[str, tuple[str, tuple[str, ...]]] = {
    "E8A443CE358113D187BEE0E6AB01A101DB53907B": (   # Ubuntu Pro ESM Apps
        "FBE74E561BA9A6FC8B4BFA06FE5F3BC150A177AC053475FDEC46ED75F3CCE812",
        ("2BF513F3444BBF217A52F4030B916F77D08C9F2EF515101D41D322DE5D353B14",)),
    "56F7650A24C9E9ECF87C4D8D4067E40313CB4B13": (   # Ubuntu Pro ESM Infra
        "CF8904C8FD299033F1E735451A962D353B4102D22EB7531B0E87C3C6D6DEAB2A",
        ("E5CFA73EAC41B6BDA319D5E0D6E467E8D2384A693ECED9DB73F89AD335514DA2",)),
    "E23341B2A1467EDBF07057D6C1997C40EDE22758": (   # Ubuntu Pro FIPS
        "9B734BAB16412A6013591C2A2F8079ABD25C9554217CEA1E0D8DB36353CF180E",
        ("6120197EF3288CD655A06A89422857E7225C3FCE5BE052992D564DA345A4FE88",)),
    "E08191B355E9A0701FCD0E60EBA0EF82EF4E64CE": (   # Ubuntu Pro FIPS Preview
        "BA96B7C58401E2DA88B59FABFDB1879602F0C2B5FA8172D80024B6BFD8BDC2EC",
        ("A5F6DDDB9AC82818825DEBDF3A71817FFFC203A4D4EC73E1C65000481431B787",)),
    "8783C0C396EAD8CAFD2D3CEF4FBD3CB7AE80FF02": (   # Ubuntu Pro Anbox Cloud
        "FA06E7E7F394D2A1B05572B3511CB4D3424E82825BC616999C8029C26968FDF1", ()),
    "9F912DADD99EE1CC6BFFFF243A186E733F491C46": (   # Ubuntu Pro CC EAL
        "1CE2C2E976F63F1BB4F88973249A75F0190699CD6F2EADA37F8325AF296B538C",
        ("60C40965602F50118B9ED16B73E9F40C313497D2C3203C997A24553CF4D2D6B3",)),
    "9332399C20CC94E700E604DC81CF06E53F2C513A": (   # Ubuntu Pro USG (CIS)
        "D8E9FC4FC312A27AEF9D0300D30C686A9549A493F1401C13C05C3401A9073AC1",
        ("BD341860F0E70481D721DC571EDE1A4FE0EA07F5F352ED00D42719D9699DBD66",)),
    "08FE5643EC69FE8117B13990F6D1E58F4DCD9F91": (   # Ubuntu Pro Real-time Kernel
        "60B46B306195176C867E7EC0BD177910605B5EEF0C474A3BD8F35FACEA67C860",
        ("58F14E43189998A6F460F34DC79739D3B9C95C786D49017713DBE0269C540B1F",)),
    "CDA6B23806726AEFB24BBFA5853874C8B0F10896": (   # Ubuntu Pro ROS
        "234215394BEB33AEAF6EC36C7D4A5CAF46F6098C461AB17C4CD3D69301EF1F3B",
        ("5BE1A506EFE7DEFA71B2930A9F340A244A645D0DBE158486009B6470894A3CBB",)),
}

# los paquetes de llaves de cada distribución: una llave nueva que trae uno de ellos, ya verificado contra la firma
# (pkgseal la fija como «package:<paquete>»), vale como oficial (la rotación entre dos versiones de Arx)
# epel-release cuenta en Rocky y Alma, donde lo sirve su repositorio extras firmado por la distribución (su llave se fija
# cuando ese paquete queda verificado contra las oficiales); en RHEL viene de fuera de la distribución y no
KEYRING_PACKAGES: dict[str, tuple[str, ...]] = {
    "debian": ("debian-archive-keyring",),
    "ubuntu": ("ubuntu-keyring", "ubuntu-pro-client"),
    "rhel": ("redhat-release",),
    "rocky": ("rocky-gpg-keys", "rocky-release", "epel-release"),
    "almalinux": ("almalinux-gpg-keys", "almalinux-release", "epel-release"),
    "fedora": ("fedora-gpg-keys",),
    "amzn": ("system-release", "amazon-linux-repo-cdn", "amazon-linux-repo-s3"),
}

# <arx-keys> las primarias de los repositorios de Arx: las escribe packaging/pgp.py sync desde arx-archive-keyring.asc,
# sin las de retired-keys.txt. Van en su paquete firmado y valen en toda distribución (su propio paquete «signed»)
ARX: dict[str, str] = {
    "BE3213E2D5C9AF816C30283CD9443626F449916A": "Arx archive key",
}
# </arx-keys>

_ALIASES = {"redhat": "rhel", "rocky": "rocky", "almalinux": "almalinux", "alma": "almalinux"}

# las distribuciones de cada gestor de paquetes: root no cambia de gestor sin romper apt o dnf
FAMILY: dict[str, tuple[str, ...]] = {
    "dpkg": ("debian", "ubuntu"),
    "rpm": ("rhel", "rocky", "almalinux", "fedora", "amzn"),
}


def os_release_id(root: str = "") -> str | None:
    """El ID de /etc/os-release, o el de /usr/lib/os-release si el primero no lo tiene (en minúsculas); None si ninguno."""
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
                if d:
                    return d
    return None


def host_distro(root: str = "") -> str | None:
    """La distribución que dice os-release (su ID), si es una de las que Arx trae llaves; None si no. Solo es una pista:
    lo que decide es `resolve` (las huellas de los llaveros y el gestor de paquetes)."""
    d = os_release_id(root)
    d = _ALIASES.get(d, d) if d else None
    return d if d in OFFICIAL else None


def resolve(fprs, backend: str, root: str = "") -> tuple[tuple[str, ...], str, str | None]:
    """(las distribuciones cuyas listas valen aquí, de dónde se sabe, el ID de os-release). No se decide por un fichero
    que root edita: primero las huellas oficiales presentes en los llaveros (dentro de la familia del gestor de
    paquetes); si no hay ninguna, el ID de os-release si es de esa familia; si tampoco, la familia entera (las llaves de
    una derivada quedan por mirar, que es lo honesto). De dónde: «keys», «os-release» o «family»."""
    fam = FAMILY.get(backend) or tuple(OFFICIAL)
    rid = os_release_id(root)
    known = _ALIASES.get(rid, rid) if rid else None
    found = present(fprs, backend)
    if len(found) == 1:
        return found, "keys", rid
    if found:
        return ((known,) if known in found else found), "keys", rid
    if known in fam:
        return (known,), "os-release", rid
    return fam, "family", rid


def present(fprs, backend: str) -> tuple[str, ...]:
    """Las distribuciones de la familia del gestor de paquetes con alguna llave oficial entre esas huellas."""
    fam = FAMILY.get(backend) or tuple(OFFICIAL)
    have = {str(f).upper() for f in fprs}
    return tuple(d for d in fam if have & set(OFFICIAL.get(d, {})))


def known_id(rid: str | None) -> bool:
    """¿El ID de os-release es el de una distribución que Arx conoce?"""
    return bool(rid) and _ALIASES.get(rid, rid) in OFFICIAL


def official(fpr: str | None, distro) -> bool:
    """¿Es `fpr` una llave oficial de los archivos de `distro` (un nombre, o varios)? Las de Arx valen en todas."""
    if not fpr:
        return False
    f = fpr.upper()
    if f in ARX:
        return True
    names = (distro,) if isinstance(distro, str) or distro is None else tuple(distro)
    return any(d and f in OFFICIAL.get(d, {}) for d in names)


def label(fpr: str) -> str | None:
    f = (fpr or "").upper()
    return ARX.get(f) or next((names[f] for names in OFFICIAL.values() if f in names), None)


def keyring_package(name: str | None, distro) -> bool:
    """¿Es `name` un paquete de llaves de `distro` (un nombre, o varios)?"""
    if not name or not distro:
        return False
    names = (distro,) if isinstance(distro, str) else tuple(distro)
    return any(name in KEYRING_PACKAGES.get(d, ()) for d in names)


