"""M5.5 · los elementos de un set de nftables por netlink, sin lanzar `nft` (`arx.modules.nftnl`).

Cada `nft list set` es un proceso (4–12 ms de CPU, y en el servicio más). `nftnl` pide el volcado al kernel con
NFT_MSG_GETSETELEM. Aquí, con un socket simulado que habla el formato del kernel (también con el flag NLA_F_NESTED que el
kernel pone) y, si se pide (ARX_TEST_REAL_NFT=1, con root y nft, en un netns propio), contra un kernel de verdad.

Corre con: python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import errno
import shutil
import socket
import struct
import subprocess
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import nftnl  # noqa: E402

NEST = 0x8000
NBO = 0x4000
TYPE_NEWSETELEM = (nftnl.NFNL_SUBSYS_NFTABLES << 8) | nftnl.NFT_MSG_NEWSETELEM


def attr(kind, payload, flags=0):
    raw = struct.pack("=HH", 4 + len(payload), kind | flags) + payload
    return raw + b"\0" * ((-len(raw)) % 4)


def element(key, key_end=None, timeout=None, expires=None):
    body = attr(nftnl.NFTA_SET_ELEM_KEY, attr(nftnl.NFTA_DATA_VALUE, key), NEST)
    if key_end is not None:
        body += attr(nftnl.NFTA_SET_ELEM_KEY_END, attr(nftnl.NFTA_DATA_VALUE, key_end), NEST)
    if timeout is not None:
        body += attr(nftnl.NFTA_SET_ELEM_TIMEOUT, struct.pack("!Q", timeout), NBO)
    if expires is not None:
        body += attr(nftnl.NFTA_SET_ELEM_EXPIRATION, struct.pack("!Q", expires), NBO)
    return attr(nftnl.NFTA_LIST_ELEM, body, NEST)


def new_setelem(elements, set_name="seen4", table="arx", flags=nftnl.NLM_F_MULTI, seq=1):
    body = struct.pack("=BBH", 1, 0, 0)
    body += attr(nftnl.NFTA_SET_ELEM_LIST_TABLE, table.encode() + b"\0")
    body += attr(nftnl.NFTA_SET_ELEM_LIST_SET, set_name.encode() + b"\0")
    body += attr(nftnl.NFTA_SET_ELEM_LIST_ELEMENTS, b"".join(elements), NEST)
    return struct.pack("=IHHII", 16 + len(body), TYPE_NEWSETELEM, flags, seq, 0) + body


def done(seq=1, flags=nftnl.NLM_F_MULTI):
    return struct.pack("=IHHII", 20, nftnl.NLMSG_DONE, flags, seq, 0) + struct.pack("=i", 0)


def error(code, seq=1):
    return struct.pack("=IHHII", 36, nftnl.NLMSG_ERROR, 0, seq, 0) + struct.pack("=i", code) + b"\0" * 16


def egress(cg, proto, addr, port, v6=False):
    import ipaddress
    packed = ipaddress.IPv6Address(addr).packed if v6 else ipaddress.IPv4Address(addr).packed
    return struct.pack("=Q", cg) + bytes([proto]) + b"\0\0\0" + packed + struct.pack("!H", port) + b"\0\0"


class FakeSocket:
    """Un socket netlink que contesta con lo que se le da, y recuerda lo que se le pidió."""
    instances = []

    def __init__(self, replies):
        self.replies, self.sent, self.bound, self.timeout = list(replies), [], None, None
        FakeSocket.instances.append(self)

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def settimeout(self, t):
        self.timeout = t

    def bind(self, addr):
        self.bound = addr

    def send(self, data):
        self.sent.append(data)

    def recv(self, n):
        if not self.replies:
            raise TimeoutError("sin respuesta")
        item = self.replies.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


def kernel(*replies_per_socket):
    """Un `socket.socket` que da un FakeSocket por llamada, cada uno con sus respuestas."""
    FakeSocket.instances = []
    queue = list(replies_per_socket)

    def factory(*a, **k):
        return FakeSocket(queue.pop(0) if queue else [])
    return mock.patch.object(nftnl.socket, "socket", factory)


class TheRequest(unittest.TestCase):

    def test_it_asks_for_a_dump_of_the_elements_of_that_set(self):
        msg = nftnl.request("denied4", table="arx", seq=7)
        length, kind, flags, seq, pid = struct.unpack_from("=IHHII", msg)
        self.assertEqual(length, len(msg))
        self.assertEqual(kind, (10 << 8) | 13)                       # NFT_MSG_GETSETELEM
        self.assertEqual(flags, nftnl.NLM_F_REQUEST | nftnl.NLM_F_DUMP)
        self.assertEqual((seq, pid), (7, 0))
        self.assertEqual(struct.unpack_from("=BBH", msg, 16), (nftnl.NFPROTO_INET, 0, 0))
        attrs = dict(nftnl._attrs(msg[20:]))
        self.assertEqual(attrs[nftnl.NFTA_SET_ELEM_LIST_TABLE], b"arx\0")
        self.assertEqual(attrs[nftnl.NFTA_SET_ELEM_LIST_SET], b"denied4\0")

    def test_every_attribute_is_aligned_to_four_bytes(self):
        for name in ("a", "ab", "abc", "abcd", "denied4"):
            self.assertEqual(len(nftnl.request(name)) % 4, 0, name)


class TheReply(unittest.TestCase):

    def test_the_elements_of_several_datagrams_are_joined(self):
        k1, k2, k3 = (egress(7, 6, "1.2.3.4", 443), egress(7, 17, "8.8.8.8", 53), egress(9, 6, "10.0.0.1", 22))
        with kernel([new_setelem([element(k1), element(k2)]), new_setelem([element(k3)]), done()]):
            got = nftnl.set_elements("seen4")
        self.assertEqual([e["key"] for e in got], [k1, k2, k3])

    def test_the_end_of_the_dump_may_come_in_the_same_datagram_as_the_data(self):
        k = egress(7, 6, "1.2.3.4", 443)
        with kernel([new_setelem([element(k)]) + done()]):
            self.assertEqual([e["key"] for e in nftnl.set_elements("seen4")], [k])

    def test_the_kernel_flag_for_nested_attributes_and_byte_order_does_not_confuse_the_types(self):
        k = egress(7, 6, "1.2.3.4", 443)
        with kernel([new_setelem([element(k, timeout=86400000, expires=86399000)]), done()]):
            e = nftnl.set_elements("seen4")[0]
        self.assertEqual((e["timeout_ms"], e["expires_ms"], e["key_end"]), (86400000, 86399000, None))

    def test_the_end_of_a_range_is_kept(self):
        with kernel([new_setelem([element(b"\1\2\3\4", key_end=b"\1\2\3\5")]), done()]):
            e = nftnl.set_elements("x")[0]
        self.assertEqual((e["key"], e["key_end"]), (b"\1\2\3\4", b"\1\2\3\5"))

    def test_an_empty_set_is_an_empty_list_not_absent(self):
        with kernel([done()]):
            got = nftnl.set_elements("denied4")
        self.assertEqual(got, [])
        self.assertIsNot(got, nftnl.ABSENT)

    def test_a_set_or_table_that_does_not_exist_is_absent(self):
        with kernel([error(-errno.ENOENT)]):
            self.assertIs(nftnl.set_elements("nope"), nftnl.ABSENT)

    def test_any_other_error_means_use_nft(self):
        for code in (-errno.EPERM, -errno.EINVAL, -errno.EOPNOTSUPP, -1):
            with kernel([error(code)]):
                self.assertIsNone(nftnl.set_elements("seen4"), code)

    def test_an_empty_read_means_use_nft_not_a_spin(self):
        # RV de Q: netlink no entrega datagramas vacíos, pero si recv devolviera b"", el bucle no avanzaría
        with kernel([b""]):
            self.assertIsNone(nftnl.set_elements("seen4"))

    def test_an_ack_with_no_error_ends_the_dump(self):
        with kernel([error(0)]):
            self.assertEqual(nftnl.set_elements("seen4"), [])

    def test_an_interrupted_dump_is_asked_again(self):
        k = egress(7, 6, "1.2.3.4", 443)
        broken = [new_setelem([element(k)], flags=nftnl.NLM_F_MULTI | nftnl.NLM_F_DUMP_INTR), done()]
        with kernel(broken, [new_setelem([element(k)]), done()]):
            self.assertEqual(len(nftnl.set_elements("seen4")), 1)
        self.assertEqual(len(FakeSocket.instances), 2)

    def test_a_dump_that_keeps_being_interrupted_gives_up_to_nft(self):
        k = egress(7, 6, "1.2.3.4", 443)
        broken = [new_setelem([element(k)], flags=nftnl.NLM_F_MULTI | nftnl.NLM_F_DUMP_INTR), done()]
        with kernel(*[list(broken) for _ in range(nftnl.MAX_RETRIES + 1)]):
            self.assertIsNone(nftnl.set_elements("seen4"))
        self.assertEqual(len(FakeSocket.instances), nftnl.MAX_RETRIES + 1)

    def test_what_the_kernel_says_that_cannot_be_read_means_use_nft(self):
        for garbage in (b"", b"\0" * 7, struct.pack("=IHHII", 999, 1, 0, 0, 0), struct.pack("=IHHII", 8, 1, 0, 0, 0)):
            with kernel([garbage]):
                self.assertIsNone(nftnl.set_elements("seen4"), garbage)

    def test_a_socket_that_cannot_be_opened_or_never_answers_means_use_nft(self):
        with mock.patch.object(nftnl.socket, "socket", side_effect=OSError(errno.EAFNOSUPPORT, "x")):
            self.assertIsNone(nftnl.set_elements("seen4"))
        with kernel([TimeoutError("timed out")]):
            self.assertIsNone(nftnl.set_elements("seen4"))
        with kernel([PermissionError(errno.EPERM, "no")]):
            self.assertIsNone(nftnl.set_elements("seen4"))

    def test_an_absurd_number_of_elements_means_use_nft(self):
        k = egress(7, 6, "1.2.3.4", 443)
        with mock.patch.object(nftnl, "MAX_ELEMENTS", 3), kernel([new_setelem([element(k)] * 4), done()]):
            self.assertIsNone(nftnl.set_elements("seen4"))

    def test_an_element_without_a_key_is_not_an_element(self):
        with kernel([new_setelem([attr(nftnl.NFTA_LIST_ELEM, attr(nftnl.NFTA_SET_ELEM_TIMEOUT, struct.pack("!Q", 5)), NEST),
                                  element(b"abcd")]), done()]):
            self.assertEqual([e["key"] for e in nftnl.set_elements("x")], [b"abcd"])

    def test_it_waits_for_the_rest_while_the_dump_goes_on(self):
        a, b = egress(1, 6, "1.1.1.1", 1), egress(2, 6, "2.2.2.2", 2)
        with kernel([new_setelem([element(a)]), new_setelem([element(b)]), done()]):
            self.assertEqual(len(nftnl.set_elements("seen4")), 2)
        self.assertEqual(FakeSocket.instances[0].replies, [])

    def test_the_socket_is_bound_with_a_timeout_and_asked_once(self):
        with kernel([done()]):
            nftnl.set_elements("denied4", table="arx")
        sock = FakeSocket.instances[0]
        self.assertEqual(sock.bound, (0, 0))
        self.assertEqual(sock.timeout, nftnl.TIMEOUT_S)
        self.assertEqual(len(sock.sent), 1)
        self.assertEqual(sock.sent[0], nftnl.request("denied4", "arx", nftnl.NFPROTO_INET, seq=1))

    def test_other_messages_in_the_stream_are_ignored(self):
        k = egress(7, 6, "1.2.3.4", 443)
        other = struct.pack("=IHHII", 20, (10 << 8) | 1, 0, 1, 0) + b"\0" * 4        # un NEWTABLE suelto
        with kernel([other + new_setelem([element(k)]) + done()]):
            self.assertEqual(len(nftnl.set_elements("seen4")), 1)


def walk(data):
    """(tipo, banderas, contenido) de cada atributo de un bloque. Decodificador propio de la prueba: no es el de nftnl."""
    out, off = [], 0
    while off < len(data):
        length, kind = struct.unpack_from("=HH", data, off)
        out.append((kind & 0x3FFF, kind & 0xC000, data[off + 4:off + length]))
        off += (length + 3) // 4 * 4
    return out


class _KernelSocket:
    """La conexión de un proceso con `KernelOfDeletions`: lo que se envía lo procesa el kernel al instante (como nfnetlink,
    que corre en la llamada de quien envía) y las respuestas quedan en cola, para leerlas sin bloquear."""

    def __init__(self, kernel):
        self.kernel, self.replies, self.blocking = kernel, [], True

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def bind(self, addr):
        pass

    def settimeout(self, t):
        self.blocking = t is None or t > 0

    def setblocking(self, flag):
        self.blocking = bool(flag)

    def send(self, data):
        self.kernel.receive(self, data)

    def recv(self, n, flags=0):
        if self.replies:
            return self.replies.pop(0)
        if self.blocking:
            raise TimeoutError("el kernel no contesta")
        raise BlockingIOError(errno.EAGAIN, "sin datos")


class KernelOfDeletions:
    """El lado del kernel de un batch de nftables, leído con un decodificador independiente del de nftnl. Aplica los borrados
    como él: todos o ninguno (una clave que no está aborta la transacción con ENOENT, y los demás mensajes se procesan igual)."""

    def __init__(self, **sets):
        self.sets = {name: set(keys) for name, keys in sets.items()}
        self.log = []              # cada mensaje recibido: dict con tipo, banderas, familia, tabla, set, claves, longitud
        self.batches = 0
        self.refuse = {}           # clave → errno con el que el kernel la rechaza (EINVAL…)
        self.begin_error = 0       # errno con el que rechaza el batch entero (EPERM…)
        self.silent = False        # no manda acuses
        self.sockets = []

    def connect(self, *a, **k):
        self.sockets.append(_KernelSocket(self))
        return self.sockets[-1]

    def receive(self, sock, data):
        msgs, off = [], 0
        while off < len(data):
            length, kind, flags, seq, pid = struct.unpack_from("=IHHII", data, off)
            assert length >= 16 and off + length <= len(data), "mensaje mal formado"
            msgs.append((kind, flags, seq, data[off + 16:off + length], length))
            off += (length + 3) // 4 * 4
        assert off == len(data) and len(data) % 4 == 0
        assert msgs[0][0] == nftnl.NFNL_MSG_BATCH_BEGIN and msgs[-1][0] == nftnl.NFNL_MSG_BATCH_END, "falta el batch"
        self.batches += 1
        if self.begin_error:
            sock.replies.append(error(-self.begin_error, seq=msgs[0][2]))
            return
        tentative = {name: set(keys) for name, keys in self.sets.items()}
        failed, acks = False, []
        for kind, flags, seq, body, length in msgs[1:-1]:
            family, version, res_id = struct.unpack_from("=BBH", body)
            attrs = walk(body[4:])
            info = {"kind": kind, "flags": flags, "family": family, "length": length, "version": version, "res_id": res_id}
            keys = []
            for t, nested, payload in attrs:
                if t == nftnl.NFTA_SET_ELEM_LIST_TABLE:
                    info["table"] = payload
                elif t == nftnl.NFTA_SET_ELEM_LIST_SET:
                    info["set"] = payload
                elif t == nftnl.NFTA_SET_ELEM_LIST_ELEMENTS:
                    info["elements_nested"] = bool(nested)
                    for et, enested, epayload in walk(payload):
                        assert et == nftnl.NFTA_LIST_ELEM and enested, "elemento sin NLA_F_NESTED"
                        key = end = None
                        for kt, knested, kpayload in walk(epayload):
                            assert knested and kt in (nftnl.NFTA_SET_ELEM_KEY, nftnl.NFTA_SET_ELEM_KEY_END)
                            (dt, dnested, value), = walk(kpayload)
                            assert dt == nftnl.NFTA_DATA_VALUE
                            if kt == nftnl.NFTA_SET_ELEM_KEY:
                                key = value
                            else:
                                end = value
                        keys.append(key if end is None else (key, end))
            info["keys"] = keys
            self.log.append(info)
            code = 0
            name = info["set"].rstrip(b"\0").decode()
            if kind == (nftnl.NFNL_SUBSYS_NFTABLES << 8) | nftnl.NFT_MSG_DELSETELEM:
                have = tentative.get(name)
                for key in keys:
                    if key in self.refuse:
                        code = -self.refuse[key]
                    elif have is None or key not in have:
                        code = -errno.ENOENT
                    else:
                        have.discard(key)
                    if code:
                        break
            failed = failed or bool(code)
            if flags & nftnl.NLM_F_ACK:
                acks.append(error(code, seq=seq))
        if not failed:
            self.sets = tentative
        if not self.silent:
            sock.replies.extend(acks)


def dead(cg, port=443, v6=True):
    return egress(cg, 6, "2a01:4ff:ff00::3:3" if v6 else "1.2.3.4", port, v6=v6)


class TheDeletion(unittest.TestCase):
    """`delete_elements`: NFT_MSG_DELSETELEM en un batch, con la clave en bruto que dio el volcado. `nft` no puede escribir el
    número de un cgroup muerto («cgroupv2 path fails: No such file or directory»), y esa clave es lo único que el kernel guarda."""

    def setUp(self):
        self.a, self.b, self.c = dead(361026), dead(361027, 80), dead(361028, 22)
        self.k = KernelOfDeletions(seen6={self.a, self.b, self.c})
        patch = mock.patch.object(nftnl.socket, "socket", self.k.connect)
        patch.start()
        self.addCleanup(patch.stop)

    def left(self):
        return self.k.sets["seen6"]

    def test_the_message_is_what_nftables_expects(self):
        self.assertEqual(nftnl.delete_elements("seen6", [self.a]), [])
        self.assertEqual(self.k.batches, 1)
        (m,) = self.k.log
        self.assertEqual(m["kind"], (10 << 8) | 14)                                  # NFT_MSG_DELSETELEM
        self.assertEqual(m["flags"], nftnl.NLM_F_REQUEST | nftnl.NLM_F_ACK)
        self.assertEqual((m["family"], m["version"], m["res_id"]), (nftnl.NFPROTO_INET, 0, 0))
        self.assertEqual((m["table"], m["set"]), (b"arx\0", b"seen6\0"))
        self.assertTrue(m["elements_nested"])
        self.assertEqual(m["keys"], [self.a])                                        # la clave en bruto, sin tocar
        self.assertEqual(m["length"] % 4, 0)

    def test_the_batch_is_framed_for_the_nftables_subsystem(self):
        sent = []
        real = _KernelSocket.send
        with mock.patch.object(_KernelSocket, "send", lambda s, d: (sent.append(d), real(s, d))[1]):
            nftnl.delete_elements("seen6", [self.a])
        (data,) = sent
        blen, bkind, bflags, _s, bpid = struct.unpack_from("=IHHII", data)
        res = struct.unpack_from("!H", data, 18)[0]                                  # res_id: el subsistema, en orden de red
        self.assertEqual((blen, bkind, bflags, bpid, res), (20, 16, nftnl.NLM_F_REQUEST, 0, 10))
        elen, ekind, eflags, _s, epid = struct.unpack_from("=IHHII", data, len(data) - 20)
        self.assertEqual((elen, ekind, eflags, epid), (20, 17, nftnl.NLM_F_REQUEST, 0))
        self.assertEqual(struct.unpack_from("!H", data, len(data) - 2)[0], 10)

    def test_a_dead_cgroups_element_is_deleted_by_its_raw_key(self):
        self.assertEqual(nftnl.delete_elements("seen6", [self.a, self.b, self.c]), [])
        self.assertEqual(self.left(), set())
        self.assertEqual(self.k.batches, 1)                                          # una transacción para todos

    def test_only_what_was_asked_is_deleted(self):
        self.assertEqual(nftnl.delete_elements("seen6", [self.b]), [])
        self.assertEqual(self.left(), {self.a, self.c})

    def test_what_arrived_after_the_read_is_not_touched(self):
        new = dead(555555, 8443)
        self.k.sets["seen6"].add(new)
        self.assertEqual(nftnl.delete_elements("seen6", [self.a, self.b, self.c]), [])
        self.assertEqual(self.left(), {new})

    def test_nothing_to_delete_opens_no_socket(self):
        self.assertEqual(nftnl.delete_elements("seen6", []), [])
        self.assertEqual(self.k.sockets, [])

    def test_an_interval_element_goes_with_the_end_of_its_range(self):
        """`ok4/6` (intervalos con claves concatenadas): el kernel pide la clave Y el fin de rango, como los dio el volcado."""
        lo, hi = struct.pack(">Q", 361026) + b"\x06\0\0\0" + b"\x0a\0\0\x00" + b"\x01\xbb\0\0", \
            struct.pack(">Q", 361026) + b"\x06\0\0\0" + b"\x0a\0\0\xff" + b"\x01\xbb\0\0"
        self.k.sets["ok4"] = {(lo, hi)}
        self.assertEqual(nftnl.delete_elements("ok4", [(lo, hi)]), [])
        self.assertEqual(self.k.sets["ok4"], set())
        self.assertEqual(self.k.log[-1]["keys"], [(lo, hi)])

    def test_a_key_given_twice_is_sent_once(self):
        self.assertEqual(nftnl.delete_elements("seen6", [self.a, self.a, self.b]), [])
        self.assertEqual(self.k.log[0]["keys"], [self.a, self.b])

    def test_a_key_that_already_expired_does_not_stop_the_rest(self):
        """Un elemento que caducó entre la lectura y el borrado aborta la transacción entera: se reintenta por partes y los
        demás se borran igual; el que ya no está cuenta como borrado."""
        self.k.sets["seen6"].discard(self.b)
        self.assertEqual(nftnl.delete_elements("seen6", [self.a, self.b, self.c]), [])
        self.assertEqual(self.left(), set())
        self.assertGreater(self.k.batches, 1)

    def test_a_key_the_kernel_refuses_is_given_back_and_the_rest_go(self):
        self.k.refuse[self.b] = errno.EINVAL
        self.assertEqual(nftnl.delete_elements("seen6", [self.a, self.b, self.c]), [self.b])
        self.assertEqual(self.left(), {self.b})

    def test_a_refusal_after_a_missing_key_is_still_found_one_by_one(self):
        self.k.sets["seen6"].discard(self.a)
        self.k.refuse[self.c] = errno.EINVAL
        self.assertEqual(nftnl.delete_elements("seen6", [self.a, self.b, self.c]), [self.c])
        self.assertEqual(self.left(), {self.c})

    def test_without_permission_nft_must_be_used(self):
        for code in (errno.EPERM, errno.EACCES, errno.EOPNOTSUPP, errno.EAFNOSUPPORT):
            self.k.begin_error, self.k.batches = code, 0
            self.assertIsNone(nftnl.delete_elements("seen6", [self.a, self.b, self.c]), code)
            self.assertEqual(self.k.batches, 1, "sin permiso no se reintenta por partes: es un envío y a `nft`")
        self.assertEqual(self.left(), {self.a, self.b, self.c})

    def test_a_socket_that_cannot_be_opened_means_use_nft(self):
        with mock.patch.object(nftnl.socket, "socket", side_effect=OSError(errno.EAFNOSUPPORT, "x")):
            self.assertIsNone(nftnl.delete_elements("seen6", [self.a]))

    def test_a_kernel_that_does_not_acknowledge_is_not_believed(self):
        """Sin acuses no se sabe si borró: que `nft` lo compruebe (nunca se da por borrado lo que no se vio borrar)."""
        self.k.silent = True
        self.assertIsNone(nftnl.delete_elements("seen6", [self.a]))

    def test_a_set_that_does_not_exist_has_nothing_left_to_delete(self):
        self.assertEqual(nftnl.delete_elements("nope", [self.a, self.b]), [])

    def test_a_big_set_goes_in_messages_that_fit_and_batches_that_fit(self):
        keys = [dead(1000 + i, 1 + i % 60000) for i in range(2500)]
        self.k.sets["seen6"] = set(keys)
        self.assertEqual(nftnl.delete_elements("seen6", keys), [])
        self.assertEqual(self.left(), set())
        self.assertTrue(all(len(m["keys"]) <= nftnl.CHUNK and m["length"] < 60000 for m in self.k.log))
        self.assertEqual(self.k.batches, -(-2500 // nftnl.BATCH_KEYS))

    def test_the_kernel_is_asked_once_without_blocking_for_acks(self):
        nftnl.delete_elements("seen6", [self.a])
        self.assertFalse(self.k.sockets[0].blocking)                                 # los acuses ya están en cola
        self.assertEqual(len(self.k.sockets), 1)

    def test_every_attribute_of_the_message_is_aligned(self):
        for n in (1, 2, 3):
            msg = nftnl.delete_message("a", [b"\1" * 8] * n, table="t")
            self.assertEqual(len(msg) % 4, 0)
            self.assertEqual(struct.unpack_from("=I", msg)[0], len(msg))


class TheKeys(unittest.TestCase):

    def test_an_egress_key_of_ipv4(self):
        self.assertEqual(nftnl.egress_key(egress(4242, 6, "93.184.216.34", 443), v6=False),
                         (4242, "tcp", "93.184.216.34", 443))
        self.assertEqual(nftnl.egress_key(egress(2 ** 40 + 5, 17, "8.8.8.8", 53), v6=False), (2 ** 40 + 5, "udp", "8.8.8.8", 53))

    def test_an_egress_key_of_ipv6(self):
        self.assertEqual(nftnl.egress_key(egress(4242, 6, "2001:db8::1", 8443, v6=True), v6=True),
                         (4242, "tcp", "2001:db8::1", 8443))

    def test_the_ends_of_the_port_range(self):
        for port in (0, 1, 255, 256, 65535):
            self.assertEqual(nftnl.egress_key(egress(1, 6, "1.2.3.4", port), v6=False)[3], port)

    def test_a_protocol_that_is_not_tcp_or_udp_is_not_a_key(self):
        self.assertIsNone(nftnl.egress_key(egress(1, 1, "1.2.3.4", 0), v6=False))

    def test_a_key_of_the_wrong_size_is_not_a_key(self):
        good = egress(1, 6, "1.2.3.4", 443)
        for bad in (good[:-1], good + b"\0\0\0\0", b"", good[:8]):
            self.assertIsNone(nftnl.egress_key(bad, v6=False))
        self.assertIsNone(nftnl.egress_key(good, v6=True))     # una de ipv4 no es de ipv6

    def test_a_port_key(self):
        key = struct.pack("=Q", 4242) + bytes([17]) + b"\0\0\0" + struct.pack("!H", 3478) + b"\0\0"
        self.assertEqual(nftnl.port_key(key), (4242, "udp", 3478))
        self.assertIsNone(nftnl.port_key(key[:-1]))
        self.assertIsNone(nftnl.port_key(struct.pack("=Q", 1) + bytes([99]) + b"\0\0\0\0\0\0\0"))

    def test_a_cgroup_key(self):
        self.assertEqual(nftnl.cgroup_key(struct.pack("=Q", 370)), 370)
        self.assertEqual(nftnl.cgroup_key(struct.pack("=Q", 2 ** 63)), 2 ** 63)
        self.assertIsNone(nftnl.cgroup_key(b"\0" * 4))
        self.assertIsNone(nftnl.cgroup_key(b"\0" * 12))

    def test_a_scan_key(self):
        import ipaddress
        v4 = ipaddress.IPv4Address("203.0.113.7").packed + struct.pack("!H", 9001) + b"\0\0"
        v6 = ipaddress.IPv6Address("2001:db8::7").packed + struct.pack("!H", 80) + b"\0\0"
        self.assertEqual(nftnl.scan_key(v4, v6=False), ("203.0.113.7", 9001))
        self.assertEqual(nftnl.scan_key(v6, v6=True), ("2001:db8::7", 80))
        self.assertIsNone(nftnl.scan_key(v4, v6=True))
        self.assertIsNone(nftnl.scan_key(v4[:-1], v6=False))


@unittest.skipUnless(os.environ.get("ARX_TEST_REAL_NFT") == "1" and hasattr(os, "geteuid") and os.geteuid() == 0
                     and shutil.which("nft"), "necesita ARX_TEST_REAL_NFT=1, root y nft, en un netns propio")
class AgainstARealKernel(unittest.TestCase):
    """Lo mismo que Arx lee, contra nf_tables de verdad: una tabla de prueba, nunca la `arx` de un host."""

    TABLE = "arxnl_test"

    @classmethod
    def sh(cls, *args):
        return subprocess.run(["nft", *args], capture_output=True, text=True, check=True).stdout

    def setUp(self):
        subprocess.run(["nft", "delete", "table", "inet", self.TABLE], capture_output=True)
        self.sh("add", "table", "inet", self.TABLE)
        self.addCleanup(subprocess.run, ["nft", "delete", "table", "inet", self.TABLE], capture_output=True)
        cgs = [d.path for e in os.scandir("/sys/fs/cgroup") if e.is_dir() for d in os.scandir(e.path) if d.is_dir()]
        if len(cgs) < 1:
            self.skipTest("sin cgroups de nivel 2 visibles")
        self.cg = [(os.path.relpath(p, "/sys/fs/cgroup"), os.stat(p).st_ino) for p in cgs[:2]]
        self.cg += self.cg[:1] * (2 - len(self.cg))

    def add(self, name, decl, elems):
        self.sh("add", "set", "inet", self.TABLE, name, "{ " + decl + " }")
        self.sh("add", "element", "inet", self.TABLE, name, "{ " + elems + " }")

    def test_the_sets_arx_reads_come_back_as_nft_wrote_them(self):
        (pa, ia), (pb, ib) = self.cg
        k = "socket cgroupv2 level 2 . meta l4proto . ip daddr . th dport"
        self.add("seen4", f"typeof {k}; flags dynamic,timeout; timeout 1d; size 65535;",
                 f'"{pa}" . tcp . 93.184.216.34 . 443, "{pa}" . udp . 8.8.8.8 . 53, "{pb}" . tcp . 10.0.0.5 . 65535')
        got = nftnl.set_elements("seen4", table=self.TABLE)
        self.assertEqual(sorted(nftnl.egress_key(e["key"], False) for e in got),
                         sorted([(ia, "tcp", "93.184.216.34", 443), (ia, "udp", "8.8.8.8", 53), (ib, "tcp", "10.0.0.5", 65535)]))
        self.assertTrue(all(e["expires_ms"] for e in got))

    def test_ipv6_ports_cgroups_and_the_scan_sets(self):
        (pa, ia), (pb, ib) = self.cg
        self.add("seen6", "typeof socket cgroupv2 level 2 . meta l4proto . ip6 daddr . th dport; flags dynamic,timeout; "
                          "timeout 1d;", f'"{pa}" . tcp . 2001:db8::1 . 8443')
        self.add("seenp4", "typeof socket cgroupv2 level 2 . meta l4proto . th dport; flags dynamic,timeout; timeout 1d;",
                 f'"{pa}" . udp . 3478')
        self.add("watched2", "typeof socket cgroupv2 level 2;", f'"{pa}", "{pb}"')
        self.add("scan4", "type ipv4_addr . inet_service; flags dynamic,timeout; timeout 10m;",
                 "203.0.113.7 . 22, 203.0.113.7 . 9001")
        self.add("scan6", "type ipv6_addr . inet_service; flags dynamic,timeout; timeout 10m;", "2001:db8::7 . 80")
        t = self.TABLE
        self.assertEqual([nftnl.egress_key(e["key"], True) for e in nftnl.set_elements("seen6", table=t)],
                         [(ia, "tcp", "2001:db8::1", 8443)])
        self.assertEqual([nftnl.port_key(e["key"]) for e in nftnl.set_elements("seenp4", table=t)], [(ia, "udp", 3478)])
        self.assertEqual({nftnl.cgroup_key(e["key"]) for e in nftnl.set_elements("watched2", table=t)}, {ia, ib})
        self.assertEqual(sorted(nftnl.scan_key(e["key"], False) for e in nftnl.set_elements("scan4", table=t)),
                         [("203.0.113.7", 22), ("203.0.113.7", 9001)])
        self.assertEqual([nftnl.scan_key(e["key"], True) for e in nftnl.set_elements("scan6", table=t)], [("2001:db8::7", 80)])

    def test_an_empty_set_and_a_set_that_does_not_exist(self):
        self.sh("add", "set", "inet", self.TABLE, "vacio", "{ type ipv4_addr . inet_service; flags dynamic,timeout; timeout 10m; }")
        self.assertEqual(nftnl.set_elements("vacio", table=self.TABLE), [])
        self.assertIs(nftnl.set_elements("nope", table=self.TABLE), nftnl.ABSENT)
        self.assertIs(nftnl.set_elements("vacio", table="no_such_table"), nftnl.ABSENT)

    DEAD = 0x7FFF0000          # un id que ningún directorio de cgroupfs tiene: el kernel no comprueba que exista al anotarlo

    def note(self, set_name, items):
        """Anota elementos con su clave en bruto (NEWSETELEM), como el kernel anota la de un cgroup que luego muere."""
        msg = nftnl.delete_message(set_name, items, table=self.TABLE)
        kind = (nftnl.NFNL_SUBSYS_NFTABLES << 8) | nftnl.NFT_MSG_NEWSETELEM
        msg = struct.pack("=IHHII", len(msg), kind, nftnl.NLM_F_REQUEST | nftnl.NLM_F_ACK | 0x400, 2, 0) + msg[16:]
        with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, nftnl.NETLINK_NETFILTER) as sock:
            sock.bind((0, 0))
            sock.send(nftnl._marker(nftnl.NFNL_MSG_BATCH_BEGIN, 1) + msg + nftnl._marker(nftnl.NFNL_MSG_BATCH_END, 3))
            self.assertEqual(nftnl._acknowledgements(sock), [0], "el kernel no aceptó el elemento de prueba")

    def test_the_element_of_a_dead_cgroup_is_deleted_by_its_raw_key(self):
        """El defecto del piloto B: `nft delete element` no puede escribir el número de un cgroup muerto («cgroupv2 path fails»)
        y esos elementos solo caducaban al día. Por netlink, con la clave que dio el volcado, salen."""
        (pa, ia), _ = self.cg
        v6 = "typeof socket cgroupv2 level 2 . meta l4proto . ip6 daddr . th dport; flags dynamic,timeout; timeout 1d; size 65535;"
        self.add("seen6", v6, f'"{pa}" . tcp . 2a01:4ff:ff00::3:3 . 443')
        dead = egress(self.DEAD, 6, "2a01:4ff:ff00::3:3", 443, v6=True)
        self.note("seen6", [dead, egress(self.DEAD + 1, 6, "2a01:4ff:ff00::3:4", 443, v6=True)])
        got = {nftnl.egress_key(e["key"], True)[0]: e["key"] for e in nftnl.set_elements("seen6", table=self.TABLE)}
        self.assertEqual(set(got), {ia, self.DEAD, self.DEAD + 1})
        self.assertEqual(nftnl.delete_elements("seen6", [got[self.DEAD], got[self.DEAD + 1]], table=self.TABLE), [])
        self.assertEqual([nftnl.egress_key(e["key"], True)[0] for e in nftnl.set_elements("seen6", table=self.TABLE)], [ia])

    def test_a_missing_key_does_not_stop_the_others_and_the_live_one_is_untouched(self):
        (pa, ia), _ = self.cg
        v4 = "typeof socket cgroupv2 level 2 . meta l4proto . ip daddr . th dport; flags dynamic,timeout; timeout 1d;"
        self.add("seen4", v4, f'"{pa}" . tcp . 93.184.216.34 . 443')
        keys = [egress(self.DEAD + i, 6, "10.0.0.7", 443) for i in range(3)]
        self.note("seen4", keys[:2])                                   # la tercera "caducó" antes de borrarla
        self.assertEqual(nftnl.delete_elements("seen4", keys, table=self.TABLE), [])
        self.assertEqual([nftnl.egress_key(e["key"], False)[0] for e in nftnl.set_elements("seen4", table=self.TABLE)], [ia])

    def test_a_plain_set_of_cgroups(self):
        (pa, ia), _ = self.cg
        self.add("watched2", "typeof socket cgroupv2 level 2;", f'"{pa}"')
        self.note("watched2", [struct.pack("=Q", self.DEAD)])
        self.assertEqual(nftnl.delete_elements("watched2", [struct.pack("=Q", self.DEAD)], table=self.TABLE), [])
        self.assertEqual({nftnl.cgroup_key(e["key"]) for e in nftnl.set_elements("watched2", table=self.TABLE)}, {ia})

    def test_an_interval_set_with_concatenated_keys_goes_with_the_end_of_the_range(self):
        """`ok4/6`: el kernel pide la clave y el fin de rango; el id va en orden de red en estos sets."""
        (pa, ia), _ = self.cg
        r = subprocess.run(["nft", "add", "set", "inet", self.TABLE, "ok4", "{ typeof socket cgroupv2 level 2 . meta l4proto . "
                            "ip daddr . th dport; flags interval; }"], capture_output=True, text=True)
        if r.returncode:
            self.skipTest("este kernel no admite intervalos con claves concatenadas: " + r.stderr.strip())
        self.sh("add", "element", "inet", self.TABLE, "ok4", f'{{ "{pa}" . tcp . 10.0.0.0/24 . 443 }}')
        head = struct.pack(">Q", self.DEAD) + b"\x06\0\0\0"
        tail = b"\x01\xbb\0\0"
        self.note("ok4", [(head + bytes([10, 0, 0, 0]) + tail, head + bytes([10, 0, 0, 255]) + tail)])
        elements = nftnl.set_elements("ok4", table=self.TABLE)
        self.assertEqual(len(elements), 2)
        dead = [e for e in elements if struct.unpack(">Q", e["key"][:8])[0] == self.DEAD]
        self.assertEqual(len(dead), 1)
        self.assertEqual(nftnl.delete_elements("ok4", [(dead[0]["key"], dead[0]["key_end"])], table=self.TABLE), [])
        left = nftnl.set_elements("ok4", table=self.TABLE)
        self.assertEqual([struct.unpack(">Q", e["key"][:8])[0] for e in left], [ia])

    def test_a_big_set_is_read_whole(self):
        self.sh("add", "set", "inet", self.TABLE, "grande", "{ type ipv4_addr . inet_service; flags dynamic,timeout; "
                                                           "timeout 10m; size 65535; }")
        elems = ", ".join(f"10.{i // 250}.{i % 250}.1 . {1000 + i % 60000}" for i in range(3000))
        self.sh("add", "element", "inet", self.TABLE, "grande", "{ " + elems + " }")
        self.assertEqual(len(nftnl.set_elements("grande", table=self.TABLE)), 3000)


if __name__ == "__main__":
    unittest.main()
