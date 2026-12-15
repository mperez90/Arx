"""0.1.2 · lim-red, L2-5: una copia retocada de ssh que cambia de nombre y de comm se reconoce por el PROTOCOLO.

RFC 4253 §4.2: el cliente SSH manda primero su cadena de identificación, que empieza por «SSH-2.0-». Una regla de
salida mira solo el comienzo del primer bloque de datos de las conexiones que inicia el host y lo manda por NFLOG; el
dueño del socket ES un cliente SSH, se llame como se llame, y sus túneles se juzgan por lo que hace (sockets en escucha,
conexiones además de la de su servidor), no solo por las letras de sus opciones."""
import os
import shutil
import socket
import struct
import sys
import tempfile
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))

from arx.modules import netcover, sensors  # noqa: E402

NOW = 1_765_400_000.0


def _tcp_packet(dst: str, sport: int, dport: int, payload: bytes = b"SSH-2.0-OpenSSH_9.6\r\n", seq: int = 1,
                src: str = "10.0.0.4") -> bytes:
    tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, 1, 5 << 4, 0x18, 64240, 0, 0) + payload
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 0, 0, 64, 6, 0, socket.inet_aton(src),
                     socket.inet_aton(dst))
    return ip + tcp


class Rules(unittest.TestCase):
    def test_the_rule_looks_only_at_the_first_bytes_of_what_this_host_starts(self):
        text = netcover.sshwire_rules_text("", ih=True)
        self.assertIn("ct direction original", text)
        self.assertIn("@ih,0,32 0x5353482d", text)               # «SSH-»
        self.assertIn('log prefix "arxssh:" group 9', text)
        self.assertIn("update @ssh_rl { meta skuid limit rate", text)   # límite por cuenta
        self.assertEqual(netcover.sshwire_rules_text(text.replace("add set inet arx ", "set ") + ' "arxssh:" '), "")

    def test_without_inner_header_support_the_tcp_offsets(self):
        text = netcover.sshwire_rules_text("", ih=False)
        self.assertIn("@th,160,32 0x5353482d", text)   # cabecera TCP de 20 bytes
        self.assertIn("@th,256,32 0x5353482d", text)   # con marcas de tiempo (32)
        self.assertIn("tcp doff 15 @th,480,32 0x5353482d", text)   # opciones TCP (MD5…) no lo mueven fuera

    def test_split_banners_and_the_server_side_are_covered(self):
        # revisión #10: sin PSH (MSG_MORE), la cadena del servidor en la respuesta y los trozos de 1 a 3 bytes
        text = netcover.sshwire_rules_text("", ih=True)
        self.assertNotIn("psh", text)
        self.assertIn('input meta l4proto tcp ct direction reply @ih,0,32 0x5353482d', text)
        self.assertIn('log prefix "arxsshr:"', text)
        self.assertIn("add rule inet arx arxssh_o @ih,24,8 != 0 return", text)
        self.assertIn("add rule inet arx arxssh_o @ih,24,8 0 return", text)
        self.assertIn("@ih,0,8 { 0x53, 0x48, 0x2d } add @sshsplit4 { ip saddr . tcp sport . ip daddr . tcp dport }",
                      text)
        self.assertIn("add @sshsplit4 { ip daddr . tcp dport . ip saddr . tcp sport }", text)   # misma orientación
        self.assertIn('@sshsplit4 limit rate 200/second burst 100 packets log prefix "arxsshi:"', text)
        self.assertLess(text.index("add chain inet arx arxssh_o"), text.index("jump arxssh_o"))

    def test_the_old_rules_are_replaced_by_handle(self):
        old = ("table inet arx {\n\tchain output {\n\t\ttype filter hook output priority filter; policy accept;\n"
               "\t\tmeta l4proto tcp ct direction original tcp flags & psh == psh @ih,0,32 0x5353482d update @ssh_rl "
               "{ meta skuid limit rate 30/minute burst 10 packets } log prefix \"arxssh:\" group 9 # handle 41\n"
               "\t}\n\tset ssh_rl {\n\t\ttype uid\n\t}\n}\n")
        text = netcover.sshwire_rules_text(old)
        self.assertIn("delete rule inet arx output handle 41", text)
        self.assertNotIn("add set inet arx ssh_rl", text)


class Events(unittest.TestCase):
    def setUp(self):
        netcover._ssh_wire.clear()
        self.addCleanup(netcover._ssh_wire.clear)

    def test_an_nflog_event_is_remembered_by_its_five_tuple(self):
        netcover.dispatch([("arxssh:", 1003, _tcp_packet("203.0.114.9", 40122, 2222))], NOW)
        self.assertEqual(netcover._ssh_wire[(40122, "203.0.114.9", 2222)][0], 1003)

    def test_a_packet_that_does_not_start_with_the_banner_is_ignored(self):
        netcover.dispatch([("arxssh:", 1003, _tcp_packet("203.0.114.9", 40122, 2222, b"GET / HTTP/1.1"))], NOW)
        self.assertEqual(netcover._ssh_wire, {})

    def test_the_server_banner_in_the_reply_names_the_local_client(self):
        pkt = _tcp_packet("10.0.0.4", 2222, 40122, src="203.0.114.9")   # entra: del servidor al puerto local
        netcover.dispatch([("arxsshr:", None, pkt)], NOW)
        self.assertIn((40122, "203.0.114.9", 2222), netcover._ssh_wire)

    def test_a_banner_split_by_the_client_is_joined_by_sequence(self):
        netcover._ssh_pieces.clear()
        self.addCleanup(netcover._ssh_pieces.clear)
        pieces = [(b"SH-2.0-Go\r\n", 1001), (b"S", 1000)]   # desordenados
        for data, seq in pieces:
            netcover.dispatch([("arxssho:", 1003, _tcp_packet("203.0.114.9", 40123, 2222, data, seq=seq))], NOW)
        self.assertEqual(netcover._ssh_wire.get((40123, "203.0.114.9", 2222), (None,))[0], 1003)
        # en los dos extremos y en trozos de un byte, con la secuencia dando la vuelta
        for i, ch in enumerate(b"SSH-"):
            seq = (0xFFFFFFFE + i) & 0xFFFFFFFF
            pkt = _tcp_packet("10.0.0.4", 2222, 40124, bytes([ch]), seq=seq, src="203.0.114.9")
            netcover.dispatch([("arxsshi:", None, pkt)], NOW)
        self.assertIn((40124, "203.0.114.9", 2222), netcover._ssh_wire)

    def test_small_pieces_of_other_protocols_are_not_ssh(self):
        netcover._ssh_pieces.clear()
        self.addCleanup(netcover._ssh_pieces.clear)
        for data, seq in ((b"S", 5), (b"ELECT 1", 6), (b"H", 900), (b"ELO x", 901)):
            netcover.dispatch([("arxssho:", 1003, _tcp_packet("203.0.114.9", 40125, 3306, data, seq=seq))], NOW)
        self.assertEqual(dict(netcover._ssh_wire), {})
        self.assertLessEqual(len(netcover._ssh_pieces), netcover.SSH_PIECES_FLOWS)

    def test_the_owner_pid_is_found_by_its_socket(self):
        netcover.note_ssh_wire(1003, _tcp_packet("203.0.114.9", 40122, 2222), NOW)
        socks = [{"sport": 40122, "dst": "203.0.114.9", "dport": 2222, "inode": 555, "uid": 1003}]
        with mock.patch("arx.modules.flowwatch.dump_tcp", lambda **kw: socks), \
                mock.patch("arx.modules.flowwatch._owner_pid", lambda inode, proc="/proc": 4242 if inode == 555 else None):
            self.assertEqual(netcover.ssh_wire_pids(NOW + 5), {4242})


class RenamedClient(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)

    def _proc(self, pid: int, comm: str, listen_inode=None, conn_inodes=()):
        base = os.path.join(self.d, str(pid))
        os.makedirs(os.path.join(base, "fd"))
        os.makedirs(os.path.join(base, "net"))
        with open(os.path.join(base, "comm"), "w") as f:
            f.write(comm + "\n")
        inodes = ([listen_inode] if listen_inode else []) + list(conn_inodes)
        for i, ino in enumerate(inodes):
            os.symlink(f"socket:[{ino}]", os.path.join(base, "fd", str(10 + i)))
        rows = ["  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode"]
        if listen_inode:
            rows.append(f"   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1003        0 "
                        f"{listen_inode} 1 0000000000000000 100 0 0 10 0")
        for j, ino in enumerate(conn_inodes):
            rows.append(f"   {j + 1}: 0400000A:{40000 + j:04X} {'0972CBCB' if j == 0 else '0100007F'}:"
                        f"{'08AE' if j == 0 else '0016'} 01 00000000:00000000 00:00000000 00000000  1003        0 "
                        f"{ino} 1 0000000000000000 20 4 30 10 -1")
        with open(os.path.join(base, "net", "tcp"), "w") as f:
            f.write("\n".join(rows) + "\n")
        open(os.path.join(base, "net", "tcp6"), "w").close()
        return base

    def test_a_renamed_retouched_ssh_with_standard_options_is_a_tunnel_once_the_wire_says_ssh(self):
        self._proc(700, "kworker/2:1")
        exe, argv = "/tmp/.x/kworker", ["[kworker/2:1]", "-N", "-R", "9000:localhost:22", "u@203.0.114.9"]
        self.assertIsNone(sensors._classify_tool(700, exe, argv, self.d))               # antes: nada
        tool = sensors._classify_tool(700, exe, argv, self.d, wire=True)
        self.assertEqual(tool["category"], "tunnel")
        self.assertTrue(tool["reverse"])

    def test_options_it_renamed_do_not_hide_what_it_does(self):
        # sus opciones ya no son las de ssh, pero escucha en un puerto local (-L/-D) y además conecta a otro sitio
        self._proc(701, "updater", listen_inode=901, conn_inodes=(902, 903))
        tool = sensors._classify_tool(701, "/tmp/.x/upd", ["upd", "--zz", "203.0.114.9"], self.d, wire=True)
        self.assertEqual(tool["category"], "tunnel")
        self.assertIn("wire", tool)

    def test_a_plain_interactive_ssh_by_the_wire_is_not_a_tunnel(self):
        self._proc(702, "ssh2", conn_inodes=(904,))
        self.assertIsNone(sensors._classify_tool(702, "/opt/x/ssh2", ["ssh2", "u@203.0.114.9"], self.d, wire=True))


if __name__ == "__main__":
    unittest.main()
