"""Arx · zstd: descompresor Zstandard en Python puro (RFC 8878), sin diccionarios (0.1.2 · lim-confianza, L3-1, C3).

Para qué: Ubuntu empaqueta sus .deb con control.tar.zst y data.tar.zst, y Python solo trae zstd desde 3.14. La versión
anterior de aptchain llamaba a `dpkg-deb` para descomprimirlos, que es justo un binario del sistema que se está
juzgando (circular) y que además volvía a abrir el fichero por su ruta (otra lectura distinta de la que se hasheó:
revisión independiente, C3). Esto decodifica en proceso los mismos bytes que se acaban de hashear.

Sigue la RFC 8878 y su decodificador educativo (FSE, Huffman, secuencias y desplazamientos repetidos). No comprueba
el xxhash del final de trama: lo que se descomprime aquí ya está atado por el sha256 del .deb firmado. Topes: lo que
se devuelve (max_out) y nada de diccionarios ni de tramas con tamaños imposibles.
"""
from __future__ import annotations

MAGIC = 0xFD2FB528
BLOCK_MAX = 128 * 1024          # Block_Maximum_Size: la menor de la ventana y 128 KiB (RFC 8878 §3.1.1.2.4)
LL_BASE = list(range(16)) + [16, 18, 20, 22, 24, 28, 32, 40, 48, 64, 128, 256, 512, 1024, 2048, 4096, 8192, 16384,
                             32768, 65536]
LL_BITS = [0] * 16 + [1, 1, 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]
ML_BASE = [i + 3 for i in range(32)] + [35, 37, 39, 41, 43, 47, 51, 59, 67, 83, 99, 131, 259, 515, 1027, 2051, 4099,
                                       8195, 16387, 32771, 65539]
ML_BITS = [0] * 32 + [1, 1, 1, 1, 2, 2, 3, 3, 4, 4, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]
LL_DEFAULT = [4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1, 1, 1, 1,
              -1, -1, -1, -1]
ML_DEFAULT = [1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
              1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1, -1, -1]
OF_DEFAULT = [1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1]


class Error(ValueError):
    pass


class _Fwd:
    """Bits hacia delante (los de las descripciones de tablas FSE): desde el bit bajo de cada byte."""

    def __init__(self, data: bytes, pos: int, end: int):
        self.data, self.bit, self.end = data, pos * 8, end * 8

    def read(self, n: int) -> int:
        if self.bit + n > self.end:
            raise Error("truncated")
        v, i, got = 0, self.bit, 0
        while got < n:
            byte = self.data[i >> 3] >> (i & 7)
            take = min(8 - (i & 7), n - got)
            v |= (byte & ((1 << take) - 1)) << got
            got += take
            i += take
        self.bit = i
        return v

    def rewind(self, n: int) -> None:
        self.bit -= n

    def align(self) -> int:
        """El byte siguiente al último bit leído."""
        return (self.bit + 7) >> 3


class _Back:
    """Bits hacia atrás (las secuencias, Huffman y los pesos): del último byte (con su marca) hacia el primero. Leer
    más allá del principio da ceros y lo anota en `over`."""

    def __init__(self, data: bytes, start: int, end: int):
        if end <= start or data[end - 1] == 0:
            raise Error("bad bitstream end")
        last = data[end - 1]
        hb = last.bit_length() - 1
        self.data, self.start, self.pos = data, start, end - 1
        self.acc, self.n, self.over = last & ((1 << hb) - 1), hb, 0

    def read(self, n: int) -> int:
        if n == 0:
            return 0
        while self.n < n and self.pos > self.start:
            self.pos -= 1
            self.acc = (self.acc << 8) | self.data[self.pos]
            self.n += 8
        if self.n >= n:
            self.n -= n
            v = self.acc >> self.n
            self.acc &= (1 << self.n) - 1
            return v
        v = self.acc << (n - self.n)
        self.over += n - self.n
        self.acc, self.n = 0, 0
        return v

    def left(self) -> int:
        return self.n + 8 * (self.pos - self.start) - self.over


def _fse_header(data: bytes, pos: int, end: int, max_al: int, max_sym: int) -> tuple[list[int], int, int]:
    r = _Fwd(data, pos, end)
    al = 5 + r.read(4)
    if al > max_al:
        raise Error("accuracy log too large")
    remaining = 1 << al
    probs: list[int] = []
    while remaining > 0 and len(probs) <= max_sym:
        bits = (remaining + 1).bit_length()
        val = r.read(bits)
        lower = (1 << (bits - 1)) - 1
        thr = (1 << bits) - 1 - (remaining + 1)
        if (val & lower) < thr:
            r.rewind(1)
            val &= lower
        elif val > lower:
            val -= thr
        p = val - 1
        remaining -= -p if p < 0 else p
        probs.append(p)
        if p == 0:
            rep = r.read(2)
            while True:
                probs.extend([0] * rep)
                if rep != 3:
                    break
                rep = r.read(2)
    if remaining != 0 or len(probs) > max_sym + 1:
        raise Error("bad FSE header")
    return probs, al, r.align()


def _fse_table(probs: list[int], al: int) -> list[tuple[int, int, int]]:
    size = 1 << al
    syms = [0] * size
    high = size
    for s, p in enumerate(probs):
        if p == -1:
            high -= 1
            syms[high] = s
    pos, step, mask = 0, (size >> 1) + (size >> 3) + 3, size - 1
    for s, p in enumerate(probs):
        for _ in range(max(p, 0)):
            syms[pos] = s
            pos = (pos + step) & mask
            while pos >= high:
                pos = (pos + step) & mask
    nxt = [1 if p <= 0 else p for p in probs]
    table = []
    for i in range(size):
        s = syms[i]
        d = nxt[s]
        nxt[s] += 1
        nb = al - (d.bit_length() - 1)
        table.append((s, nb, (d << nb) - size))
    return table


def _rle_table(sym: int) -> tuple[list, int]:
    return [(sym, 0, 0)], 0


def _huf_from_weights(weights: list[int]) -> tuple[list[int], list[int], int]:
    total = sum(1 << (w - 1) for w in weights if w > 0)
    if total == 0:
        raise Error("empty huffman")
    max_bits = total.bit_length()
    left = (1 << max_bits) - total
    if left & (left - 1):
        raise Error("bad huffman weights")
    weights = weights + [left.bit_length()]
    if max_bits > 11:
        raise Error("huffman too deep")
    bits = [max_bits + 1 - w if w > 0 else 0 for w in weights]
    count = [0] * (max_bits + 1)
    for b in bits:
        count[b] += 1
    idx = [0] * (max_bits + 1)
    size = 1 << max_bits
    nbits = [0] * size
    for i in range(max_bits, 0, -1):
        start = idx[i]
        idx[i - 1] = start + count[i] * (1 << (max_bits - i))
        for j in range(start, idx[i - 1]):
            nbits[j] = i
    syms = [0] * size
    for s, b in enumerate(bits):
        if b:
            code = idx[b]
            n = 1 << (max_bits - b)
            for j in range(code, code + n):
                syms[j] = s
            idx[b] += n
    return syms, nbits, max_bits


def _huf_weights(data: bytes, pos: int) -> tuple[list[int], int]:
    hdr = data[pos]
    pos += 1
    if hdr >= 128:
        n = hdr - 127
        raw = data[pos:pos + (n + 1) // 2]
        w = []
        for b in raw:
            w += [b >> 4, b & 15]
        return w[:n], pos + (n + 1) // 2
    end = pos + hdr
    probs, al, p2 = _fse_header(data, pos, end, 6, 255)
    table = _fse_table(probs, al)
    r = _Back(data, p2, end)
    s1, s2 = r.read(al), r.read(al)
    out: list[int] = []
    while len(out) < 255:
        sym, nb, base = table[s1]
        out.append(sym)
        s1 = base + r.read(nb)
        if r.over:
            out.append(table[s2][0])
            break
        sym, nb, base = table[s2]
        out.append(sym)
        s2 = base + r.read(nb)
        if r.over:
            out.append(table[s1][0])
            break
    return out, end


def _huf_stream(data: bytes, start: int, end: int, n: int, huf, out: bytearray) -> None:
    syms, nbits, max_bits = huf
    r = _Back(data, start, end)
    mask = (1 << max_bits) - 1
    state = r.read(max_bits)
    for _ in range(n):
        out.append(syms[state])
        nb = nbits[state]
        state = ((state << nb) + r.read(nb)) & mask


class _Frame:
    def __init__(self):
        self.huf = None
        self.tables = {"ll": None, "of": None, "ml": None}
        self.rep = [1, 4, 8]


def _literals(data: bytes, pos: int, fr: _Frame, block_max: int = BLOCK_MAX) -> tuple[bytes, int]:
    b0 = data[pos]
    kind, fmt = b0 & 3, (b0 >> 2) & 3
    if kind in (0, 1):
        if fmt in (0, 2):
            size, pos = b0 >> 3, pos + 1
        elif fmt == 1:
            size, pos = (b0 >> 4) + (data[pos + 1] << 4), pos + 2
        else:
            size, pos = (b0 >> 4) + (data[pos + 1] << 4) + (data[pos + 2] << 12), pos + 3
        if size > block_max:     # T7: un bloque no regenera más que Block_Maximum_Size (RFC 8878 §3.1.1.2.4)
            raise Error("literals larger than a block")
        if kind == 0:
            return bytes(data[pos:pos + size]), pos + size
        return bytes([data[pos]]) * size, pos + 1
    hlen = {0: 3, 1: 3, 2: 4, 3: 5}[fmt]
    nbits = {0: 10, 1: 10, 2: 14, 3: 18}[fmt]
    hdr = int.from_bytes(data[pos:pos + hlen], "little")
    regen = (hdr >> 4) & ((1 << nbits) - 1)
    comp = (hdr >> (4 + nbits)) & ((1 << nbits) - 1)
    if regen > block_max:
        raise Error("literals larger than a block")
    pos += hlen
    end = pos + comp
    if kind == 2:
        w, p = _huf_weights(data, pos)
        fr.huf = _huf_from_weights(w)
    else:
        p = pos
        if fr.huf is None:
            raise Error("treeless literals without a table")
    out = bytearray()
    if fmt == 0:
        _huf_stream(data, p, end, regen, fr.huf, out)
    else:
        s1, s2, s3 = (int.from_bytes(data[p + i:p + i + 2], "little") for i in (0, 2, 4))
        p += 6
        seg = (regen + 3) // 4
        bounds = [p, p + s1, p + s1 + s2, p + s1 + s2 + s3, end]
        for i in range(4):
            n = seg if i < 3 else regen - 3 * seg
            _huf_stream(data, bounds[i], bounds[i + 1], n, fr.huf, out)
    if len(out) != regen:
        raise Error("literals size")
    return bytes(out), end


def _table_for(data: bytes, pos: int, mode: int, kind: str, fr: _Frame):
    default, max_al, max_sym = {"ll": (LL_DEFAULT, 9, 35), "of": (OF_DEFAULT, 8, 31), "ml": (ML_DEFAULT, 9, 52)}[kind]
    if mode == 0:
        al = 6 if kind != "of" else 5
        t = (_fse_table(default, al), al)
    elif mode == 1:
        t = _rle_table(data[pos])
        pos += 1
    elif mode == 2:
        probs, al, pos = _fse_header(data, pos, len(data), max_al, max_sym)
        t = (_fse_table(probs, al), al)
    else:
        t = fr.tables[kind]
        if t is None:
            raise Error("repeat table without a previous one")
    fr.tables[kind] = t
    return t, pos


def _block(data: bytes, pos: int, end: int, fr: _Frame, out: bytearray, max_out: int,
           block_max: int = BLOCK_MAX) -> None:
    """Un bloque comprimido. Tercera revisión de L3 (T7): lo que regenera no pasa de Block_Maximum_Size (la menor de
    la ventana y 128 KiB, RFC 8878 §3.1.1.2.4); antes, unas pocas secuencias largas sacaban cientos de KiB de un bloque
    de bytes y se aceptaba (libzstd lo da por corrupto)."""
    lits, pos = _literals(data, pos, fr, block_max)
    limit = len(out) + block_max
    b0 = data[pos]
    if b0 == 0:
        out += lits
        return
    if b0 < 128:
        nseq, pos = b0, pos + 1
    elif b0 < 255:
        nseq, pos = ((b0 - 128) << 8) + data[pos + 1], pos + 2
    else:
        nseq, pos = data[pos + 1] + (data[pos + 2] << 8) + 0x7F00, pos + 3
    modes = data[pos]
    pos += 1
    (llt, llal), pos = _table_for(data, pos, (modes >> 6) & 3, "ll", fr)
    (oft, ofal), pos = _table_for(data, pos, (modes >> 4) & 3, "of", fr)
    (mlt, mlal), pos = _table_for(data, pos, (modes >> 2) & 3, "ml", fr)
    r = _Back(data, pos, end)
    lls, ofs, mls = r.read(llal), r.read(ofal), r.read(mlal)
    rep = fr.rep
    li = 0
    for i in range(nseq):
        ofc, ofnb, ofb = oft[ofs]
        llc, llnb, llb = llt[lls]
        mlc, mlnb, mlb = mlt[mls]
        if ofc > 31:
            raise Error("offset code")
        ofv = (1 << ofc) + r.read(ofc)
        ml = ML_BASE[mlc] + r.read(ML_BITS[mlc])
        ll = LL_BASE[llc] + r.read(LL_BITS[llc])
        if i != nseq - 1:
            lls = llb + r.read(llnb)
            mls = mlb + r.read(mlnb)
            ofs = ofb + r.read(ofnb)
        if ofv > 3:
            off = ofv - 3
            rep[2], rep[1], rep[0] = rep[1], rep[0], off
        else:
            idx = ofv - 1 + (1 if ll == 0 else 0)
            if idx == 0:
                off = rep[0]
            elif idx == 3:
                off = rep[0] - 1
                rep[2], rep[1], rep[0] = rep[1], rep[0], off
            else:
                off = rep[idx]
                if idx == 2:
                    rep[2] = rep[1]
                rep[1], rep[0] = rep[0], off
        if li + ll > len(lits):
            raise Error("literals overrun")
        out += lits[li:li + ll]
        li += ll
        if off <= 0 or off > len(out):
            raise Error("bad offset")
        start = len(out) - off
        if off >= ml:
            out += out[start:start + ml]
        else:   # solapado: el patrón de `off` bytes, repetido
            out += (out[start:] * (ml // off + 1))[:ml]
        if len(out) > max_out:
            raise Error("output too large")
        if len(out) > limit:
            raise Error("block regenerates more than its maximum size")
    out += lits[li:]
    if len(out) > limit:
        raise Error("block regenerates more than its maximum size")


MAX_WINDOW = 1 << 31            # zstd --long=31: lo más que puede pedir una trama (y lo que se guarda en memoria)


def _need(fobj, n: int) -> bytes:
    b = fobj.read(n)
    if len(b) != n:
        raise Error("truncated")
    return b


def iter_decompress(fobj, max_out: int = 256 * 1024 * 1024, window_max: int = 1 << 25):
    """Descomprime en flujo lo que se lee de `fobj` (bloque a bloque, ≤128 KiB cada uno), guardando solo la ventana
    de la trama (lo que puede volver a citar una secuencia). Da trozos de bytes. Error si algo no cuadra, si la ventana
    pasa de `window_max` o la salida de `max_out`."""
    total = 0
    while True:
        head = fobj.read(4)
        if not head:
            return
        if len(head) != 4:
            raise Error("truncated frame")
        magic = int.from_bytes(head, "little")
        if 0x184D2A50 <= magic <= 0x184D2A5F:
            size = int.from_bytes(_need(fobj, 4), "little")
            while size > 0:
                got = fobj.read(min(size, 1 << 20))
                if not got:
                    raise Error("truncated skippable frame")
                size -= len(got)
            continue
        if magic != MAGIC:
            raise Error("not zstd")
        fhd = _need(fobj, 1)[0]
        fcs_flag, single, checksum, dict_flag = fhd >> 6, (fhd >> 5) & 1, (fhd >> 2) & 1, fhd & 3
        if fhd & 0x08:
            raise Error("reserved bit")
        window = None
        if not single:
            wd = _need(fobj, 1)[0]
            base = 1 << (10 + (wd >> 3))
            window = base + (base >> 3) * (wd & 7)
        if dict_flag:
            did = int.from_bytes(_need(fobj, (1, 2, 4)[dict_flag - 1]), "little")
            if did:
                raise Error("dictionaries are not supported")
        fcs_len = (1 if single else 0, 2, 4, 8)[fcs_flag]
        fcs = int.from_bytes(_need(fobj, fcs_len), "little") if fcs_len else None
        if fcs is not None and fcs_len == 2:
            fcs += 256
        if window is None:
            window = fcs if fcs is not None else 0
        if window > min(window_max, MAX_WINDOW):
            raise Error("window too large")
        keep = max(window, 1)
        block_max = min(window, BLOCK_MAX)
        fr = _Frame()
        out = bytearray()
        produced = 0         # lo de esta trama ya entregado (fuera de `out`)
        while True:
            bh = int.from_bytes(_need(fobj, 3), "little")
            last, btype, bsize = bh & 1, (bh >> 1) & 3, bh >> 3
            if bsize > block_max:      # T7: Block_Maximum_Size, para los tres tipos (en RLE, lo que regenera)
                raise Error("block too large")
            if btype == 0:
                out += _need(fobj, bsize)
            elif btype == 1:
                out += _need(fobj, 1) * bsize
            elif btype == 2:
                _block(_need(fobj, bsize), 0, bsize, fr, out, max_out - total - produced, block_max)
            else:
                raise Error("reserved block type")
            if total + produced + len(out) > max_out:
                raise Error("output too large")
            if len(out) > 2 * keep + (1 << 20):
                cut = len(out) - keep
                yield bytes(out[:cut])
                del out[:cut]
                produced += cut
            if last:
                break
        if fcs is not None and produced + len(out) != fcs:
            raise Error("frame size mismatch")
        if checksum:
            _need(fobj, 4)
        if out:
            yield bytes(out)
        total += produced + len(out)


def decompress(data: bytes, max_out: int = 256 * 1024 * 1024, window_max: int = 1 << 25) -> bytes:
    """Todas las tramas de `data` (las «skippable» se saltan). Error si algo no cuadra, si la ventana pasa de
    `window_max` (32 MiB por omisión) o la salida de max_out."""
    import io
    return b"".join(iter_decompress(io.BytesIO(data), max_out=max_out, window_max=window_max))


class Reader:
    """Un objeto de fichero de solo lectura (para tarfile «r|»): la salida de iter_decompress, en orden."""

    def __init__(self, fobj, max_out: int = 256 * 1024 * 1024, window_max: int = 1 << 25):
        self._it = iter_decompress(fobj, max_out=max_out, window_max=window_max)
        self._buf, self._off = b"", 0

    def read(self, n: int = -1) -> bytes:
        parts = []
        want = n
        while want != 0:
            if self._off >= len(self._buf):
                try:
                    self._buf, self._off = next(self._it), 0
                except StopIteration:
                    break
                continue
            take = len(self._buf) - self._off if want < 0 else min(want, len(self._buf) - self._off)
            parts.append(self._buf[self._off:self._off + take])
            self._off += take
            if want > 0:
                want -= take
        return b"".join(parts)
