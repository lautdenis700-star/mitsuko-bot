# -*- coding: utf-8 -*-
# MITSUKO DECOMPILER — Telegram-бот + мини-приложение (by Mitsuko)
# Конвертация .amx -> .pwn, анализ .so, сборка JNI, компилятор PAWN.
# Меню в стиле Yankyzz: Услуги / Мои проекты / Разработка / Ещё.
# Запуск: python bot.py

import os, io, json, time, hmac, hashlib, base64, zipfile, uuid, asyncio, re, struct, sqlite3, random, subprocess, tempfile
import html as html_mod
from urllib.parse import parse_qsl
from aiohttp import web, ClientSession, FormData

# ---------- НАСТРОЙКИ (можно просто править здесь) ----------
BOT_TOKEN = ""  # токен подхватится из переменной окружения BOT_TOKEN (Render -> Environment)
ADMIN_IDS = [8449032913]
SUPPORT = "@Pashaaa_Durrov"
WEBAPP_URL = "https://lautdenis700-star.github.io/mitsuko-webapp/"  # адрес мини-приложения
PORT = int(os.getenv("PORT", "10000"))
DB_PATH = os.getenv("DB_PATH", "mitsuko_bot.db")

# Инструменты и лимиты
DAILY_LIMIT = 2      # сборок в день на инструмент (JNI и PAWN)
PREMIUM_LIMIT = 10   # лимит при активном премиуме
COINS_PER_BUILD = 25 # монет за одну обработку любого файла

# PAWN-компилятор: положи в репозиторий папку pawn/ с бинарником pawncc (Linux)
# и папкой include (стандартные .inc из пакета Pawn 3.10.10), затем:
#   git update-index --chmod=+x pawn/pawncc
PAWNCC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "pawn", "pawncc")
PAWN_INCLUDE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "pawn", "include")

BOT_TOKEN = os.getenv("BOT_TOKEN", "").strip() or BOT_TOKEN
WEBAPP_URL = os.getenv("WEBAPP_URL", "").strip() or WEBAPP_URL
if isinstance(ADMIN_IDS, str):
    ADMIN_IDS = [int(x) for x in ADMIN_IDS.replace(";", ",").split(",") if x.strip().isdigit()]
BOT_NAME = "MITSUKO DECOMPILER"

SESSION = None
STATES = {}  # chat_id -> {"act": ..., ...}

# ---------- база ----------

def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = db()
    conn.executescript(
        "CREATE TABLE IF NOT EXISTS users(chat_id INTEGER PRIMARY KEY, username TEXT DEFAULT '', "
        "coins INTEGER DEFAULT 0, xp INTEGER DEFAULT 0, files INTEGER DEFAULT 0, "
        "banned INTEGER DEFAULT 0, last_bonus INTEGER DEFAULT 0, joined INTEGER DEFAULT 0);"
        "CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT);"
        "CREATE TABLE IF NOT EXISTS builds(id INTEGER PRIMARY KEY AUTOINCREMENT, "
        "user_id INTEGER, tool TEXT, ts TEXT, title TEXT);"
        "CREATE TABLE IF NOT EXISTS premium(user_id INTEGER PRIMARY KEY, active INTEGER DEFAULT 0);"
        "CREATE TABLE IF NOT EXISTS extra(user_id INTEGER, tool TEXT, amount INTEGER DEFAULT 0, "
        "PRIMARY KEY(user_id, tool));")
    conn.commit()
    conn.close()

def get_user(chat_id):
    conn = db()
    row = conn.execute("SELECT * FROM users WHERE chat_id=?", (chat_id,)).fetchone()
    if row is None:
        conn.execute("INSERT INTO users(chat_id, joined) VALUES(?,?)", (chat_id, int(time.time())))
        conn.commit()
        row = conn.execute("SELECT * FROM users WHERE chat_id=?", (chat_id,)).fetchone()
    conn.close()
    return dict(row)

def upd_user(chat_id, **kw):
    if not kw: return
    sets = ", ".join(k + "=?" for k in kw)
    conn = db()
    conn.execute("UPDATE users SET " + sets + " WHERE chat_id=?", tuple(kw.values()) + (chat_id,))
    conn.commit()
    conn.close()

def get_setting(key, default=""):
    conn = db()
    row = conn.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    conn.close()
    return row["value"] if row else default

def set_setting(key, value):
    conn = db()
    conn.execute("INSERT INTO settings(key,value) VALUES(?,?) "
                 "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, str(value)))
    conn.commit()
    conn.close()

def max_mb():
    return int(get_setting("max_mb", "100"))

def level_of(xp):
    return 1 + xp // 100

# ---------- лимиты сборок (JNI / PAWN) ----------

def is_premium(uid):
    conn = db()
    row = conn.execute("SELECT active FROM premium WHERE user_id=?", (uid,)).fetchone()
    conn.close()
    return bool(row and row["active"])

def extra_of(uid, tool):
    conn = db()
    row = conn.execute("SELECT amount FROM extra WHERE user_id=? AND tool=?", (uid, tool)).fetchone()
    conn.close()
    return row["amount"] if row else 0

def limit_for(uid, tool):
    return (PREMIUM_LIMIT if is_premium(uid) else DAILY_LIMIT) + extra_of(uid, tool)

def builds_today(uid, tool):
    day = time.strftime("%Y-%m-%d")
    conn = db()
    row = conn.execute("SELECT COUNT(*) c FROM builds WHERE user_id=? AND tool=? AND ts LIKE ?",
                       (uid, tool, day + "%")).fetchone()
    conn.close()
    return row["c"]

def left_today(uid, tool):
    return max(0, limit_for(uid, tool) - builds_today(uid, tool))

def add_build(uid, tool, title=""):
    conn = db()
    conn.execute("INSERT INTO builds(user_id, tool, ts, title) VALUES (?,?,?,?)",
                 (uid, tool, time.strftime("%Y-%m-%d %H:%M"), title[:120]))
    conn.commit()
    conn.close()

def history_text(uid, tool, title):
    conn = db()
    rows = conn.execute("SELECT ts, title FROM builds WHERE user_id=? AND tool=? "
                        "ORDER BY id DESC LIMIT 10", (uid, tool)).fetchall()
    conn.close()
    if not rows:
        return title + "\n\nПока пусто. Пришлите первый файл!"
    L = [title, ""]
    for r in rows:
        L.append("- " + r["ts"] + " - " + (r["title"] or "без названия"))
    return "\n".join(L)

TOOL_TITLES = {
    "decomp": "Декомпилятор AMX",
    "jni": "Сборка JNI",
    "pawn": "Компилятор PAWN",
}

# ---------- парсер AMX ----------

def _cstr(data, off, cap=512):
    out = bytearray(); i = off
    while i < len(data) and len(out) < cap:
        if data[i] == 0: break
        out.append(data[i]); i += 1
    try: return out.decode("utf-8", "replace")
    except Exception: return out.decode("latin-1", "replace")

def parse_amx(data):
    if len(data) < 64: return None
    if int.from_bytes(data[4:6], "little") not in (0xF1E0, 0xF1E1): return None
    is64 = (int.from_bytes(data[4:6], "little") == 0xF1E1)
    w = 8 if is64 else 4
    file_version, amx_version = data[6], data[7]
    flags = int.from_bytes(data[8:10], "little")
    defsize = int.from_bytes(data[10:12], "little")
    if defsize <= 0 or defsize > 64: defsize = 2 * w
    vals = [int.from_bytes(data[12+i*w:12+(i+1)*w], "little") for i in range(11)]
    cod, dat, hea, stp, cip, publics, natives, libraries, pubvars, tags, nametable = vals
    if not nametable or nametable > len(data): return None
    return dict(kind="amx", bits=64 if is64 else 32,
                file_version=file_version, amx_version=amx_version, flags=flags, defsize=defsize,
                cod=cod, dat=dat, hea=hea, stp=stp, cip=cip,
                publics=publics, natives=natives, libraries=libraries,
                pubvars=pubvars, tags=tags, nametable=nametable)

def read_table(data, defsize, start, end, nametable):
    res = {}
    if start <= 0 or end <= start: return res
    count = (end - start) // max(1, defsize)
    for i in range(min(count, 20000)):
        base = start + i * defsize
        if base + defsize > len(data): break
        addr = int.from_bytes(data[base:base+4], "little")
        nofs = int.from_bytes(data[base+4:base+8], "little")
        res[addr] = _cstr(data, nametable + nofs)
    return res

def leb_decode(data, pos, end):
    result = 0; shift = 0
    while pos < end:
        b = data[pos]; pos += 1
        result |= (b & 0x7F) << shift
        shift += 7
        if not (b & 0x80):
            if b & 0x40: result -= (1 << shift)
            break
    return result, pos

def unpack_data(data, dat, hea):
    need = max(0, hea - dat)
    out = bytearray(); pos = dat; end = len(data)
    while len(out) < need and pos < end:
        v, pos = leb_decode(data, pos, end)
        out += struct.pack("<i", v)
    if len(out) < need: out += bytes(need - len(out))
    return bytes(out[:need])

def extract_strings(data_seg, min_len=4, max_count=400):
    strs = []
    i, n = 0, len(data_seg)
    while i < n and len(strs) < max_count:
        j = i
        while j < n and 32 <= data_seg[j] < 127: j += 1
        if j - i >= min_len and j < n and data_seg[j] == 0:
            strs.append((i, data_seg[i:j].decode("ascii")))
            i = j + 1
        else:
            i = max(j, i + 1)
    return strs

# ---------- дизассемблер AMX -> псевдо-Pawn ----------

OPCODES = {
 0:("nop",0),1:("load.pri",1),2:("load.alt",1),3:("load.s.pri",1),4:("load.s.alt",1),
 5:("lref.pri",1),6:("lref.alt",1),7:("lref.s.pri",1),8:("lref.s.alt",1),
 9:("load.i",0),10:("lodb.i",1),11:("const.pri",1),12:("const.alt",1),
 13:("addr.pri",1),14:("addr.alt",1),15:("stor.pri",1),16:("stor.alt",1),
 17:("stor.s.pri",1),18:("stor.s.alt",1),19:("sref.pri",1),20:("sref.alt",1),
 21:("sref.s.pri",1),22:("sref.s.alt",1),23:("stor.i",0),24:("strb.i",1),
 25:("lidx",0),26:("lidx.b",1),27:("idxaddr",0),28:("idxaddr.b",1),
 29:("align.pri",1),30:("align.alt",1),31:("lctrl",1),32:("sctrl",1),
 33:("move.pri",0),34:("move.alt",0),35:("xchg",0),36:("push.pri",0),
 37:("push.alt",0),38:("push.r",1),39:("push.c",1),40:("push",1),41:("push.s",1),
 42:("pop.pri",0),43:("pop.alt",0),44:("stack",1),45:("heap",1),46:("proc",0),
 47:("ret",0),48:("retn",0),49:("call",1),50:("call.pri",0),51:("jump",1),
 52:("jrel",1),53:("jzer",1),54:("jnz",1),55:("jeq",2),56:("jneq",2),
 57:("jless",2),58:("jleq",2),59:("jgrtr",2),60:("jgeq",2),61:("jsless",2),
 62:("jsleq",2),63:("jsgrtr",2),64:("jsgeq",2),65:("shl",0),66:("shr",0),
 67:("sshr",0),68:("shl.c.pri",1),69:("shl.c.alt",1),70:("shr.c.pri",1),
 71:("shr.c.alt",1),72:("smul",0),73:("sdiv",0),74:("sdiv.alt",0),75:("umul",0),
 76:("udiv",0),77:("udiv.alt",0),78:("add",0),79:("sub",0),80:("sub.alt",0),
 81:("and",0),82:("or",0),83:("xor",0),84:("not",0),85:("neg",0),86:("invert",0),
 87:("add.c",1),88:("smul.c",1),89:("zero.pri",0),90:("zero.alt",0),91:("zero",1),
 92:("zero.s",1),93:("sign.pri",0),94:("sign.alt",0),95:("eq",0),96:("neq",0),
 97:("less",0),98:("leq",0),99:("grtr",0),100:("geq",0),101:("sless",0),
 102:("sleq",0),103:("sgrtr",0),104:("sgeq",0),105:("eq.c.pri",1),106:("eq.c.alt",1),
 107:("inc.pri",0),108:("inc.alt",0),109:("inc",1),110:("inc.s",1),111:("inc.i",0),
 112:("dec.pri",0),113:("dec.alt",0),114:("dec",1),115:("dec.s",1),116:("dec.i",0),
 117:("movs",1),118:("cmps",1),119:("fill",1),120:("halt",1),121:("bounds",1),
 122:("sysreq.d",1),123:("sysreq.pri",0),124:("sysreq.c",1),125:("file",1),
 126:("line",2),127:("break",0),
}

JUMPS = {51,52,53,54,55,56,57,58,59,60,61,62,63,64}
COND2 = {53:"== 0",54:"!= 0"}

def disasm_code(code, flags, natives_map, strings):
    byteopc = bool(flags & 0x0008)
    def rd(p):
        return int.from_bytes(code[p:p+4], "little", signed=True) if p+4 <= len(code) else 0
    instrs, labels = [], set()
    pos, end = 0, len(code)
    while pos < end:
        start_pos = pos
        if byteopc:
            op = code[pos]; pos += 1
        else:
            op = rd(pos) & 0xFFFFFFFF; pos += 4
        if op not in OPCODES: break
        name, argc = OPCODES[op]
        if op == 125:  # OP_FILE: параметр = размер блока
            sz = max(0, rd(pos)); pos += 4 + sz
            instrs.append((start_pos, op, [sz])); continue
        args = [rd(pos + k*4) if pos + k*4 + 4 <= len(code) else 0 for k in range(argc)]
        pos += argc * 4
        instrs.append((start_pos, op, args))
        if op in JUMPS:
            labels.add(args[-1] & 0xFFFFFFFF)
        elif op == 49:
            labels.add(start_pos + (1 if byteopc else 4) + args[0] & 0xFFFFFFFF)
    str_by_addr = {a: s for a, s in strings}
    lines = []
    for (addr, op, args) in instrs:
        name, _ = OPCODES[op]
        if addr in labels:
            lines.append("L_%04X:" % addr)
        if op == 126:  # line — отладочная метка, пропускаем
            continue
        if op == 47:
            lines.append("    return;")
        elif op == 48:
            lines.append("    return pri;")
        elif op == 51:
            lines.append("    goto L_%04X;" % (args[0] & 0xFFFFFFFF))
        elif op in JUMPS:
            tgt = args[-1] & 0xFFFFFFFF
            cond = COND2.get(op, "cmp %d" % (args[0] if len(args) > 1 else 0))
            lines.append("    if (pri %s) goto L_%04X;  // %s" % (cond, tgt, name))
        elif op == 49:
            t = addr + 4 + args[0]
            lines.append("    call L_%04X;" % (t & 0xFFFFFFFF))
        elif op == 124:
            idx = args[0] & 0xFFFFFFFF
            nat = natives_map.get(idx) or ("native_%d" % idx)
            lines.append("    %s(...);  // sysreq.c #%d" % (nat, idx))
        elif op == 123:
            lines.append("    sysreq (из pri);")
        elif op == 122:
            lines.append("    sysreq @0x%X;" % (args[0] & 0xFFFFFFFF))
        elif op == 39:
            v = args[0]
            note = ""
            if v in str_by_addr: note = '  // "%s"' % str_by_addr[v]
            lines.append("    push.c %d%s" % (v, note))
        else:
            argstr = ", ".join(str(a) for a in args)
            lines.append(("    %s %s;" % (name, argstr)).rstrip())
    return lines

def decompile_amx(data, fname):
    info = parse_amx(data)
    if info is None: return None
    flags = info["flags"]
    dat, hea = info["dat"], info["hea"]
    if flags & 0x0004:
        data_seg = unpack_data(data, dat, min(hea, hea))
    else:
        data_seg = data[dat:min(hea, len(data))]
    publics_map = read_table(data, info["defsize"], info["publics"], info["natives"], info["nametable"])
    natives_map = read_table(data, info["defsize"], info["natives"], info["libraries"], info["nametable"])
    strings = extract_strings(data_seg)
    lines = []
    if info["bits"] == 32:
        code = data[info["cod"]:dat]
        lines = disasm_code(code, flags, natives_map, strings)
    else:
        lines = ["    // 64-битный AMX: дизассемблирование кода пока не поддерживается."]

    L = []
    L.append("// MITSUKO DECOMPILER by Mitsuko — псевдо-Pawn дамп")
    L.append("// Файл: %s" % fname)
    L.append("// AMX v%d.%d | %d бит | флаги 0x%X | код %d байт | данных %d байт" % (
        info["file_version"], info["amx_version"], info["bits"], flags,
        dat - info["cod"], len(data_seg)))
    if flags & 0x0004: L.append("// Флаг COMPACT: data-секция распакована из LEB128.")
    if flags & 0x0008: L.append("// Флаг BYTEOPC: байтовые опкоды учтены.")
    L.append("// Имена локальных переменных компилятор из .amx вырезает —")
    L.append("// тело функций восстановлено в виде читаемого псевдо-Pawn (дизассемблер).")
    L.append("")
    L.append("// ---- NATIVES (%d) ----" % len(natives_map))
    for addr in sorted(natives_map):
        L.append("native %s(...);  // #%d" % (natives_map[addr], addr))
    if not natives_map: L.append("// (не найдены)")
    L.append("")
    L.append("// ---- PUBLICS (%d) ----" % len(publics_map))
    for addr in sorted(publics_map):
        L.append("public %s @0x%04X;" % (publics_map[addr], addr))
    if not publics_map: L.append("// (не найдены)")
    L.append("")
    L.append("// ---- CODE ----")
    L.extend(lines if lines else ["    // (код пуст)"])
    L.append("")
    if strings:
        L.append("// ---- STRINGS из data-секции (%d) ----" % len(strings))
        for a, s in strings:
            L.append('    @0x%04X: "%s"' % (a, s.replace('"', '\\"')[:120]))
    L.append("")
    L.append("// Декомпиляция выполнена: " + time.strftime("%d.%m.%Y %H:%M:%S"))
    L.append("// MITSUKO DECOMPILER · by Mitsuko")
    return "\n".join(L)

# ---------- парсер ELF (.so) ----------

def _elf_str(tab, off, cap=256):
    out = bytearray(); i = off
    while i < len(tab) and len(out) < cap:
        if tab[i] == 0: break
        out.append(tab[i]); i += 1
    try: return out.decode("utf-8", "replace")
    except Exception: return out.decode("latin-1", "replace")

def parse_elf(data):
    if len(data) < 64 or data[:4] != b"\x7fELF": return None
    ei_class, ei_data = data[4], data[5]
    if ei_data == 1: bo, e = "little", "<"
    elif ei_data == 2: bo, e = "big", ">"
    else: return None
    if ei_class == 1:
        bits = 32
        shoff = int.from_bytes(data[0x20:0x24], bo)
        shentsize = int.from_bytes(data[0x2E:0x30], bo)
        shnum = int.from_bytes(data[0x30:0x32], bo)
        shstrndx = int.from_bytes(data[0x32:0x34], bo)
    elif ei_class == 2:
        bits = 64
        shoff = int.from_bytes(data[0x28:0x30], bo)
        shentsize = int.from_bytes(data[0x3A:0x3C], bo)
        shnum = int.from_bytes(data[0x3C:0x3E], bo)
        shstrndx = int.from_bytes(data[0x3E:0x40], bo)
    else: return None
    if shoff == 0 or shentsize == 0 or shnum == 0 or shnum > 4096: return None
    if shoff + shnum * shentsize > len(data): return None

    sections = []
    for i in range(shnum):
        p = shoff + i * shentsize
        if bits == 32:
            name, stype, sflags, addr, off, size, link, sinfo, align, entsz = \
                struct.unpack(e + "IIIIIIIIII", data[p:p+40])
        else:
            name, stype = struct.unpack(e + "II", data[p:p+8])
            sflags, addr, off, size = struct.unpack(e + "QQQQ", data[p+8:p+40])
            link, sinfo = struct.unpack(e + "II", data[p+40:p+48])
            align, entsz = struct.unpack(e + "QQ", data[p+48:p+64])
        sections.append({"name_off": name, "type": stype, "off": off, "size": size,
                         "link": link, "entsize": entsz})

    shstr = None
    if shstrndx < len(sections):
        s = sections[shstrndx]
        shstr = data[s["off"]:s["off"] + s["size"]]
    for s in sections:
        s["name"] = _elf_str(shstr, s["name_off"]) if shstr is not None else ""

    total_syms = 0
    exports = []
    needed = []
    for s in sections:
        if s["type"] in (2, 11) and s["entsize"] > 0 and s["size"] > 0 and s["link"] < len(sections):
            strs = sections[s["link"]]
            strtab = data[strs["off"]:strs["off"] + strs["size"]]
            cnt = s["size"] // s["entsize"]
            total_syms += cnt
            if len(exports) < 40:
                for i in range(min(cnt, 20000)):
                    p = s["off"] + i * s["entsize"]
                    if bits == 32:
                        nname, val, sz, sinfo, other, shndx = struct.unpack(e + "IIIBBH", data[p:p+16])
                    else:
                        nname, sinfo, other, shndx, val, sz = struct.unpack(e + "IBBHQQ", data[p:p+24])
                    if (sinfo & 0xF) == 2 and shndx != 0 and len(exports) < 40:
                        exports.append(_elf_str(strtab, nname))

    for s in sections:
        if s["type"] == 6 and s["link"] < len(sections) and s["entsize"] > 0:
            strs = sections[s["link"]]
            strtab = data[strs["off"]:strs["off"] + strs["size"]]
            ent = 8 if bits == 32 else 16
            cnt = s["size"] // ent
            for i in range(min(cnt, 2000)):
                p = s["off"] + i * ent
                tag = int.from_bytes(data[p:p + (4 if bits == 32 else 8)], bo)
                val = int.from_bytes(data[p + (4 if bits == 32 else 8):p + ent], bo)
                if tag == 1 and val < len(strtab):
                    needed.append(_elf_str(strtab, val))
            break

    if not needed:
        needed = sorted(set(re.findall(rb"[A-Za-z0-9_.+-]{2,60}\.so[0-9.]*", data[:2*1024*1024])))[:30]
        needed = [n.decode("latin-1", "replace") for n in needed]

    return dict(kind="so", bits=bits, endian="little" if bo == "little" else "big",
                sections=shnum, symbols=total_syms, exports=exports, needed=needed,
                section_names=[s["name"] for s in sections if s["name"]][:40])

def build_report(fname, info, size):
    L = []
    L.append("=" * 48)
    L.append("MITSUKO DECOMPILER — отчёт анализа")
    L.append("=" * 48)
    L.append("Файл:    " + fname)
    L.append("Тип:     ." + info["kind"])
    L.append("Размер:  %.2f МБ" % (size / 1048576))
    if info["kind"] == "so":
        L.append("Разрядность: %d бит (%s)" % (info["bits"], info["endian"] + "-endian"))
        L.append("Секций: %d" % info["sections"])
        L.append("Символов: %d" % info["symbols"])
        L.append("Зависимости (DT_NEEDED): %s" % (", ".join(info["needed"]) if info["needed"] else "(не найдены)"))
        L.append("")
        L.append("--- ЭКСПОРТИРУЕМЫЕ ФУНКЦИИ (%d найдено, показано до 40) ---" % len(info["exports"]))
        L.extend(info["exports"] or ["(не найдены)"])
    L.append("")
    L.append("Анализ выполнен: " + time.strftime("%d.%m.%Y %H:%M:%S"))
    L.append("MITSUKO DECOMPILER · by Mitsuko")
    return "\n".join(L)

def summary_of(info):
    if info["kind"] == "amx":
        return ("Тип: .amx (%d бит)\nФлаги: 0x%X\nКод: %d байт\nФункций-экспортов: см. отчёт"
                % (info["bits"], info["flags"], info["dat"] - info["cod"]))
    return ("Тип: .so (ELF %d бит)\nСекций: %d\nСимволов: %d\nЭкспортов: %d\nЗависимостей: %d"
            % (info["bits"], info["sections"], info["symbols"], len(info["exports"]), len(info["needed"])))

def make_zip(files):
    # files: список пар (имя в архиве, байты)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in files:
            z.writestr(name, data)
    return buf.getvalue()

# ---------- СБОРКА JNI (пакет для ndk-build) ----------
# ЗДЕСЬ РЕАЛЬНАЯ СБОРКА NDK: на хостинге нет Android NDK, поэтому бот собирает
# готовый пакет для ndk-build (Android.mk + Application.mk + исходники).
# Если подключишь тулчейн NDK — замени на вызов ndk-build через subprocess.

def jni_build_package(fname, data, ndk):
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
    except Exception:
        return None, "Не удалось открыть архив. Пришли ZIP с исходниками (.c/.cpp)."
    sources = [n for n in z.namelist() if n.lower().endswith((".c", ".cpp", ".cc", ".cxx"))]
    if not sources:
        return None, "В архиве нет исходников .c/.cpp — собирать нечего."
    base = re.sub(r"\.zip$", "", fname, flags=re.I) or "project"
    mod = re.sub(r"[^A-Za-z0-9_]", "_", base)
    mk = []
    mk.append("LOCAL_PATH := $(call my-dir)")
    mk.append("")
    mk.append("include $(CLEAR_VARS)")
    mk.append("")
    mk.append("LOCAL_MODULE     := " + mod)
    src_lines = []
    for n in sources[:200]:
        # убираем ведущие пути "jni/" если есть
        src_lines.append(n if not n.lower().startswith("jni/") else n[4:])
    mk.append("LOCAL_SRC_FILES := " + " \\\n                  ".join(src_lines))
    mk.append("LOCAL_LDLIBS     := -llog")
    mk.append("")
    mk.append("include $(BUILD_SHARED_LIBRARY)")
    app_mk = "APP_ABI := armeabi-v7a arm64-v8a\nAPP_PLATFORM := android-21\n"
    report = []
    report.append("MITSUKO JNI BUILD PACKAGE")
    report.append("Архив: " + fname)
    report.append("NDK-профиль: " + ndk)
    report.append("Исходники: %d шт." % len(sources))
    report.append("Модуль: " + mod + " (итог: lib" + mod + ".so)")
    report.append("")
    report.append("Сборка на своём компьютере (Android NDK " + ndk + "):")
    report.append("  1. Распакуй архив.")
    report.append("  2. В папке проекта выполни: ndk-build")
    report.append("  3. Готовая библиотека появится в libs/armeabi-v7a/ и libs/arm64-v8a/.")
    files = [("Android.mk", "\n".join(mk) + "\n"),
             ("Application.mk", app_mk),
             ("BUILD_REPORT.txt", "\n".join(report) + "\n")]
    for n in sources[:200]:
        try:
            files.append(("jni/" + n, z.read(n)))
        except Exception:
            pass
    return make_zip(files), "\n".join(report)

# ---------- КОМПИЛЯТОР PAWN ----------

def pawn_compile(fname, data):
    if not os.path.exists(PAWNCC):
        return None, ("Компилятор pawncc не найден в репозитории.\n"
                      "Положи Linux-версию в папку pawn/pawncc и стандартные include в pawn/include,\n"
                      "затем выполни: git update-index --chmod=+x pawn/pawncc")
    tmp = tempfile.mkdtemp(prefix="pawn_")
    in_path = os.path.join(tmp, "input.pwn")
    out_path = os.path.join(tmp, "output.amx")
    with open(in_path, "wb") as f:
        f.write(data)
    try:
        cmd = [PAWNCC, in_path, "-o" + out_path, "-i" + PAWN_INCLUDE, "-;+", "-(+"]
        p = subprocess.run(cmd, capture_output=True, timeout=60)
        out = (p.stdout or b"").decode("utf-8", "replace") + (p.stderr or b"").decode("utf-8", "replace")
        if p.returncode == 0 and os.path.exists(out_path):
            with open(out_path, "rb") as f:
                return f.read(), out
        return None, out or "Компиляция завершилась с ошибкой (код %d)." % p.returncode
    except FileNotFoundError:
        return None, "Не удалось запустить pawncc (проверь chmod +x)."
    except subprocess.TimeoutExpired:
        return None, "Компиляция заняла слишком много времени и была прервана."
    finally:
        try:
            os.remove(in_path)
            if os.path.exists(out_path): os.remove(out_path)
            os.rmdir(tmp)
        except Exception:
            pass

# ---------- Telegram API ----------

async def tg(method, **kw):
    if not SESSION: return None
    async with SESSION.post("https://api.telegram.org/bot" + BOT_TOKEN + "/" + method, json=kw) as r:
        return await r.json(content_type=None)

async def send(chat_id, text, keyboard=None, to_admin_flow=False):
    payload = {"chat_id": chat_id, "text": text, "parse_mode": "HTML"}
    if keyboard is not None:
        if isinstance(keyboard, dict):
            payload["reply_markup"] = keyboard
        else:
            payload[keyboard[0]] = keyboard[1]
    return await tg("sendMessage", **payload)

def reply_kb(kb): return ("reply_markup", kb)
def inline_kb(kb): return ("reply_markup", kb)

def main_menu():
    rows = [
        [{"text": "👤 Профиль"}, {"text": "🛒 Магазин"}],
        [{"text": "⚙️ Инструменты"}, {"text": "🎁 Бесплатный проект"}],
        [{"text": "🛠 Услуги"}, {"text": "🧬 Сборка JNI"}],
        [{"text": "📝 Компилятор PAWN"}, {"text": "🎰 Рулетка"}],
        [{"text": "🧭 Поддержка"}, {"text": "❓ Как пользоваться"}],
    ]
    if WEBAPP_URL:
        rows.append([{"text": "🖥 Открыть декомпилятор", "web_app": {"url": WEBAPP_URL}}])
    return {"keyboard": rows, "resize_keyboard": True, "is_persistent": True}

def profile_kb():
    return {"inline_keyboard": [
        [{"text": "🎁 Бонус", "callback_data": "bonus"}, {"text": "🏆 Топ", "callback_data": "top"}],
    ]}

def casino_kb():
    return {"inline_keyboard": [
        [{"text": "🎰 Слоты", "callback_data": "cas_slots"}, {"text": "🎲 Кости", "callback_data": "cas_dice"}],
        [{"text": "🪙 Монетка", "callback_data": "cas_coin"}],
    ]}

def dev_kb():
    return {"inline_keyboard": [
        [{"text": "🧬 Сборка JNI", "callback_data": "dev:jni"},
         {"text": "📝 Компилятор PAWN", "callback_data": "dev:pawn"}],
        [{"text": "⬅️ Назад", "callback_data": "back:menu"}],
    ]}

def jni_kb(uid):
    return {"inline_keyboard": [
        [{"text": "NDK r16b", "callback_data": "jni:ndk:r16b"},
         {"text": "NDK r25c", "callback_data": "jni:ndk:r25c"}],
        [{"text": "NDK r21e", "callback_data": "jni:ndk:r21e"}],
        [{"text": "🕘 История сборок", "callback_data": "hist:jni"}],
        [{"text": "⬅️ Назад", "callback_data": "back:dev"}],
    ]}

def pawn_kb():
    return {"inline_keyboard": [
        [{"text": "📝 Скомпилировать", "callback_data": "pawn:go"}],
        [{"text": "🕘 История сборок", "callback_data": "hist:pawn"}],
        [{"text": "⬅️ Назад", "callback_data": "back:dev"}],
    ]}

def back_menu_kb():
    return {"inline_keyboard": [[{"text": "⬅️ Назад", "callback_data": "back:menu"}]]}

async def send_document(chat_id, fname, data, caption=None, content_type="application/octet-stream"):
    if not SESSION: return None
    fd = FormData()
    fd.add_field("chat_id", str(chat_id))
    if caption:
        fd.add_field("caption", caption)
        fd.add_field("parse_mode", "HTML")
    fd.add_field("document", data, filename=fname, content_type=content_type)
    async with SESSION.post("https://api.telegram.org/bot" + BOT_TOKEN + "/sendDocument", data=fd) as r:
        return await r.json(content_type=None)

def esc(t):
    return html_mod.escape(str(t), quote=False)

# ---------- тексты ----------

START_TEXT = (
    "✨ <b>MITSUKO DECOMPILER</b> — пространство для ваших проектов.\n"
    "<i>От скомпилированного кода до готового Pawn-кода.</i>\n\n"
    "🎮 <b>Декомпилятор</b> — конвертация .amx в .pwn и анализ .so.\n"
    "🧬 <b>Сборка JNI</b> — пакет для ndk-build из вашего архива.\n"
    "📝 <b>Компилятор PAWN</b> — сборка .pwn в .amx (профиль 3.10.10).\n"
    "🛒 <b>Магазин</b> — готовые проекты и продвижение.\n\n"
    "С чего начнём? Выберите раздел в меню.\n"
    "Впервые здесь? Откройте «Как пользоваться» — поможем разобраться."
)

HELP_TEXT = (
    "❓ <b>Как пользоваться</b>\n\n"
    "1. Нажмите «Открыть декомпилятор» или пришлите файл .amx / .so прямо в чат (до {limit} МБ).\n"
    "2. Подождите — бот конвертирует файл.\n"
    "3. Для .amx вы получите готовый <b>.pwn</b>, для .so — отчёт в архиве.\n\n"
    "🧬 <b>Сборка JNI</b>: нажмите кнопку, выберите версию NDK и пришлите ZIP с исходниками — получите пакет для ndk-build.\n"
    "📝 <b>Компилятор PAWN</b>: нажмите «Скомпилировать» и пришлите .pwn — получите готовый .amx.\n"
    "Лимит сборок JNI и PAWN — {daily} в день (премиум: {prem}).\n\n"
    "🎁 За каждый файл: +25 монет и +10 XP.\n"
    "⏰ Бонус каждые 8 часов: +50 монет.\n"
    "🎰 В «Рулетке» можно испытать удачу на монеты.\n\n"
    "ℹ️ Файлы из чата Telegram скачиваются ботом только до 20 МБ. Всё, что больше, — через кнопку «Открыть декомпилятор»."
)

SHOP_TEXT = (
    "🛒 <b>Магазин</b>\n\n"
    "🏆 Титул «Археолог байткода» — 500 монет <i>(скоро)</i>\n"
    "⚡ Приоритетная очередь разбора — 1000 монет <i>(скоро)</i>\n"
    "✨ Удвоение бонуса на сутки — 300 монет <i>(скоро)</i>\n\n"
    "Пополняйте баланс файлами: за каждый разбор начисляем монеты."
)

FREE_TEXT = (
    "🎁 <b>Бесплатный проект</b>\n\n"
    "Разбор файлов бесплатный и всегда таким останется: присылайте .amx или .so — конвертация придёт в чат.\n\n"
    "А ещё за каждый файл мы <b>платим вам</b>: +25 монет и +10 XP."
)

SUPPORT_TEXT = (
    "🧭 <b>Поддержка</b>\n\n"
    "По любым вопросам пишите: " + esc(SUPPORT) + "\n\n"
    "Перед обращением проверьте:\n"
    "• файл — точно .amx / .so / .zip / .pwn?\n"
    "• размер — не больше лимита?\n"
    "• попробовали кнопку «Открыть декомпилятор» и прямую отправку в чат?"
)

TOOLS_TEXT = (
    "⚙️ <b>Инструменты</b>\n\n"
    "Лимит файла: {limit} МБ.\n\n"
    "Способы:\n"
    "1. Кнопка «Открыть декомпилятор» внизу — выберите файл на странице и нажмите «Конвертировать».\n"
    "2. Пришлите файл прямо в этот чат (до 20 МБ).\n\n"
    "Поддерживаются .amx (Pawn/AMXX) и .so (ELF).\n"
    "Результат: .amx → готовый .pwn, .so → отчёт в архиве.\n\n"
    "Отдельно в «Разработке»: 🧬 Сборка JNI (ZIP → пакет ndk-build) и 📝 Компилятор PAWN (.pwn → .amx)."
)

SERVICES_TEXT = (
    "🛠 <b>Услуги</b>\n\n"
    "📦 <b>Готовые проекты</b>\n"
    "Игровые сборки с современными системами и интерфейсами.\n\n"
    "🚀 <b>Лаунчеры на заказ</b>\n"
    "Индивидуальное оформление и настройка Android-лаунчеров.\n\n"
    "💎 <b>MITSUKO PRIVATE</b>\n"
    "Эксклюзивные системы, исходники и закрытые релизы.\n\n"
    "👇 Выберите интересующий раздел:"
)

BANNED_TEXT = "🚫 Вы заблокированы. По вопросам разбана: " + esc(SUPPORT)

# ---------- игровые механики ----------

SLOT_REELS = ["🍒", "🍋", "🍇", "💎", "7️⃣"]

def profile_text(u):
    prem = "активен" if is_premium(u["chat_id"]) else "не активен"
    return ("👤 <b>Профиль</b>\n\n"
            "🆔 ID: <code>%d</code>\n"
            "👤 Ник: %s\n"
            "💰 Монеты: <b>%d</b>\n"
            "⭐ XP: <b>%d</b>\n"
            "🎖 Уровень: <b>%d</b>\n"
            "📂 Файлов обработано: <b>%d</b>\n"
            "👑 Премиум: %s\n"
            "🧬 JNI сегодня: %d/%d | 📝 PAWN сегодня: %d/%d"
            % (u["chat_id"], esc(u["username"] or "—"), u["coins"], u["xp"], level_of(u["xp"]), u["files"],
               prem, builds_today(u["chat_id"], "jni"), limit_for(u["chat_id"], "jni"),
               builds_today(u["chat_id"], "pawn"), limit_for(u["chat_id"], "pawn")))

async def give_bonus(chat_id):
    u = get_user(chat_id)
    now = int(time.time())
    left = u["last_bonus"] + 8 * 3600 - now
    if left > 0:
        h, m = left // 3600, (left % 3600) // 60
        await send(chat_id, "⏰ Бонус будет доступен через %d ч. %d мин." % (h, m))
        return
    upd_user(chat_id, coins=u["coins"] + 50, last_bonus=now)
    await send(chat_id, "🎁 Бонус получен: <b>+50 монет</b>!")

async def top_text():
    conn = db()
    rows = conn.execute("SELECT username, coins, xp FROM users WHERE banned=0 ORDER BY coins DESC LIMIT 10").fetchall()
    conn.close()
    L = ["🏆 <b>Топ игроков</b>", ""]
    for i, r in enumerate(rows, 1):
        medal = {1: "🥇", 2: "🥈", 3: "🥉"}.get(i, str(i) + ".")
        L.append("%s %s — %d монет (ур. %d)" % (medal, esc(r["username"] or "аноним"), r["coins"], level_of(r["xp"])))
    return "\n".join(L)

async def play_slots(chat_id, stake):
    u = get_user(chat_id)
    if u["coins"] < stake:
        await send(chat_id, "💸 Не хватает монет (нужно %d, у вас %d)." % (stake, u["coins"]))
        return
    reels = [random.choice(SLOT_REELS) for _ in range(3)]
    line = " | ".join(reels)
    if reels[0] == reels[1] == reels[2]:
        win = stake * 5; res = "🎉 ДЖЕКПОТ! +<b>%d</b> монет" % win
    elif reels[0] == reels[1] or reels[1] == reels[2] or reels[0] == reels[2]:
        win = stake * 2; res = "✨ Две в ряд! +<b>%d</b> монет" % win
    else:
        win = 0; res = "😢 Мимо. −<b>%d</b> монет" % stake
    upd_user(chat_id, coins=u["coins"] - stake + win)
    u2 = get_user(chat_id)
    await send(chat_id, "🎰 <b>Слоты</b>\n[ %s ]\n\n%s\n💰 Баланс: %d" % (line, res, u2["coins"]), casino_kb())

async def play_dice(chat_id, stake):
    u = get_user(chat_id)
    if u["coins"] < stake:
        await send(chat_id, "💸 Не хватает монет (нужно %d, у вас %d)." % (stake, u["coins"]))
        return
    roll = random.randint(1, 6)
    if roll >= 4:
        win, res = stake, "🎲 Выпало <b>%d</b> — победа! +<b>%d</b> монет" % (roll, stake)
    else:
        win, res = -stake, "🎲 Выпало <b>%d</b> — проигрыш. −<b>%d</b> монет" % (roll, stake)
    upd_user(chat_id, coins=u["coins"] + win)
    u2 = get_user(chat_id)
    await send(chat_id, "🎲 <b>Кости</b>\n\n%s\n💰 Баланс: %d" % (res, u2["coins"]), casino_kb())

async def play_coin(chat_id, stake):
    u = get_user(chat_id)
    if u["coins"] < stake:
        await send(chat_id, "💸 Не хватает монет (нужно %d, у вас %d)." % (stake, u["coins"]))
        return
    head = random.random() < 0.5
    win = stake if head else -stake
    upd_user(chat_id, coins=u["coins"] + win)
    u2 = get_user(chat_id)
    res = ("🪙 Орёл! +<b>%d</b> монет" if head else "🪙 Решка. −<b>%d</b> монет") % abs(win)
    await send(chat_id, "<b>Монетка</b>\n\n%s\n💰 Баланс: %d" % (res, u2["coins"]), casino_kb())

def parse_stake(text):
    m = re.match(r"^(слоты|кости|монетка)\s+(\d{1,6})$", text.lower())
    if m: return m.group(1), min(int(m.group(2)), 10000)
    return text.lower(), 10

# ---------- обработка файлов ----------

async def process_file(chat_id, fname, data, via_webapp=False):
    u = get_user(chat_id)
    info = parse_amx(data)
    if info is None:
        info = parse_elf(data)
    if info is None:
        await send(chat_id, "⚠️ Не удалось распознать формат. Поддерживаются только .amx и .so.")
        return False
    base = re.sub(r"\.(amx|so)$", "", fname, flags=re.I) or "result"
    if info["kind"] == "amx":
        pwn_text = decompile_amx(data, fname)
        if via_webapp:
            await send(chat_id, "✅ Файл передан через декомпилятор. Конвертирую в .pwn...")
        else:
            await send(chat_id, "📥 Файл принят: <code>%s</code>. Конвертирую в .pwn..." % esc(fname))
        pwn_name = base + ".pwn"
        await send_document(chat_id, pwn_name, pwn_text.encode("utf-8"),
                            caption="📝 Готово: <b>%s.pwn</b>\n%s" % (esc(base), esc(summary_of(info))),
                            content_type="text/plain")
    else:
        report = build_report(fname, info, len(data))
        zip_data = make_zip([("report.txt", report.encode("utf-8"))])
        if via_webapp:
            await send(chat_id, "✅ Файл передан через декомпилятор. Готовлю отчёт...")
        else:
            await send(chat_id, "📥 Файл принят: <code>%s</code>. Анализирую..." % esc(fname))
        await send_document(chat_id, str(uuid.uuid4()) + "_result.zip", zip_data,
                            caption="📊 Отчёт: %s\n%s" % (esc(fname), esc(summary_of(info))),
                            content_type="application/zip")
    upd_user(chat_id, coins=u["coins"] + COINS_PER_BUILD, xp=u["xp"] + 10, files=u["files"] + 1)
    u2 = get_user(chat_id)
    await send(chat_id, "🏅 <b>+%d монет, +10 XP</b>\n📂 Файлов обработано: %d\n🎖 Уровень: %d"
               % (COINS_PER_BUILD, u2["files"], level_of(u2["xp"])))
    return True

async def process_jni(chat_id, fname, data, ndk):
    u = get_user(chat_id)
    if left_today(chat_id, "jni") <= 0:
        await send(chat_id, "⛔ Лимит сборок JNI на сегодня исчерпан (%d). "
                            "Доп. сборки выдаёт администратор." % limit_for(chat_id, "jni"))
        return False
    await send(chat_id, "🧬 Готовлю пакет сборки (%s)..." % ndk)
    result, report = jni_build_package(fname, data, ndk)
    if result is None:
        await send(chat_id, "⚠️ " + report)
        return False
    base = re.sub(r"\.zip$", "", fname, flags=re.I) or "project"
    await send_document(chat_id, base + "_jni_package.zip", result,
                        caption="🧬 <b>Пакет сборки готов</b>\nNDK: %s\nИтог: lib*.so через ndk-build" % ndk,
                        content_type="application/zip")
    add_build(chat_id, "jni", base + " (" + ndk + ")")
    upd_user(chat_id, coins=u["coins"] + COINS_PER_BUILD, xp=u["xp"] + 10, files=u["files"] + 1)
    u2 = get_user(chat_id)
    await send(chat_id, "🏅 <b>+%d монет, +10 XP</b>\n🧬 Осталось сегодня: %d/%d"
               % (COINS_PER_BUILD, left_today(chat_id, "jni"), limit_for(chat_id, "jni")))
    return True

async def process_pawn(chat_id, fname, data):
    u = get_user(chat_id)
    if left_today(chat_id, "pawn") <= 0:
        await send(chat_id, "⛔ Лимит компиляций PAWN на сегодня исчерпан (%d). "
                            "Доп. компиляции выдаёт администратор." % limit_for(chat_id, "pawn"))
        return False
    await send(chat_id, "📝 Компилирую (профиль 3.10.10)...")
    result, out = pawn_compile(fname, data)
    base = re.sub(r"\.pwn$", "", fname, flags=re.I) or "output"
    if result is None:
        text = out[-3000:] if out else "Неизвестная ошибка компиляции."
        await send(chat_id, "❌ <b>Ошибки компиляции</b>:\n\n<code>%s</code>" % esc(text))
        return False
    await send_document(chat_id, base + ".amx", result,
                        caption="✅ <b>Компиляция успешна</b>\nФайл: <b>%s.amx</b>" % esc(base),
                        content_type="application/octet-stream")
    add_build(chat_id, "pawn", base)
    upd_user(chat_id, coins=u["coins"] + COINS_PER_BUILD, xp=u["xp"] + 10, files=u["files"] + 1)
    u2 = get_user(chat_id)
    await send(chat_id, "🏅 <b>+%d монет, +10 XP</b>\n📝 Осталось сегодня: %d/%d"
               % (COINS_PER_BUILD, left_today(chat_id, "pawn"), limit_for(chat_id, "pawn")))
    return True

async def on_document(chat_id, doc):
    fname = doc.get("file_name", "file")
    size = int(doc.get("file_size", 0))
    st = STATES.get(chat_id) or {}

    # --- JNI: в режиме ожидания принимаем ZIP ---
    if st.get("act") == "jni_wait":
        if not fname.lower().endswith(".zip"):
            await send(chat_id, "⚠️ Жду ZIP-архив с исходниками (.c/.cpp). Пришли архив.")
            return
        ndk = st.get("ndk", "r21e")
        STATES.pop(chat_id, None)
        # скачиваем файл
        now = int(time.time())
        last = int(get_setting("cd_%d" % chat_id, "0"))
        if now - last < 30:
            await send(chat_id, "⏳ Подождите %d сек. перед следующим файлом." % (30 - (now - last)))
            return
        set_setting("cd_%d" % chat_id, now)
        r = await tg("getFile", file_id=doc["file_id"])
        if not r or not r.get("ok"):
            await send(chat_id, "⚠️ Не удалось скачать файл. Попробуйте ещё раз.")
            return
        path = r["result"]["file_path"]
        async with SESSION.get("https://api.telegram.org/file/bot" + BOT_TOKEN + "/" + path) as resp:
            data = await resp.read()
        if not data:
            await send(chat_id, "⚠️ Файл пришёл пустым.")
            return
        await process_jni(chat_id, fname, data, ndk)
        return

    # --- PAWN: в режиме ожидания принимаем .pwn ---
    if st.get("act") == "pawn_wait":
        if not fname.lower().endswith((".pwn", ".inc", ".txt")):
            await send(chat_id, "⚠️ Жду файл с кодом Pawn (.pwn). Пришли его.")
            return
        STATES.pop(chat_id, None)
        now = int(time.time())
        last = int(get_setting("cd_%d" % chat_id, "0"))
        if now - last < 30:
            await send(chat_id, "⏳ Подождите %d сек. перед следующим файлом." % (30 - (now - last)))
            return
        set_setting("cd_%d" % chat_id, now)
        r = await tg("getFile", file_id=doc["file_id"])
        if not r or not r.get("ok"):
            await send(chat_id, "⚠️ Не удалось скачать файл. Попробуйте ещё раз.")
            return
        path = r["result"]["file_path"]
        async with SESSION.get("https://api.telegram.org/file/bot" + BOT_TOKEN + "/" + path) as resp:
            data = await resp.read()
        if not data:
            await send(chat_id, "⚠️ Файл пришёл пустым.")
            return
        await process_pawn(chat_id, fname, data)
        return

    # --- обычный путь: .amx / .so ---
    if not fname.lower().endswith((".amx", ".so")):
        await send(chat_id, "⚠️ Принимаю файлы .amx и .so. Для JNI выбери «🧬 Сборка JNI», "
                            "для компиляции — «📝 Компилятор PAWN» в меню.")
        return
    limit = max_mb() * 1024 * 1024
    if size > limit:
        await send(chat_id, "⚠️ Файл больше лимита (%d МБ)." % max_mb())
        return
    if size > 20 * 1024 * 1024:
        await send(chat_id, "⚠️ Telegram отдаёт ботам файлы из чата только до 20 МБ. "
                            "Отправьте этот файл через кнопку «Открыть декомпилятор» — там лимит %d МБ." % max_mb())
        return
    now = int(time.time())
    last = int(get_setting("cd_%d" % chat_id, "0"))
    if now - last < 30:
        await send(chat_id, "⏳ Подождите %d сек. перед следующим файлом." % (30 - (now - last)))
        return
    set_setting("cd_%d" % chat_id, now)
    r = await tg("getFile", file_id=doc["file_id"])
    if not r or not r.get("ok"):
        await send(chat_id, "⚠️ Не удалось скачать файл. Попробуйте ещё раз.")
        return
    path = r["result"]["file_path"]
    async with SESSION.get("https://api.telegram.org/file/bot" + BOT_TOKEN + "/" + path) as resp:
        data = await resp.read()
    if not data:
        await send(chat_id, "⚠️ Файл пришёл пустым.")
        return
    await process_file(chat_id, fname, data)

# ---------- админка ----------

def is_admin(chat_id):
    return chat_id in ADMIN_IDS

async def admin_panel(chat_id):
    conn = db()
    total = conn.execute("SELECT COUNT(*) c FROM users").fetchone()["c"]
    banned = conn.execute("SELECT COUNT(*) c FROM users WHERE banned=1").fetchone()["c"]
    files = conn.execute("SELECT COALESCE(SUM(files),0) c FROM users").fetchone()["c"]
    coins = conn.execute("SELECT COALESCE(SUM(coins),0) c FROM users").fetchone()["c"]
    builds = conn.execute("SELECT COUNT(*) c FROM builds").fetchone()["c"]
    conn.close()
    text = ("🛠 <b>Панель администратора</b>\n\n"
            "👤 Пользователей: %d\n"
            "🚫 Заблокировано: %d\n"
            "📂 Обработано файлов: %d\n"
            "🧬 Сборок всего: %d\n"
            "💰 Монет у игроков: %d\n"
            "📏 Лимит файла: %d МБ\n\n"
            "Команды: /send — рассылка, /limit N — лимит файла,\n"
            "/addbuilds ID N [jni|pawn] — доп. сборки,\n"
            "/addpremium ID — премиум вкл/выкл,\n"
            "/limits ID — лимиты пользователя" % (total, banned, files, builds, coins, max_mb()))
    await send(chat_id, text, {"inline_keyboard": [
        [{"text": "👥 Пользователи", "callback_data": "adm_users"}],
    ]})

async def admin_users_list(chat_id):
    conn = db()
    rows = conn.execute("SELECT chat_id, username, coins, xp, files, banned FROM users ORDER BY chat_id DESC LIMIT 10").fetchall()
    conn.close()
    kb = {"inline_keyboard": []}
    for r in rows:
        mark = " 🚫" if r["banned"] else ""
        kb["inline_keyboard"].append([{"text": "👤 %s · %d монет%s" % (r["username"] or r["chat_id"], r["coins"], mark),
                                       "callback_data": "adm_user:%d" % r["chat_id"]}])
    kb["inline_keyboard"].append([{"text": "⬅️ Назад", "callback_data": "adm_back"}])
    await send(chat_id, "👥 <b>Последние пользователи</b> (нажмите, чтобы управлять):", inline_kb(kb))

async def admin_user_view(chat_id, target):
    u = get_user(target)
    text = ("👤 <b>Пользователь %d</b>\n\n"
            "Ник: %s\nМонеты: %d | XP: %d | Уровень: %d\nФайлов: %d | Статус: %s\n"
            "JNI сегодня: %d/%d | PAWN сегодня: %d/%d | Премиум: %s | Доп.: JNI %d, PAWN %d"
            % (target, esc(u["username"] or "—"), u["coins"], u["xp"], level_of(u["xp"]), u["files"],
               "🚫 забанен" if u["banned"] else "✅ активен",
               builds_today(target, "jni"), limit_for(target, "jni"),
               builds_today(target, "pawn"), limit_for(target, "pawn"),
               "да" if is_premium(target) else "нет",
               extra_of(target, "jni"), extra_of(target, "pawn")))
    ban_btn = {"text": "🔓 Разбан", "callback_data": "adm_unban:%d"} if u["banned"] else \
              {"text": "🔒 Бан", "callback_data": "adm_ban:%d"}
    await send(chat_id, text, {"inline_keyboard": [
        [{"text": "💰 +50 монет", "callback_data": "adm_coins:%d" % target},
         {"text": "⭐ +100 XP", "callback_data": "adm_xp:%d" % target}],
        [ban_btn, {"text": "♻️ Сброс", "callback_data": "adm_reset:%d" % target}],
        [{"text": "🧬 +5 сборок JNI", "callback_data": "adm_jni:%d" % target},
         {"text": "📝 +5 компиляций", "callback_data": "adm_pawn:%d" % target}],
        [{"text": "✉️ Написать", "callback_data": "adm_msg:%d" % target},
         {"text": "🗑 Удалить", "callback_data": "adm_del:%d" % target}],
        [{"text": "⬅️ К списку", "callback_data": "adm_users"}],
    ]})

async def admin_broadcast(chat_id, text):
    conn = db()
    rows = conn.execute("SELECT chat_id FROM users WHERE banned=0").fetchall()
    banned_cnt = conn.execute("SELECT COUNT(*) c FROM users WHERE banned=1").fetchone()["c"]
    conn.close()
    ok, fail = 0, 0
    for r in rows:
        try:
            res = await send(r["chat_id"], "📢 " + text)
            if res and res.get("ok"): ok += 1
            else: fail += 1
        except Exception:
            fail += 1
        await asyncio.sleep(0.06)
    await send(chat_id, "📣 Рассылка завершена.\n✅ Доставлено: %d\n❌ Ошибок: %d\n🚫 Пропущено забаненных: %d"
               % (ok, fail, banned_cnt))

# ---------- callback'и ----------

async def on_callback(q):
    chat_id = q["message"]["chat"]["id"]
    data = q.get("data", "")
    u = get_user(chat_id)
    if u["banned"]:
        await tg("answerCallbackQuery", callback_query_id=q["id"], text="Вы заблокированы")
        return
    try:
        if data == "bonus":
            await give_bonus(chat_id)
        elif data == "top":
            await send(chat_id, await top_text())
        elif data == "cas_slots":
            await play_slots(chat_id, 10)
        elif data == "cas_dice":
            await play_dice(chat_id, 10)
        elif data == "cas_coin":
            await play_coin(chat_id, 10)
        elif data == "dev:jni":
            await send(chat_id,
                       "🧬 <b>СБОРКА JNI</b>\n\n"
                       "Собираем JNI-библиотеки.\n\n"
                       "Сегодня: %d / %d\n"
                       "Премиум: %s\n"
                       "Дополнительные сборки: %d\n\n"
                       "Выберите версию Android NDK:"
                       % (builds_today(chat_id, "jni"), limit_for(chat_id, "jni"),
                          "активен ✅" if is_premium(chat_id) else "не активен",
                          extra_of(chat_id, "jni")),
                       jni_kb(chat_id))
        elif data == "dev:pawn":
            await send(chat_id,
                       "📝 <b>КОМПИЛЯТОР PAWN</b>\n\n"
                       "Компиляция SA:MP / CRMP проектов.\n\n"
                       "Профиль: 3.10.10\n"
                       "Форматы: PWN\n"
                       "Осталось сегодня: %d / %d\n"
                       "Премиум: %s\n\n"
                       "Нажмите «Скомпилировать» и пришлите .pwn файлом."
                       % (left_today(chat_id, "pawn"), limit_for(chat_id, "pawn"),
                          "активен ✅" if is_premium(chat_id) else "не активен"),
                       pawn_kb())
        elif data.startswith("jni:ndk:"):
            if left_today(chat_id, "jni") <= 0:
                await send(chat_id, "⛔ Лимит JNI на сегодня исчерпан. Доп. сборки — у администратора.")
            else:
                ndk = data.split(":")[2]
                STATES[chat_id] = {"act": "jni_wait", "ndk": ndk}
                await send(chat_id, "🧬 NDK %s выбран.\n\nТеперь пришли ZIP-архив с исходниками (.c/.cpp).\n"
                                    "Кнопка «Отмена» — /cancel" % ndk)
        elif data == "pawn:go":
            if left_today(chat_id, "pawn") <= 0:
                await send(chat_id, "⛔ Лимит компиляций на сегодня исчерпан. Доп. — у администратора.")
            else:
                STATES[chat_id] = {"act": "pawn_wait"}
                await send(chat_id, "📝 Жду файл .pwn. Пришли его в чат.\nКнопка «Отмена» — /cancel")
        elif data in ("hist:jni", "hist:pawn"):
            tool = data.split(":")[1]
            await send(chat_id, history_text(chat_id, tool, "🕘 <b>История сборок — %s</b>" % TOOL_TITLES[tool]),
                       back_menu_kb())
        elif is_admin(chat_id):
            await admin_callback(chat_id, q["id"], data)
        await tg("answerCallbackQuery", callback_query_id=q["id"])
    except Exception as e:
        await tg("answerCallbackQuery", callback_query_id=q["id"], text="Ошибка")
        print("callback error:", e)

async def admin_callback(chat_id, qid, data):
    parts = data.split(":")
    act = parts[0]
    if act == "adm_users":
        await admin_users_list(chat_id); return
    if act == "adm_back":
        await admin_panel(chat_id); return
    if len(parts) < 2: return
    target = int(parts[1])
    if act == "adm_user":
        await admin_user_view(chat_id, target)
    elif act == "adm_coins":
        u = get_user(target); upd_user(target, coins=u["coins"] + 50)
        await tg("answerCallbackQuery", callback_query_id=qid, text="+50 монет")
        await admin_user_view(chat_id, target)
    elif act == "adm_xp":
        u = get_user(target); upd_user(target, xp=u["xp"] + 100)
        await tg("answerCallbackQuery", callback_query_id=qid, text="+100 XP")
        await admin_user_view(chat_id, target)
    elif act == "adm_jni":
        conn = db()
        conn.execute("INSERT INTO extra(user_id, tool, amount) VALUES (?,?,5) "
                     "ON CONFLICT(user_id, tool) DO UPDATE SET amount = amount + 5", (target, "jni"))
        conn.commit(); conn.close()
        await tg("answerCallbackQuery", callback_query_id=qid, text="+5 JNI")
        await admin_user_view(chat_id, target)
    elif act == "adm_pawn":
        conn = db()
        conn.execute("INSERT INTO extra(user_id, tool, amount) VALUES (?,?,5) "
                     "ON CONFLICT(user_id, tool) DO UPDATE SET amount = amount + 5", (target, "pawn"))
        conn.commit(); conn.close()
        await tg("answerCallbackQuery", callback_query_id=qid, text="+5 PAWN")
        await admin_user_view(chat_id, target)
    elif act == "adm_ban":
        upd_user(target, banned=1)
        await tg("answerCallbackQuery", callback_query_id=qid, text="Забанен")
        await admin_user_view(chat_id, target)
    elif act == "adm_unban":
        upd_user(target, banned=0)
        await tg("answerCallbackQuery", callback_query_id=qid, text="Разбанен")
        await admin_user_view(chat_id, target)
    elif act == "adm_reset":
        upd_user(target, coins=0, xp=0, files=0, last_bonus=0)
        await tg("answerCallbackQuery", callback_query_id=qid, text="Сброшено")
        await admin_user_view(chat_id, target)
    elif act == "adm_del":
        await send(chat_id, "🗑 Подтвердите удаление пользователя %d кнопкой ниже." % target,
                   {"inline_keyboard": [[{"text": "🗑 Удалить навсегда", "callback_data": "adm_del2:%d" % target}],
                                        [{"text": "⬅️ Отмена", "callback_data": "adm_users"}]]})
    elif act == "adm_del2":
        conn = db()
        conn.execute("DELETE FROM users WHERE chat_id=?", (target,))
        conn.commit(); conn.close()
        await tg("answerCallbackQuery", callback_query_id=qid, text="Удалён")
        await admin_users_list(chat_id)
    elif act == "adm_msg":
        STATES[chat_id] = {"act": "msg", "target": target}
        await send(chat_id, "✉️ Введите сообщение для пользователя %d:" % target)

# ---------- сообщения ----------

async def handle_message(m):
    chat = m.get("chat", {})
    if chat.get("type") != "private": return
    chat_id = chat["id"]
    u = m.get("from", {})
    if u.get("is_bot"): return
    user = get_user(chat_id)
    upd_user(chat_id, username=u.get("username") or (u.get("first_name") or ""))

    doc = m.get("document")
    text = (m.get("text") or "").strip()

    st = STATES.get(chat_id)
    if st and is_admin(chat_id):
        if st["act"] == "broadcast":
            STATES.pop(chat_id, None)
            await admin_broadcast(chat_id, text)
            return
        if st["act"] == "msg":
            STATES.pop(chat_id, None)
            target = st["target"]
            res = await send(target, "✉️ Сообщение от администратора:\n\n" + esc(text))
            if res and res.get("ok"):
                await send(chat_id, "✅ Доставлено пользователю %d." % target)
            else:
                await send(chat_id, "❌ Не удалось доставить.")
            return

    if doc:
        if user["banned"]:
            await send(chat_id, BANNED_TEXT); return
        await on_document(chat_id, doc)
        return
    if not text: return
    if user["banned"]:
        await send(chat_id, BANNED_TEXT); return
    if text.startswith("/"):
        await on_command(chat_id, text, user)
        return

    low = text.lower()
    if text == "👤 Профиль":
        await send(chat_id, profile_text(get_user(chat_id)), profile_kb())
    elif text == "🛒 Магазин":
        await send(chat_id, SHOP_TEXT)
    elif text == "⚙️ Инструменты":
        await send(chat_id, TOOLS_TEXT.format(limit=max_mb()), dev_kb())
    elif text == "🎁 Бесплатный проект":
        await send(chat_id, FREE_TEXT)
    elif text == "🛠 Услуги":
        await send(chat_id, SERVICES_TEXT, {"inline_keyboard": [
            [{"text": "📦 Готовые проекты", "callback_data": "svc:ready"},
             {"text": "💎 MITSUKO PRIVATE", "callback_data": "svc:private"}],
            [{"text": "🚀 Кастомный лаунчер", "callback_data": "svc:launcher"},
             {"text": "📣 Приобрести рекламу", "callback_data": "svc:ads"}],
        ]})
    elif text == "🧬 Сборка JNI":
        await send(chat_id,
                   "🧬 <b>СБОРКА JNI</b>\n\n"
                   "Собираем JNI-библиотеки.\n\n"
                   "Сегодня: %d / %d\n"
                   "Премиум: %s\n"
                   "Дополнительные сборки: %d\n\n"
                   "Выберите версию Android NDK:"
                   % (builds_today(chat_id, "jni"), limit_for(chat_id, "jni"),
                      "активен ✅" if is_premium(chat_id) else "не активен",
                      extra_of(chat_id, "jni")),
                   jni_kb(chat_id))
    elif text == "📝 Компилятор PAWN":
        await send(chat_id,
                   "📝 <b>КОМПИЛЯТОР PAWN</b>\n\n"
                   "Компиляция SA:MP / CRMP проектов.\n\n"
                   "Профиль: 3.10.10\n"
                   "Форматы: PWN\n"
                   "Осталось сегодня: %d / %d\n"
                   "Премиум: %s"
                   % (left_today(chat_id, "pawn"), limit_for(chat_id, "pawn"),
                      "активен ✅" if is_premium(chat_id) else "не активен"),
                   pawn_kb())
    elif text == "🎰 Рулетка":
        await send(chat_id, "🎰 <b>Рулетка</b>\n\nВыберите игру. Ставка по умолчанию — 10 монет.\n"
                            "Свою ставку можно передать командой: <code>слоты 50</code>, <code>кости 25</code>, <code>монетка 100</code>.",
                   casino_kb())
    elif text == "🧭 Поддержка":
        await send(chat_id, SUPPORT_TEXT)
    elif text == "❓ Как пользоваться":
        await send(chat_id, HELP_TEXT.format(limit=max_mb(), daily=DAILY_LIMIT, prem=PREMIUM_LIMIT))
    elif text == "/cancel" or text == "❌ Отмена":
        if chat_id in STATES:
            STATES.pop(chat_id, None)
            await send(chat_id, "Отменено. Выберите раздел в меню.", main_menu())
        else:
            await send(chat_id, "Нечего отменять.", main_menu())
    elif low.startswith("слоты"):
        _, stake = parse_stake(text); await play_slots(chat_id, stake)
    elif low.startswith("кости"):
        _, stake = parse_stake(text); await play_dice(chat_id, stake)
    elif low.startswith("монетка"):
        _, stake = parse_stake(text); await play_coin(chat_id, stake)

async def on_command(chat_id, text, user):
    cmd = text.split()[0].split("@")[0].lower()
    arg = text.split(maxsplit=1)[1] if len(text.split(maxsplit=1)) > 1 else ""
    if cmd == "/start":
        await send(chat_id, START_TEXT, main_menu())
    elif cmd == "/help":
        await send(chat_id, HELP_TEXT.format(limit=max_mb(), daily=DAILY_LIMIT, prem=PREMIUM_LIMIT))
    elif cmd == "/menu":
        await send(chat_id, "Главное меню:", main_menu())
    elif cmd == "/profile":
        await send(chat_id, profile_text(get_user(chat_id)), profile_kb())
    elif cmd == "/bonus":
        await give_bonus(chat_id)
    elif cmd == "/top":
        await send(chat_id, await top_text())
    elif cmd == "/id":
        await send(chat_id, "🆔 Ваш ID: <code>%d</code>" % chat_id)
    elif cmd == "/cancel":
        if chat_id in STATES:
            STATES.pop(chat_id, None)
            await send(chat_id, "Отменено.", main_menu())
        else:
            await send(chat_id, "Нечего отменять.", main_menu())
    elif cmd == "/admin" and is_admin(chat_id):
        await admin_panel(chat_id)
    elif cmd == "/send" and is_admin(chat_id):
        STATES[chat_id] = {"act": "broadcast"}
        await send(chat_id, "📣 Введите текст рассылки:")
    elif cmd == "/limit" and is_admin(chat_id):
        if arg.strip().isdigit():
            set_setting("max_mb", int(arg.strip()))
            await send(chat_id, "📏 Лимит файла теперь %d МБ." % int(arg.strip()))
        else:
            await send(chat_id, "Использование: /limit 150")
    elif cmd == "/addbuilds" and is_admin(chat_id):
        parts = arg.split()
        if len(parts) >= 2 and parts[0].lstrip("-").isdigit() and parts[1].isdigit():
            target, amount = int(parts[0]), int(parts[1])
            tool = parts[2] if len(parts) > 2 and parts[2] in ("jni", "pawn") else "jni"
            conn = db()
            conn.execute("INSERT INTO extra(user_id, tool, amount) VALUES (?,?,?) "
                         "ON CONFLICT(user_id, tool) DO UPDATE SET amount = amount + ?",
                         (target, tool, amount, amount))
            conn.commit(); conn.close()
            await send(chat_id, "Начислено %d доп. сборок (%s) пользователю %d. Теперь у него: %d"
                       % (amount, tool, target, extra_of(target, tool)))
        else:
            await send(chat_id, "Использование: /addbuilds <user_id> <кол-во> [jni|pawn]")
    elif cmd == "/addpremium" and is_admin(chat_id):
        parts = arg.split()
        if parts and parts[0].lstrip("-").isdigit():
            target = int(parts[0])
            row = db()
            cur = row.execute("SELECT active FROM premium WHERE user_id=?", (target,)).fetchone()
            new_state = 0 if (cur and cur["active"]) else 1
            row.execute("INSERT OR REPLACE INTO premium(user_id, active) VALUES (?,?)", (target, new_state))
            row.commit(); row.close()
            await send(chat_id, "Премиум для %d: %s. Лимит: %d/день."
                       % (target, "включён" if new_state else "выключен",
                          PREMIUM_LIMIT if new_state else DAILY_LIMIT))
        else:
            await send(chat_id, "Использование: /addpremium <user_id>")
    elif cmd == "/limits" and is_admin(chat_id):
        parts = arg.split()
        if parts and parts[0].lstrip("-").isdigit():
            target = int(parts[0])
            await send(chat_id,
                       "📊 <b>Лимиты пользователя %d</b>\n\n"
                       "JNI: %d/%d сегодня (доп. %d)\n"
                       "PAWN: %d/%d сегодня (доп. %d)\n"
                       "Премиум: %s"
                       % (target, builds_today(target, "jni"), limit_for(target, "jni"), extra_of(target, "jni"),
                          builds_today(target, "pawn"), limit_for(target, "pawn"), extra_of(target, "pawn"),
                          "активен" if is_premium(target) else "не активен"))
        else:
            await send(chat_id, "Использование: /limits <user_id>")

# ---------- мини-приложение ----------

def verify_init_data(init_data):
    if not init_data or not BOT_TOKEN: return None
    pairs = dict(parse_qsl(init_data, keep_blank_values=True))
    h = pairs.pop("hash", None)
    if not h: return None
    check = "\n".join(k + "=" + pairs[k] for k in sorted(pairs))
    secret = hmac.new(b"WebAppData", BOT_TOKEN.encode(), hashlib.sha256).digest()
    calc = hmac.new(secret, check.encode(), hashlib.sha256).hexdigest()
    if calc != h: return None
    try:
        if time.time() - int(pairs.get("auth_date", "0")) > 86400: return None
    except Exception:
        return None
    try:
        return {"id": int(json.loads(pairs.get("user", "{}")).get("id", 0)),
                "username": json.loads(pairs.get("user", "{}")).get("username", "")}
    except Exception:
        return None

INDEX_HTML = ""

async def serve_index(request):
    return web.Response(text=INDEX_HTML, content_type="text/html", charset="utf-8")

async def api_limit(request):
    return web.json_response({"max_mb": max_mb(), "name": BOT_NAME})

async def api_process(request):
    try:
        payload = await request.json()
    except Exception:
        return web.json_response({"ok": False, "error": "bad_json"}, status=400)
    ud = verify_init_data(payload.get("initData", ""))
    authorized = bool(ud and ud["id"])
    if not authorized:
        chat_id = 0
        user = None
    else:
        chat_id = ud["id"]
        user = get_user(chat_id)
        upd_user(chat_id, username=ud.get("username") or user["username"])
        if user["banned"]:
            return web.json_response({"ok": False, "error": "banned"})
    fname = str(payload.get("name", "file"))[:128]
    size = int(payload.get("size", 0) or 0)
    if not fname.lower().endswith((".amx", ".so")):
        return web.json_response({"ok": False, "error": "ext"})
    if size > max_mb() * 1024 * 1024:
        return web.json_response({"ok": False, "error": "too_big", "limit": max_mb()})
    now = int(time.time())
    last = int(get_setting("cd_%d" % chat_id, "0"))
    if now - last < 30:
        return web.json_response({"ok": False, "error": "cooldown", "wait": 30 - (now - last)})
    try:
        data = base64.b64decode(payload.get("b64", ""))
    except Exception:
        return web.json_response({"ok": False, "error": "bad_file"}, status=400)
    if not data:
        return web.json_response({"ok": False, "error": "bad_file"}, status=400)
    set_setting("cd_%d" % chat_id, now)
    info = parse_amx(data)
    if info is None:
        info = parse_elf(data)
    if info is None:
        return web.json_response({"ok": False, "error": "unknown_format"})
    base = re.sub(r"\.(amx|so)$", "", fname, flags=re.I) or "result"
    pwn_text = None
    try:
        if info["kind"] == "amx":
            pwn_text = decompile_amx(data, fname)
            out_name = base + ".pwn"
            out_data = pwn_text.encode("utf-8")
            cap = "📝 Готово: <b>%s.pwn</b>\n%s" % (esc(base), esc(summary_of(info)))
        else:
            report = build_report(fname, info, len(data))
            out_name = str(uuid.uuid4()) + "_result.zip"
            out_data = make_zip([("report.txt", report.encode("utf-8"))])
            cap = "📊 Отчёт: %s\n%s" % (esc(fname), esc(summary_of(info)))
        if authorized:
            await send(chat_id, "✅ Файл передан через декомпилятор. Отправляю результат...")
            await send_document(chat_id, out_name, out_data, caption=cap,
                                content_type="application/zip" if info["kind"] == "so" else "text/plain")
            upd_user(chat_id, coins=user["coins"] + COINS_PER_BUILD, xp=user["xp"] + 10, files=user["files"] + 1)
            u2 = get_user(chat_id)
            await send(chat_id, "🏅 <b>+%d монет, +10 XP</b>\n📂 Файлов обработано: %d\n🎖 Уровень: %d"
                       % (COINS_PER_BUILD, u2["files"], level_of(u2["xp"])))
        resp = {"ok": True, "kind": info["kind"], "summary": summary_of(info),
                "sent_to_chat": bool(authorized)}
        if pwn_text:
            resp["pwn_text"] = pwn_text if len(pwn_text) <= 2 * 1024 * 1024 else None
            resp["pwn_too_big"] = len(pwn_text) > 2 * 1024 * 1024
        return web.json_response(resp)
    except Exception as e:
        import traceback
        print("=== ОШИБКА В /api/process ===")
        traceback.print_exc()
        return web.json_response({"ok": False, "error": "internal"})

# ---------- polling и запуск ----------

async def poll():
    offset = 0
    while True:
        try:
            async with SESSION.get("https://api.telegram.org/bot" + BOT_TOKEN + "/getUpdates",
                                   params={"timeout": 30, "offset": offset}) as r:
                data = await r.json(content_type=None)
            for upd in data.get("result", []):
                offset = upd["update_id"] + 1
                try:
                    if "message" in upd:
                        await handle_message(upd["message"])
                    elif "callback_query" in upd:
                        await on_callback(upd["callback_query"])
                except Exception as e:
                    print("update error:", e)
        except Exception as e:
            print("poll error:", e)
            await asyncio.sleep(3)

@web.middleware
async def cors_mw(request, handler):
    if request.method == "OPTIONS":
        resp = web.Response()
    else:
        resp = await handler(request)
    resp.headers["Access-Control-Allow-Origin"] = "*"
    resp.headers["Access-Control-Allow-Headers"] = "Content-Type"
    resp.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
    return resp

async def main():
    global SESSION, INDEX_HTML
    if not BOT_TOKEN:
        print("Задайте BOT_TOKEN (переменная окружения BOT_TOKEN на Render).")
        return
    init_db()
    here = os.path.dirname(os.path.abspath(__file__))
    html_path = os.path.join(here, "mitsuko_webapp.html")
    if os.path.exists(html_path):
        with open(html_path, "r", encoding="utf-8") as f:
            INDEX_HTML = f.read()
    else:
        INDEX_HTML = "<h1>MITSUKO DECOMPILER</h1><p>Файл mitsuko_webapp.html не найден рядом с bot.py</p>"
    SESSION = ClientSession()
    app = web.Application(middlewares=[cors_mw], client_max_size=200 * 1024 * 1024)
    app.router.add_get("/", serve_index)
    app.router.add_get("/api/limit", api_limit)
    app.router.add_post("/api/process", api_process)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "0.0.0.0", PORT)
    await site.start()
    print("MITSUKO DECOMPILER запущен. Веб: порт", PORT)
    try:
        await poll()
    finally:
        await SESSION.close()

if __name__ == "__main__":
    asyncio.run(main())
