"""Fig. 2: where a frame is signed, what travels in it, how C3 checks it, what happens next.
Values are the real ones of scenario 1 (docs/scenarios/scenarios.json).

    python3 signing.py en ../fig_signing.svg
    python3 signing.py ru ../../scenarios/img/fig_signing_ru.svg
"""
import json, sys
from pathlib import Path
from svg import *

lang, out = sys.argv[1], sys.argv[2]
S = json.loads((Path(__file__).resolve().parents[2] / "scenarios" / "scenarios.json").read_text())[0]["frame"]
HASH, SIG, N = S["hash_in_frame"], S["signature"], S["bytes"]
P = len(S["payload"].encode())

T = {
 "en": dict(
  ot="OT NETWORK (plant side)", ot2="data are read from SCADA and signed here",
  rx="RECEIVER (the whole receiver host)", rx2="C3 is its entry: every frame is checked there first",
  scada="SCADA / historian", scada_l=["simulated in run_demo", "BOILER-01", "steam_temperature", "540.2 °C"],
  poll="the TX gateway reads (polls) it",
  tx="TX gateway (C1 Packer)",
  tx_l=["1  read the value from SCADA",
        f"2  payload = JSON record ({P} B)",
        f"3  SHA-256(payload) = {HASH}…",
        "4  header = BOILER-01, epoch 1, seq 0, time",
        "5  signature = Ed25519 with PRIVATE key",
        "    over header + SHA-256 + payload",
        f"    = {SIG}… (64 B)"],
  priv="private key never leaves the gateway",
  fields=[("header", "src, epoch, seq,", "time, length", 37), ("SHA-256", "of payload", "32 B", 32),
          ("payload", "JSON record", f"{P} B", P), ("signature", "Ed25519", "64 B", 64)],
  signed="signed part: header + SHA-256 + payload",
  frame_cap=f"one frame, {N} B: data, hash and signature travel together",
  diode="DATA DIODE", diode2="one way, no feedback",
  c3="C3 Verifier: rx_verify.verify()",
  checks=[("1  Structure can be decoded?", "MALFORMED"),
          ("2  SHA-256(payload) computed here = SHA-256 field?", "HASH_MISMATCH"),
          ("3  Public key for this source in the list?", "UNKNOWN_SOURCE"),
          ("4  Signature valid for header + SHA-256 + payload?", "BAD_SIGNATURE")],
  check_sub=["(magic, version, lengths)", f"(here: {HASH}… = {HASH}…)", "(key list at the bottom, installed offline)", "(only the private key can make a valid one)"],
  yes="yes", no="no",
  q="QUARANTINE", q2="kept with the reason, never forwarded",
  ver="VERIFIED",
  c4="C4 Store + C6 replay window (W = 64)",
  c4_l=["seq ≤ highest − 64  →  TOO_OLD → quarantine",
        "same id, other hash  →  CONFLICT (first kept)",
        "same id, same hash  →  DUPLICATE (dropped)",
        "new seq (in window)  →  FORWARD → records"],
  db="SQLite database", db_l=["records + decision_log", "read only by C7 (gaps,", "quality, rejected counts)"],
  key="Before operation, once (offline)",
  key_l=["1  a key pair is created on the TX gateway",
         "2  the PUBLIC key is copied to the receiver",
         "    by the administrator, not through the diode",
         "3  the receiver keeps: source → public key",
         "(prototype: keys derived from seed 42, run_demo)"],
  key_arrow="manually, by the administrator (not through the diode)",
  keylist="receiver key list (used by checks 3 and 4)", keylist2="BOILER-01 → public key, TURBINE-01 → public key",
  foot1="C3 opens nothing and asks nobody: it compares two things from the same frame, the SHA-256 it computes itself",
  foot2="and the SHA-256 the signature vouches for. Only the public key is known in advance (like a sample of a seal).",
 ),
 "ru": dict(
  ot="OT-СЕТЬ (сторона завода)", ot2="данные считываются из SCADA и подписываются здесь",
  rx="ПРИЁМНИК (весь receiver host)", rx2="C3 его вход: каждый кадр сначала проверяется там",
  scada="SCADA / историк", scada_l=["имитация в run_demo", "BOILER-01", "steam_temperature", "540.2 °C"],
  poll="TX-шлюз считывает (опрос)",
  tx="TX-шлюз (C1 Packer)",
  tx_l=["1  считать значение из SCADA",
        f"2  payload = запись JSON ({P} Б)",
        f"3  SHA-256(payload) = {HASH}…",
        "4  заголовок = BOILER-01, эпоха 1, seq 0, время",
        "5  подпись = Ed25519 ЗАКРЫТЫМ ключом",
        "    от заголовка + SHA-256 + payload",
        f"    = {SIG}… (64 Б)"],
  priv="закрытый ключ не покидает шлюз",
  fields=[("заголовок", "src, epoch, seq,", "время, длина", 37), ("SHA-256", "от payload", "32 Б", 32),
          ("payload", "запись JSON", f"{P} Б", P), ("подпись", "Ed25519", "64 Б", 64)],
  signed="подписанная часть: заголовок + SHA-256 + payload",
  frame_cap=f"один кадр, {N} Б: данные, хеш и подпись едут вместе",
  diode="ДАТА- ДИОД", diode2="в одну сторону, без ответа",
  c3="C3 Verifier: rx_verify.verify()",
  checks=[("1  Структура читается?", "MALFORMED"),
          ("2  SHA-256(payload), посчитанный здесь = поле SHA-256?", "HASH_MISMATCH"),
          ("3  Открытый ключ этого источника есть в списке?", "UNKNOWN_SOURCE"),
          ("4  Подпись верна для заголовка + SHA-256 + payload?", "BAD_SIGNATURE")],
  check_sub=["(magic, версия, длины)", f"(здесь: {HASH}… = {HASH}…)", "(список ключей внизу, установлен офлайн)", "(верную подпись делает только закрытый ключ)"],
  yes="да", no="нет",
  q="КАРАНТИН", q2="хранится с причиной, дальше не идёт",
  ver="VERIFIED",
  c4="C4 Store + C6 окно повторов (W = 64)",
  c4_l=["seq ≤ максимум − 64  →  TOO_OLD → карантин",
        "тот же id, другой хеш  →  CONFLICT (первый остаётся)",
        "тот же id и хеш  →  DUPLICATE (отброшен)",
        "новый seq (в окне)  →  FORWARD → records"],
  db="База SQLite", db_l=["records + decision_log", "C7 только читает (потери,", "качество, отклонённые)"],
  key="До запуска, один раз (офлайн)",
  key_l=["1  на TX-шлюзе создаётся пара ключей",
         "2  ОТКРЫТЫЙ ключ копирует на приёмник",
         "    администратор, не через диод",
         "3  приёмник хранит: источник → открытый ключ",
         "(в прототипе ключи из seed 42, run_demo)"],
  key_arrow="вручную, администратором (не через диод)",
  keylist="список ключей приёмника (для проверок 3 и 4)", keylist2="BOILER-01 → открытый ключ, TURBINE-01 → открытый ключ",
  foot1="C3 никуда не обращается: он сравнивает две вещи из одного кадра, SHA-256, который посчитал сам,",
  foot2="и SHA-256, за который ручается подпись. Заранее известен только открытый ключ (как образец печати).",
 )}[lang]

W, H = 1240, 700
start(W, H)
o.append(f'<rect x="0" y="0" width="540" height="640" fill="#fff3f3"/>')
o.append(f'<rect x="540" y="0" width="70" height="400" fill="#eceff3"/>')
o.append(f'<rect x="610" y="0" width="{W-610}" height="640" fill="#f2f6fb"/>')
t(14, 26, T["ot"], 15, "start", R, "bold"); t(14, 44, T["ot2"], 11.5, "start", R)
t(624, 26, T["rx"], 15, "start", B, "bold"); t(624, 44, T["rx2"], 11.5, "start", B)

# SCADA
rect(15, 70, 150, 100, Y, "#fffdf2", dash=True)
t(90, 92, T["scada"], 13, "middle", "#111", "bold")
for i, s in enumerate(T["scada_l"]):
    t(90, 112 + 15 * i, s, 11.5, "middle")
line(165, 120, 193, 120); t(90, 188, T["poll"], 10.5, "middle", Y)

# TX gateway
rect(195, 62, 330, 190)
t(360, 84, T["tx"], 13.5, "middle", "#111", "bold")
for i, s in enumerate(T["tx_l"]):
    t(208, 106 + 17 * i, s, 11.5, "start", "#222", family="Helvetica, Arial, sans-serif")
t(360, 242, T["priv"], 11, "middle", R, "bold")

# frame bar
x0, y0, wb, hb = 15, 300, 510, 62
tot = sum(f[3] for f in T["fields"]); x = x0
cols = ["#fde7c8", "#d9ecff", "#e6f4ea", "#f6d8e6"]
for (n, a, b, sz), c in zip(T["fields"], cols):
    w = wb * sz / tot
    rect(x, y0, w, hb, "#555", c, rx=0, sw=1.2)
    t(x + w / 2, y0 + 20, n, 12, "middle", "#111", "bold")
    t(x + w / 2, y0 + 36, a, 10.5, "middle"); t(x + w / 2, y0 + 51, b, 10.5, "middle")
    if n in ("signature", "подпись"):
        sx = x
    x += w
path(f"M{x0},{y0-6} v-8 H{sx-2} v8", "#555", mk=None, sw=1.2)
t((x0 + sx) / 2, y0 - 19, T["signed"], 11, "middle", "#333")
t(x0 + wb / 2, y0 + hb + 18, T["frame_cap"], 11.5, "middle", "#111", "bold")
line(360, 252, 360, 278, "#333")

# diode
for i, wd in enumerate(T["diode"].split()):
    t(575, 70 + 14 * i, wd, 11, "middle", "#333", "bold")
o.append(f'<text x="575" y="190" font-size="10.5" text-anchor="middle" fill="#333" transform="rotate(-90 575 190)">{esc(T["diode2"])}</text>')
line(525, 331, 634, 331, "#333", sw=2)

# C3
cx, cy, cw, ch = 636, 62, 370, 330
rect(cx, cy, cw, ch, B, "#fff", sw=2)
t(cx + cw / 2, cy + 22, T["c3"], 13.5, "middle", "#111", "bold")
qx = 1040
t(qx + 90, 74, T["q"], 13, "middle", R, "bold"); t(qx + 90, 90, T["q2"], 10.5, "middle", R)
for i, ((q, reason), sub) in enumerate(zip(T["checks"], T["check_sub"])):
    yy = cy + 52 + 62 * i
    rect(cx + 12, yy, cw - 24, 46, "#888", "#f7f9fc", rx=6, sw=1)
    t(cx + 22, yy + 19, q, 11.5, "start", "#111", "bold")
    t(cx + 22, yy + 36, sub, 10.5, "start", "#444")
    line(cx + cw - 12, yy + 23, qx - 2, yy + 23, R, mk="r")
    t(cx + cw + 16, yy + 14, T["no"], 10.5, "middle", R)
    rect(qx, yy + 8, 180, 30, R, "#fff1f1", rx=5, sw=1.2)
    t(qx + 90, yy + 28, reason, 12, "middle", R, "bold")
    if i < 3:
        line(cx + 40, yy + 46, cx + 40, yy + 60, G, mk="g", sw=1.4)
        t(cx + 48, yy + 57, T["yes"], 10, "start", G)
yl = cy + 52 + 62 * 3 + 46
line(cx + 40, yl, cx + 40, 428, G, mk="g", sw=1.6)
t(cx + 50, 422, T["ver"] + " (" + T["yes"] + ")", 11, "start", G, "bold")

# C4
rect(cx, 432, cw, 140, "#333", "#fff")
t(cx + cw / 2, 454, T["c4"], 13.5, "middle", "#111", "bold")
for i, s in enumerate(T["c4_l"]):
    t(cx + 16, 478 + 22 * i, s, 11.5, "start", R if i == 0 else (G if i == 3 else "#222"), "bold" if i in (0, 3) else "normal")
# TOO_OLD into quarantine
rect(qx, 400, 180, 30, R, "#fff1f1", rx=5, sw=1.2); t(qx + 90, 420, "TOO_OLD", 12, "middle", R, "bold")
path(f"M{cx+cw},474 H{qx-16} V415 H{qx-2}", R, mk="r", sw=1.3)
# DB
x, y, w, h = qx, 478, 180, 100
o.append(f'<path d="M{x},{y+12} a{w/2},12 0 0,0 {w},0 v{h-24} a{w/2},12 0 0,1 -{w},0 z" fill="#fff" stroke="#333" stroke-width="1.5"/>')
o.append(f'<path d="M{x},{y+12} a{w/2},12 0 0,1 {w},0" fill="none" stroke="#333" stroke-width="1.5"/>')
t(x + w / 2, y + 42, T["db"], 13, "middle", "#111", "bold")
for i, s in enumerate(T["db_l"]):
    t(x + w / 2, y + 60 + 14 * i, s, 10.5, "middle")
line(cx + cw, 478 + 66 - 4, qx - 2, 540, G, mk="g")

# offline key setup
rect(15, 420, 510, 150, B, "#fff", dash=True)
t(270, 442, T["key"], 13.5, "middle", B, "bold")
for i, s in enumerate(T["key_l"]):
    t(30, 466 + 20 * i, s, 11.5 if i < 4 else 10.5, "start", "#222" if i < 4 else "#555",
      style="italic" if i == 4 else "normal")
rect(cx, 590, cw, 40, B, "#fff", rx=6, sw=1.4)
t(cx + cw / 2, 607, T["keylist"], 11.5, "middle", B, "bold")
t(cx + cw / 2, 622, T["keylist2"], 10.5, "middle", "#222")
path(f"M270,570 V610 H{cx-2}", B, dash=True, mk="b", sw=1.5)
t(285, 600, T["key_arrow"], 10.5, "start", B, "bold")

t(14, 666, T["foot1"], 12, "start", "#111")
t(14, 684, T["foot2"], 12, "start", "#111")
save(out)
print(out)
