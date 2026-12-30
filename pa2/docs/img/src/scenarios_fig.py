"""One diagram per scenario (Russian labels), from docs/scenarios/scenarios.json.

    python3 scenarios_fig.py      -> docs/scenarios/img/sNN.svg
"""
import json
from pathlib import Path
from svg import *
import svg

ROOT = Path(__file__).resolve().parents[2] / "scenarios"
SC = {s["id"]: s for s in json.loads((ROOT / "scenarios.json").read_text())}
OUT = ROOT / "img"; OUT.mkdir(exist_ok=True)
OK, BAD, SKIP = "ok", "bad", "skip"
NOTES = {}
CHECKS = ["1 структура", "2 SHA-256", "3 ключ источника", "4 подпись"]


def val(f):
    return json.loads(f["payload"])["value"] if f.get("payload") else None


def strip(n, tx, ch, ch_bad, checks, c4, res, res_bad, note):
    W, H = 1160, 250
    start(W, H)
    # TX
    rect(10, 30, 230, 150, "#333", "#fff3f3")
    t(125, 52, "TX-шлюз отправил", 13, "middle", "#111", "bold")
    for i, s in enumerate(tx):
        t(22, 74 + 17 * i, s, 11, "start")
    line(240, 105, 268, 105)
    # channel
    rect(270, 30, 200, 150, R if ch_bad else "#333", "#fff1f1" if ch_bad else "#f4f4f4", sw=2 if ch_bad else 1.5)
    t(370, 52, "Канал (диод)", 13, "middle", "#111", "bold")
    for i, s in enumerate(ch):
        t(282, 74 + 17 * i, s, 11, "start", R if ch_bad and i == 0 else "#222", "bold" if ch_bad and i == 0 else "normal")
    line(470, 105, 498, 105)
    # C3
    rect(500, 30, 250, 150, B, "#f2f6fb", sw=1.8)
    t(625, 52, "C3: проверки по порядку", 13, "middle", "#111", "bold")
    for i, (name, st) in enumerate(zip(CHECKS, checks)):
        y = 64 + 27 * i
        col = {OK: G, BAD: R, SKIP: "#999"}[st]
        rect(515, y, 220, 22, col, "#fff", rx=11, sw=1.3)
        mark = {OK: "✓", BAD: "✗", SKIP: "–"}[st]
        t(530, y + 16, mark, 13, "middle", col, "bold")
        t(545, y + 15, name + {OK: "", BAD: "  — не прошла", SKIP: "  — не дошли"}[st], 11, "start", col if st != OK else "#222")
    line(750, 105, 778, 105)
    # C4
    rect(780, 30, 170, 150, "#333", "#fff")
    t(865, 52, "C4 + окно W=64", 13, "middle", "#111", "bold")
    for i, s in enumerate(c4):
        t(792, 74 + 17 * i, s, 11, "start")
    line(950, 105, 978, 105)
    # result
    col = R if res_bad else G
    rect(980, 30, 170, 150, col, "#fff1f1" if res_bad else "#eefaf3", sw=2)
    t(1065, 52, "Итог", 13, "middle", "#111", "bold")
    for i, s in enumerate(res):
        t(1065, 80 + 20 * i, s, 13 if i == 0 else 11, "middle", col if i == 0 else "#222", "bold" if i == 0 else "normal")
    NOTES[n] = note
    svg.o[0] = svg.o[0].replace(f'height="{H}"', 'height="190"').replace(f'0 0 {W} {H}', f'0 0 {W} 190')
    save(OUT / f"s{n:02d}.svg")


def txlines(f, extra=None):
    out = [f"{f['source']}, эпоха {f['epoch']}, seq {f['seq']}",
           f"значение {val(f)} °C",
           f"SHA-256: {f['hash_in_frame']}…",
           f"подпись: {f['signature']}…",
           f"{f['bytes']} Б"]
    return extra or out


# 1 normal
f = SC[1]["frame"]
strip(1, txlines(f), ["ничего не случилось", "кадр дошёл как есть"], False, [OK] * 4,
      ["seq 0 новый", "в окне, не видели", "→ записать"], ["FORWARD", "в таблицу records", "C7: потерь нет"], False,
      [f"C3 сам считает SHA-256 от payload: {f['hash_recomputed']}… = поле {f['hash_in_frame']}…; открытый ключ BOILER-01 есть в списке; подпись сходится.",
       "Все 4 проверки прошли, C4 видит новый seq и записывает кадр."])
# 2 corrupted
f, s = SC[2]["frame"], SC[2]
strip(2, txlines(SC[1]["frame"]), ["испортился 1 байт:", "540.2 → 549.2", "хеш и подпись", "остались старые"], True, [OK, BAD, SKIP, SKIP],
      ["не вызывается", "(кадр не прошёл C3)"], ["QUARANTINE", "HASH_MISMATCH", "в quarantine +", "decision_log"], True,
      [f"C3 считает SHA-256 от пришедшего payload: {f['hash_recomputed']}…, а в поле кадра {f['hash_in_frame']}…. Не равны → HASH_MISMATCH.",
       "Дальше не проверяем: кадр в карантин, в records не попадает. C7 увидит пропуск seq 0 и посчитает отказ в rejected_frames."])
# 3 substituted
f = SC[3]["frame"]
strip(3, txlines(SC[1]["frame"]), ["злоумышленник:", "540.2 → 580.0", "и пересчитал SHA-256", f"= {f['hash_in_frame']}…", "подпись старая"], True, [OK, OK, OK, BAD],
      ["не вызывается"], ["QUARANTINE", "BAD_SIGNATURE"], True,
      ["Хеш совпал (злоумышленник его пересчитал), ключ BOILER-01 есть. Но подпись сделана для старого хеша bea909cb…, а не для 58f5f572…,",
       "и новую подпись без закрытого ключа не сделать → BAD_SIGNATURE. Поэтому одного SHA-256 мало: от подмены защищает подпись."])
# 4 foreign key
f = SC[4]["frame"]
strip(4, ["кадр сделал злоумышленник:", "BOILER-01, эпоха 1, seq 0", "значение 540.2 °C", f"SHA-256: {f['hash_in_frame']}…", "подпись СВОИМ ключом:", f"{f['signature']}…"],
      ["подложен в канал", "(подделка)"], True, [OK, OK, OK, BAD], ["не вызывается"], ["QUARANTINE", "BAD_SIGNATURE"], True,
      ["Данные и хеш верные, источник BOILER-01 известен. C3 берёт открытый ключ BOILER-01, установленный офлайн, и подпись с ним не сходится:",
       "она сделана чужим закрытым ключом → BAD_SIGNATURE. Назваться BOILER-01 может кто угодно, подписать как BOILER-01 нет."])
# 5 unknown source
f = SC[5]["frame"]
strip(5, ["кадр источника BOILER-99", "эпоха 1, seq 0, 540.2 °C", f"SHA-256: {f['hash_in_frame']}…", "подпись его ключом (верная):", f"{f['signature']}…"],
      ["дошёл как есть"], False, [OK, OK, BAD, SKIP], ["не вызывается"], ["QUARANTINE", "UNKNOWN_SOURCE", "в счётчике", "«(unverified)»"], True,
      ["Открытого ключа BOILER-99 в списке приёмника нет: такой источник офлайн не регистрировали. Проверить подпись нечем → UNKNOWN_SOURCE.",
       "Ключ из самого кадра не берём никогда: иначе любой прислал бы свой ключ вместе с подделкой."])
# 6 malformed
s = SC[6]
strip(6, txlines(SC[1]["frame"]), ["кадр обрезан:", "215 → 60 Б", "(конец потерян)"], True, [BAD, SKIP, SKIP, SKIP],
      ["не вызывается"], ["QUARANTINE", "MALFORMED", "источник: «(unparsed)»"], True,
      ["Длины в заголовке не сходятся с числом байт, разобрать кадр нельзя → MALFORMED. Источник и seq неизвестны, поэтому",
       "в отказах кадр записан как «(unparsed)», а C7 не приписывает его ни одному источнику (угроза T13)."])
# 7 duplicate
f = SC[7]["frame"]
strip(7, txlines(f), ["канал доставил", "тот же кадр дважды"], True, [OK] * 4,
      ["seq 0 уже записан,", "тот же SHA-256", "→ повтор"], ["DUPLICATE", "SAME_ID_SAME_HASH", "второй раз не пишется"], True,
      ["Первая копия: FORWARD. Вторая проходит все 4 проверки (она настоящая), но C4 видит тот же (источник, эпоха, seq) и тот же хеш → DUPLICATE.",
       "В records одна запись. Если бы хеш отличался (тот же id, другие данные), было бы CONFLICT: первая версия остаётся."])


def timeline(n, rows, hi, missing, late, maxseq, title_note, note):
    W = 1160; H = 70 + 62 * len(rows) + 18 * len(note) + 10
    start(W, H)
    x0, cw = 110, min(12, 1000 / (maxseq + 1))
    for r, (label, H_, have, arrived) in enumerate(rows):
        y = 40 + 62 * r
        t(10, y + 16, label, 12, "start", "#111", "bold")
        lo = H_ - 63
        wx = x0 + max(lo, 0) * cw
        rect(wx - 1, y - 6, (H_ - max(lo, 0) + 1) * cw + 2, 32, B, "#e3edf8", rx=3, sw=1)
        for s in range(maxseq + 1):
            if s > H_:
                continue
            x = x0 + s * cw
            if s in arrived:
                fill, st = "#ffd54f", "#8a6d00"
            elif s in have:
                fill, st = "#b7e1c7", "#4a8a63"
            else:
                fill, st = "#fff", R
            rect(x, y, cw - 2, 20, st, fill, rx=2, sw=1.2 if s in missing else 0.6)
        for s in sorted(set(missing) | set(arrived) | {0, H_}):
            if s <= H_:
                t(x0 + s * cw + cw / 2 - 1, y + 38, str(s), 10, "middle", R if s in missing and s not in arrived else "#333")
        t(x0 + (maxseq + 1) * cw + 10, y + 10, title_note[r][0], 11, "start", B, "bold")
        t(x0 + (maxseq + 1) * cw + 10, y + 25, title_note[r][1], 11, "start", "#222")
    yy = 40 + 62 * len(rows)
    rect(10, yy - 8, 12, 12, "#4a8a63", "#b7e1c7", rx=2, sw=0.6); t(28, yy + 2, "дошёл", 10.5)
    rect(80, yy - 8, 12, 12, R, "#fff", rx=2, sw=1.2); t(98, yy + 2, "нет (пропуск)", 10.5)
    rect(190, yy - 8, 12, 12, "#8a6d00", "#ffd54f", rx=2); t(208, yy + 2, "пришёл сейчас", 10.5)
    rect(310, yy - 8, 24, 12, B, "#e3edf8", rx=2, sw=1); t(340, yy + 2, "окно: последние 64 номера (H−63 … H)", 10.5)
    NOTES[n] = note
    h2 = yy + 14
    svg.o[0] = svg.o[0].replace(f'height="{H}"', f'height="{h2}"').replace(f'0 0 {W} {H}', f'0 0 {W} {h2}')
    save(OUT / f"s{n:02d}.svg")


s = SC[8]
timeline(8, [("до", 20, set(range(21)) - {5}, set()), ("после", 20, set(range(21)), {5})], 20, {5}, {5}, 20,
         [("H = 20, seq 5: PENDING", "ещё может прийти"), ("seq 5 пришёл: FORWARD", "пропусков 0")],
         ["Канал задержал кадр seq 5, а 6…20 пришли раньше. Пока seq 5 внутри окна (5 > 20 − 64), C7 считает его PENDING, а не LOST.",
          f"Кадр проходит C3 ({s['frame']['verdict_c3']}), окно его ещё не видело → FORWARD. В учёте потерь пропусков больше нет. Поэтому W берём с запасом",
          "больше задержки канала (у нас задержка ≤ 16 позиций, W = 64)."])
s = SC[9]
timeline(9, [("до", 80, set(range(81)) - {2}, set()), ("после", 80, set(range(81)) - {2}, {2})], 80, {2}, {2}, 80,
         [("H = 80, seq 2: LOST", "2 ≤ 80 − 64"), ("seq 2 пришёл: TOO_OLD", "в карантин, LOST остаётся")],
         ["seq 2 опоздал слишком сильно: H уже 80, окно 17…80, а 2 ≤ 80 − 64. C7 уже считает его LOST.",
          "Кадр настоящий (C3: VERIFIED, подпись верна), но окно не помнит такие старые номера и не может отличить его от повтора, поэтому",
          "C4 отклоняет его как TOO_OLD (карантин, с меткой источника). В C7 растёт too_old_arrivals = 1, пропуск остаётся LOST.",
          "Так код работает сейчас и с досылкой: кадр LOST, досланный вручную тем же seq, тоже получит TOO_OLD. В отчёте список LOST назван",
          "входом для ручной досылки, но приёмник такую досылку пока не примет. Это известное ограничение, код пока не меняем."])
s = SC[10]
timeline(10, [("H = 73", 73, set(range(74)) - {10}, set()), ("H = 74", 74, set(range(75)) - {10}, set())], 74, {10}, set(), 74,
         [("seq 10: PENDING", "10 > 73 − 64 = 9"), ("seq 10: LOST", "10 ≤ 74 − 64 = 10")],
         ["Кадр seq 10 потерян в канале и не придёт. Приёмник не знает этого сразу: пока seq 10 в окне, он PENDING (может ещё прийти).",
          "Как только пришёл seq 74, номер 10 вышел из окна (10 ≤ 74 − 64), и C7 переводит его в LOST. Отправителю это не сообщается:",
          "обратного канала нет, учёт потерь виден только оператору на стороне приёмника (/gaps, gap_report)."])

# 11 implausible / sensor BAD
s = SC[11]
W, H = 1160, 270
start(W, H)
vals = [(0, 540.1, None), (1, 540.3, None), (2, 900.0, None), (3, 540.2, None), (4, 540.4, "BAD")]
t(10, 24, "Все 5 кадров настоящие: C3 VERIFIED, C4 FORWARD. Проверка смысла (C7d) идёт уже по записанным данным:", 12, "start", "#111", "bold")
for i, (seq, v, q) in enumerate(vals):
    x = 10 + i * 160
    bad = seq in (2, 4)
    rect(x, 40, 145, 92, R if bad else "#4a8a63", "#fff1f1" if bad else "#eefaf3", sw=1.8 if bad else 1.2)
    t(x + 72, 60, f"seq {seq}", 12, "middle", "#111", "bold")
    t(x + 72, 80, f"{v} °C", 14, "middle", R if seq == 2 else "#111", "bold")
    t(x + 72, 98, f"quality: {q or '—'}", 11, "middle", R if q else "#555")
    t(x + 72, 120, "OUT_OF_RANGE" if seq == 2 else ("SENSOR_BAD" if seq == 4 else "в норме"), 11.5, "middle", R if bad else G, "bold")
rect(830, 40, 320, 92, R, "#fff", sw=2)
t(990, 62, f"Вердикт BOILER-01: {s['verdict']}", 13, "middle", R, "bold")
t(990, 84, "причины: " + ", ".join(s["reasons"]), 11, "middle")
t(990, 104, "у каждого признака 1 из 5 = 20 %,", 11, "middle")
t(990, 120, "выше порога 1 % → POOR", 11, "middle")
NOTES[11] = ([
        "Подпись подтверждает, кто прислал и что данные не менялись в пути. Она не говорит, что датчик исправен. 900 °C подписаны честно, но вне",
        "предела 510…570 °C для steam_temperature → OUT_OF_RANGE. В seq 4 датчик сам пометил значение quality: BAD → SENSOR_BAD (как в OPC UA и IEC 104).",
        "Записи остаются в базе как есть: C7 ничего не удаляет и не исправляет, а только показывает находки и вердикт оператору (/quality, quality_report).",
        "Если бы значение было неправдой ещё до подписи (взломана SCADA), подпись это тоже не поймает: этот риск записан в ограничениях отчёта."])
svg.o[0] = svg.o[0].replace('height="270"', 'height="145"').replace('0 0 1160 270', '0 0 1160 145')
save(OUT / "s11.svg")

# 12 silent source
s = SC[12]
W, H = 1160, 300
start(W, H)
x0, sc = 120, 4
t(10, 24, "Время приёма (received_at) по порядку кадров на приёмнике, 0 … 219; «сейчас» = 219 (последний принятый кадр):", 12, "start", "#111", "bold")
for r, (name, last, info) in enumerate([("BOILER-01", 38, s["boiler"]), ("TURBINE-01", 219, s["turbine"])]):
    y = 50 + 50 * r
    t(10, y + 14, name, 12, "start", "#111", "bold")
    rect(x0, y, last * sc, 20, "#4a8a63", "#b7e1c7", rx=3, sw=0.8)
    if last < 219:
        rect(x0 + last * sc, y, (219 - last) * sc, 20, R, "#fff1f1", rx=3, sw=1.2, dash=True)
        t(x0 + (last + 219) * sc / 2, y + 15, f"тишина {info['silence']} > stale_after 100 → STALE", 11, "middle", R, "bold")
    col = R if info["stale"] else G
    t(x0 + 219 * sc + 12, y + 15, f"{info['verdict']}", 13, "start", col, "bold")
line(x0 + 219 * sc, 40, x0 + 219 * sc, 126, B, mk=None, sw=1.2)
t(x0 + 219 * sc, 140, "сейчас = 219", 10.5, "middle", B)
NOTES[12] = ([
        "BOILER-01 замолчал после 20-го кадра, TURBINE-01 продолжает слать. Свежесть считается по часам приёмника: прошло 181 > 100 → STALE → POOR.",
        "Так видно, что данные котла устарели, хотя потерь в seq нет: новых номеров просто не было.",
        "Настоящее поведение кода, если замолчит ВЕСЬ канал: без параметра now «сейчас» берётся как время последнего принятого кадра,",
        "поэтому тишина у последнего источника = 0 и STALE не появится, пока что-нибудь не придёт. Если передать now (часы приёмника),",
        "оба источника станут STALE (проверено прогоном). Это известное ограничение, код пока не меняем (решение автора)."])
svg.o[0] = svg.o[0].replace('height="300"', 'height="150"').replace('0 0 1160 300', '0 0 1160 150')
save(OUT / "s12.svg")
(ROOT / "notes.json").write_text(json.dumps({k: " ".join(v) for k, v in NOTES.items()}, ensure_ascii=False, indent=1), encoding="utf-8")
print("ok", sorted(NOTES))
