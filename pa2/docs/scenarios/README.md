---
title: "Как кадр подписывается и проверяется: 12 сценариев на настоящем коде"
---

**PA2, модуль C7 (Data Quality Analysis) и путь приёма PA1.** Все значения на схемах (seq, значение, начало SHA-256 и подписи, решение, причина) получены прогоном нашего кода: `cd pa2 && PYTHONPATH=src python docs/scenarios/run_scenarios.py` → `scenarios.json`. Ключи демо (из seed 42), источник `BOILER-01`, параметр `steam_temperature`. Схемы строит `docs/img/src/scenarios_fig.py` из этого файла.

## 0. Как это работает (общая схема)

<figure><img src="img/fig_signing_ru.svg" alt="Подпись и проверка" style="width:84%;display:block;margin:0 auto"><figcaption>Рис. 0. Где кадр подписывается, что едет внутри кадра, как C3 его проверяет и что дальше. Значения из сценария 1.</figcaption></figure>

**Главное.** Приёмник видит кадр впервые и никуда не обращается. Всё нужное для проверки едет **в самом кадре**: данные (payload), их SHA-256 и подпись. Заранее у приёмника есть только **открытый ключ** каждого источника, его один раз установил администратор (офлайн, не через диод). Это как образец печати: письмо видишь впервые, но печать сверяешь с образцом.

1. **TX-шлюз** на краю OT-сети считывает значение из SCADA, считает SHA-256 от payload и подписывает **закрытым ключом** заголовок + SHA-256 + payload. Закрытый ключ из шлюза не выходит.
2. **Диод** пропускает кадр в одну сторону. В пути кадр может потеряться, испортиться, повториться, опоздать или быть подделан.
3. **Приёмник** (весь receiver host). Его вход **C3** проверяет по порядку: структура → SHA-256, посчитанный сам, равен полю в кадре → открытый ключ источника есть в списке → подпись верна. Первая же неудача: карантин с причиной.
4. **C4 + окно W = 64** отсеивают повторы и слишком старые номера, новые записывают в базу.
5. **C7** только читает базу и показывает оператору потери (PENDING/LOST), свежесть и правдоподобие значений.

**Почему двух проверок.** SHA-256 ловит случайную порчу. От подмены он один не спасает: злоумышленник пересчитает хеш (сценарий 3). Подпись подделать без закрытого ключа нельзя, поэтому она и защищает от подмены.

## Сводная таблица

| № | Что случилось | C3 | C4 / C7 | Итог, причина |
|---|---|---|---|---|
| 1 | обычный кадр | 4 ✓ | новый seq | **FORWARD** |
| 2 | испортился 1 байт в пути | ✗ на 2 | — | QUARANTINE, **HASH_MISMATCH** |
| 3 | подмена значения + пересчитан хеш | ✗ на 4 | — | QUARANTINE, **BAD_SIGNATURE** |
| 4 | подделка, подписана чужим ключом | ✗ на 4 | — | QUARANTINE, **BAD_SIGNATURE** |
| 5 | неизвестный источник BOILER-99 | ✗ на 3 | — | QUARANTINE, **UNKNOWN_SOURCE** |
| 6 | кадр обрезан | ✗ на 1 | — | QUARANTINE, **MALFORMED** |
| 7 | тот же кадр пришёл дважды | 4 ✓ | тот же id и хеш | **DUPLICATE** |
| 8 | опоздал, но в окне | 4 ✓ | был PENDING | **FORWARD**, пропуск закрыт |
| 9 | опоздал за пределы окна | 4 ✓ | был LOST | QUARANTINE, **TOO_OLD** |
| 10 | потерян в пути | — | PENDING → LOST | виден в /gaps |
| 11 | 900 °C и quality BAD от датчика | 4 ✓ | OUT_OF_RANGE, SENSOR_BAD | записан, вердикт **POOR** |
| 12 | источник замолчал | — | тишина 181 > 100 | **STALE**, вердикт POOR |

## 1. Обычный кадр

<figure><img src="img/s01.svg" alt="1"></figure>

NOTE_1

*На защите:* "The receiver recomputes SHA-256 itself and checks the signature with the public key installed in advance."

## 2. Порча в пути

<figure><img src="img/s02.svg" alt="2"></figure>

NOTE_2

*На защите:* "Any changed byte changes the hash, so the frame is quarantined with HASH_MISMATCH."

## 3. Подмена данных с пересчитанным хешем

<figure><img src="img/s03.svg" alt="3"></figure>

NOTE_3

*На защите:* "An attacker can recompute the hash, but not the signature: that needs the private key, which stays in the TX gateway."

## 4. Подделка чужим ключом

<figure><img src="img/s04.svg" alt="4"></figure>

NOTE_4

## 5. Неизвестный источник

<figure><img src="img/s05.svg" alt="5"></figure>

NOTE_5

*На защите:* "The key is never taken from the frame. Only sources registered offline are accepted."

## 6. Повреждённая структура

<figure><img src="img/s06.svg" alt="6"></figure>

NOTE_6

## 7. Дубль

<figure><img src="img/s07.svg" alt="7"></figure>

NOTE_7

## 8. Опоздал, но в пределах окна

<figure><img src="img/s08.svg" alt="8"></figure>

NOTE_8

## 9. Опоздал за пределы окна (TOO_OLD)

<figure><img src="img/s09.svg" alt="9"></figure>

NOTE_9

## 10. Потерянный кадр: PENDING, затем LOST

<figure><img src="img/s10.svg" alt="10"></figure>

NOTE_10

*На защите:* "Without feedback the receiver cannot ask for the frame. It waits while the number is inside the window, then reports it as LOST."

## 11. Настоящий кадр, но неправдоподобное значение или BAD от датчика

<figure><img src="img/s11.svg" alt="11"></figure>

NOTE_11

*На защите:* "The signature proves who sent the data and that it was not changed. It does not prove the sensor is right; that is what the quality checks are for."

## 12. Источник замолчал (свежесть)

<figure><img src="img/s12.svg" alt="12"></figure>

NOTE_12

## Два ограничения, видимые в сценариях (код не менялся)

- **Досылка LOST (сценарий 9).** Кадр с номером, который уже LOST, приёмник отклоняет как TOO_OLD, даже если он настоящий. Значит, ручная досылка тем же seq сейчас не пройдёт.
- **Обрыв всего канала (сценарий 12).** Без параметра `now` «сейчас» = время последнего принятого кадра, поэтому при полной тишине STALE не появляется. С `now` по часам приёмника оба источника становятся STALE.
