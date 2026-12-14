# AĞKOR

[MIT License](LICENSE) · Türkçe / English

Windows ve Linux oturum açma olaylarını çevrimdışı incele. Python 3.10+ ve standart kütüphane yeterli.

Review exported Windows and Linux sign-in events offline with Python 3.10+.

```sh
python3 agkor.py
python3 agkor.py events.jsonl --threshold 3 --minutes 5
```

Örnekte altı olaydan üç inceleme kaydı çıkar. 4. satırda eşik aşamasına ulaşılır, 5. satırda oturum açılır ve 6. satırda grup değişir. Rapor kaynak satırını gösterir. Hesap ve makine adları yalnızca bellekte eşleştirilir.

The sample produces three review flags on lines 4, 5 and 6. A flag invites investigation. Records are sorted by UTC time and grouped by platform, host and account. A successful sign-in resets that group's failure window. The window includes its lower bound.

## Girdi / Input

Use one JSON object per line with an ISO timestamp including an offset, a platform, host, account and event. Use the normalized names below when converting an export. See [events.jsonl](events.jsonl).

| platform | success | failure | group change |
| --- | --- | --- | --- |
| windows | 4624 | 4625 | 4732 |
| linux | session_open | auth_failed | group_add |

## Testler / Tests

```sh
python3 -m unittest -v
```

## Rust motoru / Rust engine

Aynı JSONL dosyasını Rust ile incelemek için tam RFC 3339 zaman damgaları kullan. Sırasıyla dosya, eşik ve dakika girilir. İlk derlemede Cargo bağımlılıkları indirir.

The native CLI sorts by UTC then input line, counts each platform/host/account independently and emits JSON. Supply RFC 3339 timestamps including seconds and an offset. The Python command above remains available for more flexible ISO input. Both engines sort in memory.

~~~sh
cargo test --locked
cargo run --locked -- events.jsonl 3 5 > rust-result.json
python3 agkor.py > python-result.json
python3 -c 'import json; assert json.load(open("rust-result.json")) == json.load(open("python-result.json"))'
~~~

### Saatlik olay özeti / Hourly event counts

~~~sh
cargo run --locked -- --hourly - 3 5 < events.jsonl
~~~

Standart girdiyi okumak için dosya adı yerine eksi işareti kullan. UTC saatlerine göre gruplanan faaliyetler makine ve kullanıcı adlarını içermez.

The optional hourly_utc object groups all events by UTC hour, even when the source offsets differ. Hours without records are omitted. Only aggregated event counts appear in the buckets.
