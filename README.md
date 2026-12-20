# AĞKOR

**[v1.6.0 · Debian 13 · Sürüm notları / Release notes](CHANGELOG.md)**

## Analiz kapsamı / Analysis scope

**Analiz kapsamı** bölümünde Windows veya Linux seç. **Tarih · UTC** ile ilk ve son günü belirtip **Analiz et** düğmesine bas. Örnekte 1 Ocak 2026 için Windows seçersen 6 olayın 4’ü analize girer. **Sıfırla** tüm dosyayı yeniden inceler. Başka dosya açmak kapsamı sıfırlar. Kapsamı düzenlemek dosya izlemeyi durdurur.

Tarih aralığı iki uçtaki günleri de içerir. Analiz yalnızca bu kapsamdaki olaylarla başlar. Dışarıda kalan başarısız girişler eşiği tetiklemez. Tablo filtreleri yalnızca görünümü süzer. JSON ve TCF aktarımı tüm seçili kapsamı içerir.

The Rust engine validates the complete input, then filters by UTC calendar day and system before correlation. Counts, hourly buckets and chains use the selected events and keep original line numbers. The optional scope object records the original event count and selection. Without scope flags the report format stays unchanged. Use TCF 1.6 to retain scope metadata in case files.

```sh
./build/agkor --hourly --chains --platform windows --from 2026-01-01 --through 2026-01-01 events.jsonl
./build/agkor --chains --from 2026-01-02 examples/midnight.jsonl 1 5
```

Each date flag can be used alone. The second command reports two events and no chain because the failure happened the previous UTC day.

## TCF’de aç / Open in TCF

Bir analiz tamamlanınca **TCF’de aç** düğmesiyle raporu ayrı bir TCF penceresine aktar. Tablodaki filtrelerden bağımsız olarak **JSON kaydet** ile aynı içerik gönderilir. İzleme açıkken yalnızca düğmeye bastığın andaki sonuçlar aktarılır. AĞKOR’u kapatsan da TCF açık kalır.

Aktarım için Linux ve kurulu TCF 1.5 veya üzeri gerekir. TCF yoksa AĞKOR tek başına çalışır. Rapor 1 MiB’ı aşarsa daha küçük bir olay dosyası seç.

The desktop checks the installed TCF version and passes a single local snapshot using Linux memfd and standard input. No temporary report path, shell or network service is involved. The report includes alert times, platforms, line numbers, chain links, analysis settings and hourly counts. Account names, host names, the input path and raw JSONL stay out of the transfer. Review the report before sharing it.

## Olay zincirleri / Chain timing

**Olay zincirleri** sekmesinde eşik uyarısından girişe, ardından varsa ilk grup değişikliğine kadar geçen süreleri incele. Bir satıra çift tıklayarak yalnızca o zincirin bulgularını gör. **Zincirleri CSV kaydet** tüm zincirleri dışa aktarır. Girdi yenilendiğinde tek zincir seçimi temizlenir.

The desktop uses the Rust engine's line references. The first interval starts at the threshold alert. The second starts at the qualifying successful sign-in. Durations use millisecond precision. A missing group step leaves blank CSV fields, while a simultaneous step has a zero interval. IDs apply to one report only. The JSON format is unchanged.

Open `examples/midnight.jsonl` with threshold 1 and a five-minute window. Lines 2, 3 and 1 should form one chain across midnight with intervals of 3150 and 2050 ms. Correlation is an investigation lead and does not prove intent.

**Dosyayı izle** ile JSONL güncellemelerini takip et. Filtrelenmiş listeyi CSV olarak kaydet. Monitor an exported file and save filtered findings to CSV.

[MIT License](LICENSE) · Türkçe / English

## Masaüstü / Qt 6 desktop

Örnek dosya açılışta yüklenir. Giriş eşiği veya süreyi değiştirip **Analiz et** düğmesine bas. Listeyi UTC saati, işletim sistemi ve bulgu türüne göre süz. **JSON kaydet** görünüm filtrelerinden bağımsız olarak tüm bulguları, saatlik özeti ve analiz ayarlarını yazar. Adlar ve kaynak dosya yolu rapora eklenmez.

The Turkish desktop runs the Rust engine locally on normalized JSONL (up to 16 MiB, 30-second analysis timeout). Use RFC 3339 timestamps with seconds and an offset. It opens the sample on startup. Use Ctrl+O to load a file and Ctrl+S to save the full report. Display filters only affect the findings table and its CSV. Keep the engine, sample and desktop executable together. Cargo fetches locked dependencies on the first build.

### Debian 13 · Derleme ve kurulum / Build and install

~~~sh
sudo apt install build-essential pkg-config qt6-base-dev python3 cargo rustc
make
make test
build/agkor-desktop
~~~

Menü kısayoluyla kurmak istersen aşağıdaki komutları depo kökünde çalıştır. / Optional native package with an application menu entry, built from the repository root.

~~~sh
make deb
sudo apt install ./dist/agkor-desktop_1.6.0_$(dpkg --print-architecture).deb
~~~

## Komut satırı / CLI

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

## Değişen kayıtları izle / Monitor an export

~~~sh
python3 watch.py events.jsonl --once
python3 watch.py events.jsonl --interval 3 --threshold 3 --minutes 5
python3 -m unittest test_watch
~~~

Kendi yerel JSONL çıktını üç saniye arayla denetle. İlk satırda mevcut bulgular, sonraki değişikliklerde eklenen ve kaybolan bulgular görünür. Çıkış için Ctrl+C kullan.

This CLI polls a regular local export up to 16 MiB. It reads the full file after metadata changes, preserves the last valid snapshot through parse errors and retries. Publish complete snapshots by atomic replacement. Changes between polls can be missed. Identity includes line number, UTC time, platform and reason, so reordering can produce removals and additions. It does not collect operating system logs.

## Girdi sınırları / Input limits

Dosya başına en fazla 16 MiB ve 100.000 olay, satır sonu dahil satır başına 64 KiB kabul edilir. Büyük dosyaları bölerken oturumun farklı parçalara dağılabileceğini unutma. Analiz penceresi her dosyada yeniden başlar.

The Rust CLI delegates to `agkor::analyze_scoped` in `src/lib.rs`. It bounds line reads before parsing and sorts valid records by timestamp and original line. Python file analysis and the watcher share `snapshot`. The watcher checks file metadata before and after reading and retries after a failed read. This check cannot guarantee atomicity. Prefer publishing a complete file by atomic replacement.

## Olay zincirleri / Alert chains

~~~sh
cargo run --locked -- --hourly --chains events.jsonl 3 5
python3 agkor.py events.jsonl --chains
~~~

Örnekte 4. ve 5. satırlar ilk zincire bağlanır. 6. satır farklı bir sisteme ait olduğu için zincir dışında kalır. Masaüstündeki **Zincire bağlı** filtresi ilişkili uyarıları gösterir. CSV son sütununda rapora özgü zincir numarası bulunur.

With `--chains`, the latest threshold crossing can link to the next qualifying success for the same platform, host and account. The first group change after that success can join the chain. Each step has an inclusive time window. A new success resets the pending group link. Source line numbers survive UTC sorting. The JSON `chains` list contains failure, success and optional group line references. Chains identify events to review and cannot establish causation. The default CLI output remains compatible.

## Saatlik dağılım / Hourly activity

**Saatlik dağılım** sekmesinde en fazla başarısız giriş görülen saati bul. Satıra çift tıklayarak o saatin bulgularına geç. **Grup değişimli zincir** filtresi, başarısız girişler ve başarılı giriş sonrasında bir grup değişikliği de görülen zincirleri gösterir. **Saatleri CSV kaydet** ile saatlik tabloyu dışa aktar.

The hourly tab covers observed UTC hours within the selected scope. The failure percentage uses successful and failed sign-ins only. Hours with group changes alone show a dash and an empty CSV percentage. Findings filters apply to the findings export. The full JSON report remains unchanged.
