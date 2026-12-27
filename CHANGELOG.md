# AĞKOR 2.0.0 · 2026-12-27

**Yeni savunma kuralları, risk puanlama (0–100), MITRE ATT&CK etiketleme ve çoklu rapor dışa aktarımı.** Masaüstünde **Genel risk** kartı, **Risk ve MITRE** sekmesi ve **Rapor aktar** menüsüyle (HTML, Markdown, SARIF 2.1.0) olayları çevrimdışı incele. **Bulgular** ve **Olay zincirleri** tabloları artık risk puanı ve MITRE teknik kimliklerini gösterir. **TCF’de aç** düğmesi TCF 1.5/1.6 ile tam uyumlu çekirdek JSON aktarımını korur.

Yeni örnek veri kümeleri `examples/spray.jsonl` (parola püskürtme + püskürtme sonrası giriş) ve `examples/offhours.jsonl` (hafta sonu / mesai dışı etkinlik, çoklu makine / olanaksız yolculuk patlaması ve üç aşamalı zincir) ile yeni kuralları hemen dene. Ham kullanıcı, makine, IP, konum ve dosya adları hiçbir rapora yazılmaz; varlık riskleri yalnızca anonim kimlikler (`acct-1`, `src-1`) ve satır numaralarıyla gösterilir.

The Rust engine (`src/lib.rs`, `src/report.rs`, `src/main.rs`), Python CLI (`agkor.py`, `watch.py`), and Qt6 desktop (`desktop/`) now share v2.0.0 defensive detection, scoring, and reporting with **zero new external Cargo crates**:

- **Defensive detection rules (`--detect`):**
  - `password_spray` (`--spray-threshold`, default `3`): multiple distinct accounts failing from the same optional `source_ip` (or `(platform, host)` fallback) within the sliding window (`MITRE T1110.003`).
  - `multi_host_burst` (`--multi-host-threshold`, default `3`): rapid multi-host sign-ins or distinct optional `location` values (impossible travel) for the same account within the window (`MITRE T1078`, `T1021`).
  - `off_hours_activity` (`--work-hours HH-HH`, default `08-18` UTC): off-hours and weekend UTC anomaly detection and scoring (`MITRE T1078`).
- **Deterministic risk scoring (0–100) & MITRE ATT&CK tagging:** per-alert, per-chain, per-anonymized-account (`acct-N`), per-anonymized-source (`src-N`), and overall severity bands (`none`, `low`, `medium`, `high`, `critical`) with `T1110`, `T1110.003`, `T1078`, `T1098`, and `T1021` mappings.
- **Multi-format incident report export (`--format json|markdown|html|sarif`):** pretty JSON, structured Markdown, self-contained offline HTML5 executive report, and valid OASIS SARIF 2.1.0 (`AGKOR001`–`AGKOR006`).
- **100% v1.5/v1.6 backward compatibility:** running `agkor` / `agkor.py` / `watch.py` without `--detect` or non-JSON `--format` preserves the exact v1.6 JSON schema and TCF 1.5/1.6 compatibility.

```sh
./build/agkor --hourly --chains --detect examples/spray.jsonl
./build/agkor --hourly --chains --format html examples/offhours.jsonl > executive-report.html
./build/agkor --hourly --chains --format sarif examples/offhours.jsonl > findings.sarif.json
python3 agkor.py --hourly --chains --detect --format markdown examples/spray.jsonl
python3 watch.py examples/spray.jsonl --once --detect
```

# AĞKOR 1.6.0 · 2026-12-20

**Analiz kapsamı** bölümünde Windows veya Linux seç. **Tarih · UTC** ile ilk ve son günü belirtip **Analiz et** düğmesine bas. Örnekte 1 Ocak 2026 için Windows seçersen 6 olayın 4’ü analize girer. **Sıfırla** tüm dosyayı yeniden inceler. Başka dosya açmak kapsamı sıfırlar. Kapsamı düzenlemek dosya izlemeyi durdurur.

Tarih aralığı iki uçtaki günleri de içerir. Analiz yalnızca bu kapsamdaki olaylarla başlar. Dışarıda kalan başarısız girişler eşiği tetiklemez. Tablo filtreleri yalnızca görünümü süzer. JSON ve TCF aktarımı tüm seçili kapsamı içerir.

The Rust engine validates the complete input, then filters by UTC calendar day and system before correlation. Counts, hourly buckets and chains use the selected events and keep original line numbers. The optional scope object records the original event count and selection. Without scope flags the report format stays unchanged. Use TCF 1.6 to retain scope metadata in case files.

```sh
./build/agkor --hourly --chains --platform windows --from 2026-01-01 --through 2026-01-01 events.jsonl
./build/agkor --chains --from 2026-01-02 examples/midnight.jsonl 1 5
```

Each date flag can be used alone. The second command reports two events and no chain because the failure happened the previous UTC day.

# AĞKOR 1.5.0 · 2026-12-20

Bir analiz tamamlanınca **TCF’de aç** düğmesiyle raporu ayrı bir TCF penceresine aktar. Tablodaki filtrelerden bağımsız olarak **JSON kaydet** ile aynı içerik gönderilir. İzleme açıkken yalnızca düğmeye bastığın andaki sonuçlar aktarılır. AĞKOR’u kapatsan da TCF açık kalır.

Aktarım için Linux ve kurulu TCF 1.5 veya üzeri gerekir. TCF yoksa AĞKOR tek başına çalışır. Rapor 1 MiB’ı aşarsa daha küçük bir olay dosyası seç.

The desktop checks the installed TCF version and passes a single local snapshot using Linux memfd and standard input. No temporary report path, shell or network service is involved. The report includes alert times, platforms, line numbers, chain links, analysis settings and hourly counts. Account names, host names, the input path and raw JSONL stay out of the transfer. Review the report before sharing it.

# AĞKOR 1.4.0 · 2026-12-19

**Olay zincirleri** sekmesinde eşik uyarısından girişe, ardından varsa ilk grup değişikliğine kadar geçen süreleri incele. Bir satıra çift tıklayarak yalnızca o zincirin bulgularını gör. **Zincirleri CSV kaydet** tüm zincirleri dışa aktarır. Girdi yenilendiğinde tek zincir seçimi temizlenir.

The desktop uses the Rust engine's line references. The first interval starts at the threshold alert. The second starts at the qualifying successful sign-in. Durations use millisecond precision. A missing group step leaves blank CSV fields, while a simultaneous step has a zero interval. IDs apply to one report only. The JSON format is unchanged.

Open `examples/midnight.jsonl` with threshold 1 and a five-minute window. Lines 2, 3 and 1 should form one chain across midnight with intervals of 3150 and 2050 ms. Correlation is an investigation lead and does not prove intent.

# AĞKOR 1.3.0 · 2026-12-14

**Saatlik dağılım** sekmesinde en fazla başarısız giriş görülen saati bul. Satıra çift tıklayarak o saatin bulgularına geç. **Grup değişimli zincir** filtresi, başarısız girişler ve başarılı giriş sonrasında bir grup değişikliği de görülen zincirleri gösterir. **Saatleri CSV kaydet** ile saatlik tabloyu dışa aktar.

The hourly tab covers observed UTC hours across all systems. The failure percentage uses successful and failed sign-ins only. Hours with group changes alone show a dash and an empty CSV percentage. Findings filters apply to the findings export. The full JSON report remains unchanged.

# AĞKOR 1.2.0 · 2026-12-14

**Zincire bağlı** filtresi aynı sistem, makine ve hesap için eşik uyarısını izleyen başarılı girişi gösterir. Süre içindeki ilk grup değişikliği varsa zincire katılır. Her rapor kendi numaralarını kullanır. Zincirler birer inceleme ipucudur.

The Rust and Python CLIs support `--chains`. Default CLI fields stay unchanged. The desktop enables linking by default. JSON includes line references and parameters. CSV adds a final `chain` column. Update consumers that expect exactly four columns. Run `make test deb` to check and package.

# AĞKOR 1.1.0 · 2026-12-14

Rust analiz motoru artık bağımsız bir kütüphane. Python izleme ve tek seferlik dosya okuma aynı kodu kullanıyor. Dosya okuma sırasında değişirse izleme sonraki turda yeniden dener. Her dışa aktarım için 16 MiB, satır başına 64 KiB ve 100.000 olay sınırı geçerli.

The JSON report format is unchanged. Run `make test` for native tests, desktop checks and a Python versus Rust comparison at three thresholds. Run `make deb` to build the desktop package.

# AĞKOR 1.0.0 · 2026-12-14

## İlk sürüm

- **Dosyayı izle** açıkken masaüstü, seçili yerel JSONL dosyasının boyutunu ve zaman bilgilerini üç saniyede bir denetler. Değişiklikte Rust motorunu tekrar çalıştırır. İzlemeyi durdurmak için kutunun işaretini kaldır.
- **Görünümü CSV kaydet** yalnızca filtrelenmiş satırları verir. **JSON kaydet** tüm özeti ve analiz parametrelerini kaydeder.
- Olayların UTC saatini, işletim sistemini, bulgu türünü ve kaynak satırını incele. Rapor alanlarında kullanıcı, makine ve dosya adları bulunmaz.
- Giriş sınırı 16 MiB, analiz süresi sınırı 30 saniye. Hatalı veride dışa aktarma durur. Dosyayı düzeltince izleme sonraki değişikliği alır.

## Desktop acceptance check

Run `make test`, then `make deb` on Debian 13. Open a copy of events.jsonl. At threshold 3 and five minutes expect three findings. Select Linux and export CSV. The file contains the group change on line 6. JSON still includes all three findings.

Monitoring reads normalized exports. It does not collect OS logs, block accounts or guarantee that short-lived changes between polls are captured. Publish complete files by atomic replacement. Use a separate path for exports. The Python and Rust CLIs remain available from source.
