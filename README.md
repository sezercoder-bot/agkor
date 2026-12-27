# AĞKOR

**[v2.0.0 · Debian 13 · Sürüm notları / Release notes](CHANGELOG.md)**

Çevrimdışı Windows ve Linux oturum açma olaylarını inceleyen savunma amaçlı korelasyon motoru (Rust), Python CLI ve Qt 6 masaüstü uygulaması.

Offline defensive sign-in correlation engine (Rust, zero external crates beyond locked `chrono` + `serde_json`), Python 3.10+ stdlib CLI, and Qt 6 desktop analyzer. All findings are strictly defensive investigation leads and never disclose raw account names, host names, source IPs, locations, or local file paths in reports.

## v2.0.0 Yenilikler: Savunma kuralları, Risk puanı, MITRE ATT&CK ve Çoklu rapor / Defensive rules, Risk scoring, MITRE ATT&CK & Report exports

**AĞKOR 2.0.0** üç yeni savunma kuralı, deterministik **0–100 risk puanlama**, **MITRE ATT&CK** teknik etiketleme ve **JSON / Markdown / HTML / SARIF 2.1.0** dışa aktarım ekler. Yeni bayraklar verilmediğinde varsayılan JSON şeması AĞKOR 1.5/1.6 ve TCF 1.5/1.6 ile %100 geriye dönük uyumlu kalır.

AĞKOR 2.0.0 adds three defensive detection rules, deterministic **0–100 risk scoring**, **MITRE ATT&CK** technique tagging, and multi-format incident report export (`json`, `markdown`, `html`, `sarif`). Without the new optional flags, the default JSON schema remains 100% backward-compatible with v1.5/v1.6 and TCF 1.5/1.6.

| Kural / Rule | Açıklama / Description | MITRE ATT&CK |
| --- | --- | --- |
| `repeated_failures` | Aynı hesap/makine için eşiği aşan başarısız girişler / Threshold failures for one identity | `T1110` Brute Force |
| `success_after_failures` | Eşik sonrası başarılı giriş / Successful sign-in after repeated failures | `T1110`, `T1078` Valid Accounts |
| `group_change` | Windows `4732` veya Linux `group_add` değişikliği / Group membership change | `T1098` Account Manipulation |
| `password_spray` | Aynı kaynak IP veya sistemden birden fazla hesaba başarısız deneme / Multi-account failures from one source IP/host | `T1110.003` Password Spraying |
| `multi_host_burst` | Kısa sürede çoklu makine girişi veya farklı konumlar (olanaksız yolculuk) / Rapid multi-host or impossible-travel burst | `T1078`, `T1021` Remote Services |
| `off_hours_activity` | Mesai saatleri (UTC) dışı veya hafta sonu başarılı giriş / Off-hours or weekend UTC sign-in | `T1078` Valid Accounts |

### Risk puanlama ve gizlilik / Deterministic risk scoring & privacy

- **Seviyeler / Severity bands:** `0` (`none`), `1–29` (`low`), `30–59` (`medium`), `60–79` (`high`), `80–100` (`critical`).
- **Kapsam / Granularity:** Her bulgu, her zincir (`risk.chains`), her anonim hesap (`risk.accounts`, ör. `acct-1`), her anonim kaynak (`risk.sources`, ör. `src-1`) ve rapor geneli (`risk.overall_score`) deterministik olarak 0–100 arasında puanlanır.
- **Gizlilik / Privacy-by-design:** Kullanıcı adları, makine adları, kaynak IP adresleri, konumlar ve yerel dosya yolları yalnızca bellekte işlenir; JSON, Markdown, HTML, SARIF, CSV ve TCF çıktılarında kesinlikle yer almaz.

### Çoklu rapor dışa aktarımı / Multi-format incident reports

```sh
# 100% v1.6 backward-compatible default JSON (no v2 flags)
./build/agkor events.jsonl 3 5

# v2 enriched JSON with risk scores, MITRE ATT&CK tags, and synthetic password-spray dataset
./build/agkor --hourly --chains --detect examples/spray.jsonl

# Self-contained offline HTML5 executive report (zero external JS/CSS)
./build/agkor --hourly --chains --format html examples/offhours.jsonl > offhours-report.html

# GitHub-Flavored Markdown incident summary
./build/agkor --hourly --chains --format markdown examples/spray.jsonl > spray-report.md

# Valid OASIS SARIF 2.1.0 (rules AGKOR001–AGKOR006)
./build/agkor --hourly --chains --format sarif examples/offhours.jsonl > offhours.sarif.json

# Custom spray/multi-host thresholds and UTC work hours (HH-HH)
./build/agkor --detect --spray-threshold 4 --multi-host-threshold 2 --work-hours 09-17 examples/offhours.jsonl

# Python CLI with identical v2 parity
python3 agkor.py --hourly --chains --detect examples/spray.jsonl
python3 agkor.py --hourly --chains --format sarif examples/offhours.jsonl
```

## Analiz kapsamı / Analysis scope

**Analiz kapsamı** bölümünde Windows veya Linux seç. **Tarih · UTC** ile ilk ve son günü belirtip **Analiz et** düğmesine bas. Örnekte 1 Ocak 2026 için Windows seçersen 6 olayın 4’ü analize girer. **Sıfırla** tüm dosyayı yeniden inceler. Başka dosya açmak kapsamı sıfırlar. Kapsamı düzenlemek dosya izlemeyi durdurur.

The Rust engine and Python CLI validate the complete input first, then filter by UTC calendar day and system before correlation. Counts, hourly buckets, chains, detections, and risk scores use only the selected events while preserving original source line numbers. Without scope flags the report format stays unchanged.

```sh
./build/agkor --hourly --chains --platform windows --from 2026-01-01 --through 2026-01-01 events.jsonl
./build/agkor --chains --from 2026-01-02 examples/midnight.jsonl 1 5
```

## TCF’de aç / Open in TCF

Bir analiz tamamlanınca **TCF’de aç** düğmesiyle raporu ayrı bir TCF penceresine aktar. Masaüstü, TCF 1.5/1.6 ile tam uyumlu çekirdek anlık görüntüyü Linux `memfd` ve standart girdi üzerinden aktarır; geçici dosya, kabuk veya ağ servisi kullanılmaz. İzleme açıkken yalnızca düğmeye bastığın andaki sonuçlar aktarılır.

The desktop checks the installed TCF version (`>= 1.5`) and passes a strict TCF 1.5/1.6 compatible snapshot using Linux `memfd` and stdin. Account names, host names, source IPs, input paths, and raw JSONL stay strictly out of the transfer.

## Olay zincirleri ve Risk & MITRE / Chain timing & Risk/MITRE views

- **Bulgular** sekmesinde her bulgunun UTC zamanı, işletim sistemi, türü, kaynak satırı, zincir numarası, risk puanı ve MITRE tekniği listelenir.
- **Saatlik dağılım** sekmesinde en yoğun başarısız giriş saatini bul ve çift tıklayarak o saatin bulgularına geç.
- **Olay zincirleri** sekmesinde milisaniye hassasiyetinde adım süreleri (`Eşik → Giriş`, `Giriş → Grup`), zincir risk puanı ve MITRE kapsamı görünür.
- **Risk ve MITRE** sekmesinde anonim hesap/kaynak risk sıralaması ve MITRE ATT&CK teknik özeti incelenip CSV olarak kaydedilebilir.
- **Rapor aktar** düğmesiyle tek tıkla çevrimdışı **HTML**, **Markdown** veya **SARIF 2.1.0** raporu üret.

Open `examples/midnight.jsonl` with threshold 1 and a five-minute window (3-stage off-hours chain, risk 95/100), `examples/spray.jsonl` (5-account password spray + compromise, risk 90/100), or `examples/offhours.jsonl` (weekend off-hours + impossible travel + 3-stage chain, risk 100/100). Correlation is an investigation lead and does not prove intent.

[MIT License](LICENSE) · Türkçe / English

## Masaüstü / Qt 6 desktop

Örnek dosya açılışta yüklenir. Giriş eşiği veya süreyi değiştirip **Analiz et** düğmesine bas. **Dosyayı izle** açıkken yerel dosya her 3 saniyede bir denetlenir. **JSON kaydet** (Ctrl+S) tam v2 raporunu, **Rapor aktar** ise HTML/Markdown/SARIF çıktılarını kaydeder.

The Turkish Qt 6 desktop runs the bundled Rust engine locally on normalized JSONL (up to 16 MiB, 30-second analysis timeout). Use Ctrl+O to load a file and Ctrl+S to save the JSON report. Display filters only affect the findings table and its CSV export.

### Debian 13 · Derleme ve kurulum / Build and install

```sh
sudo apt install build-essential pkg-config qt6-base-dev python3 cargo rustc
make
make test
build/agkor-desktop
```

Menü kısayoluyla kurmak istersen aşağıdaki komutları depo kökünde çalıştır. / Optional native package with an application menu entry, built from the repository root:

```sh
make deb
sudo apt install ./dist/agkor-desktop_2.0.0_$(dpkg --print-architecture).deb
```

## Komut satırı / CLI

Windows ve Linux oturum açma olaylarını çevrimdışı incele. Python 3.10+ ve standart kütüphane yeterli.

Review exported Windows and Linux sign-in events offline with Python 3.10+ (standard library only):

```sh
python3 agkor.py
python3 agkor.py events.jsonl --threshold 3 --minutes 5
python3 agkor.py examples/spray.jsonl --hourly --chains --detect
python3 agkor.py examples/offhours.jsonl --hourly --chains --format html > report.html
```

## Girdi / Input

Use one JSON object per line with an ISO/RFC 3339 timestamp including an offset, a `platform`, `host`, `account`, and `event`. Optional `source_ip` (for IP-based password-spray grouping) and `location` (for impossible-travel burst detection) fields are validated if present and never emitted into reports.

| platform | success | failure | group change |
| --- | --- | --- | --- |
| windows | `4624` | `4625` | `4732` |
| linux | `session_open` | `auth_failed` | `group_add` |

### Örnek veri kümeleri / Synthetic datasets

- [events.jsonl](events.jsonl) — temel Windows + Linux eşik, giriş ve grup değişikliği akışı / baseline Windows + Linux correlation flow.
- [examples/midnight.jsonl](examples/midnight.jsonl) — UTC gece yarısını aşan üç aşamalı zincir / three-stage chain crossing UTC midnight.
- [examples/spray.jsonl](examples/spray.jsonl) — RFC 5737 test IP’sinden 5 hesaba parola püskürtme ve ardından başarılı giriş / synthetic password spray across 5 accounts followed by compromise.
- [examples/offhours.jsonl](examples/offhours.jsonl) — hafta sonu mesai dışı giriş, olanaksız yolculuk (`DE-FRA` → `US-NYC`) ve üç aşamalı zincir / weekend off-hours sign-ins, impossible-travel burst, and three-stage chain.

## Değişen kayıtları izle / Monitor an export

```sh
python3 watch.py events.jsonl --once
python3 watch.py events.jsonl --interval 3 --threshold 3 --minutes 5
python3 watch.py examples/spray.jsonl --once --detect
```

Kendi yerel JSONL çıktını periyodik olarak denetle. Varsayılan mod v1.6 fark biçimini korur; `--detect` eklendiğinde `risk_score`, `risk_level` ve `mitre` özeti de eklenir.

## Testler ve doğrulama / Tests and verification

```sh
make test
cargo test --offline --locked
cargo clippy --offline --locked --all-targets -- -D warnings
python3 -m unittest discover -v
QT_QPA_PLATFORM=offscreen build/agkor-desktop --test
```

## Girdi sınırları / Input limits

Dosya başına en fazla 16 MiB ve 100.000 olay, satır sonu dahil satır başına 64 KiB kabul edilir. Analiz penceresi her dosyada yeniden başlar.

The Rust CLI delegates to `agkor::analyze_with_options` in `src/lib.rs` (preserving `analyze`, `analyze_with_chains`, and `analyze_scoped`). Both Rust and Python engines bound line reads before parsing, validate the complete file before filtering, and keep all identity strings strictly in memory.
