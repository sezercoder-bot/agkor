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
