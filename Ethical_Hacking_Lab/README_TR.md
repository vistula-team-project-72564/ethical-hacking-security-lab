# Web Application Penetration Testing: Vulnerability Detection, Prevention and Security Analysis
**Ethical Hacking — Kardelen Su Kurt, 72564**

## Proje
Yerel, kontrollü bir güvenlik regresyon laboratuvarı. Altı önceden tanımlanmış güvenlik senaryosunda savunmasız temel davranış ve korumalı davranış gerçekten çalıştırılır. Arayüz bu sonuçları Python sunucusundan alır. Harici siteye veya gerçek veriye erişmez. Kullanıcı tarafından hedef, saldırı girdisi veya komut eklenemez.

## Gereksinimler
- Windows 10/11
- Python 3.10 veya üzeri (https://www.python.org/downloads/)
- Chrome, Edge veya başka güncel tarayıcı
- Python kurulduktan sonra internet ve ek paket gerekmez. SQLite, Python ile gelir.

## Başlatma
1. ZIP dosyasını indir, sağ tıkla ve **Extract All / Tümünü Ayıkla**.
2. Çıkan `Ethical_Hacking_Lab` klasörüne gir.
3. `START_LAB.bat` dosyasını çift tıkla.
4. Konsol açık kalsın. Tarayıcı otomatik açılmazsa adresi kendin aç: http://127.0.0.1:8765/
5. **Run full audit** düğmesine bas. Test sonuçları otomatik oluşur.
6. Bittiğinde konsola dönüp Ctrl+C yap; sunucu durur.

Python kontrolü için PowerShell:
```powershell
py -3 --version
python --version
```
İki komutun da çalışması şart değil. Birinden 3.10+ sonucunu alman yeterli. Python yoksa resmi Python sitesinden kur. START_LAB.bat yerine terminalden `py -3 server.py` (ya da `python server.py`) kullanılabilir. Port doluysa proje klasöründe `py -3 server.py --port 8766` (alternatif: `python server.py --port 8766`) çalıştır ve yazan adresi aç.

## Sunum için ekran görüntüsü listesi
Tarayıcıyı büyüt. Gerekirse Ctrl+- ile %80–90 zoom kullan. Win+Shift+S ile ekranı kırp. Özellikle "Before" ve "After" aynı görüntüde bulunmalı. Durum sayısı koşmadan önce sıfırdır; sonrasında ölçülür.

| Dosya adı | Adım | Beklenen kanıt |
|---|---|---|
| 01_initial.png | START_LAB, Overview, henüz Run full audit yapma | 0/6 test, Not run |
| 02_audit.png | Run full audit, Overview | 6/6, 6 weakness, 6 controls, 100% |
| 03_sql.png | Test scenarios > SQL Injection | 3 vs 0 kayıt; normal arama 1 kayıt |
| 04_xss.png | XSS Prevention / HTML Injection | zararsız HTML elemanı 1 vs 0, kodlama |
| 05_access.png | Broken Access Control | test politikasında 200 vs 403; izinli istek 200 |
| 06_password.png | Insecure Password Storage | plaintext vs PBKDF2, farklı hash ve doğrulama |
| 07_rate.png | Unrestricted Login Attempts | 6 işlenmiş hatalı deneme vs 3; sonra 3 engellenir |
| 08_logging.png | Insufficient Security Logging | 0 vs 3 olay |
| 09_events.png | Security events | audit trail, UTC time, olaylar, sonuçlar |
| 10_report.png | Audit report | risk tablosu ve sonuçlar |
| 11_tests.png | RUN_TESTS.bat | Ran 11 tests, OK (otomatik regresyon ve API testleri) |

Ayrıca Audit report > Export JSON ve Export CSV ile güncel raporları indirip sunuma eklemek için paylaşabilirsin. Hash önekleri, süreler ve zaman damgaları çalıştırmaya göre değişir.

## Konuşmada kullanacağın önemli kavramlar
- **Baseline**: Güvensiz temel davranış
- **Mitigation**: Güvenlik açığını azaltan kontrol
- **Retest**: Kontrolün çalıştığını yeniden test etmek
- **Regression testing**: Değişiklik sonrası beklenen güvenli ve normal davranışı kontrol etmek
- **Risk estimate**: Likelihood × impact, 1–5 arası örnek değerler. CVSS değildir.
- Kodlar 200, 401, 403, 429 iç politika simülasyonu için HTTP benzeri dönüş kodlarıdır. Gerçek saldırı uç noktaları değildir.

## Kapsam ve sınırlar
- SQL testinin sorgusu gerçek SQLite veritabanında çalışır fakat veritabanı bellektedir, salt okunurdur ve üç uydurma kayıt içerir.
- XSS ile ilgili test zararsız HTML işaretinin ayrıştırılmasını kontrol eder; JavaScript çalıştırmaz.
- Login testi sanal saat ve sabit başarısız giriş olaylarıyla sınanır. Parola tahmini yapmaz.
- Log olayları bellekte tutulur; sistem sıfırlandığında veya kapandığında silinir. JSON/CSV raporlarını indirerek koruyabilirsin.
- 100% sonuç yalnızca altı kontrollü testin geçtiğini ifade eder; tüm güvenlik risklerinin bittiğini kanıtlamaz.
- Uygulama eğitim amaçlıdır. İnternet üzerinde yayımlamak için tasarlanmamıştır.

## Dosyalar
- `server.py`: localhost HTTP sunucusu, güvenli sınır, test API, audit export
- `lab.py`: gerçek testler ve koruma uygulamaları
- `test_lab.py`: otomatik regresyon ve HTTP API testleri
- `web/`: İngilizce kontrol paneli (HTML/CSS/JS)
- `START_LAB.bat`: Windows başlatıcı
- `RUN_TESTS.bat`: Windows test başlatıcı

## Kaynaklar (OWASP Cheat Sheet Series)
- SQL Injection Prevention: https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html
- XSS Prevention: https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html
- Authorization: https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html
- Password Storage: https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html
- Authentication: https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html
- Logging: https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html
