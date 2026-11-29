<div align="center">

<img src="docs/assets/logo.svg" alt="sysmap logosu" width="96" height="96">

# sysmap

**Neyin kurulu olduğunu, neyin neye bağlı olduğunu ve neyi güvenle kaldırabileceğinizi çıkaran, salt okunur bir Windows analizörü.**

[English](README.md) · **Türkçe**

[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Windows 10/11](https://img.shields.io/badge/platform-Windows%2010%20%7C%2011-0078D4?logo=windows&logoColor=white)](#gereksinimler)
[![Dependencies: none](https://img.shields.io/badge/dependencies-none-brightgreen)](#gereksinimler)
[![Read-only](https://img.shields.io/badge/system%20access-read--only-success)](#güvenlik-modeli)
[![Status: beta](https://img.shields.io/badge/status-beta-orange)](#özellik-durumu)
[![License: not yet decided](https://img.shields.io/badge/license-not%20yet%20decided-lightgrey)](#lisans)

[Neden](#neden-sysmap) ·
[Fikir](#temel-fikir-iki-bağımsız-eksen) ·
[Özellikler](#özellik-durumu) ·
[Nasıl çalışır](#nasıl-çalışır) ·
[Hızlı başlangıç](#hızlı-başlangıç) ·
[Web arayüzü](#web-arayüzü) ·
[Güvenlik](#güvenlik-modeli) ·
[Sınırlar](#sınırlar) ·
[Geliştirme](#geliştirme) ·
[Yol haritası](#yol-haritası)

</div>

---

## Neden sysmap

Birkaç yıldır kullanılan bir Windows bilgisayarda bir şeyler birikir: kimsenin açmadığı programlar,
aynı runtime'ın beş farklı sürümü, bir kaldırıcının geride bıraktığı servisler, artık var olmayan
dosyaları gösteren zamanlanmış görevler ve nereden geldiğini kimsenin hatırlamadığı imzasız bir
iki exe. Bunların bir kısmı zararsız kalabalıktır. Bir kısmına her gün kullandığınız bir şey
sessizce ihtiyaç duyar. Küçük bir kısmı ise hiç istemediğiniz bir şey olabilir.

Windows'un kendi araçları bunu **düz listeler** olarak gösterir: *Yüklü uygulamalar*, *Hizmetler*,
*Görev Yöneticisi > Başlangıç*. Bir liste size şunları söyleyemez: "kullanılmayan" Visual C++ 2013
runtime'ı aslında Steam'i çalıştıran şeydir; yanında 8.0.22 kurulu olduğu için .NET 8.0.11 ölü
yüktür; bir servis, kullanıcının yazabildiği bir klasörden imzasız çalışmaktadır. Bunu yüzlerce
kayıt arasında gözle ayırt etmek yavaştır ve hataya açıktır. Yanlış şeyi kaldırmak bir şeyi bozar.
Yanlış şeyi yerinde bırakmak ise bir risk bırakır.

sysmap bilgisayarı **hiçbir şeyi değiştirmeden** tarar. Bulduklarından bir bağımlılık grafiği kurar
ve her öğeyi, her kararın kanıtıyla birlikte sınıflandırır:

1. **Toplar:** programlar, Store uygulamaları, servisler, sürücüler, zamanlanmış görevler, açılışta
   çalışanlar, çalışan süreçler, dinlenen portlar, paylaşılan runtime'lar; ayrıca referans verilen
   her exe'nin imzası, sürüm bilgisi ve import tablosu.
2. **Bağlar:** program → dosyaları. Servis, görev ya da açılış kaydı → çalıştırdığı dosya ve
   `rundll32`, `cmd /c` ya da `powershell -File` arkasındaki asıl yük. Exe → import ettiği
   runtime'lar. Runtime → onu sağlayan program.
3. **Puanlar:** her öğeyi iki ayrı eksende değerlendirir: *güvenilir mi* ve *gerekli mi*.
4. **Açıklar:** her kararın gerekçesini verir. Güven sinyalleri ağırlıklarıyla, bir şeyi gerekli
   yapan bağımlılık zinciri, kullanım kanıtı ve kaldırılırsa nelerin etkileneceği.
5. **Gösterir:** sonucu yerel bir web arayüzünde (graf, odak görünümü, sıralanabilir tablo, CSV
   dışa aktarma) ya da terminal raporunda incelersiniz.

sysmap bir antivirüs **değildir**, bir temizleyici de **değildir**. Hiçbir zaman süreç sonlandırmaz,
dosya silmez, program kaldırmaz, bir şeyi devre dışı bırakmaz ve registry'ye yazmaz. Size bir
harita ve gerekçeler verir. Kararı siz verirsiniz.

## Temel fikir: iki bağımsız eksen

Akla ilk gelen kural, *"güvenilir bir şey buna bağlıysa bu da güvenilirdir"*, yanlıştır. DLL
hijacking ve living-off-the-land teknikleri tam olarak bu yolu kullanır: meşru, imzalı bir program
yerleştirilmiş bir DLL'i yükler ya da Microsoft imzalı `rundll32.exe` bir saldırganın dosyasını
çalıştırır. Bu yüzden sysmap iki ekseni birbirinden ayrı tutar:

| Eksen | Soru | Bağımlılıklardan etkilenir mi? |
|---|---|---|
| **Güven** | Bu zararlı olabilir mi? | **Hayır.** Yalnızca öğenin kendi kanıtlarından puanlanır: imza, konum, ad, başlatma komutu, kalıcılık tekniği. |
| **Gereklilik** | Kaldırırsam kullandığım bir şey bozulur mu? | **Evet.** Çapalardan (Windows bileşenleri, gerçekten kullandığınız programlar) bağımlılık kenarları boyunca yayılır. |

Eksenler ayrı olduğu için rahatsız edici durumlar görünür kalır. Kullandığınız bir programın
bağlı olduğu imzasız bir runtime **hem gerekli hem şüpheli** olarak raporlanır. Ne "güvenilir"
diye gizlenir ne de "kaldırması güvenli" diye önerilir.

```mermaid
flowchart LR
    U["Kullandığınız program<br/><i>çapa: 3 gün önce kullanıldı</i>"] -->|vcruntime140.dll import eder| R["VC++ 2015-2022 x64<br/><i>runtime grubu</i>"]
    R -->|sağlayan| P["VC++ Redistributable<br/><b>gerekli</b>"]
    U -->|python312.dll import eder| PY["Python 3.12<br/><i>runtime grubu</i>"]
    PY -->|sağlayan| PP["Python 3.12 kurulumu<br/><b>gerekli</b> · AppData'da imzasız → <b>şüpheli</b>"]
    O["VC++ 2012 Redistributable"] -.->|hiçbir çapadan yol yok| X(("<b>kullanılmıyor</b>"))
```

## Özellik durumu

| Özellik | Durum | Ne yapar |
|---|---|---|
| Salt okunur toplayıcılar | Kararlı | Uninstall registry (64/32-bit, kullanıcı bazlı), Appx/MSIX, servisler + `ServiceDll`, sürücüler, zamanlanmış görevler (COM handler'lar dahil), Run/RunOnce, Startup klasörleri, Winlogon, IFEO, AppInit, WMI abonelikleri, süreçler, TCP/UDP uç noktaları |
| Komut satırı çözümleme | Kararlı | Tırnaklı ve tırnaksız yollar, `%VAR%`, `\SystemRoot\`, `\??\`, PATH araması ve aracı programların (`rundll32`, `regsvr32`, `cmd /c`, `powershell -File`, `wscript`, `mshta`, `java -jar`, `python script.py`) arkasındaki asıl yük |
| Başlatma kalıbı işaretleri | Kararlı | `-EncodedCommand`, gizli pencere, indirme kalıpları, satır içi betikler, uzak yükler, `regsvr32 /i:http…` |
| İmza ve dosya bilgileri | Kararlı | Authenticode durumu, imzalayan, OS dosyası işareti, zaman damgası, sürüm bilgisi, SHA256, konum sınıfı |
| PE import analizi | Kararlı | Yerleşik ayrıştırıcı (`pefile` gerekmez): import'lar, gecikmeli import'lar, CLR başlığı, mimari; uygulamanın kendi DLL'lerine bir seviye |
| Runtime eşleme | Kararlı | Mimariye göre VC++ 2005–2022, .NET (`runtimeconfig.json` ile framework, ana sürüm ve mimariye göre), .NET Framework, Python, Java, WebView2, eski DirectX, PhysX, OpenAL, Vulkan, Windows App Runtime |
| .NET yama ayrımı | Kararlı | Aynı ana sürümün eski yamaları kaldırılabilir olarak raporlanır, çünkü uygulamalar en yeni yamayı kullanır |
| Kullanım kanıtı | Kararlı | UserAssist (admin gerekmez); Prefetch ve BAM (admin); çalışan süreçler, kullanıcının açtıkları ve otomatik başlayanlar olarak ayrılır |
| İki eksenli sınıflandırma | Kararlı | Ağırlıklı gerekçelerle 0–100 güven puanı; çapalardan yayılan gereklilik ve bunu açıklayan zincir |
| Kalıntı tespiti | Kararlı | Hedefi silinmiş servis, görev ve açılış kayıtları; klasörü ya da kaldırıcısı olmayan uninstall kayıtları |
| Etki analizi | Kararlı | "Bunu kaldırırsam": buna neler bağlı ve onunla birlikte neler gereksizleşir |
| Yerel web arayüzü | Kararlı | Graf, odak görünümü, CSV dışa aktarmalı tablo, detay paneli. Dış kaynak yüklemez. |
| İngilizce ve Türkçe | Kararlı | Rapor, CLI ve arayüz iki dilde. Analiz her açıklamayı iki dilde birden sakladığı için arayüz dili anında değişir |
| Terminal raporu | Kararlı | Sınıf matrisi, gerekçeli şüpheliler, kalıntılar, kaldırma adayları, runtime tablosu |
| Snapshot karşılaştırma (son taramadan beri yeni olanlar) | **Planlandı** | Bkz. [Yol haritası](#yol-haritası) |
| Çevrimiçi itibar sorgusu | **Bilerek yapılmadı** | sysmap ağa hiç istek göndermez; kontrol etmek isterseniz arayüzden SHA256'yı kopyalayın |

## Nasıl çalışır

```mermaid
flowchart LR
    subgraph C["Toplayıcılar (salt okunur)"]
        REG["Registry<br/>winreg, KEY_READ"]
        PS["PowerShell<br/>yalnızca Get-* komutları"]
        FS["Dosya sistemi<br/>stat, PE başlıkları, SHA256"]
    end
    C --> SNAP[("snapshot-*.json")]
    SNAP --> AN["Analizör<br/>graf · güven · gereklilik"]
    AN --> RES[("analysis-*.json")]
    RES --> REP["Terminal raporu"]
    RES --> UI["Web arayüzü<br/>127.0.0.1, yalnızca GET"]
```

Tarama ve analiz ayrı adımlardır. Snapshot düz bir JSON dosyasıdır. Yeniden taramadan farklı
ayarlarla tekrar analiz edebilir ya da snapshot'ları zaman içinde saklayabilirsiniz.

### Veri kaynakları

| Kaynak | Nereden okunur | Admin gerekir mi |
|---|---|---|
| Kurulu programlar | `HKLM`/`HKCU` `…\Uninstall` (iki registry görünümü), `Get-AppxPackage` | Hayır |
| Program dosyaları | Her programın klasörü, genişlik öncelikli, en fazla 3 seviye | Hayır |
| Servisler ve sürücüler | `Win32_Service`, `Win32_SystemDriver`, `DependOnService`, `Parameters\ServiceDll` | Hayır (yollar gerekirse `ImagePath`'ten alınır) |
| Zamanlanmış görevler | `Get-ScheduledTask`, `Get-ScheduledTaskInfo`, CLSID → `InprocServer32` | Kısmen |
| Açılışta çalışanlar | Run/RunOnce (+ policies, WOW6432Node), Startup klasörleri (`.lnk` hedefleri), `StartupApproved` durumu, Winlogon, IFEO `Debugger`, `SilentProcessExit`, AppInit_DLLs | Hayır |
| WMI kalıcılığı | `root\subscription` olay tüketicileri | Genelde evet |
| Süreçler ve ağ | `Win32_Process`, `Get-NetTCPConnection`, `Get-NetUDPEndpoint` | Yalnızca diğer kullanıcıların süreç yolları için |
| Kullanım | UserAssist (ROT13, çalıştırma sayısı, son çalıştırma) · Prefetch · BAM | Yalnızca Prefetch ve BAM için |
| Dosyalar | `Get-AuthenticodeSignature`, `FileVersionInfo`, SHA256, PE import tablosu | Hayır |

### Sınıflandırma

Her öğe tam olarak bir sınıf alır. Eşleşen ilk kural kazanır:

| Sınıf | Anlamı | Tipik öneri |
|---|---|---|
| **sistem** | Windows bileşeni (OS imzalı) ya da Windows'a entegre bir Microsoft bileşeni (Edge, WebView2) | Dokunmayın |
| **yetim** | Hedef dosyası, `ServiceDll`'i, kurulum klasörü ya da kaldırıcısı artık yok | Kalıntı kayıt; temizlenmesi genelde güvenli |
| **şüpheli** | Güven puanı 35'in altında, **gerekli olsa bile gösterilir** | Gerekçeleri okuyun, hash'i kontrol edin |
| **kullanılıyor** | Son N gün içinde (varsayılan 90) sizin tarafınızdan açılmış ya da otomatik başlatılmadan çalışıyor | Tutun |
| **gerekli** | Bağımlılık kenarları üzerinden bir Windows bileşeninden ya da kullanılan bir programdan ulaşılabiliyor | Tutun; zincir nedenini gösterir |
| **arka plan** | Çalışıyor, açılışta başlıyor ya da zamanlanmış, veya böyle bir öğe tarafından kullanılıyor; ama doğrudan kullanım görülmedi | Kaldırmadan önce devre dışı bırakmayı düşünün |
| **kullanılmıyor** | Kullanım kanıtı yok ve kullanılan hiçbir şey buna bağlı değil | Kaldırma adayı |
| **bilinmiyor** | Yeterli veri yok, örneğin büyük bir paketin gizli MSI alt bileşenleri | — |

Gereklilik katmanlar halinde yayılır, böylece açıklama dürüst kalır:

```mermaid
flowchart TB
    A1["Windows bileşenleri"] --> S{{"güçlü çapalar"}}
    A2["Son 90 günde kullanılan programlar"] --> S
    A3["Çalışan donanım sürücüleri"] --> S
    A4["Koruma listeniz"] --> S
    S -->|içerir · çalıştırır · yükler · import eder · sağlayan · bağlı| REQ["gerekli"]
    S -->|kullanılan programın bileşeni| CMP["gerekli (servis, sürücü)<br/>arka plan (görev, açılış)"]
    B["Çalışan servisler · etkin görevler · etkin açılış kayıtları"] -->|aynı kenarlar| BG["arka plan"]
    REQ ~~~ NONE["ulaşılamayan → kullanılmıyor"]
```

### Güven sinyalleri

Puan 50'den başlar. Her sinyal ekler ya da çıkarır ve hepsi çıktıda listelenir.

| Sinyal | Ağırlık |
|---|---|
| Geçerli Authenticode imzası | +25 |
| Windows işletim sistemi dosyası (Microsoft katalog imzalı) | +20 |
| Bilinen yayıncı (yerleşik liste, genişletilebilir) | +10 |
| Zaman damgalı imza | +5 |
| `System32`, `Program Files` ya da bir MSIX paketi altında | +10 |
| Kayıtlı bir kurulu programa ait | +10 |
| İmza yok | −20 |
| İmza bozuk: dosya imzalandıktan sonra değiştirilmiş | −45 |
| `AppData` / kullanıcı profili / `Temp` içinde | −15 / −10 / −30 |
| Sistem klasörleri dışında sistem dosyası adı (`svchost.exe`, `lsass.exe`, …) | −40 |
| Rastgele görünen dosya adı | −10 |
| İmzasız ve servis ya da sürücü olarak kalıcı | −10 |
| Yayıncı adı imzalayanla uyuşmuyor | −15 |
| `-EncodedCommand` / indirme kalıbı / uzak yük | −25 / −25 / −30 |
| Aracı program (`rundll32`, `mshta`, …) yazılabilir bir klasördeki dosyayı çalıştırıyor | −15 |
| IFEO debugger / AppInit DLL / varsayılan olmayan Winlogon değeri / WMI tüketicisi | −30 / −30 / −40 / −30 |

70 ve üzeri *güvenilir*, 35–69 *nötr*, 35'in altı *şüphelidir*. Ağırlıklar kanıt değil, sezgiseldir.
Amaçları bir hüküm vermek değil, doğru yirmi öğeyi önünüze koymaktır.

## Hızlı başlangıç

### Gereksinimler

- Yerleşik Windows PowerShell 5.1 ile Windows 10 ya da 11
- Python 3.11+ (3.12 üzerinde geliştirildi ve test edildi)
- Üçüncü parti paket yok. sysmap yalnızca Python standart kütüphanesini kullanır.

### Çalıştırma

```powershell
git clone https://github.com/OnurSerbes/sysmap-windows.git sysmap
cd sysmap

python -m sysmap scan --analyze   # tarama (~1,5 dk) ve analiz (<1 sn); raporu yazdırır
python -m sysmap ui               # http://127.0.0.1:8765 adresini açar
```

Tam bir resim için taramayı bir kez **yönetici olarak** açılmış bir terminalden çalıştırın. Bu
durumda Prefetch ve BAM, UserAssist'in kaydetmediği komut satırı araçlarının (`python`, `dotnet`,
`node`) son çalışma zamanlarını da sağlar. Yönetici yetkisi sysmap'in yapabildiklerini
değiştirmez: tarama yine salt okunurdur.

| Komut | Amaç |
|---|---|
| `python -m sysmap scan` | Tarar ve `snapshots/snapshot-<zaman>.json` dosyasını yazar |
| `python -m sysmap scan --no-hash` | SHA256 hesaplamayı atlar |
| `python -m sysmap scan --no-signatures` | İmza/sürüm kontrollerini atlar (çok daha hızlı, çok daha az faydalı) |
| `python -m sysmap analyze [dosya]` | En son (ya da verilen) snapshot'ı `snapshots/analysis-<zaman>.json` olarak analiz eder |
| `python -m sysmap analyze --limit 100` | Raporun her bölümünde daha fazla satır gösterir |
| `python -m sysmap ui [--port 8765] [--no-browser]` | Yerel web arayüzünü başlatır |
| `python -m sysmap summary <snapshot>` | Bir snapshot'ın ham sayıları |
| `--lang en` / `--lang tr` | Her komut için çıktı dili |

Dil şu sırayla seçilir: `--lang`, `SYSMAP_LANG` ortam değişkeni, `sysmap.config.json` içindeki
`"lang"`, son olarak sistem dili (Türkçe → `tr`, diğerleri → `en`).

### Örnek rapor (alıntı)

```text
Tür                     sistem  kullanılıyor  gerekli  arka plan  kullanılmıyor  yetim  ŞÜPHELİ  bilinmiyor
Programlar                   5            20       10         12            100      1        1         296
Servisler                  270             0        9         21             13      1        2           0
Görevler                   178             0        0         24              0      6        0           3
Runtime'lar                  2             0        3          3             30      0        0           0

=== YETİM / KALINTI (9) ===
  task     \Vendor\Framework Service  ->  Çalıştırdığı dosya yok: C:\Program Files (x86)\Vendor\...\framework.exe
  service  Vendor Live Service        ->  Çalıştırdığı dosya yok: C:\Program Files\Vendor\...\LiveService.exe

=== KULLANILMAYAN PROGRAMLAR (kaldırma adayı) ===
  Microsoft .NET Runtime - 8.0.11 (x64)  (70.4 MB) — Eski yama: 8.0.22 kurulu; .NET uygulamaları en yeni yamayı kullanır

=== RUNTIME'LAR ===
  gerekli        VC++ 2015-2022 Runtime (x64)   kullanan dosya:  76  (örn. G HUB, Options+, DVR)
  kullanılmıyor  VC++ 2012 Runtime (x86)        kullanan dosya:   0
```

Alıntı kısaltıldı, üretici adları anonimleştirildi. İngilizce rapor için `--lang en` ile çalıştırın.

## Web arayüzü

`python -m sysmap ui`, en son analizi `127.0.0.1` üzerinde sunar.

- **Graf.** Windows bileşeni olmayan her şeyin bağımlılık haritası. Dosyalar, sahibi olan programa
  katlanır. Bağlantısız öğeler dış halkada sınıflarına göre gruplanır. Bir düğüm seçildiğinde
  komşuları, ihtiyaç duyan öğeden ihtiyaç duyulan öğeye giden oklarla vurgulanır.
- **Odak.** Solda seçili öğeye ihtiyaç duyanlar (kaldırılırsa etkilenecekler), sağda onun ihtiyaç
  duydukları. Her yönde iki seviye.
- **Tablo.** Her sütun sıralanabilir. CSV dışa aktarma öneriyi ve kaldırma ya da devre dışı
  bırakma komutunu da içerir.
- **Detay paneli.**
  - sınıf, gerekçesi ve bağımlılık zinciri
  - sinyal sinyal dökümüyle güven puanı
  - kullanım kanıtı
  - **"Kaldırırsam ne olur?"**: etkilenecek öğeler (kullanılan ya da gerekli olanlar ⚠ ile işaretli)
    ve onunla birlikte gereksizleşecek öğeler
- **Komutlar yalnızca kopyalanır.** Kaldırma ve devre dışı bırakma komutları panoya kopyalanır ve
  çalıştırılmadıkları belirtilir. Arayüzde bir şey çalıştıran hiçbir düğme yoktur.
- **İki dil.** Sağ üstteki **EN / TR** düğmesi, tüm açıklamalar dahil bütün arayüzü veriyi yeniden
  yüklemeden değiştirir. Seçim tarayıcıda hatırlanır.
- **Doğrudan bağlantı.** `http://127.0.0.1:8765/#sel=<düğüm-id>&view=focus&lang=tr` belirli bir
  öğeyi açar.

## Yapılandırma

Çalışma klasöründe isteğe bağlı `sysmap.config.json`:

```json
{
  "lang": "tr",
  "usage_days": 90,
  "trusted_signers": ["Example Software Ltd"],
  "keep": ["MyPortableTool", "C:\\Tools\\"]
}
```

| Anahtar | Varsayılan | Anlamı |
|---|---|---|
| `lang` | sistem dili | CLI ve rapor için `en` ya da `tr` |
| `usage_days` | `90` | Bir açılışın "kullanılıyor" sayılması için ne kadar yakın olması gerektiği |
| `trusted_signers` | `[]` | Bilinen yayıncı sayılacak ek imzalayan adları (+10) |
| `keep` | `[]` | Adı ya da yolu bu metinlerden birini içeren öğeler çapa olur: kendileri ve bağlı oldukları her şey gerekli sayılır. Güven puanı **değişmez**. |

Arayüzdeki *Koruma listesine ekle…* düğmesi hazır bir parça kopyalar. Ardından
`python -m sysmap analyze` komutunu yeniden çalıştırın. Yeni tarama gerekmez.

## Güvenlik modeli

sysmap önemsediğiniz bir bilgisayarda çalışmak için tasarlandığından yapısı gereği salt okunurdur.
Bu yalnızca belgede verilen bir söz değil, kodda zorlanan bir kuraldır.

- **Dış süreçler için tek kapı.** Tüm subprocess çağrıları `sysmap/execs.py` üzerinden geçer.
  Yalnızca iki programa izin verilir: sabit argüman yapısıyla `powershell.exe` ve yalnızca
  `--list-runtimes` ile `dotnet.exe`. Diğer her şey başlamadan hata verir.
- **Her PowerShell betiği çalışmadan önce taranır.** `Stop-*`, `Remove-*`, `Set-*`, `Start-*`,
  `New-*` (`.lnk` dosyalarını `WScript.Shell` ile okumak hariç), `Invoke-*`, `Out-File`,
  `.Kill()`, `.Delete()`, `.Save()`, `taskkill`, `schtasks`, `sc config|delete`, `reg add|delete`
  ve benzeri kalıplar reddedilir.
- **Registry yalnızca `KEY_READ` ile açılır.** Hiçbir yazma API'si import edilmez.
- **Statik bir denetim testi** (`tests/test_safety_audit.py`), herhangi bir modül registry'ye yazarsa,
  `os.remove`/`kill`/`rename`, `shutil.rmtree`/`move` çağırırsa, CLI dışında yazmak için dosya açarsa
  ya da kapı dışında `subprocess` kullanırsa testleri başarısız kılar.
- **sysmap'in yazdığı tek dosyalar** `snapshots/` altındaki kendi JSON çıktılarıdır.
- **Ağ yok.** İtibar sorgusu ya da telemetri yoktur; arayüz CDN'den hiçbir şey yüklemez.
- **Arayüz sunucusu `127.0.0.1`'e bağlanır.** Yalnızca `GET` isteklerine yanıt verir, `Host`
  başlığını doğrular (DNS rebinding koruması), katı bir ad kalıbıyla yalnızca `analysis-*.json`
  dosyalarını sunar ve kısıtlayıcı bir Content-Security-Policy ayarlar.

## Gizlilik

Bir snapshot, bir bilgisayarın ayrıntılı bir tarifidir: kurulu yazılımlar, yollar, kullanıcı adı,
bilgisayar adı, çalışan süreçler, açık portlar. Siz taşımadıkça bilgisayardan çıkmaz. `snapshots/`
ve `sysmap.config.json` `.gitignore` içindedir. Snapshot ve analiz dosyalarını özel veri olarak
değerlendirin.

## Sınırlar

- **Sezgisel, kanıt değil.** Düşük güven puanı "buna bir bakın" demektir, "bu zararlıdır" değil.
  Yüksek puan da öğenin güvenli olduğu anlamına gelmez. sysmap rootkit'leri ya da okuduğu Windows
  API'lerinden gizlenen hiçbir şeyi tespit edemez.
- **Admin olmadan kullanım kanıtı eksiktir.** UserAssist yalnızca Explorer ve Başlat menüsünden
  yapılan açılışları kaydeder. Terminalden başlattığınız araçlar Prefetch ve BAM devreye girene kadar
  kullanılmıyor görünür. Buna dayanan kararlar daha düşük bir güvenle işaretlenir.
- **Runtime kapsamı import'a dayanır.** Dinamik olarak yüklenen bağımlılıklar (`LoadLibrary`,
  eklentiler, alt klasörlerden DLL yükleyen oyun motorları) gözden kaçabilir. Bu yüzden kullanılmayan
  runtime'lar her zaman *düşük* güvenle ve düşük kaldırma önceliğiyle raporlanır.
- **Program klasörleri tahmin edilir.** Birçok MSI paketi `InstallLocation`'ı boş bırakır. sysmap
  simge ve kaldırıcı yollarına başvurur, kalanları tahmin etmek yerine *bilinmiyor* olarak raporlar.
- **Windows 10/11 için yapıldı.** Diğer platformlar kapsam dışıdır.

## Test sonuçları

29.11.2026 tarihinde ölçüldü.

**33 test geçiyor** (`python -m unittest discover -s tests -t .`, ağ yok, 1 saniyenin altında)

```mermaid
pie showData
    title "Alana göre testler (toplam 33)"
    "Güvenlik denetimi" : 6
    "Komut satırı çözümleme" : 9
    "Sınıflandırma kuralları" : 9
    "Yerelleştirme" : 4
    "Arayüz sunucusu" : 5
```

| Alan | Test | Örnekler |
|---|---|---|
| Güvenlik denetimi | 6 | `sysmap/` içinde hiçbir yerde değiştirici Python çağrısı yok; subprocess yalnızca kapıda; paketlenen her PowerShell betiği korumadan geçiyor; koruma `Stop-Process`, `.Kill()`, `sc delete`, `Unregister-ScheduledTask`, … kalıplarını reddediyor |
| Komut satırı çözümleme | 9 | Tırnaksız `svchost` yolları, `\SystemRoot\` sürücüleri, `rundll32 /d x.dll,Entry`, iç içe `cmd /c`, kodlanmış ve gizli PowerShell, dosyası olmayan boşluklu tırnaksız yollar |
| Sınıflandırma kuralları | 9 | Kullanılan program runtime'ını çapalar; kullanılmayan runtime kullanılmıyor kalır; **kullanılan bir programın imzasız bağımlılığı *hem* gerekli *hem* şüphelidir**; eski .NET yaması ayrılır; hedefi olmayan servis yetimdir; OS servisi sistemdir; her açıklama iki dilde de vardır; rapor iki dilde de üretilir |
| Yerelleştirme | 4 | Katalogdaki her anahtar iki dilde ve aynı yer tutucularla; iç içe çevrilmiş parametreler; arayüzün İngilizce ve Türkçe sözlükleri aynı anahtarlara sahip |
| Arayüz sunucusu | 5 | Yalnızca beklenen dosyaları sunar, path traversal'ı ve yabancı `Host` başlıklarını reddeder, `POST`/`PUT`/`DELETE` kabul etmez |

**Gerçek bir tarama:** birkaç yıldır kullanılan bir Windows 11 iş istasyonunda, yönetici yetkisi
olmadan, standart kullanıcı olarak:

| | |
|---|---|
| Envanter | 445 uninstall kaydı, 163 Appx paketi, 316 servis, 458 sürücü, 211 zamanlanmış görev, 17 açılış kaydı |
| Graf | yaklaşık 1.900 incelenen dosyadan kurulan yaklaşık 3.300 düğüm ve 3.550 kenar |
| Süre | tarama yaklaşık 1,5 dakika (çoğu imza kontrolü), analiz 1 saniyenin altında |
| Bulunanlar | kaldırılmış bir üretici paketinden 9 kalıntı kayıt, 12 eski .NET yaması, kalıcılığı olan 3 imzasız öğe |

## Proje yapısı

```text
sysmap/
  __main__.py              CLI: scan, analyze, ui, summary
  i18n.py                  İngilizce/Türkçe mesaj kataloğu
  safety.py                PowerShell koruması (değiştirici kalıpları reddeder)
  execs.py                 Tek subprocess kapısı (izin listesi)
  reg.py                   Registry okuma, yalnızca KEY_READ
  paths.py                 Komut satırı ayrıştırma, yük çıkarma, konum sınıfları
  snapshot.py              Toplayıcıları çalıştırır, snapshot'ı yazar
  collectors/              programs, program_files, services, tasks, autoruns,
                           processes, runtimes, usage, fileinfo, pe
  analysis/
    graph.py               Graf kurulumu, çapalar, yayılım, sınıflandırma, dışa aktarma
    trust.py               Güven sinyalleri ve ağırlıkları
    runtime_map.py         Runtime grupları: kim sağlar, kim ihtiyaç duyar
    report.py              Terminal raporu
  ui/
    server.py              127.0.0.1, yalnızca GET sunucusu
    static/                index.html, app.js, style.css (dış kütüphane yok)
tests/                     Güvenlik denetimi, yol ayrıştırma, sınıflandırma kuralları, yerelleştirme, arayüz sunucusu
docs/assets/               Logo
```

## Geliştirme

```powershell
python -m unittest discover -s tests -t .   # 33 test, ağ yok, admin yok
python -m sysmap scan --analyze             # mevcut bilgisayarın gerçek taraması
python -m sysmap analyze                    # kuralları değiştirdikten sonra analizi yeniden çalıştırır
```

- **Yeni toplayıcılar** `reg.py` ya da `execs.run_ps_json` üzerinden okumalı ve güvenlik denetimini
  yeşil tutmalıdır. Bir PowerShell betiği, adı `_PS` ile biten modül düzeyinde bir sabittir; böylece
  denetim testi onu bulup kontrol edebilir.
- **Kural değişiklikleri** (güven ağırlıkları, runtime kalıpları, entegre bileşenler)
  `analysis/trust.py`, `analysis/runtime_map.py` ve `analysis/graph.py` içindedir. Her yeni kural
  için `tests/test_analysis.py`'ye bir durum ekleyin.
- **Arayüz**, derleme adımı olmayan düz HTML, CSS ve JavaScript'tir. Sunucu statik dosyaları her
  istekte okur; tarayıcıyı yenilemek değişiklikleri almaya yeter.
- **Kullanıcıya görünen metinler** koda doğrudan yazılmaz. Analiz ve CLI metinleri
  `sysmap/i18n.py` içinde, arayüz metinleri `app.js`'in başındaki `I18N` nesnesindedir. Her yeni
  anahtarı iki dilde de ekleyin; aksi halde yerelleştirme testleri başarısız olur.

## Yol haritası

Tamamlananlar: salt okunur toplayıcılar, komut satırı ve yük çözümleme, PE import analizi, .NET yama
ayrımıyla runtime eşleme, kullanım kanıtı, açıklamalı iki eksenli sınıflandırma, etki analizi, yerel
web arayüzü, İngilizce ve Türkçe.

Adaylar (başlanmadı, sıra sabit değil):

- **Snapshot karşılaştırma:** son taramadan beri ortaya çıkanlar (yeni servisler, görevler, açılış
  kayıtları, sürücüler). Kendi kendine kurulmuş bir şeyi fark etmek için en faydalı sinyal budur.
- Artık kurulu olmayan programlardan `ProgramData` ve `AppData` içinde kalan klasörler.
- Daha fazla açılış konumu: shell extension'lar, browser helper object'ler, Winsock sağlayıcıları.
- İmzalı sürüm ve tek dosyalık bir exe.

## Lisans

Henüz karar verilmedi. Şimdilik tüm hakları saklıdır.
