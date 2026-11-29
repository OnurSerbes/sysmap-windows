"""Two-language message catalog (English / Turkish).

Analysis texts are stored in BOTH languages ({"en": ..., "tr": ...}) so the UI can switch language
without re-analyzing. CLI output uses the current language (see set_lang / detect_lang).
"""
import locale
import os
import string

LANGS = ("en", "tr")
_current = "en"

CATALOG = {
    # ---- classes ----
    "cls.system": {"en": "System / Windows core", "tr": "Sistem / Windows çekirdeği"},
    "cls.suspicious": {"en": "Suspicious", "tr": "Şüpheli"},
    "cls.orphan": {"en": "Orphan / leftover", "tr": "Yetim / kalıntı"},
    "cls.used": {"en": "In use", "tr": "Kullanılıyor"},
    "cls.required": {"en": "Required (dependency)", "tr": "Gerekli (bağımlılık)"},
    "cls.background": {"en": "Background / use unclear", "tr": "Arka planda / kullanım belirsiz"},
    "cls.unused": {"en": "Unused (candidate)", "tr": "Kullanılmıyor (aday)"},
    "cls.unknown": {"en": "Not enough data", "tr": "Yetersiz veri"},

    "advice.system": {"en": "Windows component. Leave it alone.", "tr": "Windows bileşeni. Dokunmayın."},
    "advice.suspicious": {"en": "Suspicious signals. Read the reasons and check the SHA256 with a scanning service.",
                          "tr": "Şüpheli sinyaller var. Gerekçeleri inceleyin, SHA256 ile bir tarama servisinde kontrol edin."},
    "advice.orphan": {"en": "Leftover entry whose target is gone. Cleaning it up is usually safe (make a restore point first).",
                      "tr": "Hedef dosyası olmayan kalıntı kayıt. Temizlenmesi genelde güvenlidir (önce yedek/geri yükleme noktası)."},
    "advice.used": {"en": "There is evidence that you use this.", "tr": "Kullanım kanıtı var."},
    "advice.required": {"en": "Things you use, or Windows components, depend on this. Do not remove it.",
                        "tr": "Kullanılan veya sistem öğeleri buna bağlı. Kaldırmayın."},
    "advice.background": {"en": "Runs in the background but there is no direct evidence of use. If you do not need it, disable it before removing it.",
                          "tr": "Arka planda çalışıyor ama doğrudan kullanım kanıtı yok. Gerekmiyorsa önce devre dışı bırakmayı düşünün."},
    "advice.unused": {"en": "No usage evidence and nothing in use depends on it. Removal candidate.",
                      "tr": "Kullanım kanıtı ve buna bağlı kullanılan bir öğe yok. Kaldırma adayı."},
    "advice.unknown": {"en": "Not enough data to decide.", "tr": "Karar için yeterli veri yok."},
    "advice.superseded": {"en": "Older .NET patch. A newer patch is installed, so removing this one is safe.",
                          "tr": "Eski .NET yaması. Yeni yaması kurulu olduğu için kaldırılması güvenlidir."},
    "advice.runtime_unused": {
        "en": "No dependency in use was found. Runtimes can be loaded indirectly by games and older programs through DLLs, so removal priority is low; it can be reinstalled if needed.",
        "tr": "Kullanımda olan bir bağımlısı bulunamadı. Ancak runtime'lar oyunlar/eski programlar tarafından DLL üzerinden dolaylı yüklenebilir. Kaldırma önceliği düşük; gerekirse yeniden kurulabilir."},

    # ---- trust reasons ----
    "trust.no_file_info": {"en": "No file information; trust could not be assessed", "tr": "Dosya bilgisi yok - güven değerlendirilemedi"},
    "trust.file_missing": {"en": "File is not on disk; trust could not be assessed", "tr": "Dosya diskte yok - güven değerlendirilemedi"},
    "trust.valid_sig": {"en": "Valid digital signature ({signer})", "tr": "Geçerli dijital imza ({signer})"},
    "trust.os_binary": {"en": "Windows operating system file (signed by Microsoft)", "tr": "Windows işletim sistemi dosyası (Microsoft imzalı)"},
    "trust.known_vendor": {"en": "Known publisher: {signer}", "tr": "Bilinen yayıncı: {signer}"},
    "trust.timestamped": {"en": "Signature is timestamped", "tr": "İmza zaman damgalı"},
    "trust.msix_unsigned": {"en": "File is unsigned but inside an MSIX package (signed at package level)",
                            "tr": "Dosya imzasız ama MSIX paketi içinde (paket düzeyinde imzalı)"},
    "trust.unsigned": {"en": "No digital signature", "tr": "Dijital imza yok"},
    "trust.hash_mismatch": {"en": "BROKEN SIGNATURE: the file was modified after it was signed",
                            "tr": "İMZA BOZUK: dosya imzalandıktan sonra değiştirilmiş"},
    "trust.unsupported_format": {"en": "File type does not support signatures (script etc.)", "tr": "İmza desteklenmeyen dosya türü (betik vb.)"},
    "trust.sig_unverified": {"en": "Signature could not be verified ({status})", "tr": "İmza doğrulanamadı ({status})"},
    "trust.sig_not_collected": {"en": "Signature information was not collected", "tr": "İmza bilgisi toplanmadı"},
    "loc.system": {"en": "In a system folder (System32/SysWOW64)", "tr": "Sistem klasöründe (System32/SysWOW64)"},
    "loc.windows": {"en": "In the Windows folder", "tr": "Windows klasöründe"},
    "loc.program_files": {"en": "Under Program Files (writing requires admin)", "tr": "Program Files altında (yönetici izni gerektiren konum)"},
    "loc.appx": {"en": "In an MSIX/Store package location", "tr": "MSIX/Store paketi konumunda"},
    "loc.programdata": {"en": "Under ProgramData (often writable by all users)", "tr": "ProgramData altında (genelde herkes yazabilir)"},
    "loc.user_appdata": {"en": "In the user's AppData folder (writable without admin)", "tr": "Kullanıcı AppData klasöründe (yönetici izni olmadan yazılabilir)"},
    "loc.temp": {"en": "In a temporary (Temp) folder", "tr": "Geçici (Temp) klasörde"},
    "loc.user_profile": {"en": "In the user profile folder (non-standard install)", "tr": "Kullanıcı profil klasöründe (standart dışı kurulum)"},
    "loc.other": {"en": "In a non-standard location (e.g. a folder at the drive root)", "tr": "Standart dışı konumda (örn. disk kökünde bir klasör)"},
    "trust.masquerade": {"en": "Imitates a system file name ({name}) but is not in a system folder",
                         "tr": "Sistem dosyası adını taklit ediyor ({name}) ama sistem klasöründe değil"},
    "trust.random_name": {"en": "Random-looking file name", "tr": "Rastgele görünen dosya adı"},
    "trust.no_version_info": {"en": "No version information (company/product name empty)", "tr": "Sürüm bilgisi yok (şirket/ürün adı boş)"},
    "trust.owned": {"en": "Belongs to a registered installed program: {owner}", "tr": "Kayıtlı bir kurulu programa ait: {owner}"},
    "flag.encoded_command": {"en": "Runs an encoded (obfuscated) PowerShell command (-enc)", "tr": "PowerShell kodlanmış (gizlenmiş) komut çalıştırıyor (-enc)"},
    "flag.hidden_window": {"en": "Runs in a hidden window", "tr": "Gizli pencerede çalışıyor"},
    "flag.download": {"en": "Downloads files or code from the internet", "tr": "İnternetten dosya/kod indiriyor"},
    "flag.inline_script": {"en": "Runs an inline script", "tr": "Satır içi betik çalıştırıyor"},
    "flag.remote_payload": {"en": "Runs remote (URL) content", "tr": "Uzak (URL) içerik çalıştırıyor"},
    "flag.remote_scriptlet": {"en": "Remote scriptlet via regsvr32 (known attack technique)", "tr": "regsvr32 ile uzak scriptlet (bilinen saldırı tekniği)"},
    "trust.host_writable": {"en": "Runs a file from a writable location via {host}", "tr": "{host} aracılığıyla yazılabilir konumdaki bir dosyayı çalıştırıyor"},
    "trust.hidden_task": {"en": "Hidden scheduled task", "tr": "Gizli zamanlanmış görev"},
    "trust.ifeo": {"en": "IFEO Debugger: when '{image}' starts, another program runs instead",
                   "tr": "IFEO Debugger: '{image}' açılınca bunun yerine başka program çalışır"},
    "trust.silent_exit": {"en": "SilentProcessExit monitor (persistence technique)", "tr": "SilentProcessExit izleyicisi (kalıcılık tekniği)"},
    "trust.appinit": {"en": "AppInit_DLLs: a DLL injected into every program", "tr": "AppInit_DLLs: her programa enjekte edilen DLL"},
    "trust.winlogon": {"en": "Winlogon {name} value is not the default: {value}", "tr": "Winlogon {name} değeri varsayılan değil: {value}"},
    "trust.wmi": {"en": "Persistent WMI subscription ({cls})", "tr": "WMI kalıcı abonelik ({cls})"},
    "trust.startup_disabled": {"en": "Disabled in Task Manager > Startup", "tr": "Görev Yöneticisi > Başlangıç'ta devre dışı"},
    "trust.unsigned_persistent": {"en": "Unsigned and persistent (registered as a service/driver)",
                                  "tr": "İmzasız ve sistemde kalıcı (servis/sürücü olarak kayıtlı)"},
    "trust.publisher_mismatch": {"en": "Publisher ('{publisher}') does not match the signer ('{signer}')",
                                 "tr": "Yayıncı ('{publisher}') ile imza sahibi ('{signer}') uyuşmuyor"},
    "trust.unsigned_count": {"en": "{unsigned} of {total} executables are unsigned", "tr": "{total} exe'den {unsigned} tanesi imzasız"},
    "trust.no_exe": {"en": "No executables found for this program; trust is limited to publisher information",
                     "tr": "Programa ait exe bulunamadı. Güven, yayıncı bilgisiyle sınırlı"},
    "trust.integrated": {"en": "Microsoft component integrated into Windows", "tr": "Windows ile entegre Microsoft bileşeni"},
    "appx.System": {"en": "Windows system package", "tr": "Windows sistem paketi"},
    "appx.Store": {"en": "Package signed by the Microsoft Store", "tr": "Microsoft Store imzalı paket"},
    "appx.Enterprise": {"en": "Enterprise-signed package", "tr": "Kurumsal imzalı paket"},
    "appx.Developer": {"en": "Developer-signed / sideloaded package", "tr": "Geliştirici imzalı / sideload paket"},
    "appx.None": {"en": "Unsigned package", "tr": "İmzasız paket"},
    "appx.other": {"en": "Signature kind: {kind}", "tr": "İmza türü: {kind}"},
    "rt.ships_with_windows": {"en": "Ships with Windows", "tr": "Windows ile gelen bileşen"},
    "rt.no_provider": {"en": "No installed program registers as the provider of this runtime (it may exist as system files, or be missing)",
                       "tr": "Bu runtime'ı sağlayan kurulu bir program kaydı bulunamadı (sistem dosyası olarak var olabilir ya da eksik olabilir)"},
    "rt.trust_from_provider": {"en": "Trust taken from the providing program's file", "tr": "Güven, runtime'ı sağlayan programın dosyasından alındı"},
    "rt.provider_not_inspected": {"en": "Provider files were not inspected (registered publisher: {publishers})",
                                  "tr": "Sağlayıcı dosyaları incelenmedi (yayıncı kaydı: {publishers})"},

    # ---- orphan ----
    "orphan.service_dll": {"en": "Service DLL is missing: {path}", "tr": "Servis DLL'i yok: {path}"},
    "orphan.target": {"en": "Launch target is missing: {path}", "tr": "Çalıştırdığı dosya yok: {path}"},
    "orphan.install_dir": {"en": "Registered install folder does not exist: {path}", "tr": "Kayıtlı kurulum klasörü yok: {path}"},
    "orphan.no_uninstaller": {"en": "Uninstaller and program folder not found (leftover entry)",
                              "tr": "Kaldırıcı dosyası ve program klasörü bulunamadı (kalıntı kayıt)"},

    # ---- necessity ----
    "anchor.core": {"en": "Windows component", "tr": "Windows bileşeni"},
    "anchor.integrated": {"en": "Microsoft component integrated into Windows", "tr": "Windows ile entegre Microsoft bileşeni"},
    "anchor.keep": {"en": "On the keep list (sysmap.config.json > keep)", "tr": "Koruma listesinde (sysmap.config.json > keep)"},
    "anchor.used": {"en": "In use: last used {days} days ago ({sources})", "tr": "Kullanılıyor: son kullanım {days} gün önce ({sources})"},
    "anchor.running": {"en": "Running in the user session now (not autostarted)", "tr": "Şu an kullanıcı oturumunda çalışıyor (otomatik başlatılmamış)"},
    "anchor.hardware": {"en": "Driver loaded and running (hardware in use)", "tr": "Sürücü yüklü ve çalışıyor (donanım kullanımda)"},
    "nec.required": {"en": "'{root}' depends on this ({why})", "tr": "'{root}' buna bağlı ({why})"},
    "nec.component": {"en": "Part of '{program}', which is in use", "tr": "Kullanılan '{program}' programının parçası"},
    "nec.background": {"en": "Used by '{root}', which runs in the background", "tr": "Arka planda çalışan '{root}' kullanıyor"},
    "nec.superseded": {"en": "Older patch: {newest} is installed for {group}. .NET apps roll forward to the newest patch automatically",
                       "tr": "Eski yama: {group} için daha yeni {newest} kurulu. .NET uygulamaları otomatik olarak en yeni yamayı kullanır"},
    "nec.hidden_component": {"en": "Hidden sub-component (not shown in Programs and Features); comes and goes with its parent bundle",
                             "tr": "Gizli alt bileşen (Programlar ve Özellikler'de görünmez). Ana paketiyle birlikte gelir/gider"},
    "nec.no_files": {"en": "Program files not found; no usage evidence could be collected",
                     "tr": "Program dosyaları bulunamadı; kullanım kanıtı toplanamadı"},
    "nec.rt_users_unused": {"en": "{count} files use this, but none of them is in use", "tr": "{count} dosya bunu kullanıyor ama hiçbiri kullanımda değil"},
    "nec.rt_no_users": {"en": "No file using this was found", "tr": "Bunu kullanan bir dosya bulunamadı"},
    "nec.provider_unused": {"en": "No program in use was found that uses the runtime it provides ({runtimes})",
                            "tr": "Sağladığı runtime'ı ({runtimes}) kullanan, kullanımda olan bir program bulunamadı"},

    # ---- report ----
    "rep.header": {"en": "Analysis: snapshot {ts}  |  admin: {admin}", "tr": "Analiz: snapshot {ts}  |  admin: {admin}"},
    "rep.yes": {"en": "yes", "tr": "evet"},
    "rep.no": {"en": "no", "tr": "hayır"},
    "rep.type": {"en": "Type", "tr": "Tür"},
    "rep.hidden_note": {"en": "(Programs > unknown includes {n} hidden MSI sub-components; they come with their parent bundles)",
                        "tr": "(Programlar > bilinmiyor içinde {n} gizli MSI alt bileşeni var; ana paketleriyle birlikte gelirler)"},
    "rep.suspicious": {"en": "SUSPICIOUS ({n}) — low trust score, with reasons", "tr": "ŞÜPHELİ ({n}) — güven puanı düşük, gerekçeler"},
    "rep.why": {"en": "why", "tr": "neden"},
    "rep.necessity": {"en": "necessity", "tr": "gereklilik"},
    "rep.orphans": {"en": "ORPHANS / LEFTOVERS ({n})", "tr": "YETİM / KALINTI ({n})"},
    "rep.unused": {"en": "UNUSED PROGRAMS (removal candidates, {n})", "tr": "KULLANILMAYAN PROGRAMLAR (kaldırma adayı, {n})"},
    "rep.background": {"en": "RUNNING IN THE BACKGROUND, USE UNCLEAR ({n})", "tr": "ARKA PLANDA ÇALIŞIP KULLANIMI BELİRSİZ ({n})"},
    "rep.runtimes": {"en": "RUNTIMES ({n})", "tr": "RUNTIME'LAR ({n})"},
    "rep.used_by_files": {"en": "used by {n:>3} files", "tr": "kullanan dosya: {n:>3}"},
    "rep.eg": {"en": "(e.g. {x})", "tr": "(örn. {x})"},
    "short.system": {"en": "system", "tr": "sistem"}, "short.suspicious": {"en": "SUSPICIOUS", "tr": "ŞÜPHELİ"},
    "short.orphan": {"en": "orphan", "tr": "yetim"}, "short.used": {"en": "in use", "tr": "kullanılıyor"},
    "short.required": {"en": "required", "tr": "gerekli"}, "short.background": {"en": "background", "tr": "arka plan"},
    "short.unused": {"en": "unused", "tr": "kullanılmıyor"}, "short.unknown": {"en": "unknown", "tr": "bilinmiyor"},
    "type.program": {"en": "Programs", "tr": "Programlar"}, "type.appx": {"en": "Store/Appx", "tr": "Store/Appx"},
    "type.service": {"en": "Services", "tr": "Servisler"}, "type.driver": {"en": "Drivers", "tr": "Sürücüler"},
    "type.task": {"en": "Scheduled tasks", "tr": "Görevler"}, "type.autorun": {"en": "Autostart", "tr": "Açılışta çalışanlar"},
    "type.runtime": {"en": "Runtimes", "tr": "Runtime'lar"}, "type.file": {"en": "Files", "tr": "Dosyalar"},

    # ---- CLI / scan ----
    "cli.scanning": {"en": "[{key}] scanning...", "tr": "[{key}] taranıyor..."},
    "cli.records": {"en": "  {n} records ({t} s)", "tr": "  {n} kayıt ({t} sn)"},
    "cli.collector_error": {"en": "  ! {key} failed: {err}", "tr": "  ! {key} hatası: {err}"},
    "cli.program_dirs": {"en": "[program folders] listing executables...", "tr": "[program klasörleri] exe'ler listeleniyor..."},
    "cli.exe_count": {"en": "  {n} executables", "tr": "  {n} exe"},
    "cli.pe": {"en": "[pe] reading import tables...", "tr": "[pe] import tabloları okunuyor..."},
    "cli.sig_progress": {"en": "  signatures/version: {i}/{n}", "tr": "  imza/sürüm: {i}/{n}"},
    "cli.hash_progress": {"en": "  hash: {i}/{n}", "tr": "  hash: {i}/{n}"},
    "cli.snapshot_saved": {"en": "Snapshot saved: {path}", "tr": "Snapshot kaydedildi: {path}"},
    "cli.analysis_saved": {"en": "Analysis saved: {path}  ({nodes} nodes, {edges} edges)",
                           "tr": "Analiz kaydedildi: {path}  ({nodes} düğüm, {edges} kenar)"},
    "cli.old_schema": {"en": "! This snapshot uses an old schema (no usage evidence / PE data). A new 'scan' is recommended.",
                       "tr": "! Bu snapshot eski şemada (kullanım kanıtı/PE verisi yok). Yeniden 'scan' önerilir."},
    "cli.no_snapshot": {"en": "No snapshot found. Run first: python -m sysmap scan", "tr": "Snapshot bulunamadı. Önce: python -m sysmap scan"},
    "cli.ui_running": {"en": "sysmap UI: {url}   (Ctrl+C to stop)", "tr": "sysmap arayüzü: {url}   (durdurmak için Ctrl+C)"},
    "cli.ui_data_dir": {"en": "Data folder: {path}", "tr": "Veri klasörü: {path}"},
    "sum.admin": {"en": "Admin mode: {v}", "tr": "Yönetici modu: {v}"},
    "sum.admin_yes": {"en": "YES", "tr": "EVET"},
    "sum.admin_no": {"en": "NO (some data may be missing)", "tr": "HAYIR (bazı veriler eksik olabilir)"},
    "sum.line1": {"en": "Programs: {p} | Appx: {a} | Services: {s} | Drivers: {d}", "tr": "Programlar: {p} | Appx: {a} | Servisler: {s} | Sürücüler: {d}"},
    "sum.line2": {"en": "Tasks: {t} | Autostart: {au} | Processes: {pr} | Runtimes: {r}", "tr": "Görevler: {t} | Autorun: {au} | Süreçler: {pr} | Runtime: {r}"},
    "sum.files": {"en": "Files inspected: {n}", "tr": "İncelenen dosya: {n}"},
    "sum.sig": {"en": "  Signature status: {v}", "tr": "  İmza durumu: {v}"},
    "sum.loc": {"en": "  Location: {v}", "tr": "  Konum: {v}"},
    "sum.missing": {"en": "Services/tasks/autostarts with a missing target: {n}", "tr": "Hedef dosyası bulunamayan servis/görev/autorun: {n}"},
    "sum.flagged": {"en": "Notable autostart commands:", "tr": "Dikkat çeken autorun komutları:"},
    "sum.errors": {"en": "Collector errors: {n} -> {v}", "tr": "Toplayıcı hataları: {n} -> {v}"},
}


def _fields(s):
    return {f for _, f, _, _ in string.Formatter().parse(s) if f}


def T(key: str, **kw) -> dict:
    """Localized text in all languages. Params may themselves be localized dicts."""
    entry = CATALOG[key]
    out = {}
    for lang in LANGS:
        params = {k: (v.get(lang, v.get("en")) if isinstance(v, dict) else v) for k, v in kw.items()}
        out[lang] = entry[lang].format(**params)
    return out


def tx(v, lang: str = None) -> str:
    """Pick one language from a localized value; plain strings pass through."""
    lang = lang or _current
    if isinstance(v, dict) and ("en" in v or "tr" in v):
        return v.get(lang) or v.get("en") or ""
    return "" if v is None else str(v)


def set_lang(lang: str) -> None:
    global _current
    _current = lang if lang in LANGS else "en"


def get_lang() -> str:
    return _current


def msg(key: str, **kw) -> str:
    return tx(T(key, **kw), _current)


def detect_lang(cfg_lang: str = None) -> str:
    """--lang > SYSMAP_LANG > config 'lang' > system locale (Turkish -> tr) > en."""
    for cand in (os.environ.get("SYSMAP_LANG"), cfg_lang):
        if cand and cand.lower() in LANGS:
            return cand.lower()
    try:
        loc = (locale.getlocale()[0] or "") + " " + (os.environ.get("LANG") or "")
    except ValueError:
        loc = ""
    return "tr" if ("turk" in loc.lower() or loc.lower().startswith("tr")) else "en"
