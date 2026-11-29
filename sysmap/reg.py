"""Registry'yi YALNIZCA okumak için yardımcılar (KEY_READ). Yazma fonksiyonu yoktur."""
import winreg

HIVES = {
    "HKLM": winreg.HKEY_LOCAL_MACHINE,
    "HKCU": winreg.HKEY_CURRENT_USER,
    "HKCR": winreg.HKEY_CLASSES_ROOT,
    "HKU": winreg.HKEY_USERS,
}
VIEW64 = winreg.KEY_WOW64_64KEY
VIEW32 = winreg.KEY_WOW64_32KEY


def _open(hive: str, path: str, view: int):
    return winreg.OpenKey(HIVES[hive], path, 0, winreg.KEY_READ | view)


def _conv(val, typ):
    if isinstance(val, bytes):
        return val.hex()
    return val


def read_values(hive: str, path: str, view: int = VIEW64):
    """Anahtardaki tüm değerleri dict olarak döndürür; anahtar yoksa None."""
    try:
        key = _open(hive, path, view)
    except OSError:
        return None
    out = {}
    with key:
        i = 0
        while True:
            try:
                name, val, typ = winreg.EnumValue(key, i)
            except OSError:
                break
            out[name] = _conv(val, typ)
            i += 1
    return out


def read_value(hive: str, path: str, name: str, view: int = VIEW64, default=None):
    try:
        with _open(hive, path, view) as key:
            val, typ = winreg.QueryValueEx(key, name)
            return _conv(val, typ)
    except OSError:
        return default


def subkeys(hive: str, path: str, view: int = VIEW64) -> list:
    try:
        key = _open(hive, path, view)
    except OSError:
        return []
    out = []
    with key:
        i = 0
        while True:
            try:
                out.append(winreg.EnumKey(key, i))
            except OSError:
                break
            i += 1
    return out
