"""Analisi in SOLA LETTURA delle chiavi anomale in HKEY_CLASSES_ROOT.

Classifica le chiavi che seguono `zune` (e in generale quelle con caratteri
non ASCII) in tre categorie:

  A  nome decodificabile (mojibake reversibile)
  B  nome illeggibile, ma attribuibile tramite CLSID o struttura
  C  spazzatura di memoria / puntatore non inizializzato

Usa solo la libreria standard. Ogni chiave viene aperta con KEY_READ;
lo script non chiama mai funzioni di scrittura o cancellazione del Registro.

Uso:  python analizza_chiavi_hkcr.py
Output: tabella a schermo + hkcr_report.json nella cartella corrente
(percorso del profilo e nome utente vengono sostituiti da segnaposto).
"""

import datetime
import json
import math
import re
import string
import sys
import os
import winreg

REPORT = "hkcr_report.json"
GUID_RE = re.compile(r"\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}")
KNOWN = ["VideoLAN", "VLC", "National", "NI", "ActiveX", "Plugin", "Control", "Document",
         "Application", "Class", "Type", "File", "Shell", "Microsoft", "Adobe", "Autodesk"]
PRINTABLE = set(string.printable) - set("\t\n\r\x0b\x0c")
READ = winreg.KEY_READ
VIEWS = [("64-bit", winreg.KEY_WOW64_64KEY), ("32-bit", winreg.KEY_WOW64_32KEY)]

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")


# ---------------------------------------------------------------- privacy
_PROFILE = os.environ.get("USERPROFILE", "")
_USER = os.environ.get("USERNAME", "")


def redact(obj):
    """Toglie dal report percorso del profilo e nome utente."""
    if isinstance(obj, str):
        if _PROFILE:
            obj = re.sub(re.escape(_PROFILE), "%USERPROFILE%", obj, flags=re.I)
        if _USER and len(_USER) > 2:
            obj = re.sub(r"\b" + re.escape(_USER) + r"\b", "<user>", obj, flags=re.I)
        return obj
    if isinstance(obj, list):
        return [redact(x) for x in obj]
    if isinstance(obj, dict):
        return {redact(k): redact(v) for k, v in obj.items()}
    return obj


# ---------------------------------------------------------------- lettura sicura
def open_key(root, path, view=0):
    try:
        return winreg.OpenKey(root, path, 0, READ | view)
    except OSError:
        return None


def default_value(root, path, view=0):
    k = open_key(root, path, view)
    if not k:
        return None
    try:
        return winreg.QueryValueEx(k, "")[0]
    except OSError:
        return None
    finally:
        winreg.CloseKey(k)


def filetime_to_iso(ft):
    if not ft:
        return None
    return (datetime.datetime(1601, 1, 1) + datetime.timedelta(microseconds=ft // 10)).isoformat() + "Z"


def describe_key(root, path, view=0, depth=0, max_depth=2):
    """Valori, sottochiavi e data di ultima scrittura (tutto in lettura)."""
    k = open_key(root, path, view)
    if not k:
        return None
    try:
        n_sub, n_val, ft = winreg.QueryInfoKey(k)
        values = []
        for i in range(n_val):
            name, data, typ = winreg.EnumValue(k, i)
            if isinstance(data, bytes):
                preview = data[:64].hex()
            else:
                preview = data if not isinstance(data, str) else data[:300]
            values.append({"name": name or "(Default)", "type": typ, "data": preview})
        subs = [winreg.EnumKey(k, i) for i in range(n_sub)]
    finally:
        winreg.CloseKey(k)
    node = {"last_write_utc": filetime_to_iso(ft), "values": values, "subkeys": {}}
    if depth < max_depth:
        for s in subs:
            node["subkeys"][s] = describe_key(root, path + "\\" + s, view, depth + 1, max_depth)
    else:
        node["subkeys"] = {s: "..." for s in subs}
    return node


# ---------------------------------------------------------------- decodifiche
def utf16le(s):
    return s.encode("utf-16le", errors="surrogatepass")


def mixed_narrow(s):
    """Stringa ANSI scritta come se fosse UTF-16: unità < 0x80 restano un byte,
    le altre si spezzano nei due byte originali (caso tipico VLC)."""
    out = bytearray()
    for ch in s:
        cu = ord(ch)
        if cu < 0x80:
            out.append(cu)
        else:
            out += cu.to_bytes(2, "little") if cu <= 0xFFFF else ch.encode("utf-16le", "surrogatepass")
    return bytes(out)


def candidates(s):
    raw = utf16le(s)
    swapped = bytes(b for i in range(0, len(raw) - 1, 2) for b in (raw[i + 1], raw[i]))
    yield "utf16le", raw
    yield "utf16be(swap)", swapped
    yield "shift+1", raw[1:]
    yield "misto-narrow", mixed_narrow(s)


def decode_all(b):
    out = {}
    for enc in ("ascii", "cp1252", "utf-8"):
        try:
            out[enc] = b.decode(enc)
        except UnicodeDecodeError:
            out[enc] = None
    return out


def score(text):
    if not text:
        return 0.0, 0.0
    t = text.rstrip("\x00")
    if not t:
        return 0.0, 0.0
    printable = sum(c in PRINTABLE for c in t) / len(t)
    bonus = 0.0
    bonus += 0.05 * min(t.count("."), 3)
    bonus += 0.03 * (any(c.isdigit() for c in t))
    bonus += 0.2 * sum(1 for w in KNOWN if w.lower() in t.lower())
    if "\x00" in t:
        bonus -= 0.1
    return printable, printable + bonus


def best_decoding(s):
    best = None
    for variant, b in candidates(s):
        for enc, txt in decode_all(b).items():
            pr, sc = score(txt)
            if best is None or sc > best["score"]:
                best = {"variant": variant, "encoding": enc, "text": txt.rstrip("\x00") if txt else txt,
                        "printable_ratio": round(pr, 3), "score": round(sc, 3)}
    return best


def entropy(b):
    if not b:
        return 0.0
    freq = {x: b.count(x) for x in set(b)}
    return -sum(c / len(b) * math.log2(c / len(b)) for c in freq.values())


def is_readable(d):
    t = d["text"] or ""
    return d["printable_ratio"] >= 0.75 and len(t) >= 4 and "\x00" not in t and sum(c.isalpha() for c in t) >= 3


# ---------------------------------------------------------------- CLSID
def resolve_clsid(guid):
    for label, path in (("CLSID", "CLSID\\" + guid), ("WOW6432Node\\CLSID", "WOW6432Node\\CLSID\\" + guid)):
        k = open_key(winreg.HKEY_CLASSES_ROOT, path)
        if not k:
            continue
        winreg.CloseKey(k)
        info = {"branch": label, "default": default_value(winreg.HKEY_CLASSES_ROOT, path)}
        for sub in ("ProgID", "VersionIndependentProgID", "InprocServer32", "LocalServer32", "TypeLib"):
            info[sub] = default_value(winreg.HKEY_CLASSES_ROOT, path + "\\" + sub)
        return info
    return None


def structural_clues(name):
    clues = {}
    for sub in ("", "CLSID", "CurVer", "TypeLib", "shell", "DefaultIcon", "shell\\open\\command"):
        v = default_value(winreg.HKEY_CLASSES_ROOT, name + ("\\" + sub if sub else ""))
        if v is not None:
            clues[sub or "(Default)"] = v
    guids = sorted({g.upper() for v in clues.values() if isinstance(v, str) for g in GUID_RE.findall(v)})
    resolved = {g: resolve_clsid(g) for g in guids}
    return clues, resolved


def hive_locations(name):
    """In quale hive vive davvero la chiave (HKCR è una vista unita)."""
    where = []
    for label, root, path in (("HKLM\\SOFTWARE\\Classes", winreg.HKEY_LOCAL_MACHINE, "SOFTWARE\\Classes\\" + name),
                              ("HKCU\\Software\\Classes", winreg.HKEY_CURRENT_USER, "Software\\Classes\\" + name)):
        for vlabel, view in VIEWS:
            k = open_key(root, path, view)
            if k:
                winreg.CloseKey(k)
                where.append(f"{label} ({vlabel})")
    return sorted(set(where))


def twin_extensions(last_write_iso, tolerance_ms=5):
    """Estensioni legittime (.xxx) in HKCU\\Software\\Classes scritte nello stesso istante:
    indicano l'operazione 'Apri con' che ha creato anche la chiave corrotta."""
    if not last_write_iso:
        return []
    target = datetime.datetime.fromisoformat(last_write_iso.rstrip("Z"))
    found = []
    k = open_key(winreg.HKEY_CURRENT_USER, "Software\\Classes")
    if not k:
        return found
    try:
        i = 0
        while True:
            try:
                n = winreg.EnumKey(k, i)
            except OSError:
                break
            i += 1
            if not n.startswith("."):
                continue
            sub = open_key(winreg.HKEY_CURRENT_USER, "Software\\Classes\\" + n)
            if not sub:
                continue
            ft = winreg.QueryInfoKey(sub)[2]
            winreg.CloseKey(sub)
            when = datetime.datetime.fromisoformat(filetime_to_iso(ft).rstrip("Z"))
            if abs((when - target).total_seconds()) * 1000 <= tolerance_ms:
                found.append(n)
    finally:
        winreg.CloseKey(k)
    return found


def handler_command(progid):
    for sub in ("shell\\open\\command", "shell\\edit\\command"):
        v = default_value(winreg.HKEY_CLASSES_ROOT, progid + "\\" + sub)
        if v:
            return v
    return None


def pointer_hints(b):
    """Legge i byte come DWORD little-endian: utile per riconoscere puntatori a 32 bit."""
    dwords = [int.from_bytes(b[i:i + 4], "little") for i in range(0, len(b) - 3, 2)]
    return [f"0x{d:08X}" for d in dwords][:8]


# ---------------------------------------------------------------- main
def main():
    root = winreg.HKEY_CLASSES_ROOT
    with winreg.OpenKey(root, "", 0, READ) as k:
        names = []
        i = 0
        while True:
            try:
                names.append(winreg.EnumKey(k, i))
            except OSError:
                break
            i += 1
    try:
        start = next(i for i, n in enumerate(names) if n.lower() == "zune") + 1
        # Names made only of control characters sort before every letter,
        # so they never appear after 'zune': add any non-printable name too.
        early = [n for n in names[:start] if re.search(r"[^\x20-\x7E]", n)]
        targets = early + names[start:]
        how = "chiavi successive a 'zune' e chiavi con caratteri non stampabili"
    except StopIteration:
        targets = [n for n in names if re.search(r"[^\x20-\x7E]", n)]
        how = "chiavi con caratteri non ASCII ('zune' non trovata)"

    rows = []
    for name in targets:
        raw = utf16le(name)
        dec = best_decoding(name)
        clues, resolved = structural_clues(name)
        default_dec = None
        if isinstance(clues.get("(Default)"), str):
            dd = best_decoding(clues["(Default)"])
            default_dec = dd["text"] if is_readable(dd) else None
        software = None
        for g, info in resolved.items():
            if info:
                software = f"{info.get('default') or '?'} | {info.get('InprocServer32') or info.get('LocalServer32') or 'nessun server'} | CLSID {g}"
                break
            software = f"CLSID {g} non registrato"
        twins, handler = [], None
        if not is_readable(dec) and isinstance(clues.get("(Default)"), str):
            progid = clues["(Default)"]
            handler = handler_command(progid)
            twins = twin_extensions(((describe_key(root, name, max_depth=0) or {}).get("last_write_utc")))
            if handler:
                software = f"{progid} -> {handler}" + (f" | creata insieme a {', '.join(twins)}" if twins else "")
        if name.startswith("{") and GUID_RE.fullmatch(name):
            cat = "A"
            dec = dict(dec, text=name, note="nome GUID valido, non corrotto")
            software = (default_value(root, name + "\\ProgID") or software)
        elif is_readable(dec):
            cat = "A"
        elif any(resolved.values()) or default_dec or handler:
            cat = "B"
        else:
            cat = "C"
        label = {"A": "A - Decodificabile",
                 "B": "B - Attribuita via CLSID/struttura",
                 "C": "C - Spazzatura di memoria / puntatore non inizializzato (irreversibile)"}[cat]
        rows.append({
            "category": cat, "category_label": label, "raw_name": name,
            "raw_codepoints": [f"U+{ord(c):04X}" for c in name],
            "hex_utf16le": raw.hex().upper(), "entropy_bits_per_byte": round(entropy(raw), 3),
            "control_chars": any(ord(c) < 0x20 for c in name),
            "best_decoding": dec, "decoded_text": dec["text"] if cat == "A" else None,
            "default_value_decoded": default_dec, "structure": clues, "clsid_resolution": resolved,
            "software": software or default_dec, "hives": hive_locations(name),
            "dword_le_hints": pointer_hints(raw), "twin_extensions": twins, "handler_command": handler,
            "key_dump": describe_key(root, name),
        })

    rows = redact(rows)
    rows.sort(key=lambda r: (r["category"], r["raw_name"]))
    print(f"Analizzate {len(rows)} {how}. Nessuna scrittura sul Registro.\n")
    print(f"{'#':>2} | Cat | {'Nome raw':<14} | {'Hex UTF-16LE':<44} | {'Decodificato':<22} | Software/CLSID | Hive | Ultima scrittura")
    print("-" * 160)
    for i, r in enumerate(rows, 1):
        shown = "".join(c if c.isprintable() else "·" for c in r["raw_name"])
        when = (r["key_dump"] or {}).get("last_write_utc")
        print(f"{i:>2} | {r['category']:^3} | {shown:<14} | {r['hex_utf16le'][:44]:<44} | "
              f"{(r['decoded_text'] or 'N/A')[:22]:<22} | {(r['software'] or 'N/A')[:60]} | "
              f"{', '.join(r['hives']) or '?'} | {when}")
    with open(REPORT, "w", encoding="utf-8") as f:
        json.dump({"generated_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(), "selection": how,
                   "read_only": True, "keys": rows}, f, ensure_ascii=False, indent=2)
    print(f"\nReport completo: {REPORT}")


if __name__ == "__main__":
    main()
