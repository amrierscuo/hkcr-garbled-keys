# HKCR garbled keys

A catalog of strange key names found in `HKEY_CLASSES_ROOT` on Windows (CJK-looking text, symbols, control characters), with a **read-only** Python script that classifies them and, where possible, finds the program that created them.

These keys usually sort at the end of `HKEY_CLASSES_ROOT`, after `zune`, because their names start with code points above ASCII. A name made only of control characters sorts at the top instead, before every letter.

## How they look in Registry Editor

![Garbled key names at the end of HKEY_CLASSES_ROOT in Registry Editor](docs/regedit-garbled-keys.png)

Registry Editor shows these keys at the bottom of `HKEY_CLASSES_ROOT`. The names render as CJK characters, symbols and stray Latin letters. The one with subkeys and the `.2` suffix is `VideoLAN.VLCPlugin.2` (category A); the others are the category B keys listed below.

## Categories

| Category | Meaning | Example |
| --- | --- | --- |
| A | The name decodes to readable text (reversible mojibake), or is a valid name | `楖敤䱯乁嘮䍌汐杵湩.2` = `VideoLAN.VLCPlugin.2` |
| B | The name cannot be decoded, but the origin is certain from the key's contents, CLSID or timestamps | garbled keys pointing to `xml_auto_file` |
| C | No readable name and no resolvable content: memory garbage | none found so far |

See [catalog/known_keys.json](catalog/known_keys.json) for the verified patterns and their sources.

## Main finding: "Open with" leaves garbage extension keys

Garbled keys whose `(Default)` value is `<ext>_auto_file` (for example `xml_auto_file`) have the **same last-write time, to the microsecond,** as the legitimate `.xml` key and its `xml_auto_file` ProgID. They were written in the same *Open with → Always use this app* operation, with uninitialized memory used as the extension name. The name cannot be recovered, but the program is known from `<ext>_auto_file\shell\open\command`.

The script checks this automatically: for every unreadable key it looks for extension keys in `HKCU\Software\Classes` written within 5 ms.

## Classified keys

The 12 garbled keys analyzed so far, all in `HKCU\Software\Classes`. Each one has only a `(Default)` value and no subkeys. Non-printable characters are shown as `\uXXXX`.

| # | Name as shown | Bytes (UTF-16LE hex) | `(Default)` | Written together with | Handler | Category |
| ---: | --- | --- | --- | --- | --- | :---: |
| 1 | `즅ƒ` | `85C99201` | `xml_auto_file` | `.xml` | Notepad++ | B |
| 2 | `È즅ƒ` | `C80085C99201` | `xml_auto_file` | `.xml` | Notepad++ | B |
| 3 | `雐즅ƒ` | `D09685C99201` | `xml_auto_file` | `.xml` | Notepad++ | B |
| 4 | `佐삮ƒ` | `504FAEC09201` | `xml_auto_file` | `.xml` | Notepad++ | B |
| 5 | `䂀袐즅ƒ` | `8040908885C99201` | `xml_auto_file` | `.xml` | Notepad++ | B |
| 6 | `㬽싀\u0E00耀䦐뱣ƒ` | `3D3BC0C2000E0080904963BC9201` | `xml_auto_file` | `.xml` | Notepad++ | B |
| 7 | `㬳싂ༀ退ď䂀` | `333BC2C2000F00900F018040` | `xml_auto_file` | `.xml` | Notepad++ | B |
| 8 | `ꏧ嗽搀蠀\u000A` | `E7A3FD55006400880A00` | `md_auto_file` | `.md` | Notepad++ | B |
| 9 | `ꏸ嗼攀蠀╰\uEC39ʏ` | `F8A3FC5500650088702539EC8F02` | `md_auto_file` | `.md` | Notepad++ | B |
| 10 | `ꏹ嗻昀耀E` | `F9A3FB55006600804500` | `md_auto_file` | `.md` | Notepad++ | B |
| 11 | `앩Ǧ` | `69C5E601` | `dat_auto_file` | `.dat` | NBT Studio | B |
| 12 | `\u0007` | `0700` | `md_auto_file` | not checked | Notepad++ | B |

Two more keys appear after `zune` but are not garbage:

| Name | Decoded | Origin | Category |
| --- | --- | --- | :---: |
| `楖敤䱯乁嘮䍌汐杵湩.2` | `VideoLAN.VLCPlugin.2` | VLC ActiveX plugin, CLSID `{9BE31822-FDAD-461B-AD51-BE1D1C159921}`, `axvlc.dll` | A |
| `{2C256447-3F0D-4CBB-9D12-575BB20CDA0A}` | valid GUID | Windows Error Reporting, `FaultrepElevatedDataCollection` | A |

## Usage

It requires Python 3.9+ on Windows, standard library only.

```powershell
python tools/analyze_hkcr.py
```

It prints a summary table and writes `hkcr_report.json` in the current folder. In the report the profile path becomes `%USERPROFILE%` and the user name becomes `<user>`. Review the report before sharing it anyway.

The script only opens keys with `KEY_READ`. It never writes or deletes anything in the registry.

## Removing keys

Not done by the script. If you decide to remove a category B key, export it first:

```powershell
reg export "HKCU\Software\Classes\<key name>" backup.reg
```

Keys under `HKLM` (such as the VLC ones) belong to installed software; leave them unless you uninstall that software.

## Contributing

New patterns are welcome. Add an entry to `catalog/known_keys.json` with the hex bytes of the name (`hex_utf16le`), the `(Default)` value, the program and the evidence. Do not include user names, paths from your profile, machine names or timestamps.

## License

MIT
