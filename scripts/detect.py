#!/usr/bin/env python3
"""阶段 1：零 Token 侦察。PE 指纹 / 资源 / 版本信息 / 导入表 / 字符串，输出 report/detect.json。"""
import hashlib
import json
import os
import re
import sys

TARGET_DIR = sys.argv[1] if len(sys.argv) > 1 else "target"
OUT_DIR = sys.argv[2] if len(sys.argv) > 2 else "report"

PE_MAGIC = {0x10b: "PE32", 0x20b: "PE32+"}
MACHINES = {0x14c: "i386", 0x8664: "amd64", 0x1c0: "arm", 0xaa64: "arm64"}
SUBSYSTEMS = {1: "native", 2: "gui", 3: "console", 9: "windows-ce", 10: "efi"}

# 敏感 Win32 API 锚点：命中的函数大概率是业务逻辑入口
API_ANCHORS = {
    "network": ["WinHttpSendRequest", "WinHttpOpen", "InternetOpenW", "InternetOpenUrlW",
                "HttpSendRequestW", "socket", "connect", "send", "recv", "WSAStartup"],
    "registry": ["RegOpenKeyExW", "RegSetValueExW", "RegQueryValueExW", "RegCreateKeyExW"],
    "file": ["CreateFileW", "ReadFile", "WriteFile", "CreateDirectoryW", "FindFirstFileW",
             "MoveFileW", "CopyFileW", "DeleteFileW", "SetFilePointer"],
    "process": ["CreateProcessW", "ShellExecuteW", "WinExec", "OpenProcess", "TerminateProcess"],
    "memory_hook": ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread",
                    "SetWindowsHookExW", "ReadProcessMemory"],
    "ui": ["CreateWindowExW", "DialogBoxParamW", "GetDlgItem", "SetWindowTextW",
           "SendMessageW", "PostMessageW", "MessageBoxW", "CreateDialogParamW"],
    "crypto": ["CryptEncrypt", "CryptDecrypt", "CryptHashData", "MD5Init", "SystemFunction"],
    "module": ["LoadLibraryW", "GetProcAddress", "GetModuleFileNameW", "FreeLibrary"],
    "thread": ["CreateThread", "WaitForSingleObject", "SetTimer", "_beginthread"],
    "resource": ["LoadResource", "FindResourceW", "SizeofResource", "LockResource"],
    "com": ["CoInitialize", "CoCreateInstance", "OleInitialize", "VariantInit"],
    "gdi": ["CreateCompatibleDC", "BitBlt", "StretchBlt", "LoadImageW", "TransparentBlt"],
}

STR_RE = re.compile(rb"[\x20-\x7e]{4,}")
UST_RE = re.compile(rb"(?:[\x20-\x7e]\x00){4,}")


def sha256_of(path, limit=None):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def extract_strings(data, cap=4000):
    out = []
    seen = set()
    for m in STR_RE.finditer(data):
        s = m.group().decode("latin-1")
        if s not in seen:
            seen.add(s)
            out.append({"enc": "ascii", "s": s})
        if len(out) >= cap:
            break
    for m in UST_RE.finditer(data):
        s = m.group().decode("utf-16-le", "ignore")
        s = s.strip("\x00")
        if len(s) >= 4 and s not in seen:
            seen.add(s)
            out.append({"enc": "utf16", "s": s})
        if len(out) >= cap * 2:
            break
    return out


def guess_compiler(data, pe):
    """基于特征字符串与节名猜编译器/语言，只做有证据的猜测。"""
    hits = []
    low = data[:2 << 20].lower()
    if b"borland" in low or b"delphi" in low or b"embarcadero" in low:
        hits.append("Delphi/Borland")
    if b".net" in low and b"mscoree" in low:
        hits.append(".NET")
    if b"go build id" in low or b"go1." in low:
        hits.append("Go")
    if b"rustc" in low or b"/rustc/" in low:
        hits.append("Rust")
    if b"python" in low and b"pyinstaller" in low:
        hits.append("Python/PyInstaller")
    if b"autoit" in low:
        hits.append("AutoIt")
    if b"easy language" in low or b"\xd2\xd7\xd3\xef\xd1\xd4" in low:
        hits.append("易语言(疑似)")
    if b"nsis" in low:
        hits.append("NSIS 安装器")
    if b"inno setup" in low:
        hits.append("Inno Setup 安装器")
    for sec in pe.get("sections", []):
        n = sec["name"].lower()
        if n in (".themida", ".vmp0", ".vmp1", ".enigma1", ".enigma2", ".aspack", ".upx0", ".upx1"):
            hits.append("加壳: " + sec["name"])
    if pe.get("linker_major"):
        hits.append("linker %d.%d" % (pe["linker_major"], pe["linker_minor"]))
    return sorted(set(hits))


def analyze(path):
    import pefile  # 延迟导入，缺依赖时给出明确报错

    data = open(path, "rb").read()
    info = {
        "file": os.path.basename(path),
        "size": len(data),
        "sha256": sha256_of(path),
        "md5": hashlib.md5(data).hexdigest(),
    }
    try:
        pe = pefile.PE(data=data, fast_load=True)
        pe.parse_data_directories(directories=[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"],
        ])
        fh = pe.FILE_HEADER
        oh = pe.OPTIONAL_HEADER
        meta = {
            "machine": MACHINES.get(fh.Machine, hex(fh.Machine)),
            "magic": PE_MAGIC.get(oh.Magic, hex(oh.Magic)),
            "subsystem": SUBSYSTEMS.get(oh.Subsystem, str(oh.Subsystem)),
            "timestamp": fh.TimeDateStamp,
            "linker_major": oh.MajorLinkerVersion,
            "linker_minor": oh.MinorLinkerVersion,
            "image_base": hex(oh.ImageBase),
            "entrypoint": hex(oh.AddressOfEntryPoint),
            "dll": bool(fh.Characteristics & 0x2000),
            "sections": [{"name": s.Name.rstrip(b"\x00").decode("latin-1"),
                          "vsize": s.Misc_VirtualSize,
                          "raw": s.SizeOfRawData,
                          "entropy": round(s.get_entropy(), 3)} for s in pe.sections],
        }

        imports = {}
        anchors = {}
        total_imports = 0
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                dll = entry.dll.decode("latin-1", "ignore")
                funcs = []
                for imp in entry.imports:
                    name = imp.name.decode("latin-1", "ignore") if imp.name else ("ord_%s" % imp.ordinal)
                    funcs.append(name)
                    total_imports += 1
                    for cat, names in API_ANCHORS.items():
                        if name in names:
                            anchors.setdefault(cat, []).append(dll + "!" + name)
                imports[dll] = {"count": len(funcs), "funcs": funcs[:200]}
        meta["import_total"] = total_imports
        meta["imports"] = imports
        meta["api_anchors"] = {k: sorted(set(v)) for k, v in anchors.items()}

        exports = []
        if hasattr(pe, "DIRECTORY_ENTRY_EXPORT") and pe.DIRECTORY_ENTRY_EXPORT:
            for sym in pe.DIRECTORY_ENTRY_EXPORT.symbols[:500]:
                if sym.name:
                    exports.append(sym.name.decode("latin-1", "ignore"))
        meta["exports"] = exports

        vinfo = {}
        if hasattr(pe, "FileInfo"):
            for fileinfo_list in pe.FileInfo:
                for fi in fileinfo_list:
                    if getattr(fi, "Key", b"") == b"StringFileInfo":
                        for st in fi.StringTable:
                            for k, v in st.entries.items():
                                vinfo[k.decode("latin-1", "ignore")] = v.decode("latin-1", "ignore")
        meta["version_info"] = vinfo
        meta["compiler_hints"] = guess_compiler(data, meta)
        meta["packed_suspect"] = any(s["entropy"] > 7.2 and s["raw"] > 4096 for s in meta["sections"])
        info["pe"] = meta
    except Exception as exc:  # 非 PE 或解析失败不致命
        info["pe"] = None
        info["pe_error"] = "%s: %s" % (type(exc).__name__, exc)

    strings = extract_strings(data)
    info["strings_count"] = len(strings)
    info["strings_sample"] = strings[:600]
    kw = [s["s"] for s in strings if re.search(
        r"qqpet|qq|pet|http://|https://|\.com|\.cn|login|token|config|save|宠物|天使", s["s"], re.I)]
    info["strings_keywords"] = sorted(set(kw))[:300]
    info["strings_file"] = os.path.basename(path) + ".strings.txt"
    with open(os.path.join(OUT_DIR, info["strings_file"]), "w", encoding="utf-8") as f:
        for s in strings:
            f.write(s["s"] + "\n")
    return info


def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    files = []
    if os.path.isdir(TARGET_DIR):
        for root, _dirs, fs in os.walk(TARGET_DIR):
            for fn in fs:
                files.append(os.path.join(root, fn))
    files.sort()
    results, skipped = [], []
    for p in files:
        with open(p, "rb") as f:
            magic = f.read(2)
        if magic != b"MZ":
            skipped.append(os.path.basename(p))
            continue
        try:
            results.append(analyze(p))
            print("OK   ", os.path.basename(p))
        except Exception as exc:
            skipped.append(os.path.basename(p))
            print("SKIP ", os.path.basename(p), exc)
    out = {"targets": results, "skipped": skipped, "target_count": len(results)}
    with open(os.path.join(OUT_DIR, "detect.json"), "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=1)
    print("detect.json: %d 个 PE 目标，跳过 %d 个非 PE 文件" % (len(results), len(skipped)))


if __name__ == "__main__":
    main()