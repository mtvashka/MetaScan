"""MetaScan - console file and folder scanner for Windows.

Shows metadata, counts SHA-256, analyzes exe files (PE header,
version info, digital signature, icon) and exports reports.
Made by Mtvashka (;
"""

import os
import sys
import hashlib
import subprocess
import datetime

print("---- os imported successfully ----")
print("---- sys imported successfully ----")
print("---- hashlib imported successfully ----")
print("---- subprocess imported successfully ----")
print("---- datetime imported successfully ----")

from tkinter import messagebox
print("---- messagebox imported successfully ----")

import win32api
print("---- win32api imported successfully ----")

try:
    import win32ui
    import win32gui
    import win32con
    icons_available = True
    print("---- win32ui / win32gui imported successfully ----")
except ImportError:
    icons_available = False
    print("---- win32ui / win32gui NOT available (icons off) ----")


# Windows-only tool: stop early on other systems
if sys.platform != "win32":
    print("This tool works on Windows only.")
    input("Press Enter to exit...")
    sys.exit()


class ReportTee:
    """Doubles everything printed: console + report buffer."""

    def __init__(self):
        self.lines = []

    def write(self, text):
        sys.__stdout__.write(text)
        self.lines.append(text)

    def flush(self):
        sys.__stdout__.flush()


sys.stdout = ReportTee()

script_dir = os.path.dirname(os.path.abspath(sys.argv[0]))


os.system('color 1F')  # blue background, white text
os.system('cls')       # clear screen so the color covers the whole window


# ==================================================
#                M E T A S C A N
#        version prerelease a3   by Mtvashka (;
# ==================================================

LINE = "=" * 44


def header(title):
    print("")
    print(LINE)
    print(" ", title)
    print(LINE)


def human_size(size):
    if size < 1024:
        return f"{size} B"
    elif size < 1024 ** 2:
        return f"{size / 1024:.1f} KB"
    elif size < 1024 ** 3:
        return f"{size / 1024 ** 2:.1f} MB"
    else:
        return f"{size / 1024 ** 3:.2f} GB"


def sha256_of(path, total):
    h = hashlib.sha256()
    done = 0
    show_progress = total > 10 * 1024 * 1024
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
            done += len(chunk)
            if show_progress:
                pct = done * 100 // total
                sys.__stdout__.write(f"\rScanning: {pct}%   ")
                sys.__stdout__.flush()
    if show_progress:
        sys.__stdout__.write("\n")
    return h.hexdigest()


def pe_details(path):
    """Read PE header: machine type, compile time, subsystem, sections."""
    try:
        with open(path, "rb") as f:
            f.seek(0x3C)
            pe_off = int.from_bytes(f.read(4), "little")
            f.seek(pe_off)
            if f.read(4) != b"PE\x00\x00":
                return None

            machine = int.from_bytes(f.read(2), "little")
            num_sections = int.from_bytes(f.read(2), "little")
            compiled = int.from_bytes(f.read(4), "little")
            f.read(8)  # pointer to symbol table + number of symbols
            size_opt = int.from_bytes(f.read(2), "little")

            opt_start = pe_off + 4 + 20
            f.seek(opt_start + 68)  # subsystem field (same offset for PE32 and PE32+)
            subsystem = int.from_bytes(f.read(2), "little")

            f.seek(opt_start + size_opt)
            sections = []
            for _ in range(min(num_sections, 16)):
                hdr = f.read(40)
                if len(hdr) < 40:
                    break
                sname = hdr[:8].rstrip(b"\x00").decode("latin-1")
                vsize = int.from_bytes(hdr[8:12], "little")
                sections.append((sname, vsize))

            return {
                "machine": machine,
                "compiled": compiled,
                "subsystem": subsystem,
                "sections": sections,
            }
    except Exception:
        return None


def check_signature(path):
    """Ask PowerShell to verify the Authenticode signature."""
    safe = path.replace("'", "''")
    ps = ("$s = Get-AuthenticodeSignature -LiteralPath '" + safe + "'; "
          "$s.Status; "
          "if ($s.SignerCertificate) { $s.SignerCertificate.Subject } else { '-' }")
    try:
        result = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps],
            capture_output=True, text=True, errors="replace", timeout=60
        )
        lines = [l for l in result.stdout.splitlines() if l.strip()]
        status = lines[0] if lines else "unknown"
        signer = lines[1] if len(lines) > 1 else "-"
        return status, signer
    except Exception:
        return "error", "-"


def extract_icon(path):
    """Extract the main icon of an exe and return it as a PIL image."""
    if not icons_available:
        return None, "graphics modules not available"
    try:
        from PIL import Image
    except ImportError:
        return None, "pillow not installed (py -m pip install pillow)"
    try:
        ico_x = win32api.GetSystemMetrics(win32con.SM_CXICON)
        ico_y = win32api.GetSystemMetrics(win32con.SM_CYICON)
        big, small = win32gui.ExtractIconEx(path, 0, 1, 1, 0)
        if not big:
            return None, "no icon inside"
        hicon = big[0]
        dc = win32ui.CreateDCFromHandle(win32gui.GetDC(0))
        bmp = win32ui.CreateBitmap()
        bmp.CreateCompatibleBitmap(dc, ico_x, ico_y)
        mem = dc.CreateCompatibleDC()
        mem.SelectObject(bmp)
        mem.DrawIcon((0, 0), hicon)
        info = bmp.GetInfo()
        bits = bmp.GetBitmapBits(True)
        img = Image.frombuffer("RGBA", (info["bmWidth"], info["bmHeight"]),
                               bits, "raw", "BGRA", 0, 1)
        win32gui.DestroyIcon(hicon)
        return img, "ok"
    except Exception as e:
        return None, str(e)


def build_sizes(base):
    """One walk over the tree: total size of each folder."""
    sizes = {}
    for root, dirs, files in os.walk(base):
        s = 0
        for f in files:
            try:
                s += os.path.getsize(os.path.join(root, f))
            except OSError:
                pass
        sizes[root] = s
    return sizes


def print_tree(base, depth, max_depth, sizes):
    try:
        entries = sorted(os.listdir(base), key=str.lower)
    except OSError:
        return
    for name in entries:
        full = os.path.join(base, name)
        if os.path.isdir(full):
            print("    " * depth + "|-- [DIR] " + name + "   "
                  + human_size(sizes.get(full, 0)))
            if depth < max_depth:
                print_tree(full, depth + 1, max_depth, sizes)


# ==================================================
#                      MAIN
# ==================================================

print("Made by Mtvashka (;")
print("MetaScan   version prerelease a3")
print("")

path = input("File or folder path: ").strip().strip('"')

print("")
print("Searching if file/folder exists")


if os.path.exists(path):
    header("SCANNING")
    print("File/Folder exists:  YES")

    if os.path.isfile(path):
        header("FILE INFO")
        st = os.stat(path)
        fullname = os.path.basename(path)
        name, ext = os.path.splitext(fullname)

        ctime = datetime.datetime.fromtimestamp(st.st_ctime)  # creation date
        mtime = datetime.datetime.fromtimestamp(st.st_mtime)  # modification date
        atime = datetime.datetime.fromtimestamp(st.st_atime)  # last access date

        print(f"Full name:   {fullname}")
        print(f"Name:        {name}")
        print(f"Type:        {ext if ext else '(none)'}")
        print(f"Size:        {st.st_size} bytes  ({human_size(st.st_size)})")
        print(f"Created:     {ctime:%d.%m.%Y %H:%M:%S}   (unix: {st.st_ctime:.0f})")
        print(f"Modified:    {mtime:%d.%m.%Y %H:%M:%S}   (unix: {st.st_mtime:.0f})")
        print(f"Accessed:    {atime:%d.%m.%Y %H:%M:%S}   (unix: {st.st_atime:.0f})")

        attrs = st.st_file_attributes
        flags = []
        if attrs & 0x1: flags.append("read-only")
        if attrs & 0x2: flags.append("hidden")
        if attrs & 0x4: flags.append("system")
        if attrs & 0x20: flags.append("archive")
        print(f"Attributes:  {', '.join(flags) if flags else 'none'}")

        # ---- SHA-256 with progress, skipped for huge files ----
        header("SECURITY")
        if st.st_size > 1024 ** 3:
            print("File is bigger than 1 GB - hash skipped (too slow)")
        else:
            print("Counting SHA-256 hash, please wait...")
            digest = sha256_of(path, st.st_size)
            print("SHA-256:")
            for i in range(0, len(digest), 32):
                print("  " + digest[i:i + 32])

        # ---- exe / dll: deep analysis ----
        if ext.lower() in (".exe", ".dll", ".sys", ".scr"):
            header("EXECUTABLE DETAILS")

            pe = pe_details(path)
            machines = {0x14C: "32-bit (x86)",
                        0x8664: "64-bit (x64)",
                        0xAA64: "64-bit (ARM64)"}
            subsystems = {1: "Native (driver)",
                          2: "Console app",
                          3: "GUI app (window)"}

            if pe:
                print(f"Bitness:     "
                      f"{machines.get(pe['machine'], 'unknown (' + hex(pe['machine']) + ')')}")
                if pe["compiled"]:
                    comp_date = datetime.datetime.utcfromtimestamp(pe["compiled"])
                    print(f"Compiled:    {comp_date:%d.%m.%Y %H:%M:%S} (UTC)")
                print(f"Kind:        {subsystems.get(pe['subsystem'], 'code ' + str(pe['subsystem']))}")
                if pe["sections"]:
                    print("Sections:")
                    for sname, ssize in pe["sections"]:
                        print(f"  {sname:<10} {human_size(ssize)}")
            else:
                print("Not a standard PE file (no version info)")

            vi = None
            try:
                info = win32api.GetFileVersionInfo(path, "\\")
                tables = info.get("StringFileInfo", {})
                if tables:
                    key = "040904B0" if "040904B0" in tables else list(tables.keys())[0]
                    vi = tables[key]
            except Exception:
                pass

            if vi:
                print("")
                print(f"Description: {vi.get('FileDescription', 'unknown')}")
                print(f"Publisher:   {vi.get('CompanyName', 'unknown')}")
                print(f"Version:     {vi.get('FileVersion', 'unknown')}")
                print(f"Product:     {vi.get('ProductName', 'unknown')}")
                print(f"Copyright:   {vi.get('LegalCopyright', 'unknown')}")
            else:
                print("")
                print("No version info embedded in this file")

            header("SIGNATURE")
            print("Asking PowerShell (it needs a second)...")
            sig_status, signer = check_signature(path)
            if sig_status == "Valid":
                print("Status:  VALID - signed by:")
                print("  " + signer)
            elif sig_status == "NotSigned":
                print("Status:  NOT SIGNED")
                print("(normal for home-made programs, suspicious for 'official' ones)")
            else:
                print("Status:  " + sig_status)
                print("Signer:  " + signer)

            header("ICON")
            img, icon_status = extract_icon(path)
            if img:
                out = os.path.join(script_dir, "metascan_icon.png")
                img.save(out)
                print(f"Icon extracted: {out}")
            else:
                print("Icon not extracted: " + icon_status)

    elif os.path.isdir(path):
        header("FOLDER INFO")
        foldername = os.path.basename(path) or path
        print(f"Folder:      {foldername}")

        files = 0
        folders = 0
        total = 0
        biggest = ("", 0)
        ext_count = {}

        for root, subdirs, names in os.walk(path):
            folders += len(subdirs)
            for n in names:
                try:
                    s = os.path.getsize(os.path.join(root, n))
                    files += 1
                    total += s
                    if s > biggest[1]:
                        biggest = (n, s)
                    e = os.path.splitext(n)[1].lower()
                    ext_count[e if e else "(none)"] = ext_count.get(e if e else "(none)", 0) + 1
                except OSError:
                    pass

        print(f"Files:       {files}")
        print(f"Subfolders:  {folders}")
        print(f"Total size:  {total} bytes  ({human_size(total)})")
        if biggest[0]:
            print(f"Biggest:     {biggest[0]} ({human_size(biggest[1])})")

        if ext_count:
            header("TOP EXTENSIONS")
            top = sorted(ext_count.items(), key=lambda x: x[1], reverse=True)[:5]
            for i, (e, c) in enumerate(top, 1):
                print(f"  {i}. {e:<10} {c} files")

        header("TREE")
        print("Folders with their sizes (up to 2 levels deep):")
        print("")
        print(f"|-- [ROOT] {foldername}   {human_size(total)}")
        sizes = build_sizes(path)
        print_tree(path, 0, 2, sizes)

    else:
        header("ERROR")
        print("Something strange: neither file nor folder")

else:
    header("ERROR")
    print("File/Folder does not exist!")
    print("Check the path and try again")
    messagebox.showerror("MetaScan", "Path not found:\n" + path)


# ==================================================
#                  REPORT EXPORT
# ==================================================

print("")
if input("Save report to .txt? (y/n): ").strip().lower() == "y":
    stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    report_path = os.path.join(script_dir, "metascan_report_" + stamp + ".txt")
    with open(report_path, "w", encoding="utf-8") as f:
        f.write("".join(sys.stdout.lines))
    print("Report saved:", report_path)

print("")
input("Press Enter to exit...")