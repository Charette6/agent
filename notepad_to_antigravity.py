"""
notepad_to_antigravity.py

Reads the text from an open Notepad window and sends it to Antigravity
with WM_DROPFILES.

WM_DROPFILES carries file paths, not text. So the script saves the Notepad
text to a .txt file and "drops" that file on the Antigravity window, which
should open it in an editor tab.

Windows only. Python 3.8+, standard library only.

Usage:
    python notepad_to_antigravity.py            # WM_DROPFILES
    python notepad_to_antigravity.py --paste    # fallback: clipboard + Ctrl+V
"""
import argparse
import ctypes
import os
import sys
import tempfile
import time
from ctypes import wintypes as wt

if sys.platform != "win32":
    sys.exit("This script only runs on Windows.")

user32 = ctypes.WinDLL("user32", use_last_error=True)
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

WM_GETTEXT = 0x000D
WM_GETTEXTLENGTH = 0x000E
WM_DROPFILES = 0x0233
GHND = 0x0042  # GMEM_MOVEABLE | GMEM_ZEROINIT
CF_UNICODETEXT = 13
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
SW_RESTORE = 9
VK_CONTROL = 0x11
KEYEVENTF_KEYUP = 0x0002

LRESULT = ctypes.c_ssize_t
WNDENUMPROC = ctypes.WINFUNCTYPE(wt.BOOL, wt.HWND, wt.LPARAM)

# Notepad's editor control: Windows 11 Notepad, then classic Notepad.
NOTEPAD_EDIT_CLASSES = ("RichEditD2DPT", "Edit")
# Top-level window class used by Electron/Chromium apps such as Antigravity.
ELECTRON_WINDOW_CLASS = "Chrome_WidgetWin_1"


class DROPFILES(ctypes.Structure):
    _fields_ = [
        ("pFiles", wt.DWORD),  # offset of the file list from the start of this struct
        ("pt", wt.POINT),      # drop point, in client coordinates
        ("fNC", wt.BOOL),      # True if pt is in the non-client area
        ("fWide", wt.BOOL),    # True: file list is UTF-16
    ]


def _sig(fn, restype, *argtypes):
    fn.restype = restype
    fn.argtypes = argtypes


# Explicit signatures so 64-bit handles are not truncated.
_sig(user32.EnumWindows, wt.BOOL, WNDENUMPROC, wt.LPARAM)
_sig(user32.EnumChildWindows, wt.BOOL, wt.HWND, WNDENUMPROC, wt.LPARAM)
_sig(user32.GetClassNameW, ctypes.c_int, wt.HWND, wt.LPWSTR, ctypes.c_int)
_sig(user32.GetWindowTextW, ctypes.c_int, wt.HWND, wt.LPWSTR, ctypes.c_int)
_sig(user32.GetWindowTextLengthW, ctypes.c_int, wt.HWND)
_sig(user32.IsWindowVisible, wt.BOOL, wt.HWND)
_sig(user32.IsIconic, wt.BOOL, wt.HWND)
_sig(user32.GetWindowThreadProcessId, wt.DWORD, wt.HWND, ctypes.POINTER(wt.DWORD))
_sig(user32.SendMessageW, LRESULT, wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM)
_sig(user32.PostMessageW, wt.BOOL, wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM)
_sig(user32.ShowWindow, wt.BOOL, wt.HWND, ctypes.c_int)
_sig(user32.SetForegroundWindow, wt.BOOL, wt.HWND)
_sig(user32.OpenClipboard, wt.BOOL, wt.HWND)
_sig(user32.EmptyClipboard, wt.BOOL)
_sig(user32.SetClipboardData, wt.HANDLE, wt.UINT, wt.HANDLE)
_sig(user32.CloseClipboard, wt.BOOL)
_sig(user32.keybd_event, None, wt.BYTE, wt.BYTE, wt.DWORD, ctypes.c_size_t)
_sig(kernel32.GlobalAlloc, wt.HGLOBAL, wt.UINT, ctypes.c_size_t)
_sig(kernel32.GlobalLock, wt.LPVOID, wt.HGLOBAL)
_sig(kernel32.GlobalUnlock, wt.BOOL, wt.HGLOBAL)
_sig(kernel32.GlobalFree, wt.HGLOBAL, wt.HGLOBAL)
_sig(kernel32.OpenProcess, wt.HANDLE, wt.DWORD, wt.BOOL, wt.DWORD)
_sig(kernel32.QueryFullProcessImageNameW, wt.BOOL,
     wt.HANDLE, wt.DWORD, wt.LPWSTR, ctypes.POINTER(wt.DWORD))
_sig(kernel32.CloseHandle, wt.BOOL, wt.HANDLE)


# ---------------------------------------------------------------- windows

def class_name(hwnd):
    buf = ctypes.create_unicode_buffer(256)
    user32.GetClassNameW(hwnd, buf, 256)
    return buf.value


def window_title(hwnd):
    n = user32.GetWindowTextLengthW(hwnd)
    buf = ctypes.create_unicode_buffer(n + 1)
    user32.GetWindowTextW(hwnd, buf, n + 1)
    return buf.value


def process_name(hwnd):
    pid = wt.DWORD()
    user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
    handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid.value)
    if not handle:
        return ""
    try:
        size = wt.DWORD(1024)
        buf = ctypes.create_unicode_buffer(size.value)
        if kernel32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size)):
            return os.path.basename(buf.value).lower()
        return ""
    finally:
        kernel32.CloseHandle(handle)


def top_level_windows():
    found = []

    @WNDENUMPROC
    def callback(hwnd, _):
        if user32.IsWindowVisible(hwnd):
            found.append(hwnd)
        return True

    user32.EnumWindows(callback, 0)
    return found


def child_windows(parent):
    found = []

    @WNDENUMPROC
    def callback(hwnd, _):
        found.append(hwnd)
        return True

    user32.EnumChildWindows(parent, callback, 0)
    return found


# ---------------------------------------------------------------- Notepad

def find_notepad_editor():
    """Return the editor control of the first Notepad window (its visible tab)."""
    for top in top_level_windows():
        if class_name(top) != "Notepad":
            continue
        for child in child_windows(top):
            if class_name(child) in NOTEPAD_EDIT_CLASSES and user32.IsWindowVisible(child):
                return child
    return None


def read_text(hwnd):
    # WM_GETTEXT is marshalled across processes by Windows, so this works
    # on another app's control.
    n = user32.SendMessageW(hwnd, WM_GETTEXTLENGTH, 0, 0)
    buf = ctypes.create_unicode_buffer(n + 1)
    user32.SendMessageW(hwnd, WM_GETTEXT, n + 1, ctypes.addressof(buf))
    return buf.value


# ---------------------------------------------------------------- Antigravity

def find_antigravity(exe_name, title_hint="Antigravity"):
    """Match by process name first, then by window title as a fallback."""
    by_title = None
    for top in top_level_windows():
        if class_name(top) != ELECTRON_WINDOW_CLASS:
            continue
        title = window_title(top)
        if not title:
            continue
        if process_name(top) == exe_name.lower():
            return top
        if by_title is None and title_hint.lower() in title.lower():
            by_title = top
    return by_title


# ---------------------------------------------------------------- WM_DROPFILES

def make_hdrop(paths, x=100, y=100):
    """Build an HDROP: a DROPFILES header followed by a double-NUL-terminated
    UTF-16 list of paths, in movable global memory."""
    file_list = ("\0".join(paths) + "\0\0").encode("utf-16-le")
    header = DROPFILES(
        pFiles=ctypes.sizeof(DROPFILES),
        pt=wt.POINT(x, y),
        fNC=False,
        fWide=True,
    )
    total = ctypes.sizeof(DROPFILES) + len(file_list)

    hmem = kernel32.GlobalAlloc(GHND, total)
    if not hmem:
        raise ctypes.WinError(ctypes.get_last_error())
    ptr = kernel32.GlobalLock(hmem)
    if not ptr:
        err = ctypes.get_last_error()
        kernel32.GlobalFree(hmem)
        raise ctypes.WinError(err)
    ctypes.memmove(ptr, ctypes.byref(header), ctypes.sizeof(DROPFILES))
    ctypes.memmove(ptr + ctypes.sizeof(DROPFILES), file_list, len(file_list))
    kernel32.GlobalUnlock(hmem)
    return hmem


def drop_files(hwnd, paths):
    hdrop = make_hdrop(paths)
    if not user32.PostMessageW(hwnd, WM_DROPFILES, hdrop, 0):
        err = ctypes.get_last_error()
        kernel32.GlobalFree(hdrop)
        raise ctypes.WinError(err)
    # On success the receiving window owns hdrop and frees it with DragFinish.


# ---------------------------------------------------------------- paste fallback

def set_clipboard_text(text):
    data = (text + "\0").encode("utf-16-le")
    hmem = kernel32.GlobalAlloc(GHND, len(data))
    if not hmem:
        raise ctypes.WinError(ctypes.get_last_error())
    ptr = kernel32.GlobalLock(hmem)
    ctypes.memmove(ptr, data, len(data))
    kernel32.GlobalUnlock(hmem)

    for _ in range(20):
        if user32.OpenClipboard(None):
            break
        time.sleep(0.05)
    else:
        kernel32.GlobalFree(hmem)
        raise RuntimeError("Could not open the clipboard.")
    try:
        user32.EmptyClipboard()
        if not user32.SetClipboardData(CF_UNICODETEXT, hmem):
            err = ctypes.get_last_error()
            kernel32.GlobalFree(hmem)
            raise ctypes.WinError(err)
        # The clipboard owns hmem now.
    finally:
        user32.CloseClipboard()


def paste_into(hwnd, text):
    set_clipboard_text(text)
    if user32.IsIconic(hwnd):
        user32.ShowWindow(hwnd, SW_RESTORE)
    user32.SetForegroundWindow(hwnd)
    time.sleep(0.3)
    user32.keybd_event(VK_CONTROL, 0, 0, 0)
    user32.keybd_event(ord("V"), 0, 0, 0)
    user32.keybd_event(ord("V"), 0, KEYEVENTF_KEYUP, 0)
    user32.keybd_event(VK_CONTROL, 0, KEYEVENTF_KEYUP, 0)


# ---------------------------------------------------------------- main

def main():
    ap = argparse.ArgumentParser(description="Send Notepad's text to Antigravity.")
    ap.add_argument("--paste", action="store_true",
                    help="put the text on the clipboard and press Ctrl+V in "
                         "Antigravity instead of using WM_DROPFILES")
    ap.add_argument("--exe", default="antigravity.exe",
                    help="Antigravity's process name (default: %(default)s)")
    ap.add_argument("--out-dir", default=tempfile.gettempdir(),
                    help="folder for the .txt file that gets dropped "
                         "(default: %%TEMP%%)")
    args = ap.parse_args()

    editor = find_notepad_editor()
    if not editor:
        sys.exit("No Notepad window found. Open Notepad with some text first.")
    text = read_text(editor)
    if not text:
        sys.exit("The Notepad window is empty.")

    target = find_antigravity(args.exe)
    if not target:
        sys.exit("No Antigravity window found. Is it running?")
    print(f"Notepad: {len(text)} chars -> Antigravity: {window_title(target)!r}")

    if args.paste:
        paste_into(target, text)
        print("Pasted into the active editor in Antigravity.")
        return

    path = os.path.join(args.out_dir, time.strftime("notepad_%Y%m%d_%H%M%S.txt"))
    # newline="" keeps Notepad's CRLF line endings as they are.
    with open(path, "w", encoding="utf-8", newline="") as f:
        f.write(text)

    drop_files(target, [path])
    print(f"Posted WM_DROPFILES with {path}")
    print("If no tab opened in Antigravity, it ignored WM_DROPFILES; "
          "run again with --paste.")


if __name__ == "__main__":
    main()
