import tkinter as tk
from tkinter import ttk

from crypto_core import encrypt_to_hex, decrypt_from_hex

APP_TITLE = "Encrypt / Decrypt (HEX) - AES-GCM + Keyed Permutation"


def _windowing_system(root: tk.Tk) -> str:
    return root.tk.call("tk", "windowingsystem")  # win32 / x11 / aqua


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title(APP_TITLE)
        self.geometry("820x620")
        self.minsize(760, 560)

        self.mode = tk.StringVar(value="encrypt")
        self.status_var = tk.StringVar(value="")  # status bar text

        self._build_ui()
        self._install_global_shortcuts()  # <-- key part

    # ---------------- UI ----------------
    def _build_ui(self):
        pad = 10

        top = ttk.Frame(self, padding=pad)
        top.pack(fill="x")

        ttk.Label(top, text="Mode:").pack(side="left")
        ttk.Radiobutton(top, text="Encrypt", variable=self.mode, value="encrypt").pack(side="left", padx=(8, 0))
        ttk.Radiobutton(top, text="Decrypt", variable=self.mode, value="decrypt").pack(side="left", padx=(8, 0))

        pw_frame = ttk.Frame(self, padding=(pad, 0, pad, pad))
        pw_frame.pack(fill="x")
        ttk.Label(pw_frame, text="Password / Key:").pack(anchor="w")

        self.pw_entry = ttk.Entry(pw_frame, show="•")
        self.pw_entry.pack(fill="x")

        io = ttk.PanedWindow(self, orient=tk.VERTICAL)
        io.pack(fill="both", expand=True, padx=pad, pady=(0, pad))

        in_frame = ttk.Labelframe(io, text="Input")
        out_frame = ttk.Labelframe(io, text="Output")

        io.add(in_frame, weight=1)
        io.add(out_frame, weight=1)

        self.in_text = tk.Text(in_frame, wrap="word", height=10)
        self.in_text.pack(fill="both", expand=True, padx=8, pady=8)

        self.out_text = tk.Text(out_frame, wrap="word", height=10)
        self.out_text.pack(fill="both", expand=True, padx=8, pady=8)

        # Optional: right-click menus still (works already)
        self._install_context_menu(self.pw_entry, allow_paste=True)
        self._install_context_menu(self.in_text, allow_paste=True)
        self._install_context_menu(self.out_text, allow_paste=True)

        btns = ttk.Frame(self, padding=(pad, 0, pad, 6))
        btns.pack(fill="x")

        ttk.Button(btns, text="Run", command=self.on_run).pack(side="left")
        ttk.Button(btns, text="Copy Output", command=self.on_copy).pack(side="left", padx=(8, 0))
        ttk.Button(btns, text="Clear", command=self.on_clear).pack(side="left", padx=(8, 0))

        ttk.Label(
            btns,
            text="Output is HEX (0-9, A-F). For decrypt, paste HEX into Input.",
        ).pack(side="right")

        # Status bar (no popups)
        status = ttk.Label(self, textvariable=self.status_var, anchor="w")
        status.pack(fill="x", padx=pad, pady=(0, pad))

        self.in_text.focus_set()

    # ---------------- Status ----------------
    def set_status(self, msg: str, ms: int = 2000):
        self.status_var.set(msg)
        if ms:
            self.after(ms, lambda: self.status_var.set(""))

    # ---------------- Global shortcuts (cross-platform) ----------------
    def _install_global_shortcuts(self):
        ws = _windowing_system(self)

        # Windows/Linux: Ctrl + ...
        # self.bind_all("<Control-a>", self._on_select_all)
        # self.bind_all("<Control-A>", self._on_select_all)
        # self.bind_all("<Control-c>", self._on_copy_shortcut)
        # self.bind_all("<Control-C>", self._on_copy_shortcut)
        # self.bind_all("<Control-v>", self._on_paste_shortcut)
        # self.bind_all("<Control-V>", self._on_paste_shortcut)
        self.bind_all("<KeyPress>", self._on_keypress_global)

        # macOS: Cmd + ...
        if ws == "aqua":
            self.bind_all("<Command-a>", self._on_select_all)
            self.bind_all("<Command-A>", self._on_select_all)
            self.bind_all("<Command-c>", self._on_copy_shortcut)
            self.bind_all("<Command-C>", self._on_copy_shortcut)
            self.bind_all("<Command-v>", self._on_paste_shortcut)
            self.bind_all("<Command-V>", self._on_paste_shortcut)

    def _on_keypress_global(self, event):
        CTRL_MASK = 0x4
        if not (event.state & CTRL_MASK):
            return

        kc = event.keycode
        if kc == 65:
            return self._on_select_all()
        if kc == 67:
            return self._on_copy_shortcut()
        if kc == 86:
            return self._on_paste_shortcut()

        return "break"

    def _focused_widget(self):
        w = self.focus_get()
        return w

    def _on_select_all(self, event=None):
        w = self._focused_widget()
        if w is None:
            return "break"

        # Text widget
        if isinstance(w, tk.Text):
            w.tag_add("sel", "1.0", "end-1c")
            w.mark_set("insert", "1.0")
            w.see("insert")
            return "break"

        # Entry / ttk.Entry
        cls = w.winfo_class()
        if cls in ("Entry", "TEntry"):
            w.selection_range(0, "end")
            w.icursor("end")
            return "break"

        return "break"

    def _on_copy_shortcut(self, event=None):
        w = self._focused_widget()
        if w is None:
            return "break"
        try:
            if isinstance(w, tk.Text):
                s = w.get("sel.first", "sel.last")
            else:
                # Entry/TEntry
                s = w.selection_get()
        except Exception:
            return "break"

        self.clipboard_clear()
        self.clipboard_append(s)
        self.set_status("Copied.")
        return "break"

    def _on_paste_shortcut(self, event=None):
        w = self._focused_widget()
        if w is None:
            return "break"
        try:
            s = self.clipboard_get()
        except tk.TclError:
            return "break"

        # delete selection if exists
        try:
            if isinstance(w, tk.Text):
                w.delete("sel.first", "sel.last")
            else:
                start = w.index("sel.first")
                end = w.index("sel.last")
                w.delete(start, end)
        except Exception:
            pass

        if isinstance(w, tk.Text):
            w.insert("insert", s)
        else:
            # Entry/TEntry
            w.insert(w.index("insert"), s)

        self.set_status("Pasted.")
        return "break"

    # ---------------- Context menu (right-click) ----------------
    def _install_context_menu(self, widget, allow_paste: bool):
        menu = tk.Menu(self, tearoff=0)
        menu.add_command(label="Select All", command=lambda: self._select_all_widget(widget))
        menu.add_separator()
        menu.add_command(label="Copy", command=lambda: self._copy_widget(widget))
        if allow_paste:
            menu.add_command(label="Paste", command=lambda: self._paste_widget(widget))

        def show_menu(event):
            widget.focus_set()
            menu.tk_popup(event.x_root, event.y_root)

        ws = _windowing_system(self)
        widget.bind("<Button-3>", show_menu)  # win/linux
        if ws == "aqua":
            widget.bind("<Control-Button-1>", show_menu)
            widget.bind("<Button-2>", show_menu)

    def _select_all_widget(self, w):
        w.focus_set()
        if isinstance(w, tk.Text):
            w.tag_add("sel", "1.0", "end-1c")
        else:
            w.selection_range(0, "end")

    def _copy_widget(self, w):
        w.focus_set()
        try:
            if isinstance(w, tk.Text):
                s = w.get("sel.first", "sel.last")
            else:
                s = w.selection_get()
        except Exception:
            return
        self.clipboard_clear()
        self.clipboard_append(s)
        self.set_status("Copied.")

    def _paste_widget(self, w):
        w.focus_set()
        try:
            s = self.clipboard_get()
        except tk.TclError:
            return
        # delete selection if any
        try:
            if isinstance(w, tk.Text):
                w.delete("sel.first", "sel.last")
            else:
                start = w.index("sel.first")
                end = w.index("sel.last")
                w.delete(start, end)
        except Exception:
            pass
        if isinstance(w, tk.Text):
            w.insert("insert", s)
        else:
            w.insert(w.index("insert"), s)
        self.set_status("Pasted.")

    # ---------------- App actions ----------------
    def on_run(self):
        mode = self.mode.get()
        password = self.pw_entry.get()
        data = self.in_text.get("1.0", "end-1c").strip()

        if not password.strip():
            self.set_status("Password / Key is required.", ms=2500)
            return
        if not data:
            self.set_status("Input is empty.", ms=2500)
            return

        try:
            if mode == "encrypt":
                result = encrypt_to_hex(data, password)
            else:
                result = decrypt_from_hex(data, password)
        except Exception:
            if mode == "decrypt":
                self.set_status("Decryption failed (wrong key or corrupted data).", ms=3000)
            else:
                self.set_status("Encryption failed.", ms=2500)
            return

        self.out_text.delete("1.0", "end")
        self.out_text.insert("1.0", result)
        self.set_status("Done.", ms=1500)

    def on_copy(self):
        text = self.out_text.get("1.0", "end-1c").strip()
        if not text:
            self.set_status("Output is empty.", ms=2000)
            return
        self.clipboard_clear()
        self.clipboard_append(text)
        self.set_status("Output copied.", ms=2000)

    def on_clear(self):
        self.in_text.delete("1.0", "end")
        self.out_text.delete("1.0", "end")
        self.set_status("Cleared.", ms=1500)


if __name__ == "__main__":
    app = App()
    app.mainloop()
