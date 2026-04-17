import customtkinter as ctk
import tkinter as tk
from tkinter import filedialog, messagebox
import re
import os
import json
import threading
import time
import hashlib
import base64
from datetime import datetime
from pathlib import Path
from cryptography.fernet import Fernet

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")

DARK_BG       = "#0D1117"
PANEL_BG      = "#161B22"
SIDEBAR_BG    = "#0D1117"
ACCENT        = "#00D4FF"
ACCENT2       = "#7C3AED"
GREEN         = "#3FB950"
RED           = "#F85149"
YELLOW        = "#D29922"
TEXT_PRIMARY  = "#E6EDF3"
TEXT_SECONDARY= "#8B949E"
BORDER        = "#21262D"
HOVER_BG      = "#1C2128"
EDITOR_BG     = "#0D1117"
LINE_NUM_BG   = "#161B22"

PATTERNS = {
    "Email Address":      (r'\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Z|a-z]{2,7}\b',          "#F97583"),
    "Phone Number":       (r'(\+?[\d\s\-\(\)]{7,15})',                                             "#79B8FF"),
    "IP Address":         (r'\b(?:\d{1,3}\.){3}\d{1,3}\b',                                        "#FFAB70"),
    "Credit Card":        (r'\b(?:\d{4}[\ \-]?){3}\d{4}\b',                                       "#F85149"),
    "National ID":        (r'\b\d{9,12}\b',                                                        "#B392F0"),
    "URL":                (r'https?://[^\s<>"{}|\\^`\[\]]+',                                       "#9ECBFF"),
    "Date of Birth":      (r'\b(?:\d{1,2}[\/\-\.]\d{1,2}[\/\-\.]\d{2,4})\b',                     "#DBB86E"),
    "Password Field":     (r'(?i)password\s*[:=]\s*\S+',                                           "#FF7B72"),
    "API Key":            (r'(?i)(?:api[_\-]?key|token|secret)\s*[:=]\s*[A-Za-z0-9_\-\.]{8,}',   "#56D364"),
    "Social Security":    (r'\b\d{3}-\d{2}-\d{4}\b',                                              "#F0883E"),
}

MASK_CHAR = "█"

class SyntaxTag:
    def __init__(self, name, color):
        self.name = name
        self.color = color

class ZahraScan(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("ZahraScan — Sensitive Data Redaction Studio")
        self.geometry("1400x860")
        self.minsize(1100, 700)
        self.configure(fg_color=DARK_BG)

        self.current_file = None
        self.original_text = ""
        self.processed_text = ""
        self.scan_results = {}
        self.enabled_patterns = {k: tk.BooleanVar(value=True) for k in PATTERNS}
        self.mask_mode = tk.StringVar(value="redact")
        self.fernet_key = None
        self.is_scanning = False
        self._scan_thread = None
        self.stats = {"total": 0, "redacted": 0, "files": 0}

        self._build_ui()
        self._animate_statusbar()

    def _build_ui(self):
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        self._build_sidebar()
        self._build_main()
        self._build_statusbar()

    def _build_sidebar(self):
        sidebar = ctk.CTkFrame(self, fg_color=SIDEBAR_BG, width=260, corner_radius=0,
                               border_width=1, border_color=BORDER)
        sidebar.grid(row=0, column=0, sticky="nsew", rowspan=2)
        sidebar.grid_propagate(False)
        sidebar.grid_rowconfigure(8, weight=1)

        logo_frame = ctk.CTkFrame(sidebar, fg_color="transparent")
        logo_frame.grid(row=0, column=0, padx=16, pady=(20, 8), sticky="ew")

        icon_lbl = ctk.CTkLabel(logo_frame, text="⬡", font=ctk.CTkFont("Courier", 28, "bold"),
                                text_color=ACCENT)
        icon_lbl.pack(side="left", padx=(0, 8))

        name_frame = ctk.CTkFrame(logo_frame, fg_color="transparent")
        name_frame.pack(side="left")
        ctk.CTkLabel(name_frame, text="ZahraScan", font=ctk.CTkFont("Courier", 16, "bold"),
                     text_color=TEXT_PRIMARY).pack(anchor="w")
        ctk.CTkLabel(name_frame, text="v2.0  Data Redaction Studio",
                     font=ctk.CTkFont("Courier", 9), text_color=TEXT_SECONDARY).pack(anchor="w")

        self._sep(sidebar, row=1)

        ctk.CTkLabel(sidebar, text="EXPLORER", font=ctk.CTkFont("Courier", 10, "bold"),
                     text_color=TEXT_SECONDARY).grid(row=2, column=0, padx=16, pady=(8, 4), sticky="w")

        btn_cfg = dict(corner_radius=4, anchor="w", font=ctk.CTkFont("Courier", 12),
                       fg_color="transparent", hover_color=HOVER_BG, height=32)

        self.btn_open = ctk.CTkButton(sidebar, text="  📂  Open File", **btn_cfg,
                                      text_color=TEXT_PRIMARY, command=self.open_file)
        self.btn_open.grid(row=3, column=0, padx=8, pady=2, sticky="ew")

        self.btn_folder = ctk.CTkButton(sidebar, text="  🗂  Open Folder", **btn_cfg,
                                        text_color=TEXT_PRIMARY, command=self.open_folder)
        self.btn_folder.grid(row=4, column=0, padx=8, pady=2, sticky="ew")

        self.btn_save = ctk.CTkButton(sidebar, text="  💾  Save Redacted", **btn_cfg,
                                      text_color=TEXT_PRIMARY, command=self.save_file)
        self.btn_save.grid(row=5, column=0, padx=8, pady=2, sticky="ew")

        self.btn_report = ctk.CTkButton(sidebar, text="  📊  Export Report", **btn_cfg,
                                        text_color=TEXT_PRIMARY, command=self.export_report)
        self.btn_report.grid(row=6, column=0, padx=8, pady=2, sticky="ew")

        self._sep(sidebar, row=7)

        ctk.CTkLabel(sidebar, text="DETECTION RULES", font=ctk.CTkFont("Courier", 10, "bold"),
                     text_color=TEXT_SECONDARY).grid(row=8, column=0, padx=16, pady=(8, 4), sticky="nw")

        rules_scroll = ctk.CTkScrollableFrame(sidebar, fg_color="transparent", height=220)
        rules_scroll.grid(row=9, column=0, padx=8, pady=0, sticky="ew")

        for name, (_, color) in PATTERNS.items():
            row_f = ctk.CTkFrame(rules_scroll, fg_color="transparent")
            row_f.pack(fill="x", pady=1)
            dot = ctk.CTkLabel(row_f, text="●", font=ctk.CTkFont("Courier", 10),
                               text_color=color, width=16)
            dot.pack(side="left")
            cb = ctk.CTkCheckBox(row_f, text=name, variable=self.enabled_patterns[name],
                                 font=ctk.CTkFont("Courier", 11), text_color=TEXT_SECONDARY,
                                 fg_color=ACCENT2, hover_color=ACCENT, checkbox_width=14,
                                 checkbox_height=14, corner_radius=2)
            cb.pack(side="left", padx=4)

        self._sep(sidebar, row=10)

        ctk.CTkLabel(sidebar, text="REDACTION MODE", font=ctk.CTkFont("Courier", 10, "bold"),
                     text_color=TEXT_SECONDARY).grid(row=11, column=0, padx=16, pady=(8, 4), sticky="w")

        mode_frame = ctk.CTkFrame(sidebar, fg_color="transparent")
        mode_frame.grid(row=12, column=0, padx=16, pady=4, sticky="ew")

        for val, lbl, clr in [("redact", "Mask ██", ACCENT), ("encrypt", "Encrypt 🔒", ACCENT2), ("remove", "Remove ✂", RED)]:
            rb = ctk.CTkRadioButton(mode_frame, text=lbl, variable=self.mask_mode, value=val,
                                    font=ctk.CTkFont("Courier", 11), text_color=TEXT_SECONDARY,
                                    fg_color=clr, hover_color=clr)
            rb.pack(anchor="w", pady=2)

        self.btn_scan = ctk.CTkButton(sidebar, text="⚡  RUN SCAN",
                                      font=ctk.CTkFont("Courier", 13, "bold"),
                                      fg_color=ACCENT2, hover_color="#6D28D9",
                                      text_color="white", corner_radius=6, height=38,
                                      command=self.run_scan)
        self.btn_scan.grid(row=13, column=0, padx=16, pady=(12, 4), sticky="ew")

        self.btn_apply = ctk.CTkButton(sidebar, text="✔  APPLY REDACTION",
                                       font=ctk.CTkFont("Courier", 13, "bold"),
                                       fg_color=GREEN, hover_color="#2EA043",
                                       text_color="white", corner_radius=6, height=38,
                                       command=self.apply_redaction)
        self.btn_apply.grid(row=14, column=0, padx=16, pady=(4, 16), sticky="ew")

        sidebar.grid_columnconfigure(0, weight=1)

    def _sep(self, parent, row):
        f = ctk.CTkFrame(parent, height=1, fg_color=BORDER)
        f.grid(row=row, column=0, sticky="ew", padx=8, pady=2)

    def _build_main(self):
        main = ctk.CTkFrame(self, fg_color=DARK_BG, corner_radius=0)
        main.grid(row=0, column=1, sticky="nsew")
        main.grid_rowconfigure(1, weight=1)
        main.grid_columnconfigure(0, weight=1)

        self._build_tabbar(main)
        self._build_editor_area(main)

    def _build_tabbar(self, parent):
        tabbar = ctk.CTkFrame(parent, fg_color=PANEL_BG, height=38, corner_radius=0,
                              border_width=1, border_color=BORDER)
        tabbar.grid(row=0, column=0, sticky="ew")
        tabbar.grid_propagate(False)
        tabbar.grid_columnconfigure(10, weight=1)

        self.tab_original = self._tab_btn(tabbar, "📄  Original", 0, active=True,
                                          command=lambda: self._switch_tab("original"))
        self.tab_preview  = self._tab_btn(tabbar, "🔍  Preview", 1,
                                          command=lambda: self._switch_tab("preview"))
        self.tab_findings = self._tab_btn(tabbar, "⚠  Findings", 2,
                                          command=lambda: self._switch_tab("findings"))

        ctk.CTkLabel(tabbar, text="", fg_color="transparent").grid(row=0, column=10, sticky="ew")

        self.scan_badge = ctk.CTkLabel(tabbar, text="● IDLE",
                                       font=ctk.CTkFont("Courier", 10),
                                       text_color=TEXT_SECONDARY)
        self.scan_badge.grid(row=0, column=11, padx=16)

        self.active_tab = "original"

    def _tab_btn(self, parent, label, col, active=False, command=None):
        clr = ACCENT if active else TEXT_SECONDARY
        bg  = DARK_BG if active else "transparent"
        btn = ctk.CTkButton(parent, text=label, fg_color=bg, hover_color=HOVER_BG,
                            text_color=clr, font=ctk.CTkFont("Courier", 12),
                            corner_radius=0, height=38, border_width=0, command=command)
        btn.grid(row=0, column=col, sticky="ns")
        return btn

    def _switch_tab(self, tab):
        self.active_tab = tab
        tab_map = {
            "original": (self.tab_original, self.editor_frame),
            "preview":  (self.tab_preview,  self.preview_frame),
            "findings": (self.tab_findings, self.findings_frame),
        }
        frames = [self.editor_frame, self.preview_frame, self.findings_frame]
        tabs   = [self.tab_original, self.tab_preview, self.tab_findings]

        for t in tabs:
            t.configure(text_color=TEXT_SECONDARY, fg_color="transparent")
        for f in frames:
            f.grid_remove()

        active_btn, active_frame = tab_map[tab]
        active_btn.configure(text_color=ACCENT, fg_color=DARK_BG)
        active_frame.grid()

    def _build_editor_area(self, parent):
        container = ctk.CTkFrame(parent, fg_color=DARK_BG, corner_radius=0)
        container.grid(row=1, column=0, sticky="nsew")
        container.grid_rowconfigure(0, weight=1)
        container.grid_columnconfigure(0, weight=1)

        self.editor_frame = ctk.CTkFrame(container, fg_color=DARK_BG, corner_radius=0)
        self.editor_frame.grid(row=0, column=0, sticky="nsew")
        self.editor_frame.grid_rowconfigure(0, weight=1)
        self.editor_frame.grid_columnconfigure(1, weight=1)

        self.line_nums = tk.Text(self.editor_frame, width=5, bg=LINE_NUM_BG, fg=TEXT_SECONDARY,
                                 font=("Courier New", 12), bd=0, highlightthickness=0,
                                 state="disabled", selectbackground=LINE_NUM_BG)
        self.line_nums.grid(row=0, column=0, sticky="nsew")

        self.editor = tk.Text(self.editor_frame, bg=EDITOR_BG, fg=TEXT_PRIMARY,
                              font=("Courier New", 12), bd=0, highlightthickness=0,
                              insertbackground=ACCENT, selectbackground="#264F78",
                              wrap="none", undo=True, padx=8, pady=4,
                              tabs=("4c",))
        self.editor.grid(row=0, column=1, sticky="nsew")

        scroll_y = ctk.CTkScrollbar(self.editor_frame, command=self._sync_scroll_y)
        scroll_y.grid(row=0, column=2, sticky="ns")
        scroll_x = ctk.CTkScrollbar(self.editor_frame, orientation="horizontal",
                                     command=self.editor.xview)
        scroll_x.grid(row=1, column=1, sticky="ew")
        self.editor.configure(yscrollcommand=scroll_y.set, xscrollcommand=scroll_x.set)

        self.editor.bind("<KeyRelease>", self._update_line_nums)
        self.editor.bind("<MouseWheel>", self._on_mousewheel)
        self.editor.bind("<<Modified>>", self._on_editor_change)

        self.preview_frame = ctk.CTkFrame(container, fg_color=DARK_BG, corner_radius=0)
        self.preview_frame.grid(row=0, column=0, sticky="nsew")
        self.preview_frame.grid_rowconfigure(0, weight=1)
        self.preview_frame.grid_columnconfigure(0, weight=1)

        self.preview_text = tk.Text(self.preview_frame, bg=EDITOR_BG, fg=TEXT_PRIMARY,
                                    font=("Courier New", 12), bd=0, highlightthickness=0,
                                    state="disabled", wrap="none", padx=8)
        self.preview_text.grid(row=0, column=0, sticky="nsew")
        ps = ctk.CTkScrollbar(self.preview_frame, command=self.preview_text.yview)
        ps.grid(row=0, column=1, sticky="ns")
        self.preview_text.configure(yscrollcommand=ps.set)

        self._register_tags()

        self.findings_frame = ctk.CTkFrame(container, fg_color=DARK_BG, corner_radius=0)
        self.findings_frame.grid(row=0, column=0, sticky="nsew")
        self.findings_frame.grid_rowconfigure(1, weight=1)
        self.findings_frame.grid_columnconfigure(0, weight=1)

        hdr = ctk.CTkFrame(self.findings_frame, fg_color=PANEL_BG, height=40, corner_radius=0)
        hdr.grid(row=0, column=0, sticky="ew")
        hdr.grid_columnconfigure(3, weight=1)
        for i, h in enumerate(["TYPE", "MATCH", "LINE", "POSITION"]):
            ctk.CTkLabel(hdr, text=h, font=ctk.CTkFont("Courier", 11, "bold"),
                         text_color=TEXT_SECONDARY).grid(row=0, column=i, padx=20, pady=8, sticky="w")

        self.findings_list = ctk.CTkScrollableFrame(self.findings_frame, fg_color=DARK_BG)
        self.findings_list.grid(row=1, column=0, sticky="nsew")

        self.preview_frame.grid_remove()
        self.findings_frame.grid_remove()

    def _blend_color(self, hex_color, alpha=0.25):
        hex_color = hex_color.lstrip("#")
        r, g, b = int(hex_color[0:2], 16), int(hex_color[2:4], 16), int(hex_color[4:6], 16)
        br, bg_, bb = int(EDITOR_BG.lstrip("#")[0:2], 16), int(EDITOR_BG.lstrip("#")[2:4], 16), int(EDITOR_BG.lstrip("#")[4:6], 16)
        nr = int(r * alpha + br * (1 - alpha))
        ng = int(g * alpha + bg_ * (1 - alpha))
        nb = int(b * alpha + bb * (1 - alpha))
        return f"#{nr:02x}{ng:02x}{nb:02x}"

    def _register_tags(self):
        for name, (_, color) in PATTERNS.items():
            bg = self._blend_color(color, 0.25)
            self.editor.tag_configure(f"match_{name}", background=bg,
                                      foreground=color, relief="raised")
            rb = self._blend_color(RED, 0.2)
            self.preview_text.tag_configure(f"redact_{name}", background=rb,
                                            foreground=RED)

    def _build_statusbar(self):
        bar = ctk.CTkFrame(self, fg_color=PANEL_BG, height=26, corner_radius=0,
                           border_width=1, border_color=BORDER)
        bar.grid(row=1, column=1, sticky="ew")
        bar.grid_propagate(False)
        bar.grid_columnconfigure(4, weight=1)

        self.status_file  = ctk.CTkLabel(bar, text="No file open",
                                         font=ctk.CTkFont("Courier", 10), text_color=TEXT_SECONDARY)
        self.status_file.grid(row=0, column=0, padx=12, sticky="w")

        self._vsep(bar, 1)

        self.status_matches = ctk.CTkLabel(bar, text="0 matches",
                                           font=ctk.CTkFont("Courier", 10), text_color=GREEN)
        self.status_matches.grid(row=0, column=2, padx=12)

        self._vsep(bar, 3)

        self.status_mode = ctk.CTkLabel(bar, text="Mode: Redact",
                                        font=ctk.CTkFont("Courier", 10), text_color=ACCENT)
        self.status_mode.grid(row=0, column=4, padx=12)

        self.status_clock = ctk.CTkLabel(bar, text="",
                                         font=ctk.CTkFont("Courier", 10), text_color=TEXT_SECONDARY)
        self.status_clock.grid(row=0, column=5, padx=12, sticky="e")

    def _vsep(self, parent, col):
        f = ctk.CTkFrame(parent, width=1, fg_color=BORDER)
        f.grid(row=0, column=col, sticky="ns", pady=4)

    def _animate_statusbar(self):
        self.status_clock.configure(text=datetime.now().strftime("  %H:%M:%S  "))
        self.after(1000, self._animate_statusbar)

    def _sync_scroll_y(self, *args):
        self.editor.yview(*args)
        self._update_line_nums()

    def _on_mousewheel(self, event):
        self._update_line_nums()

    def _on_editor_change(self, event=None):
        self.editor.edit_modified(False)
        self._update_line_nums()

    def _update_line_nums(self, event=None):
        self.line_nums.configure(state="normal")
        self.line_nums.delete("1.0", "end")
        lines = self.editor.get("1.0", "end").count("\n")
        nums = "\n".join(str(i) for i in range(1, lines + 2))
        self.line_nums.insert("1.0", nums)
        self.line_nums.configure(state="disabled")
        self.line_nums.yview_moveto(self.editor.yview()[0])

    def open_file(self):
        path = filedialog.askopenfilename(
            filetypes=[("Text/Log files", "*.txt *.log *.csv *.json *.xml *.md"),
                       ("All files", "*.*")])
        if path:
            self._load_file(path)

    def open_folder(self):
        folder = filedialog.askdirectory()
        if not folder:
            return
        files = []
        for ext in ("txt", "log", "csv", "json", "xml", "md"):
            files.extend(Path(folder).rglob(f"*.{ext}"))
        if not files:
            messagebox.showinfo("ZahraScan", "No supported files found in folder.")
            return
        self._load_file(str(files[0]))
        self.stats["files"] = len(files)

    def _load_file(self, path):
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                content = f.read()
            self.current_file = path
            self.original_text = content
            self.editor.delete("1.0", "end")
            self.editor.insert("1.0", content)
            self._update_line_nums()
            fname = os.path.basename(path)
            self.status_file.configure(text=f"  {fname}")
            self.title(f"ZahraScan — {fname}")
            self.scan_badge.configure(text="● READY", text_color=GREEN)
        except Exception as e:
            messagebox.showerror("Error", str(e))

    def run_scan(self):
        if self.is_scanning:
            return
        content = self.editor.get("1.0", "end-1c")
        if not content.strip():
            messagebox.showwarning("ZahraScan", "Please open a file first.")
            return
        self.is_scanning = True
        self.scan_badge.configure(text="⟳ SCANNING...", text_color=YELLOW)
        self.btn_scan.configure(state="disabled")
        threading.Thread(target=self._do_scan, args=(content,), daemon=True).start()

    def _do_scan(self, content):
        results = {}
        for name, (pattern, color) in PATTERNS.items():
            if not self.enabled_patterns[name].get():
                continue
            matches = []
            for m in re.finditer(pattern, content):
                line_num = content[:m.start()].count("\n") + 1
                matches.append({
                    "text":  m.group(),
                    "start": m.start(),
                    "end":   m.end(),
                    "line":  line_num,
                    "span":  (m.start(), m.end()),
                })
            if matches:
                results[name] = matches

        self.scan_results = results
        self.after(0, self._post_scan, results)

    def _post_scan(self, results):
        self.is_scanning = False
        self.btn_scan.configure(state="normal")

        for tag in self.editor.tag_names():
            if tag.startswith("match_"):
                self.editor.tag_remove(tag, "1.0", "end")

        total = sum(len(v) for v in results.values())

        content = self.editor.get("1.0", "end-1c")
        for name, matches in results.items():
            for m in matches:
                start_idx = f"1.0+{m['start']}c"
                end_idx   = f"1.0+{m['end']}c"
                self.editor.tag_add(f"match_{name}", start_idx, end_idx)

        self.status_matches.configure(text=f"{total} matches", text_color=RED if total else GREEN)
        self.scan_badge.configure(text=f"● {total} FOUND", text_color=RED if total else GREEN)

        self._populate_findings(results)
        self._switch_tab("findings")

    def _populate_findings(self, results):
        for w in self.findings_list.winfo_children():
            w.destroy()

        row_idx = 0
        for name, matches in results.items():
            _, color = PATTERNS[name]
            for m in matches:
                bg = PANEL_BG if row_idx % 2 == 0 else HOVER_BG
                row = ctk.CTkFrame(self.findings_list, fg_color=bg, corner_radius=4, height=32)
                row.pack(fill="x", padx=4, pady=1)
                row.pack_propagate(False)
                row.grid_columnconfigure(1, weight=1)

                ctk.CTkLabel(row, text=f"● {name}", font=ctk.CTkFont("Courier", 11),
                             text_color=color, width=160, anchor="w").grid(row=0, column=0, padx=12)
                masked = m["text"][:30] + ("…" if len(m["text"]) > 30 else "")
                ctk.CTkLabel(row, text=masked, font=ctk.CTkFont("Courier", 11),
                             text_color=TEXT_PRIMARY, anchor="w").grid(row=0, column=1, padx=8)
                ctk.CTkLabel(row, text=str(m["line"]), font=ctk.CTkFont("Courier", 11),
                             text_color=YELLOW, width=60).grid(row=0, column=2)
                ctk.CTkLabel(row, text=f"{m['start']}–{m['end']}", font=ctk.CTkFont("Courier", 11),
                             text_color=TEXT_SECONDARY, width=100).grid(row=0, column=3, padx=12)
                row_idx += 1

    def apply_redaction(self):
        if not self.scan_results:
            messagebox.showwarning("ZahraScan", "Run a scan first.")
            return

        mode = self.mask_mode.get()
        content = self.editor.get("1.0", "end-1c")
        processed = content

        all_spans = []
        for name, matches in self.scan_results.items():
            for m in matches:
                all_spans.append((m["start"], m["end"], m["text"]))

        all_spans.sort(key=lambda x: x[0], reverse=True)

        if mode == "encrypt" and not self.fernet_key:
            self.fernet_key = Fernet.generate_key()
            self._show_key_dialog(self.fernet_key)

        cipher = Fernet(self.fernet_key) if mode == "encrypt" and self.fernet_key else None

        for start, end, text in all_spans:
            if mode == "redact":
                replacement = MASK_CHAR * len(text)
            elif mode == "encrypt" and cipher:
                enc = cipher.encrypt(text.encode()).decode()[:20]
                replacement = f"[ENC:{enc}]"
            else:
                replacement = ""
            processed = processed[:start] + replacement + processed[end:]

        self.processed_text = processed
        self.preview_text.configure(state="normal")
        self.preview_text.delete("1.0", "end")
        self.preview_text.insert("1.0", processed)
        self.preview_text.configure(state="disabled")
        self._switch_tab("preview")
        self.scan_badge.configure(text="✔ REDACTED", text_color=GREEN)
        total = sum(len(v) for v in self.scan_results.values())
        self.status_matches.configure(text=f"{total} redacted", text_color=GREEN)

    def _show_key_dialog(self, key):
        dlg = ctk.CTkToplevel(self)
        dlg.title("Encryption Key")
        dlg.geometry("520x180")
        dlg.configure(fg_color=PANEL_BG)
        dlg.grab_set()
        ctk.CTkLabel(dlg, text="⚠  Save this encryption key — you will need it to decrypt.",
                     font=ctk.CTkFont("Courier", 12), text_color=YELLOW).pack(pady=(20, 8), padx=20)
        key_entry = ctk.CTkEntry(dlg, font=ctk.CTkFont("Courier", 10), width=480,
                                 fg_color=DARK_BG, text_color=GREEN)
        key_entry.pack(padx=20)
        key_entry.insert(0, key.decode())
        key_entry.configure(state="readonly")
        ctk.CTkButton(dlg, text="Copy & Close", fg_color=ACCENT2,
                      command=lambda: [self.clipboard_clear(), self.clipboard_append(key.decode()), dlg.destroy()]).pack(pady=12)

    def save_file(self):
        if not self.processed_text:
            messagebox.showwarning("ZahraScan", "Apply redaction first.")
            return
        base = self.current_file or "output"
        name, ext = os.path.splitext(base)
        path = filedialog.asksaveasfilename(
            defaultextension=ext or ".txt",
            initialfile=os.path.basename(name) + "_redacted" + (ext or ".txt"),
            filetypes=[("Text files", "*.txt"), ("All files", "*.*")])
        if path:
            with open(path, "w", encoding="utf-8") as f:
                f.write(self.processed_text)
            self.scan_badge.configure(text="✔ SAVED", text_color=GREEN)
            messagebox.showinfo("ZahraScan", f"File saved:\n{path}")

    def export_report(self):
        if not self.scan_results:
            messagebox.showwarning("ZahraScan", "Run a scan first.")
            return
        path = filedialog.asksaveasfilename(
            defaultextension=".json",
            initialfile="zahrascan_report.json",
            filetypes=[("JSON", "*.json"), ("Text", "*.txt")])
        if not path:
            return
        report = {
            "generated_at": datetime.now().isoformat(),
            "file": self.current_file,
            "mode": self.mask_mode.get(),
            "summary": {k: len(v) for k, v in self.scan_results.items()},
            "total_matches": sum(len(v) for v in self.scan_results.values()),
            "details": {k: [{"text": m["text"], "line": m["line"],
                              "start": m["start"], "end": m["end"]} for m in v]
                        for k, v in self.scan_results.items()},
        }
        with open(path, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2, ensure_ascii=False)
        messagebox.showinfo("ZahraScan", f"Report exported:\n{path}")


if __name__ == "__main__":
    app = ZahraScan()
    app.mainloop()
