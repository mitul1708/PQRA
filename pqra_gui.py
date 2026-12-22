
import tkinter as tk
from src.analyzer.migration_planner import generate_migration_plan, save_status
from tkinter import ttk, filedialog, messagebox
from pathlib import Path
import threading
import queue
import os
import ctypes
import traceback
import sys
import time

from src.scanner.crypto_scanner import (
    scan_folder, TEXT_EXTENSIONS, ARTIFACT_EXTENSIONS,
    ARCHIVE_EXTENSIONS, BINARY_EXTENSIONS, SKIP_DIRECTORIES
)
from src.analyzer.report_generator import generate_report, save_json_report
from src.analyzer.risk_analyzer import calculate_risk
from src.analyzer.pdf_generator import generate_pdf_report
from src.scanner.vulnerability_intel import check_dependencies_online


BG = "#0b1120"
SIDEBAR = "#101a2d"
PANEL = "#162238"
PANEL2 = "#1b2a42"
BORDER = "#293b56"
WHITE = "#edf4ff"
MUTED = "#8fa3bd"
BLUE = "#38bdf8"
GREEN = "#34d399"
RED = "#fb7185"
YELLOW = "#fbbf24"
PURPLE = "#a78bfa"

# Major Windows-managed folders excluded from automatic whole-PC scans.
SYSTEM_EXCLUSIONS = {
    "$recycle.bin",
    "system volume information",
    "windows",
    "perflogs",
    "$winreagent",
}


class PQRAApplication:

    def __init__(self, root):
        self.root = root
        self.root.title("PQRA | Post-Quantum Readiness Auditor")
        self.root.geometry("1440x900")
        self.root.minsize(1100, 720)
        self.root.configure(bg=BG)

        self.folder = tk.StringVar()
        self.online = tk.BooleanVar(value=False)
        self.include_removable = tk.BooleanVar(value=False)
        self.status = tk.StringVar(value="SYSTEM READY")

        self.events = queue.Queue()
        self.last_report = None
        self.busy = False
        self.current_page = None
        self.nav_buttons = {}
        self.pages = {}

        self.setup_styles()
        self.build_layout()
        self.show_page("Dashboard")
        self.root.after(150, self.process_events)

    def setup_styles(self):
        style = ttk.Style()
        style.theme_use("clam")

        style.configure(
            "Treeview",
            background=PANEL,
            foreground=WHITE,
            fieldbackground=PANEL,
            rowheight=32,
            borderwidth=0,
            font=("Segoe UI", 9)
        )

        style.configure(
            "Treeview.Heading",
            background=PANEL2,
            foreground=BLUE,
            relief="flat",
            font=("Segoe UI", 9, "bold"),
            padding=9
        )

        style.map(
            "Treeview",
            background=[("selected", "#24466b")],
            foreground=[("selected", WHITE)]
        )

        style.configure(
            "Horizontal.TProgressbar",
            troughcolor=PANEL2,
            background=BLUE,
            bordercolor=PANEL2,
            lightcolor=BLUE,
            darkcolor=BLUE
        )

    def panel(self, parent, padx=18, pady=16):
        return tk.Frame(
            parent,
            bg=PANEL,
            highlightbackground=BORDER,
            highlightthickness=1,
            padx=padx,
            pady=pady
        )

    def label(self, parent, text, size=10, color=WHITE,
              weight="normal"):
        return tk.Label(
            parent,
            text=text,
            bg=parent.cget("bg"),
            fg=color,
            font=("Segoe UI", size, weight),
            anchor="w"
        )

    def make_button(self, parent, text, command, color=PANEL2):
        return tk.Button(
            parent,
            text=text,
            command=command,
            bg=color,
            fg=WHITE,
            activebackground="#2563a0",
            activeforeground=WHITE,
            relief="flat",
            cursor="hand2",
            padx=15,
            pady=9,
            font=("Segoe UI", 9, "bold")
        )

    # --------------------------------------------------
    # MAIN LAYOUT AND SIDEBAR
    # --------------------------------------------------

    def build_layout(self):
        self.sidebar = tk.Frame(
            self.root,
            bg=SIDEBAR,
            width=235
        )
        self.sidebar.pack(side="left", fill="y")
        self.sidebar.pack_propagate(False)

        self.build_sidebar()

        self.main = tk.Frame(self.root, bg=BG)
        self.main.pack(side="left", fill="both", expand=True)

        self.build_header()

        self.page_host = tk.Frame(
            self.main,
            bg=BG,
            padx=25,
            pady=15
        )
        self.page_host.pack(fill="both", expand=True)

        self.build_pages()

        footer = tk.Frame(
            self.main,
            bg=BG,
            padx=25,
            pady=10
        )
        footer.pack(fill="x")

        tk.Label(
            footer,
            text="PQRA PROFESSIONAL | POST-QUANTUM SECURITY ANALYSIS",
            bg=BG,
            fg=MUTED,
            font=("Segoe UI", 8, "bold")
        ).pack(side="left")

        tk.Label(
            footer,
            textvariable=self.status,
            bg=BG,
            fg=GREEN,
            font=("Segoe UI", 8, "bold")
        ).pack(side="right")

    def build_sidebar(self):
        brand = tk.Frame(
            self.sidebar,
            bg=SIDEBAR,
            padx=22,
            pady=28
        )
        brand.pack(fill="x")

        tk.Label(
            brand,
            text="PQRA",
            bg=SIDEBAR,
            fg=BLUE,
            font=("Segoe UI", 29, "bold")
        ).pack(anchor="w")

        tk.Label(
            brand,
            text="SECURITY INTELLIGENCE",
            bg=SIDEBAR,
            fg=MUTED,
            font=("Segoe UI", 8, "bold")
        ).pack(anchor="w")

        tk.Frame(
            self.sidebar,
            bg=BORDER,
            height=1
        ).pack(fill="x", padx=18, pady=8)

        icon_path = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent)) / "assets" / "pqra.png"
        self.nav_icon = tk.PhotoImage(file=str(icon_path))

        menu = [
            ("?", "Dashboard"),
            ("?", "Security Scanner"),
            ("?", "Cryptographic Findings"),
            ("?", "Risk Analysis"),
            ("?", "Security Reports"),
            ("?", "Migration Advisor"),
            ("?", "Settings"),
            ("?", "About PQRA"),
        ]
        for icon, name in menu:
            self.nav_button(icon, name)

        bottom = tk.Frame(
            self.sidebar,
            bg=SIDEBAR,
            padx=20,
            pady=20
        )
        bottom.pack(side="bottom", fill="x")

        tk.Label(
            bottom,
            text="SYSTEM STATUS",
            bg=SIDEBAR,
            fg=MUTED,
            font=("Segoe UI", 8, "bold")
        ).pack(anchor="w")

        tk.Label(
            bottom,
            text="READY",
            bg=SIDEBAR,
            fg=GREEN,
            font=("Segoe UI", 10, "bold")
        ).pack(anchor="w", pady=7)

        tk.Label(
            bottom,
            text="Post-Quantum Auditor v1.1",
            bg=SIDEBAR,
            fg=MUTED,
            font=("Segoe UI", 8)
        ).pack(anchor="w")

    def nav_button(self, icon, name):
        button = tk.Button(
            self.sidebar,
            text=f"{icon}    {name}",
            anchor="w",
            bg=SIDEBAR,
            fg=MUTED,
            activebackground="#1c3554",
            activeforeground=BLUE,
            relief="flat",
            cursor="hand2",
            padx=15,
            pady=13,
            font=("Segoe UI", 10),
            command=lambda n=name: self.show_page(n)
        )
        button.pack(fill="x", padx=12, pady=3)
        self.nav_buttons[name] = button

    def build_header(self):
        header = tk.Frame(
            self.main,
            bg=BG,
            padx=25,
            pady=22
        )
        header.pack(fill="x")

        self.header_title = tk.Label(
            header,
            text="Security Dashboard",
            bg=BG,
            fg=WHITE,
            font=("Segoe UI", 23, "bold")
        )
        self.header_title.pack(anchor="w")

        self.header_subtitle = tk.Label(
            header,
            text="Post-quantum cryptographic security monitoring",
            bg=BG,
            fg=MUTED,
            font=("Segoe UI", 10)
        )
        self.header_subtitle.pack(anchor="w", pady=4)

    # --------------------------------------------------
    # PAGE CREATION AND NAVIGATION
    # --------------------------------------------------

    def build_pages(self):
        builders = {
            "Dashboard": self.build_dashboard_page,
            "Security Scanner": self.build_scanner_page,
            "Cryptographic Findings": self.build_findings_page,
            "Risk Analysis": self.build_risk_page,
            "Security Reports": self.build_reports_page,
            "Migration Advisor": self.build_migration_advisor_page,
            "Settings": self.build_settings_page,
            "About PQRA": self.build_about_page,
        }

        for name, builder in builders.items():
            page = tk.Frame(self.page_host, bg=BG)
            self.pages[name] = page
            builder(page)

    def show_page(self, name):
        if name not in self.pages:
            return

        if self.current_page:
            self.pages[self.current_page].pack_forget()

        self.current_page = name
        self.pages[name].pack(fill="both", expand=True)

        for page_name, button in self.nav_buttons.items():
            if page_name == name:
                button.config(
                    bg="#1c3554",
                    fg=BLUE,
                    font=("Segoe UI", 10, "bold")
                )
            else:
                button.config(
                    bg=SIDEBAR,
                    fg=MUTED,
                    font=("Segoe UI", 10)
                )

        self.header_title.config(text=name)

        subtitles = {
            "Dashboard": "Post-quantum cryptographic security monitoring",
            "Security Scanner": "Scan folders and local computer drives",
            "Cryptographic Findings": "Review detected cryptographic usage",
            "Risk Analysis": "Review calculated security risk",
            "Security Reports": "Open generated security reports",
            "Settings": "Configure scanner options",
            "About PQRA": "Product information and scanner capabilities",
        }

        self.header_subtitle.config(text=subtitles.get(name, ""))

    # --------------------------------------------------
    # DASHBOARD
    # --------------------------------------------------

    def build_dashboard_page(self, page):
        config = self.panel(page)
        config.pack(fill="x", pady=(0, 14))

        tk.Label(
            config,
            text="QUICK SCAN",
            bg=PANEL,
            fg=BLUE,
            font=("Segoe UI", 10, "bold")
        ).pack(anchor="w")

        row = tk.Frame(config, bg=PANEL)
        row.pack(fill="x", pady=(10, 0))

        self.dashboard_folder = tk.Entry(
            row,
            textvariable=self.folder,
            bg="#0e192b",
            fg=WHITE,
            insertbackground=WHITE,
            relief="flat",
            font=("Segoe UI", 10)
        )
        self.dashboard_folder.pack(
            side="left",
            fill="x",
            expand=True,
            ipady=10,
            padx=(0, 10)
        )

        self.make_button(
            row,
            "BROWSE",
            self.browse,
            PANEL2
        ).pack(side="left", padx=4)

        self.make_button(
            row,
            "OPEN SCANNER",
            lambda: self.show_page("Security Scanner"),
            "#075985"
        ).pack(side="left", padx=4)

        self.build_metric_cards(page)

        middle = tk.Frame(page, bg=BG)
        middle.pack(fill="x", pady=(0, 14))

        risk = self.panel(middle)
        risk.pack(
            side="left",
            fill="both",
            expand=True,
            padx=(0, 10)
        )

        tk.Label(
            risk,
            text="OVERALL SECURITY RISK",
            bg=PANEL,
            fg=BLUE,
            font=("Segoe UI", 10, "bold")
        ).pack(anchor="w")

        self.risk_value = tk.Label(
            risk,
            text="NOT ANALYZED",
            bg=PANEL,
            fg=WHITE,
            font=("Segoe UI", 21, "bold")
        )
        self.risk_value.pack(anchor="w", pady=(15, 5))

        self.risk_description = tk.Label(
            risk,
            text="Run a scan to calculate the project risk score.",
            bg=PANEL,
            fg=MUTED,
            font=("Segoe UI", 9),
            wraplength=380,
            justify="left"
        )
        self.risk_description.pack(anchor="w")

        chart = self.panel(middle)
        chart.pack(side="left", fill="both", expand=True)

        tk.Label(
            chart,
            text="FINDINGS DISTRIBUTION",
            bg=PANEL,
            fg=BLUE,
            font=("Segoe UI", 10, "bold")
        ).pack(anchor="w")

        self.chart = tk.Canvas(
            chart,
            height=125,
            bg=PANEL,
            highlightthickness=0
        )
        self.chart.pack(fill="x", pady=(8, 0))

        dashboard_columns = tk.Frame(page, bg=BG)
        dashboard_columns.pack(fill="both", expand=True, pady=(0, 12))

        findings = self.panel(dashboard_columns)
        findings.pack(
            side="left", fill="both", expand=True, padx=(0, 8)
        )

        tk.Label(
            findings,
            text="SCAN OVERVIEW",
            bg=PANEL,
            fg=BLUE,
            font=("Segoe UI", 10, "bold")
        ).pack(anchor="w", pady=(0, 10))

        self.overview_table = self.create_table(
            findings,
            ("category", "count", "description"),
            ("FINDING CATEGORY", "COUNT", "DESCRIPTION"),
            (150, 65, 260),
            10
        )

        migration = self.panel(dashboard_columns)
        migration.pack(
            side="left", fill="both", expand=True, padx=(8, 0)
        )

        tk.Label(
            migration,
            text="POST-QUANTUM MIGRATION ADVISOR",
            bg=PANEL,
            fg=BLUE,
            font=("Segoe UI", 10, "bold")
        ).pack(anchor="w", pady=(0, 10))

        self.migration_advice_label = tk.Label(
            migration,
            text="Run a scan to generate migration recommendations.",
            bg=PANEL,
            fg=WHITE,
            font=("Segoe UI", 9),
            justify="left",
            anchor="nw",
            wraplength=420
        )
        self.migration_advice_label.pack(fill="both", expand=True)
        migration.destroy()

        self.make_button(
            page,
            "VIEW ALL FINDINGS",
            lambda: self.show_page("Cryptographic Findings"),
            PANEL2
        ).pack(anchor="e", pady=10)

    def build_metric_cards(self, parent):
        container = tk.Frame(parent, bg=BG)
        container.pack(fill="x", pady=(0, 14))

        self.metrics = {}

        items = [
            ("files", "FILES SCANNED", "0", BLUE),
            ("algorithms", "ALGORITHM FINDINGS", "0", PURPLE),
            ("apis", "CRYPTO API FINDINGS", "0", GREEN),
            ("weaknesses", "WEAKNESS FINDINGS", "0", RED),
            ("risk", "OVERALL RISK SCORE", "--", YELLOW),
        ]

        for key, title, value, color in items:
            card = self.panel(container, 12, 13)
            card.pack(
                side="left",
                fill="both",
                expand=True,
                padx=(0, 8)
            )

            tk.Label(
                card,
                text=title,
                bg=PANEL,
                fg=MUTED,
                font=("Segoe UI", 8, "bold")
            ).pack(anchor="w")

            number = tk.Label(
                card,
                text=value,
                bg=PANEL,
                fg=color,
                font=("Segoe UI", 23, "bold")
            )
            number.pack(anchor="w", pady=(8, 2))
            self.metrics[key] = number

    # --------------------------------------------------
    # SECURITY SCANNER
    # --------------------------------------------------


    def build_migration_planner_page(self, page):
        from tkinter import ttk

        outer = tk.Frame(page, bg=BG)
        outer.pack(fill="both", expand=True, padx=22, pady=12)

        canvas = tk.Canvas(outer, bg=BG, highlightthickness=0)
        scrollbar = ttk.Scrollbar(outer, orient="vertical", command=canvas.yview)
        canvas.configure(yscrollcommand=scrollbar.set)

        scrollbar.pack(side="right", fill="y")
        canvas.pack(side="left", fill="both", expand=True)

        content = tk.Frame(canvas, bg=BG)
        window_id = canvas.create_window((0, 0), window=content, anchor="nw")

        content.bind(
            "<Configure>",
            lambda event: canvas.configure(scrollregion=canvas.bbox("all"))
        )
        canvas.bind(
            "<Configure>",
            lambda event: canvas.itemconfigure(window_id, width=event.width)
        )
        canvas.bind_all(
            "<MouseWheel>",
            lambda event: canvas.yview_scroll(int(-event.delta / 120), "units")
        )

        tk.Label(
            content, text="PROFESSIONAL MIGRATION PLANNER",
            bg=BG, fg=WHITE, font=("Segoe UI", 21, "bold")
        ).pack(anchor="w", pady=(8, 4))

        tk.Label(
            content,
            text="Track cryptographic migration tasks and monitor implementation progress.",
            bg=BG, fg=MUTED, font=("Segoe UI", 10)
        ).pack(anchor="w", pady=(0, 18))

        summary = tk.Frame(content, bg=PANEL, padx=18, pady=16,
                           highlightbackground=BORDER, highlightthickness=1)
        summary.pack(fill="x", pady=(0, 14))

        self.planner_progress_text = tk.Label(
            summary, text="MIGRATION COMPLETION  |  0%",
            bg=PANEL, fg=BLUE, font=("Segoe UI", 12, "bold")
        )
        self.planner_progress_text.pack(anchor="w", pady=(0, 10))

        self.planner_progress = ttk.Progressbar(
            summary, mode="determinate", maximum=100, value=0
        )
        self.planner_progress.pack(fill="x", pady=(0, 12))

        self.planner_stats = tk.Label(
            summary, text="0 tasks  •  0 completed  •  0 remaining",
            bg=PANEL, fg=WHITE, font=("Segoe UI", 10)
        )
        self.planner_stats.pack(anchor="w")

        table_panel = tk.Frame(content, bg=PANEL, padx=14, pady=14,
                               highlightbackground=BORDER, highlightthickness=1)
        table_panel.pack(fill="x", pady=(0, 14))

        tk.Label(
            table_panel, text="MIGRATION TASKS",
            bg=PANEL, fg=BLUE, font=("Segoe UI", 12, "bold")
        ).pack(anchor="w", pady=(0, 10))

        columns = ("algorithm", "usage", "findings", "priority", "status", "replacement")
        self.planner_tree = ttk.Treeview(
            table_panel, columns=columns, show="headings", height=8
        )

        headings = {
            "algorithm": ("ALGORITHM", 105),
            "usage": ("CRYPTOGRAPHIC USE", 190),
            "findings": ("FINDINGS", 75),
            "priority": ("PRIORITY", 85),
            "status": ("STATUS", 115),
            "replacement": ("RECOMMENDED REPLACEMENT", 300),
        }
        for col, (label, width) in headings.items():
            self.planner_tree.heading(col, text=label)
            self.planner_tree.column(col, width=width, minwidth=70, anchor="w")

        tree_scroll = ttk.Scrollbar(
            table_panel, orient="vertical", command=self.planner_tree.yview
        )
        self.planner_tree.configure(yscrollcommand=tree_scroll.set)
        self.planner_tree.pack(side="left", fill="x", expand=True)
        tree_scroll.pack(side="right", fill="y")

        details = tk.Frame(content, bg=PANEL, padx=18, pady=16,
                           highlightbackground=BORDER, highlightthickness=1)
        details.pack(fill="x", pady=(0, 14))

        tk.Label(
            details, text="SELECTED MIGRATION TASK",
            bg=PANEL, fg=BLUE, font=("Segoe UI", 12, "bold")
        ).pack(anchor="w", pady=(0, 8))

        self.planner_detail = tk.Label(
            details, text="Select an algorithm above to view its migration guidance.",
            bg=PANEL, fg=WHITE, font=("Segoe UI", 10),
            justify="left", anchor="w", wraplength=1050
        )
        self.planner_detail.pack(fill="x", pady=(0, 12))

        controls = tk.Frame(details, bg=PANEL)
        controls.pack(fill="x")

        tk.Label(
            controls, text="Implementation status:",
            bg=PANEL, fg=MUTED, font=("Segoe UI", 10)
        ).pack(side="left", padx=(0, 10))

        self.planner_status_var = tk.StringVar(value="Not Started")
        self.planner_status_box = ttk.Combobox(
            controls, textvariable=self.planner_status_var,
            values=("Not Started", "In Progress", "Completed"),
            state="readonly", width=18
        )
        self.planner_status_box.pack(side="left", padx=(0, 12))

        tk.Button(
            controls, text="SAVE STATUS",
            bg=ACCENT if "ACCENT" in globals() else BLUE,
            fg=WHITE, activebackground=BLUE, relief="flat",
            cursor="hand2", padx=18, pady=8,
            command=self.save_selected_migration_status
        ).pack(side="left")

        tk.Button(
            controls, text="REFRESH",
            bg=SIDEBAR, fg=WHITE, activebackground="#1c3554",
            relief="flat", cursor="hand2", padx=18, pady=8,
            command=self.refresh_migration_planner
        ).pack(side="left", padx=8)

        self.planner_tree.bind(
            "<<TreeviewSelect>>", self.show_selected_migration_task
        )

    def _get_migration_plan(self):
        report = getattr(self, "latest_report", {}) or {}
        plan = report.get("migration_plan")
        if isinstance(plan, dict) and isinstance(plan.get("plans"), list):
            return plan

        findings = []
        candidate_keys = (
            "algorithm_findings", "cryptographic_findings",
            "findings", "algorithms"
        )
        for key in candidate_keys:
            value = report.get(key)
            if isinstance(value, list):
                findings = value
                break

        if not findings:
            for value in report.values():
                if isinstance(value, list) and value and isinstance(value[0], dict):
                    if any("algorithm" in item for item in value):
                        findings = value
                        break

        return generate_migration_plan(findings)

    def refresh_migration_planner(self):
        if not hasattr(self, "planner_tree"):
            return

        for item in self.planner_tree.get_children():
            self.planner_tree.delete(item)

        plan = self._get_migration_plan()
        self.planner_rows = {}

        for task in plan.get("plans", []):
            task_id = str(task.get("id", task.get("algorithm", "")))
            self.planner_rows[task_id] = task
            self.planner_tree.insert(
                "", "end", iid=task_id,
                values=(
                    task.get("algorithm", task_id),
                    task.get("usage", ""),
                    task.get("finding_count", 0),
                    task.get("priority", "HIGH"),
                    task.get("status", "Not Started"),
                    task.get("replacement", "")
                )
            )

        total = len(plan.get("plans", []))
        completed = sum(
            1 for task in plan.get("plans", [])
            if task.get("status") == "Completed"
        )
        progress = round(completed / total * 100) if total else 0

        self.planner_progress["value"] = progress
        self.planner_progress_text.config(
            text=f"MIGRATION COMPLETION  |  {progress}%"
        )
        self.planner_stats.config(
            text=f"{total} tasks  •  {completed} completed  •  {total-completed} remaining"
        )

        if total == 0:
            self.planner_detail.config(
                text="No supported algorithm migration tasks found. Run a scan and refresh this page."
            )

    def show_selected_migration_task(self, event=None):
        selected = self.planner_tree.selection()
        if not selected:
            return

        task = self.planner_rows.get(selected[0], {})
        self.planner_detail.config(
            text=(
                f"Algorithm: {task.get('algorithm', '')}\n"
                f"Detected findings: {task.get('finding_count', 0)}\n"
                f"Cryptographic use: {task.get('usage', '')}\n"
                f"Recommended replacement: {task.get('replacement', '')}\n"
                f"Recommended action: {task.get('action', '')}"
            )
        )
        self.planner_status_var.set(task.get("status", "Not Started"))

    def save_selected_migration_status(self):
        from tkinter import messagebox

        selected = self.planner_tree.selection()
        if not selected:
            messagebox.showwarning("Migration Planner", "Select a migration task first.")
            return

        task_id = selected[0]
        status = self.planner_status_var.get()

        try:
            save_status(task_id, status)
            self.latest_report = getattr(self, "latest_report", {}) or {}
            if self.planner_tree.exists(task_id):
                self.planner_tree.selection_set(task_id)
                self.show_selected_migration_task()
            messagebox.showinfo("Migration Planner", "Migration status saved.")
        except Exception as exc:
            messagebox.showerror("Migration Planner", str(exc))



    def build_migration_advisor_page(self, page):
        from tkinter import ttk

        tk.Label(
            page,
            text="POST-QUANTUM MIGRATION ADVISOR",
            bg=BG,
            fg=WHITE,
            font=("Segoe UI", 20, "bold")
        ).pack(anchor="w", padx=24, pady=(22, 5))

        tk.Label(
            page,
            text="Cryptographic migration recommendations and implementation roadmap.",
            bg=BG,
            fg=MUTED,
            font=("Segoe UI", 10)
        ).pack(anchor="w", padx=24, pady=(0, 16))

        panel = self.panel(page)
        panel.pack(
            fill="both",
            expand=True,
            padx=24,
            pady=(0, 20)
        )

        self.migration_advisor_text = tk.Text(
            panel,
            wrap="word",
            bg=PANEL,
            fg=WHITE,
            insertbackground=WHITE,
            relief="flat",
            padx=18,
            pady=16,
            font=("Segoe UI", 10)
        )

        scroll = ttk.Scrollbar(
            panel,
            orient="vertical",
            command=self.migration_advisor_text.yview
        )

        self.migration_advisor_text.configure(
            yscrollcommand=scroll.set
        )

        self.migration_advisor_text.pack(
            side="left",
            fill="both",
            expand=True
        )
        scroll.pack(side="right", fill="y")

        self.refresh_migration_advisor()

    def refresh_migration_advisor(self):
        widget = getattr(self, "migration_advisor_text", None)
        if widget is None or not widget.winfo_exists():
            return

        report = getattr(self, "latest_report", {}) or {}
        widget.config(state="normal")
        widget.delete("1.0", "end")

        recommendations = report.get("migration_recommendations", [])
        roadmap = report.get("migration_roadmap", {})

        if not recommendations and not roadmap:
            widget.insert(
                "end",
                "NO MIGRATION DATA AVAILABLE\n\n"
                "Run a security scan to generate post-quantum migration recommendations."
            )
        else:
            widget.insert("end", "MIGRATION RECOMMENDATIONS\n")
            widget.insert("end", "------------------------------")
            widget.insert("end", "\n\n")

            if isinstance(recommendations, list):
                for index, item in enumerate(recommendations, 1):
                    if isinstance(item, dict):
                        for key, value in item.items():
                            widget.insert("end", f"{key.replace('_', ' ').title()}: {value}\n")
                        widget.insert("end", "\n")
                    else:
                        widget.insert("end", f"{index}. {item}\n\n")
            elif recommendations:
                widget.insert("end", str(recommendations) + "\n\n")

            widget.insert("end", "\nMIGRATION IMPLEMENTATION ROADMAP\n")
            widget.insert("end", "------------------------------\n\n")

            if isinstance(roadmap, dict):
                for key, value in roadmap.items():
                    widget.insert("end", f"{key.replace('_', ' ').title()}\n")
                    if isinstance(value, list):
                        for item in value:
                            widget.insert("end", f"  • {item}\n")
                    elif isinstance(value, dict):
                        for subkey, subvalue in value.items():
                            widget.insert("end", f"  {subkey}: {subvalue}\n")
                    else:
                        widget.insert("end", f"{value}\n")
                    widget.insert("end", "\n")
            elif roadmap:
                widget.insert("end", str(roadmap))

        widget.config(state="disabled")


    def build_scanner_page(self, page):
        config = self.panel(page)
        config.pack(fill="x", pady=(0, 15))

        tk.Label(
            config,
            text="FILE / FOLDER SCAN",
            bg=PANEL,
            fg=BLUE,
            font=("Segoe UI", 11, "bold")
        ).pack(anchor="w")

        tk.Label(
            config,
            text="Select a project or folder on this computer.",
            bg=PANEL,
            fg=MUTED,
            font=("Segoe UI", 9)
        ).pack(anchor="w", pady=(5, 10))

        row = tk.Frame(config, bg=PANEL)
        row.pack(fill="x")

        self.folder_entry = tk.Entry(
            row,
            textvariable=self.folder,
            bg="#0e192b",
            fg=WHITE,
            insertbackground=WHITE,
            relief="flat",
            font=("Segoe UI", 10)
        )
        self.folder_entry.pack(
            side="left",
            fill="x",
            expand=True,
            ipady=10,
            padx=(0, 10)
        )

        self.make_button(
            row,
            "BROWSE FOLDER",
            self.browse,
            PANEL2
        ).pack(side="left", padx=4)

        self.make_button(
            row,
            "START FOLDER SCAN",
            self.start_folder_scan,
            "#075985"
        ).pack(side="left", padx=4)

        computer = self.panel(page)
        computer.pack(fill="x", pady=(0, 15))

        tk.Label(
            computer,
            text="ENTIRE COMPUTER SCAN",
            bg=PANEL,
            fg=BLUE,
            font=("Segoe UI", 11, "bold")
        ).pack(anchor="w")

        tk.Label(
            computer,
            text=(
                "Automatically detect local drives and inspect accessible "
                "application and user folders."
            ),
            bg=PANEL,
            fg=MUTED,
            font=("Segoe UI", 9),
            wraplength=850,
            justify="left"
        ).pack(anchor="w", pady=8)

        tk.Checkbutton(
            computer,
            text="Include removable drives (USB drives)",
            variable=self.include_removable,
            bg=PANEL,
            fg=MUTED,
            activebackground=PANEL,
            activeforeground=WHITE,
            selectcolor=PANEL2,
            font=("Segoe UI", 9)
        ).pack(anchor="w", pady=4)

        self.make_button(
            computer,
            "SCAN ENTIRE COMPUTER",
            self.start_computer_scan,
            "#075985"
        ).pack(anchor="w", pady=8)

        options = self.panel(page)
        options.pack(fill="x", pady=(0, 15))

        tk.Label(
            options,
            text="SCAN OPTIONS",
            bg=PANEL,
            fg=BLUE,
            font=("Segoe UI", 10, "bold")
        ).pack(anchor="w")

        tk.Checkbutton(
            options,
            text="Enable online OSV dependency vulnerability checking",
            variable=self.online,
            bg=PANEL,
            fg=MUTED,
            activebackground=PANEL,
            activeforeground=WHITE,
            selectcolor=PANEL2,
            font=("Segoe UI", 9)
        ).pack(anchor="w", pady=8)

        progress_panel = self.panel(page)
        progress_panel.pack(fill="x")

        self.progress_label = tk.Label(
            progress_panel,
            text="READY TO SCAN",
            bg=PANEL,
            fg=GREEN,
            font=("Segoe UI", 9, "bold")
        )
        self.progress_label.pack(anchor="w", pady=(0, 10))

        self.progress_stats = tk.Label(
            progress_panel,
            text="Files: 0 / 0   |   Findings: 0   |   Skipped: 0   |   Elapsed: 0 sec",
            bg=PANEL,
            fg=WHITE,
            font=("Segoe UI", 9),
            justify="left",
            wraplength=850
        )
        self.progress_stats.pack(anchor="w", pady=(0, 8))

        self.progress = ttk.Progressbar(
            progress_panel,
            mode="determinate"
        )
        self.progress.pack(fill="x")

        tk.Label(
            progress_panel,
            text=(
                "Whole-computer scans skip major Windows system folders, "
                "including Windows and System Volume Information. "
                "Access restrictions may prevent some files from being read."
            ),
            bg=PANEL,
            fg=MUTED,
            font=("Segoe UI", 8),
            wraplength=850,
            justify="left"
        ).pack(anchor="w", pady=(10, 0))

    # --------------------------------------------------
    # FINDINGS, RISK, REPORTS, SETTINGS, ABOUT
    # --------------------------------------------------

    def build_findings_page(self, page):
        frame = self.panel(page)
        frame.pack(fill="both", expand=True)

        tk.Label(
            frame,
            text="DETAILED CRYPTOGRAPHIC FINDINGS",
            bg=PANEL,
            fg=BLUE,
            font=("Segoe UI", 11, "bold")
        ).pack(anchor="w", pady=(0, 12))

        self.detail_table = self.create_table(
            frame,
            ("category", "file", "algorithm", "details"),
            ("CATEGORY", "FILE / LOCATION", "ALGORITHM", "DETAILS"),
            (150, 300, 180, 350),
            18
        )

        self.make_button(
            page,
            "REFRESH FINDINGS",
            self.refresh_findings,
            PANEL2
        ).pack(anchor="e", pady=10)

    def build_risk_page(self, page):
        frame = self.panel(page)
        frame.pack(fill="x")

        tk.Label(
            frame,
            text="POST-QUANTUM RISK ANALYSIS",
            bg=PANEL,
            fg=BLUE,
            font=("Segoe UI", 11, "bold")
        ).pack(anchor="w")

        self.risk_page_value = tk.Label(
            frame,
            text="NOT ANALYZED",
            bg=PANEL,
            fg=WHITE,
            font=("Segoe UI", 27, "bold")
        )
        self.risk_page_value.pack(anchor="w", pady=18)

        self.risk_page_description = tk.Label(
            frame,
            text="Complete a scan to view risk analysis.",
            bg=PANEL,
            fg=MUTED,
            font=("Segoe UI", 10),
            wraplength=850,
            justify="left"
        )
        self.risk_page_description.pack(anchor="w")

        self.risk_page_note = tk.Label(
            frame,
            text=(
                "PQRA uses an internal heuristic score. "
                "It is not a standardized security rating. "
                "Findings require manual validation."
            ),
            bg=PANEL,
            fg=YELLOW,
            font=("Segoe UI", 9),
            wraplength=850,
            justify="left"
        )
        self.risk_page_note.pack(anchor="w", pady=20)

    def build_reports_page(self, page):
        frame = self.panel(page)
        frame.pack(fill="x")

        tk.Label(
            frame,
            text="GENERATED SECURITY REPORTS",
            bg=PANEL,
            fg=BLUE,
            font=("Segoe UI", 11, "bold")
        ).pack(anchor="w")

        tk.Label(
            frame,
            text="Open reports generated by the most recent scan.",
            bg=PANEL,
            fg=MUTED,
            font=("Segoe UI", 9)
        ).pack(anchor="w", pady=10)

        self.make_button(
            frame,
            "OPEN PDF SECURITY REPORT",
            lambda: self.open_report("pdf"),
            PANEL2
        ).pack(anchor="w", pady=6)

        self.make_button(
            frame,
            "OPEN JSON REPORT",
            lambda: self.open_report("json"),
            PANEL2
        ).pack(anchor="w", pady=6)

        self.report_status = tk.Label(
            frame,
            text="No scan report loaded in this session.",
            bg=PANEL,
            fg=MUTED,
            font=("Segoe UI", 9)
        )
        self.report_status.pack(anchor="w", pady=15)

    def build_settings_page(self, page):
        frame = self.panel(page)
        frame.pack(fill="x")

        tk.Label(
            frame,
            text="SCANNER SETTINGS",
            bg=PANEL,
            fg=BLUE,
            font=("Segoe UI", 11, "bold")
        ).pack(anchor="w")

        tk.Checkbutton(
            frame,
            text="Enable online OSV dependency vulnerability checking",
            variable=self.online,
            bg=PANEL,
            fg=WHITE,
            activebackground=PANEL,
            activeforeground=WHITE,
            selectcolor=PANEL2,
            font=("Segoe UI", 10)
        ).pack(anchor="w", pady=12)

        tk.Checkbutton(
            frame,
            text="Include removable drives in whole-computer scans",
            variable=self.include_removable,
            bg=PANEL,
            fg=WHITE,
            activebackground=PANEL,
            activeforeground=WHITE,
            selectcolor=PANEL2,
            font=("Segoe UI", 10)
        ).pack(anchor="w", pady=8)

        tk.Label(
            frame,
            text=(
                "Local scans do not require internet access. "
                "Online OSV checking requires an internet connection."
            ),
            bg=PANEL,
            fg=MUTED,
            font=("Segoe UI", 9),
            wraplength=850,
            justify="left"
        ).pack(anchor="w", pady=12)


    def build_about_page(self, page):
        page.configure(bg=BG)

        shell = tk.Frame(page, bg=BG)
        shell.pack(fill="both", expand=True)

        canvas = tk.Canvas(
            shell, bg=BG, highlightthickness=0
        )
        scrollbar = ttk.Scrollbar(
            shell, orient="vertical", command=canvas.yview
        )
        canvas.configure(yscrollcommand=scrollbar.set)

        scrollbar.pack(side="right", fill="y")
        canvas.pack(side="left", fill="both", expand=True)

        content = tk.Frame(canvas, bg=BG)
        window = canvas.create_window(
            (0, 0), window=content, anchor="nw"
        )

        content.bind(
            "<Configure>",
            lambda event: canvas.configure(
                scrollregion=canvas.bbox("all")
            )
        )
        canvas.bind(
            "<Configure>",
            lambda event: canvas.itemconfigure(
                window, width=event.width
            )
        )

        def about_mousewheel(event):
            if not canvas.winfo_ismapped():
                return

            if getattr(event, "delta", 0):
                steps = int(-event.delta / 120)
                if steps == 0:
                    steps = -1 if event.delta > 0 else 1
                canvas.yview_scroll(steps, "units")
            elif getattr(event, "num", None) == 4:
                canvas.yview_scroll(-3, "units")
            elif getattr(event, "num", None) == 5:
                canvas.yview_scroll(3, "units")

            return "break"

        canvas.bind_all("<MouseWheel>", about_mousewheel)
        canvas.bind_all("<Button-4>", about_mousewheel)
        canvas.bind_all("<Button-5>", about_mousewheel)

        tk.Label(
            content,
            text="ABOUT PQRA",
            bg=BG, fg=BLUE,
            font=("Segoe UI", 22, "bold")
        ).pack(anchor="w", padx=24, pady=(22, 4))

        tk.Label(
            content,
            text="Post-Quantum Readiness Auditor | Cryptographic Security Assessment",
            bg=BG, fg=MUTED,
            font=("Segoe UI", 10)
        ).pack(anchor="w", padx=24, pady=(0, 18))

        def add_section(title, description):
            card = tk.Frame(
                content, bg=PANEL,
                highlightthickness=1,
                highlightbackground="#263750"
            )
            card.pack(fill="x", padx=24, pady=7)

            tk.Label(
                card, text=title,
                bg=PANEL, fg=BLUE,
                font=("Segoe UI", 12, "bold"),
                anchor="w"
            ).pack(fill="x", padx=18, pady=(14, 6))

            tk.Label(
                card, text=description,
                bg=PANEL, fg=WHITE,
                font=("Segoe UI", 10),
                justify="left", anchor="w",
                wraplength=1050
            ).pack(fill="x", padx=18, pady=(0, 15))

        add_section(
            "PRODUCT OVERVIEW",
            "The Post-Quantum Readiness Auditor (PQRA) is a cryptographic "
            "security assessment application designed to help identify "
            "cryptographic technologies that may require attention as "
            "quantum computing advances. It analyzes selected software "
            "projects and presents findings, risk information and "
            "post-quantum migration guidance in one interface."
        )

        add_section(
            "CORE SCANNING CAPABILITIES",
            "PQRA examines supported source-code files, cryptographic "
            "artifacts, archives and selected binary formats. Its analysis "
            "includes cryptographic algorithm detection, cryptographic API "
            "usage, dependency and configuration checks, and selected "
            "cryptographic weakness patterns. The scanner supports multiple "
            "programming-language patterns and configurable scan targets."
        )

        add_section(
            "CRYPTOGRAPHIC RISK ASSESSMENT",
            "Detected findings are evaluated and organized to help users "
            "understand potential exposure. PQRA provides risk indicators "
            "and an overall assessment score based on its detection rules. "
            "A finding is an item for technical review; it should not "
            "automatically be treated as proof of an exploitable vulnerability."
        )

        add_section(
            "POST-QUANTUM MIGRATION GUIDANCE",
            "The Migration Advisor presents detected cryptographic algorithms, "
            "potentially vulnerable technologies, recommended post-quantum "
            "alternatives and a phased migration roadmap. Recommendations "
            "are intended to support planning and must be validated against "
            "the application's architecture, protocols and operational needs."
        )

        add_section(
            "SUPPORTED CRYPTOGRAPHIC TECHNOLOGIES",
            "PQRA includes detection patterns for traditional technologies "
            "such as RSA, ECC, ECDSA, ECDH, Diffie-Hellman, AES and SHA "
            "families, as well as post-quantum technologies. Its migration "
            "guidance references NIST standards including ML-KEM "
            "(FIPS 203), ML-DSA (FIPS 204) and SLH-DSA (FIPS 205). "
            "Detection coverage depends on the patterns and file types "
            "supported by the installed version."
        )

        add_section(
            "REPORTING AND ANALYSIS",
            "PQRA generates structured JSON results and PDF security reports. "
            "Reports help users review scan summaries, detected algorithms, "
            "risk information and migration recommendations. Results can be "
            "used as supporting documentation for security reviews and "
            "remediation planning."
        )

        add_section(
            "INTENDED USERS",
            "PQRA is designed as an assessment aid for software developers, "
            "cybersecurity professionals, security auditors, researchers "
            "and organizations evaluating their cryptographic readiness. "
            "It can support internal reviews, technical investigations "
            "and early-stage post-quantum migration planning."
        )

        add_section(
            "ASSESSMENT SCOPE AND RESPONSIBLE USE",
            "Automated scanning has limitations. Results may include false "
            "positives or miss cryptographic usage that cannot be recognized "
            "by the current detection rules. PQRA does not independently "
            "prove that a system is secure, guarantee regulatory compliance "
            "or perform a complete penetration test. Review findings "
            "manually and validate migration decisions through testing "
            "and qualified security review."
        )

        tk.Label(
            content,
            text="PQRA PROFESSIONAL | POST-QUANTUM SECURITY ANALYSIS",
            bg=BG, fg=MUTED,
            font=("Segoe UI", 9, "bold")
        ).pack(pady=(20, 24))


    # --------------------------------------------------
    # TABLE HELPER
    # --------------------------------------------------

    def create_table(self, parent, columns, headings, widths, height):
        holder = tk.Frame(parent, bg=PANEL)
        holder.pack(fill="both", expand=True)

        table = ttk.Treeview(
            holder,
            columns=columns,
            show="headings",
            height=height
        )

        for column, heading, width in zip(
            columns, headings, widths
        ):
            table.heading(column, text=heading)
            table.column(column, width=width)

        scrollbar = ttk.Scrollbar(
            holder,
            orient="vertical",
            command=table.yview
        )

        table.configure(yscrollcommand=scrollbar.set)

        table.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")

        return table

    # --------------------------------------------------
    # SCAN CONTROLS
    # --------------------------------------------------

    def browse(self):
        selected = filedialog.askdirectory(
            title="Select folder to scan"
        )
        if selected:
            self.folder.set(selected)

    def start_folder_scan(self):
        if self.busy:
            return

        target = self.folder.get().strip()

        if not target or not Path(target).is_dir():
            messagebox.showerror(
                "Invalid Folder",
                "Select a valid folder before scanning."
            )
            return

        self.begin_scan()
        threading.Thread(
            target=self.folder_scan_worker,
            args=(target, self.online.get()),
            daemon=True
        ).start()

    def start_computer_scan(self):
        if self.busy:
            return

        drives = self.get_local_drives(
            include_removable=self.include_removable.get()
        )

        if not drives:
            messagebox.showerror(
                "No Drives Found",
                "PQRA could not find any eligible local drives."
            )
            return

        drive_text = "\n".join(drives)

        confirm = messagebox.askyesno(
            "Confirm Whole-Computer Scan",
            "PQRA will scan accessible folders on these drives:\n\n"
            f"{drive_text}\n\n"
            "Major Windows system folders will be excluded.\n"
            "This operation may take a long time.\n\n"
            "Continue?"
        )

        if not confirm:
            return

        self.begin_scan()

        threading.Thread(
            target=self.computer_scan_worker,
            args=(drives, self.online.get()),
            daemon=True
        ).start()

    def begin_scan(self):
        self.busy = True
        self.status.set("SCAN IN PROGRESS")
        self.progress_label.config(
            text="SCAN IN PROGRESS",
            fg=YELLOW
        )
        self.progress.configure(mode="determinate", maximum=100, value=0)
        self.progress_stats.config(text="Discovering supported files...")
        self.clear_tables()

    def get_local_drives(self, include_removable=False):
        if sys.platform != "win32":
            return []

        drives = []

        try:
            mask = ctypes.windll.kernel32.GetLogicalDrives()

            for index in range(26):
                if not (mask & (1 << index)):
                    continue

                root = f"{chr(65 + index)}:\\"

                drive_type = ctypes.windll.kernel32.GetDriveTypeW(
                    ctypes.c_wchar_p(root)
                )

                # DRIVE_FIXED = 3, DRIVE_REMOVABLE = 2
                if drive_type == 3:
                    drives.append(root)
                elif include_removable and drive_type == 2:
                    drives.append(root)

        except Exception:
            return []

        return drives

    # --------------------------------------------------
    # WORKER THREADS
    # --------------------------------------------------

    def folder_scan_worker(self, target, online):
        try:
            self.events.put((
                "status",
                f"SCANNING FOLDER: {target}"
            ))

            scan = scan_folder(target)
            self.finish_report(scan, online)

        except Exception:
            self.events.put(("error", traceback.format_exc()))

    def computer_scan_worker(self, drives, online):
        try:
            supported = (
                TEXT_EXTENSIONS | ARTIFACT_EXTENSIONS
                | ARCHIVE_EXTENSIONS | BINARY_EXTENSIONS
            )
            excluded = {str(x).lower() for x in SKIP_DIRECTORIES}
            excluded.update(str(x).lower() for x in SYSTEM_EXCLUSIONS)

            self.events.put(("status", "DISCOVERING SUPPORTED FILES"))
            total_files = 0

            for drive in drives:
                for current_root, directories, filenames in os.walk(
                    drive, topdown=True, followlinks=False
                ):
                    directories[:] = [
                        d for d in directories if d.lower() not in excluded
                    ]
                    total_files += sum(
                        Path(name).suffix.lower() in supported
                        for name in filenames
                    )

            if total_files == 0:
                raise RuntimeError("No supported files found on selected drives.")

            combined = {}
            completed_before = 0
            skipped_before = 0
            findings_before = 0
            started = time.monotonic()

            finding_keys = (
                "findings", "api_findings", "dependency_findings",
                "config_findings", "weakness_findings",
                "artifact_findings", "archive_findings", "binary_findings"
            )

            for drive in drives:
                self.events.put(("status", f"SCANNING DRIVE: {drive}"))

                def report_progress(info):
                    scanned = completed_before + info["scanned_files"]
                    skipped = skipped_before + info["skipped_files"]
                    processed = scanned + skipped
                    percent = min(100, processed * 100 / total_files)
                    elapsed = time.monotonic() - started
                    remaining = (
                        elapsed * (total_files - processed) / processed
                        if processed > 0 else 0
                    )

                    self.events.put(("progress", {
                        "total": total_files,
                        "processed": processed,
                        "scanned": scanned,
                        "skipped": skipped,
                        "findings": findings_before + info["total_findings"],
                        "percent": percent,
                        "elapsed": elapsed,
                        "remaining": remaining,
                        "file": info["file"],
                    }))

                try:
                    result = scan_folder(
                        str(drive),
                        progress_callback=report_progress,
                        exclude_directories=SYSTEM_EXCLUSIONS,
                    )
                    self.merge_scan_results(combined, result)
                    completed_before += result.get("scanned_files", 0)
                    skipped_before += result.get("skipped_files", 0)
                    findings_before += sum(
                        len(result.get(key, []))
                        for key in finding_keys
                    )
                except (PermissionError, OSError) as error:
                    self.events.put(("status", f"SKIPPED DRIVE: {drive} - {error}"))

            if not combined:
                raise RuntimeError("No folders could be scanned.")

            self.finish_report(combined, online)

        except Exception:
            self.events.put(("error", traceback.format_exc()))

    def merge_scan_results(self, combined, result):
        if not isinstance(result, dict):
            raise TypeError(
                "Scanner returned an unexpected result format."
            )

        for key, value in result.items():
            if isinstance(value, list):
                combined.setdefault(key, [])
                if isinstance(combined[key], list):
                    combined[key].extend(value)

            elif isinstance(value, int):
                combined[key] = combined.get(key, 0) + value

            elif key not in combined:
                combined[key] = value

    def finish_report(self, scan, online):
        report = generate_report(scan)

        if online:
            self.events.put((
                "status",
                "CHECKING OSV VULNERABILITY DATA"
            ))

            report["vulnerability_intelligence"] = (
                check_dependencies_online(
                    report.get("dependency_findings", [])
                )
            )

        report["risk_analysis"] = calculate_risk(report)

        json_path = save_json_report(report)
        pdf_path = generate_pdf_report(report)

        self.events.put((
            "success",
            report,
            str(json_path),
            str(pdf_path)
        ))

    # --------------------------------------------------
    # EVENT HANDLING
    # --------------------------------------------------

    def process_events(self):
        pending_status = None
        pending_progress = None
        terminal_events = []

        try:
            while True:
                event = self.events.get_nowait()
                if event[0] == "status":
                    pending_status = event[1]
                elif event[0] == "progress":
                    pending_progress = event[1]
                else:
                    terminal_events.append(event)
        except queue.Empty:
            pass

        if pending_status is not None:
            self.status.set(pending_status)
            self.progress_label.config(text=pending_status)

        if pending_progress is not None:
            p = pending_progress
            self.progress["value"] = p["percent"]
            self.progress_label.config(
                text=f"SCANNING: {p['percent']:.1f}%",
                fg=YELLOW
            )
            elapsed = int(p["elapsed"])
            remaining = int(p["remaining"])
            self.progress_stats.config(
                text=(
                    f"Files: {p['processed']:,} / {p['total']:,} "
                    f"({p['scanned']:,} scanned, {p['skipped']:,} skipped)"
                    f"   |   Findings: {p['findings']:,}"
                    f"   |   Elapsed: {elapsed // 60}m {elapsed % 60}s"
                    f"   |   Remaining: {remaining // 60}m {remaining % 60}s"
                    f"\nCurrent file: {p['file']}"
                )
            )

        for event in terminal_events:
            if event[0] == "error":
                self.finish_scan()
                self.status.set("SCAN FAILED")
                self.progress_label.config(text="SCAN FAILED", fg=RED)
                messagebox.showerror("PQRA Scan Error", event[1])

            elif event[0] == "success":
                self.finish_scan()
                _, report, json_path, pdf_path = event
                self.last_report = report
                self.display_report(report)
                self.progress["value"] = 100
                self.progress_label.config(text="SCAN COMPLETED", fg=GREEN)
                self.status.set("SCAN COMPLETED")
                self.report_status.config(
                    text=f"Latest PDF: {pdf_path}\nLatest JSON: {json_path}"
                )
                messagebox.showinfo(
                    "Scan Completed",
                    "PQRA scan completed successfully.\n\n"
                    f"JSON: {json_path}\nPDF: {pdf_path}"
                )

        self.root.after(150, self.process_events)

    def finish_scan(self):
        self.busy = False
        self.progress.stop()

    # --------------------------------------------------
    # REPORT DISPLAY
    # --------------------------------------------------

    def display_report(self, report):
        self.latest_report = report

        summary = report.get("summary", {})
        risk = report.get("risk_analysis", {})

        values = {
            "files": summary.get("scanned_files", 0),
            "algorithms": summary.get("total_algorithms_detected", 0),
            "apis": summary.get("api_findings", 0),
            "weaknesses": summary.get("weakness_findings", 0),
            "risk": f"{risk.get('risk_score', 0)}/100"
        }

        for key, value in values.items():
            self.metrics[key].config(text=str(value))

        level = risk.get("risk_level", "UNKNOWN")
        score = risk.get("risk_score", 0)

        color = (
            RED if level in ("HIGH", "CRITICAL")
            else YELLOW if level == "MEDIUM"
            else GREEN
        )

        self.risk_value.config(
            text=f"{level} | {score}/100",
            fg=color
        )

        self.risk_description.config(
            text=risk.get("message", "Analysis completed.")
        )

        recommendations = report.get("migration_recommendations", [])

        if recommendations:
            advice_text = "\\n".join(
                f"[{item.get('priority', 'REVIEW')}] "
                f"{item.get('algorithm', 'GENERAL')}: "
                f"{item.get('recommendation', '')}"
                for item in recommendations
            )
        else:
            advice_text = "No migration recommendations available."

        roadmap = report.get("migration_roadmap", {})
        roadmap_lines = [
            "",
            "MIGRATION ROADMAP",
            "Estimated complexity: " + str(roadmap.get("estimated_complexity", "Not assessed")),
            "Unique findings: " + str(roadmap.get("total_unique_findings", 0)),
        ]
        for phase in roadmap.get("phases", []):
            roadmap_lines.append("")
            roadmap_lines.append(phase.get("phase", ""))
            for task in phase.get("tasks", []):
                roadmap_lines.append("  - " + task)
        advice_text += "\\n" + "\\n".join(roadmap_lines)
        self.refresh_migration_advisor()


        self.risk_page_value.config(
            text=f"{level} | {score}/100",
            fg=color
        )

        self.risk_page_description.config(
            text=risk.get("message", "Analysis completed.")
        )

        categories = [
            ("Algorithms", "total_algorithms_detected"),
            ("Crypto APIs", "api_findings"),
            ("Dependencies", "dependency_findings"),
            ("Configurations", "config_findings"),
            ("Weaknesses", "weakness_findings"),
            ("Certificates / Keys", "artifact_findings"),
            ("Archives", "archive_findings"),
            ("Binaries", "binary_findings")
        ]

        chart_data = []

        for name, key in categories:
            count = summary.get(key, 0)
            chart_data.append((name, count))

            self.overview_table.insert(
                "",
                "end",
                values=(
                    name,
                    count,
                    f"{name} detected during scan"
                )
            )

        self.draw_chart(chart_data)
        self.populate_detailed_findings(report)

    def draw_chart(self, data):
        self.chart.delete("all")

        max_value = max([item[1] for item in data] + [1])

        colors = [
            BLUE, PURPLE, GREEN, YELLOW,
            RED, "#60a5fa", "#c084fc", "#fb7185"
        ]

        bar_width = 27
        gap = 23
        start_x = 18

        for index, (name, value) in enumerate(data):
            x = start_x + index * (bar_width + gap)
            height = (value / max_value) * 75

            self.chart.create_rectangle(
                x,
                90 - height,
                x + bar_width,
                90,
                fill=colors[index],
                outline=""
            )

            self.chart.create_text(
                x + bar_width / 2,
                90 - height - 11,
                text=str(value),
                fill=WHITE,
                font=("Segoe UI", 8, "bold")
            )

            self.chart.create_text(
                x + bar_width / 2,
                105,
                text=name[:9],
                fill=MUTED,
                font=("Segoe UI", 7)
            )

    # --------------------------------------------------
    # DETAILED FINDINGS
    # --------------------------------------------------

    def populate_detailed_findings(self, report):
        self.detail_table.delete(*self.detail_table.get_children())

        finding_groups = [
            ("Algorithm", "algorithm_findings"),
            ("API", "api_findings"),
            ("Dependency", "dependency_findings"),
            ("Configuration", "config_findings"),
            ("Weakness", "weakness_findings"),
            ("Artifact", "artifact_findings"),
            ("Archive", "archive_findings"),
            ("Binary", "binary_findings"),
        ]

        self._finding_rows = []

        for category, key in finding_groups:
            findings = report.get(key, [])
            if not isinstance(findings, list):
                continue

            for item in findings:
                if not isinstance(item, dict):
                    continue

                file_name = (
                    item.get("file") or item.get("file_path")
                    or item.get("path") or "Not specified"
                )
                algorithm = (
                    item.get("algorithm") or item.get("name")
                    or item.get("library") or item.get("api") or "-"
                )
                details = (
                    item.get("description") or item.get("message")
                    or item.get("evidence") or item.get("finding")
                    or str(item.get("line", ""))
                )

                self._finding_rows.append((
                    category, str(file_name), str(algorithm), str(details)
                ))

        self._finding_index = 0
        self.load_findings_batch()

    def load_findings_batch(self):
        batch_size = 150
        end = min(self._finding_index + batch_size, len(self._finding_rows))

        for row in self._finding_rows[self._finding_index:end]:
            self.detail_table.insert("", "end", values=row)

        self._finding_index = end

        if self._finding_index < len(self._finding_rows):
            self.root.after(1, self.load_findings_batch)

    def refresh_findings(self):
        if not self.last_report:
            messagebox.showinfo(
                "No Findings",
                "Complete a scan first."
            )
            return

        self.populate_detailed_findings(self.last_report)

    # --------------------------------------------------
    # REPORT OPENING AND CLEARING
    # --------------------------------------------------

    def open_report(self, kind):
        if not self.last_report:
            messagebox.showwarning(
                "No Report",
                "Complete a scan before opening reports."
            )
            return

        path = (
            Path("reports/pqra_report.json")
            if kind == "json"
            else Path("reports/PQRA_Security_Report.pdf")
        )

        if path.exists():
            try:
                os.startfile(str(path.resolve()))
            except Exception as error:
                messagebox.showerror(
                    "Cannot Open Report",
                    str(error)
                )
        else:
            messagebox.showerror(
                "Report Not Found",
                str(path.resolve())
            )

    def clear_tables(self):
        for table_name in ("overview_table", "detail_table"):
            table = getattr(self, table_name, None)
            if table:
                table.delete(*table.get_children())

    def clear_dashboard(self):
        if self.busy:
            return

        self.last_report = None
        self.clear_tables()

        for key, label in self.metrics.items():
            label.config(text="--" if key == "risk" else "0")

        self.risk_value.config(
            text="NOT ANALYZED",
            fg=WHITE
        )

        self.risk_description.config(
            text="Run a scan to calculate the project risk score."
        )

        self.risk_page_value.config(
            text="NOT ANALYZED",
            fg=WHITE
        )

        self.risk_page_description.config(
            text="Complete a scan to view risk analysis."
        )

        self.chart.delete("all")
        self.status.set("SYSTEM READY")
        self.progress_label.config(
            text="READY TO SCAN",
            fg=GREEN
        )

        self.report_status.config(
            text="No scan report loaded in this session."
        )


def main():
    import multiprocessing
    multiprocessing.freeze_support()
    root = tk.Tk()
    PQRAApplication(root)
    root.mainloop()


if __name__ == "__main__":
    main()
