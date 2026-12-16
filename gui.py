"""Графический интерфейс генератора.

Пример:
    python gui.py
"""

import copy
import os
import sys
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from generator.core import (
    DEFAULT_CONFIG,
    EVENT_FIELDS,
    SCENARIOS,
    ConfigError,
    generate,
    load_config,
    save_config,
    write_outputs,
)


def _enable_hidpi():
    if sys.platform != "win32":
        return
    import ctypes

    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except (AttributeError, OSError):
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except (AttributeError, OSError):
            pass


_enable_hidpi()


def search_match(values, query, col=None):
    terms = query.lower().split()
    if not terms:
        return True
    text = (
        " ".join(str(value) for value in values).lower()
        if col is None
        else str(values[col]).lower()
    )
    return all(term in text for term in terms)


SCENARIO_TITLES = {
    "brute_force": "Подбор пароля",
    "port_scan": "Сканирование портов",
    "exfiltration": "Утечка данных",
}

PARAM_TITLES = {
    "failed_attempts": "Неуспешных входов",
    "interval_sec": "Интервал между шагами, с",
    "success_delay_sec": "Пауза до успешного входа, с",
    "ports_count": "Число портов",
    "port_range": "Диапазон портов",
    "login_delay_sec": "Пауза после входа, с",
    "transfers": "Число передач",
    "bytes": "Объём передачи, байт",
}

PREVIEW_ROWS = 500
ALL_FIELDS = "все поля"
TABLE_COLS = EVENT_FIELDS + ["label", "scenario", "instance_id"]


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.ui = max(1.0, self.winfo_fpixels("1i") / 96.0)
        self.tk.call("tk", "scaling", self.winfo_fpixels("1i") / 72.0)
        self.title("Генератор синтетических данных — сценарии атак")
        width = min(self.px(1280), int(self.winfo_screenwidth() * 0.95))
        height = min(self.px(800), int(self.winfo_screenheight() * 0.9))
        self.geometry(f"{width}x{height}")
        self.minsize(min(self.px(1000), width), min(self.px(650), height))
        self.vars = {}
        self.events = self.labels = self.report = None
        self.base_cfg = copy.deepcopy(DEFAULT_CONFIG)
        self._search_job = None
        self._build()
        self.fill_form(copy.deepcopy(DEFAULT_CONFIG))

    def px(self, value):
        return int(round(value * self.ui))

    def _build(self):
        style = ttk.Style(self)
        if "clam" in style.theme_names():
            style.theme_use("clam")
        style.configure("Attack.Treeview", rowheight=self.px(22))
        style.configure(
            "Big.TButton",
            font=("TkDefaultFont", 11, "bold"),
            padding=6,
        )

        paned = ttk.PanedWindow(self, orient="horizontal")
        paned.pack(fill="both", expand=True, padx=8, pady=8)

        left_outer = ttk.Frame(paned)
        canvas = tk.Canvas(left_outer, highlightthickness=0, width=self.px(430))
        scrollbar = ttk.Scrollbar(left_outer, orient="vertical", command=canvas.yview)
        form = ttk.Frame(canvas)
        form.bind(
            "<Configure>",
            lambda event: canvas.configure(scrollregion=canvas.bbox("all")),
        )
        canvas.create_window((0, 0), window=form, anchor="nw")
        canvas.configure(yscrollcommand=scrollbar.set)
        canvas.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")

        def on_mousewheel(event):
            step = -1 if (event.num == 4 or event.delta > 0) else 1
            canvas.yview_scroll(step, "units")

        def bind_mousewheel(_event):
            for sequence in ("<MouseWheel>", "<Button-4>", "<Button-5>"):
                canvas.bind_all(sequence, on_mousewheel)

        def unbind_mousewheel(_event):
            for sequence in ("<MouseWheel>", "<Button-4>", "<Button-5>"):
                canvas.unbind_all(sequence)

        left_outer.bind("<Enter>", bind_mousewheel)
        left_outer.bind("<Leave>", unbind_mousewheel)
        paned.add(left_outer, weight=0)

        general = ttk.LabelFrame(form, text="Общие параметры", padding=8)
        general.pack(fill="x", pady=(0, 6))
        self._entry(general, 0, "Начало периода", "start_time", 20)
        self._entry(general, 1, "Конец периода", "end_time", 20)
        self._entry(general, 2, "Обычных событий", "normal_events", 10)
        self._entry(general, 3, "Seed", "seed", 10)
        self._entry(general, 4, "Макс. доля атак (0–1)", "max_attack_share", 10)
        ttk.Label(
            general,
            text="Формат времени: ГГГГ-ММ-ДД ЧЧ:ММ:СС",
            foreground="gray",
        ).grid(row=5, column=0, columnspan=2, sticky="w")

        for name in SCENARIOS:
            frame = ttk.LabelFrame(form, text=SCENARIO_TITLES[name], padding=8)
            frame.pack(fill="x", pady=6)
            ttk.Label(
                frame,
                text=SCENARIOS[name],
                foreground="gray",
                wraplength=self.px(380),
            ).grid(row=0, column=0, columnspan=4, sticky="w")
            ttk.Label(frame, text="Экземпляров").grid(
                row=1, column=0, sticky="w", pady=2
            )
            count_var = tk.StringVar()
            ttk.Spinbox(
                frame, from_=0, to=1000, textvariable=count_var, width=8
            ).grid(row=1, column=1, sticky="w")
            self.vars[f"{name}.count"] = count_var
            ttk.Label(frame, text="мин").grid(row=1, column=2)
            ttk.Label(frame, text="макс").grid(row=1, column=3)
            row = 2
            for param in DEFAULT_CONFIG["scenarios"][name]:
                if param == "count":
                    continue
                ttk.Label(frame, text=PARAM_TITLES[param]).grid(
                    row=row, column=0, columnspan=2, sticky="w", pady=2
                )
                for column, side in ((2, "lo"), (3, "hi")):
                    value = tk.StringVar()
                    ttk.Entry(frame, textvariable=value, width=11).grid(
                        row=row, column=column, padx=2
                    )
                    self.vars[f"{name}.{param}.{side}"] = value
                row += 1

        data_frame = ttk.LabelFrame(
            form,
            text="Вымышленные учётные записи и адреса (по одному в строке)",
            padding=8,
        )
        data_frame.pack(fill="x", pady=6)
        self.texts = {}
        fields = (
            ("accounts", "Учётные записи"),
            ("user_ips", "IP пользователей"),
            ("server_ips", "IP серверов"),
            ("attacker_ips", "IP атакующих"),
        )
        for index, (key, title) in enumerate(fields):
            ttk.Label(data_frame, text=title).grid(
                row=(index // 2) * 2, column=index % 2, sticky="w"
            )
            text = tk.Text(data_frame, width=22, height=5, font=("TkFixedFont", 9))
            text.grid(
                row=(index // 2) * 2 + 1,
                column=index % 2,
                padx=2,
                pady=(0, 6),
                sticky="nsew",
            )
            self.texts[key] = text

        output_frame = ttk.LabelFrame(form, text="Сохранение результата", padding=8)
        output_frame.pack(fill="x", pady=6)
        self.out_dir = tk.StringVar(value=os.path.abspath("output"))
        ttk.Entry(output_frame, textvariable=self.out_dir, width=36).grid(
            row=0, column=0, sticky="we"
        )
        ttk.Button(
            output_frame, text="…", width=3, command=self.choose_dir
        ).grid(row=0, column=1, padx=4)

        buttons = ttk.Frame(form)
        buttons.pack(fill="x", pady=8)
        ttk.Button(
            buttons,
            text="Сгенерировать",
            style="Big.TButton",
            command=self.on_generate,
        ).pack(fill="x")
        secondary = ttk.Frame(buttons)
        secondary.pack(fill="x", pady=(6, 0))
        ttk.Button(
            secondary, text="Загрузить конфиг…", command=self.on_load
        ).pack(side="left", expand=True, fill="x")
        ttk.Button(
            secondary, text="Сохранить конфиг…", command=self.on_save
        ).pack(side="left", expand=True, fill="x", padx=4)
        ttk.Button(
            secondary,
            text="По умолчанию",
            command=lambda: self.fill_form(copy.deepcopy(DEFAULT_CONFIG)),
        ).pack(side="left", expand=True, fill="x")

        right = ttk.Frame(paned, padding=(8, 0, 0, 0))
        paned.add(right, weight=1)

        stats = ttk.LabelFrame(right, text="Итоги генерации", padding=8)
        stats.pack(fill="x")
        self.stat_vars = {}
        for index, (key, title) in enumerate(
            (
                ("total", "Всего событий"),
                ("normal", "Обычных"),
                ("attack", "Атак"),
                ("share", "Доля атак"),
            )
        ):
            cell = ttk.Frame(stats)
            cell.grid(row=0, column=index, padx=14, sticky="w")
            ttk.Label(cell, text=title, foreground="gray").pack(anchor="w")
            value = tk.StringVar(value="—")
            ttk.Label(
                cell, textvariable=value, font=("TkDefaultFont", 16, "bold")
            ).pack(anchor="w")
            self.stat_vars[key] = value

        self.scen_info = tk.StringVar(
            value="Заполните форму и нажмите «Сгенерировать»."
        )
        ttk.Label(
            stats,
            textvariable=self.scen_info,
            wraplength=self.px(760),
            justify="left",
        ).grid(row=1, column=0, columnspan=4, sticky="w", pady=(8, 0))

        filters = ttk.Frame(right)
        filters.pack(fill="x", pady=(10, 4))
        ttk.Label(
            filters, text=f"Предпросмотр (первые {PREVIEW_ROWS} строк):"
        ).pack(side="left")
        self.filter = tk.StringVar(value="все")
        for value in ("все", "только атаки", "brute_force", "port_scan", "exfiltration"):
            ttk.Radiobutton(
                filters,
                text=value,
                value=value,
                variable=self.filter,
                command=self.refresh_table,
            ).pack(side="left", padx=4)

        search_frame = ttk.Frame(right)
        search_frame.pack(fill="x", pady=(0, 6))
        ttk.Label(search_frame, text="Поиск:").pack(side="left")
        self.search = tk.StringVar()
        self.search_entry = ttk.Entry(
            search_frame, textvariable=self.search, width=28
        )
        self.search_entry.pack(side="left", padx=(6, 6))
        ttk.Label(search_frame, text="в поле:").pack(side="left")
        self.search_col = tk.StringVar(value=ALL_FIELDS)
        combo = ttk.Combobox(
            search_frame,
            textvariable=self.search_col,
            state="readonly",
            width=14,
            values=[ALL_FIELDS] + TABLE_COLS,
        )
        combo.pack(side="left", padx=(6, 6))
        ttk.Button(
            search_frame, text="Сбросить", command=self.reset_search
        ).pack(side="left")
        self.found = tk.StringVar(value="")
        ttk.Label(
            search_frame, textvariable=self.found, foreground="gray"
        ).pack(side="left", padx=10)
        self.search.trace_add("write", self._on_search_change)
        combo.bind("<<ComboboxSelected>>", lambda _event: self.refresh_table())
        self.search_entry.bind("<Return>", lambda _event: self.refresh_table())
        self.bind(
            "<Control-f>",
            lambda _event: (
                self.search_entry.focus_set(),
                self.search_entry.select_range(0, "end"),
            ),
        )

        table_frame = ttk.Frame(right)
        table_frame.pack(fill="both", expand=True)
        self.tree = ttk.Treeview(
            table_frame, columns=TABLE_COLS, show="headings", style="Attack.Treeview"
        )
        widths = {
            "event_id": 95,
            "timestamp": 135,
            "event_type": 95,
            "src_ip": 105,
            "dst_ip": 95,
            "dst_port": 60,
            "account": 85,
            "result": 60,
            "bytes": 95,
            "label": 60,
            "scenario": 90,
            "instance_id": 75,
        }
        for column in TABLE_COLS:
            self.tree.heading(column, text=column)
            self.tree.column(
                column,
                width=self.px(widths.get(column, 80)),
                anchor="w",
                stretch=False,
            )
        vertical = ttk.Scrollbar(
            table_frame, orient="vertical", command=self.tree.yview
        )
        horizontal = ttk.Scrollbar(
            table_frame, orient="horizontal", command=self.tree.xview
        )
        self.tree.configure(
            yscrollcommand=vertical.set,
            xscrollcommand=horizontal.set,
        )
        self.tree.grid(row=0, column=0, sticky="nsew")
        vertical.grid(row=0, column=1, sticky="ns")
        horizontal.grid(row=1, column=0, sticky="we")
        table_frame.rowconfigure(0, weight=1)
        table_frame.columnconfigure(0, weight=1)
        self.tree.tag_configure("attack", background="#fde2e2")

        self.status = tk.StringVar(value="Готово")
        ttk.Label(
            self,
            textvariable=self.status,
            relief="sunken",
            anchor="w",
            padding=(6, 2),
        ).pack(fill="x", side="bottom")

    def _entry(self, parent, row, label, key, width):
        ttk.Label(parent, text=label).grid(
            row=row, column=0, sticky="w", pady=2, padx=(0, 8)
        )
        value = tk.StringVar()
        ttk.Entry(parent, textvariable=value, width=width).grid(
            row=row, column=1, sticky="w"
        )
        self.vars[key] = value

    def fill_form(self, config):
        self.base_cfg = config
        for key in ("start_time", "end_time", "normal_events", "seed"):
            self.vars[key].set(str(config.get(key, "")))
        self.vars["max_attack_share"].set(str(config.get("max_attack_share", 0.05)))
        for name in SCENARIOS:
            params = config.get("scenarios", {}).get(
                name, DEFAULT_CONFIG["scenarios"][name]
            )
            self.vars[f"{name}.count"].set(str(params.get("count", 0)))
            for param in DEFAULT_CONFIG["scenarios"][name]:
                if param == "count":
                    continue
                low, high = params.get(param, ["", ""])
                self.vars[f"{name}.{param}.lo"].set(str(low))
                self.vars[f"{name}.{param}.hi"].set(str(high))
        for key, widget in self.texts.items():
            widget.delete("1.0", "end")
            widget.insert("1.0", "\n".join(map(str, config.get(key, []))))

    def read_form(self):
        errors = []

        def number(var_name, title, as_float=False):
            raw = self.vars[var_name].get().strip()
            try:
                return float(raw) if as_float else int(raw)
            except ValueError:
                errors.append(f"{title}: «{raw}» не является числом")
                return None

        config = copy.deepcopy(self.base_cfg)
        config["start_time"] = self.vars["start_time"].get().strip()
        config["end_time"] = self.vars["end_time"].get().strip()
        config["normal_events"] = number("normal_events", "Обычных событий")
        config["seed"] = number("seed", "Seed")
        config["max_attack_share"] = number(
            "max_attack_share", "Макс. доля атак", as_float=True
        )
        config["scenarios"] = {}
        for name in SCENARIOS:
            title = SCENARIO_TITLES[name]
            params = {"count": number(f"{name}.count", f"{title}: экземпляров")}
            for param in DEFAULT_CONFIG["scenarios"][name]:
                if param == "count":
                    continue
                params[param] = [
                    number(
                        f"{name}.{param}.{side}",
                        f"{title}: {PARAM_TITLES[param]} ({side})",
                    )
                    for side in ("lo", "hi")
                ]
            config["scenarios"][name] = params
        for key, widget in self.texts.items():
            config[key] = [
                line.strip()
                for line in widget.get("1.0", "end").splitlines()
                if line.strip()
            ]
        if errors:
            raise ConfigError(errors)
        return config

    def choose_dir(self):
        directory = filedialog.askdirectory(initialdir=self.out_dir.get() or ".")
        if directory:
            self.out_dir.set(directory)

    def on_load(self):
        path = filedialog.askopenfilename(
            filetypes=[("JSON", "*.json"), ("Все файлы", "*")]
        )
        if not path:
            return
        try:
            config = load_config(path)
        except ConfigError as exc:
            messagebox.showerror("Ошибка загрузки", "\n".join(exc.errors))
            return
        merged = copy.deepcopy(DEFAULT_CONFIG)
        merged.update(config)
        self.fill_form(merged)
        self.status.set(f"Загружена конфигурация: {path}")

    def on_save(self):
        try:
            config = self.read_form()
        except ConfigError as exc:
            messagebox.showerror("Ошибки в форме", "\n".join(exc.errors))
            return
        path = filedialog.asksaveasfilename(
            defaultextension=".json",
            initialfile="config.json",
            filetypes=[("JSON", "*.json")],
        )
        if path:
            save_config(config, path)
            self.status.set(f"Конфигурация сохранена: {path}")

    def on_generate(self):
        try:
            config = self.read_form()
            self.status.set("Генерация…")
            self.update_idletasks()
            self.events, self.labels, self.report = generate(config)
        except ConfigError as exc:
            self.status.set("Генерация не выполнена: ошибки конфигурации")
            messagebox.showerror(
                "Ошибки конфигурации",
                "Исправьте параметры:\n\n• " + "\n• ".join(exc.errors),
            )
            return
        try:
            paths = write_outputs(
                self.events, self.labels, self.report, self.out_dir.get()
            )
        except OSError as exc:
            messagebox.showerror("Ошибка записи", str(exc))
            return

        report = self.report
        self.stat_vars["total"].set(
            f"{report['total_events']:,}".replace(",", " ")
        )
        self.stat_vars["normal"].set(
            f"{report['normal_events']:,}".replace(",", " ")
        )
        self.stat_vars["attack"].set(
            f"{report['attack_events']:,}".replace(",", " ")
        )
        self.stat_vars["share"].set(f"{report['attack_share']:.2%}")
        parts = [
            f"{SCENARIO_TITLES[name]}: {scenario['instances']} экз. / "
            f"{scenario['events']} соб."
            for name, scenario in report["scenarios"].items()
        ]
        self.scen_info.set(
            "   ·   ".join(parts) + f"\nФайлы сохранены в: {self.out_dir.get()}"
        )
        self.refresh_table()
        self.status.set(
            "Готово: " + ", ".join(os.path.basename(path) for path in paths.values())
        )

    def _on_search_change(self, *_args):
        if self._search_job:
            self.after_cancel(self._search_job)
        self._search_job = self.after(250, self.refresh_table)

    def reset_search(self):
        self.search.set("")
        self.search_col.set(ALL_FIELDS)
        self.refresh_table()

    def refresh_table(self):
        self._search_job = None
        self.tree.delete(*self.tree.get_children())
        if not self.events:
            return
        mode = self.filter.get()
        query = self.search.get()
        column = (
            None
            if self.search_col.get() == ALL_FIELDS
            else TABLE_COLS.index(self.search_col.get())
        )
        found = shown = 0
        for event, label in zip(self.events, self.labels):
            if mode == "только атаки" and label["label"] != "attack":
                continue
            if mode in SCENARIOS and label["scenario"] != mode:
                continue
            values = [event[field] for field in EVENT_FIELDS] + [
                label["label"],
                label["scenario"],
                label["instance_id"],
            ]
            if not search_match(values, query, column):
                continue
            found += 1
            if shown < PREVIEW_ROWS:
                self.tree.insert(
                    "",
                    "end",
                    values=values,
                    tags=("attack",) if label["label"] == "attack" else (),
                )
                shown += 1
        self.found.set(
            f"Найдено: {found:,}".replace(",", " ")
            + (f" (показаны первые {shown})" if found > shown else "")
        )


if __name__ == "__main__":
    App().mainloop()
