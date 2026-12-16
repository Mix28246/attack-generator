import csv
import json
import os
import random
from datetime import datetime, timedelta

TIME_FORMAT = "%Y-%m-%d %H:%M:%S"

EVENT_FIELDS = [
    "event_id", "timestamp", "event_type", "src_ip", "dst_ip",
    "dst_port", "account", "result", "bytes",
]
LABEL_FIELDS = ["event_id", "label", "scenario", "instance_id"]

EVENT_TYPES = ("login", "connection", "data_transfer")

SCENARIOS = {
    "brute_force": "Серия неуспешных входов с последующим успешным",
    "port_scan": "Обращения одного источника к разным портам узла",
    "exfiltration": "Успешный вход с последующей передачей большого объёма данных",
}
SCENARIO_PREFIX = {"brute_force": "BF", "port_scan": "PS", "exfiltration": "EX"}

TOP_KEYS = {"start_time", "end_time", "normal_events", "seed", "max_attack_share",
            "accounts", "user_ips", "server_ips", "attacker_ips", "normal", "scenarios"}
NORMAL_KEYS = {"login_failure_rate", "type_weights", "ports", "bytes"}

SCENARIO_RANGES = {
    "brute_force": ["failed_attempts", "interval_sec", "success_delay_sec"],
    "port_scan": ["ports_count", "port_range", "interval_sec"],
    "exfiltration": ["transfers", "login_delay_sec", "interval_sec", "bytes"],
}

DEFAULT_CONFIG = {
    "start_time": "2026-10-01 00:00:00",
    "end_time": "2026-10-07 23:59:59",
    "normal_events": 10000,
    "seed": 42,
    "max_attack_share": 0.05,
    "accounts": ["ivanov", "petrova", "sidorov", "kuznetsova", "smirnov",
                 "popova", "volkov", "morozova", "admin", "backup_svc"],
    "user_ips": ["10.0.1.11", "10.0.1.12", "10.0.1.13", "10.0.1.14",
                 "10.0.1.15", "10.0.1.16", "10.0.1.17", "10.0.1.18"],
    "server_ips": ["10.0.0.5", "10.0.0.10", "10.0.0.20", "10.0.0.30"],
    "attacker_ips": ["198.51.100.23", "203.0.113.45", "192.0.2.77"],
    "normal": {
        "login_failure_rate": 0.03,
        "type_weights": {"login": 0.3, "connection": 0.5, "data_transfer": 0.2},
        "ports": [22, 53, 80, 443, 445, 3389, 5432],
        "bytes": [1000, 20000000],
    },
    "scenarios": {
        "brute_force": {
            "count": 10,
            "failed_attempts": [5, 15],
            "interval_sec": [1, 5],
            "success_delay_sec": [2, 10],
        },
        "port_scan": {
            "count": 5,
            "ports_count": [20, 50],
            "port_range": [1, 1024],
            "interval_sec": [0, 2],
        },
        "exfiltration": {
            "count": 10,
            "transfers": [3, 6],
            "login_delay_sec": [30, 300],
            "interval_sec": [10, 60],
            "bytes": [500000000, 2000000000],
        },
    },
}


class ConfigError(Exception):
    """Список всех найденных ошибок конфигурации."""

    def __init__(self, errors):
        self.errors = list(errors)
        super().__init__("Ошибки конфигурации:\n- " + "\n- ".join(self.errors))


def load_config(path):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        raise ConfigError([f"файл конфигурации не найден: {path}"])
    except json.JSONDecodeError as e:
        raise ConfigError([f"некорректный JSON в {path}: {e}"])


def save_config(config, path):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(config, f, ensure_ascii=False, indent=2)


def _is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def _is_ip(v):
    if not isinstance(v, str):
        return False
    parts = v.split(".")
    return len(parts) == 4 and all(p.isdigit() and 0 <= int(p) <= 255 for p in parts)


def _check_range(errors, name, value, min_allowed=0, max_allowed=None):
    if (not isinstance(value, list) or len(value) != 2
            or not all(_is_int(x) for x in value)):
        errors.append(f"{name}: ожидается список из двух целых [min, max]")
        return False
    lo, hi = value
    if lo > hi:
        errors.append(f"{name}: min ({lo}) больше max ({hi})")
        return False
    if lo < min_allowed:
        errors.append(f"{name}: значение не может быть меньше {min_allowed}")
        return False
    if max_allowed is not None and hi > max_allowed:
        errors.append(f"{name}: значение не может быть больше {max_allowed}")
        return False
    return True


def _check_ip_list(errors, name, value):
    if not isinstance(value, list) or not value:
        errors.append(f"{name}: нужен непустой список адресов")
        return
    bad = [v for v in value if not _is_ip(v)]
    if bad:
        errors.append(f"{name}: некорректные IPv4-адреса: {', '.join(map(str, bad))}")
    if len(set(value)) != len(value):
        errors.append(f"{name}: адреса повторяются")


def max_scenario_events(name, params):
    if name == "brute_force":
        return params["failed_attempts"][1] + 1
    if name == "port_scan":
        return params["ports_count"][1]
    return params["transfers"][1] + 1


def scenario_duration_max(name, params):
    if name == "brute_force":
        n = params["failed_attempts"][1]
        return (n - 1) * params["interval_sec"][1] + params["success_delay_sec"][1]
    if name == "port_scan":
        return (params["ports_count"][1] - 1) * params["interval_sec"][1]
    return (params["login_delay_sec"][1]
            + (params["transfers"][1] - 1) * params["interval_sec"][1])


def validate_config(cfg):
    """Проверяет конфигурацию до генерации, возвращает (start, end).
    Все ошибки собираются и выбрасываются одним ConfigError."""
    errors = []
    if not isinstance(cfg, dict):
        raise ConfigError(["корень конфигурации должен быть JSON-объектом"])

    required = ["start_time", "end_time", "normal_events", "seed", "accounts",
                "user_ips", "server_ips", "attacker_ips", "scenarios"]
    missing = [k for k in required if k not in cfg]
    if missing:
        raise ConfigError([f"отсутствует обязательное поле: {k}" for k in missing])

    unknown_top = sorted(set(cfg) - TOP_KEYS)
    if unknown_top:
        errors.append("неизвестные поля конфигурации: " + ", ".join(map(str, unknown_top)))

    start = end = None
    for key in ("start_time", "end_time"):
        try:
            dt = datetime.strptime(str(cfg[key]), TIME_FORMAT)
            if key == "start_time":
                start = dt
            else:
                end = dt
        except ValueError:
            errors.append(f"{key}: ожидается формат ГГГГ-ММ-ДД ЧЧ:ММ:СС")
    if start and end and start >= end:
        errors.append("start_time должен быть раньше end_time")

    if not _is_int(cfg["normal_events"]) or cfg["normal_events"] < 0:
        errors.append("normal_events: нужно целое число >= 0")
    if not _is_int(cfg["seed"]):
        errors.append("seed: нужно целое число")

    share = cfg.get("max_attack_share", 0.05)
    if not isinstance(share, (int, float)) or isinstance(share, bool) or not 0 < share <= 1:
        errors.append("max_attack_share: нужно число в диапазоне (0; 1]")
        share = None

    accounts = cfg["accounts"]
    if not isinstance(accounts, list) or not accounts:
        errors.append("accounts: нужен непустой список учётных записей")
    elif not all(isinstance(a, str) and a.strip() for a in accounts):
        errors.append("accounts: имена должны быть непустыми строками")
    elif len(set(accounts)) != len(accounts):
        errors.append("accounts: имена повторяются")

    for key in ("user_ips", "server_ips", "attacker_ips"):
        _check_ip_list(errors, key, cfg[key])
    if all(isinstance(cfg[k], list) for k in ("user_ips", "server_ips", "attacker_ips")):
        if set(cfg["attacker_ips"]) & (set(cfg["user_ips"]) | set(cfg["server_ips"])):
            errors.append("attacker_ips не должны пересекаться с user_ips/server_ips")

    normal = cfg.get("normal", DEFAULT_CONFIG["normal"])
    if not isinstance(normal, dict):
        errors.append("normal: ожидается объект")
    else:
        unknown = sorted(set(normal) - NORMAL_KEYS)
        if unknown:
            errors.append("normal: неизвестные параметры: " + ", ".join(map(str, unknown)))
        rate = normal.get("login_failure_rate", 0.03)
        if not isinstance(rate, (int, float)) or isinstance(rate, bool) or not 0 <= rate < 1:
            errors.append("normal.login_failure_rate: нужно число в диапазоне [0; 1)")
        weights = normal.get("type_weights", DEFAULT_CONFIG["normal"]["type_weights"])
        if (not isinstance(weights, dict) or set(weights) - set(EVENT_TYPES)
                or not all(isinstance(w, (int, float)) and w >= 0 for w in weights.values())
                or sum(weights.values()) <= 0):
            errors.append("normal.type_weights: веса для login/connection/data_transfer, "
                          "неотрицательные, сумма > 0")
        ports = normal.get("ports", DEFAULT_CONFIG["normal"]["ports"])
        if (not isinstance(ports, list) or not ports
                or not all(_is_int(p) and 1 <= p <= 65535 for p in ports)):
            errors.append("normal.ports: непустой список портов 1..65535")
        _check_range(errors, "normal.bytes",
                     normal.get("bytes", DEFAULT_CONFIG["normal"]["bytes"]), 1)

    scen = cfg["scenarios"]
    total_max_attack = 0
    if not isinstance(scen, dict):
        errors.append("scenarios: ожидается объект")
    else:
        unknown = set(scen) - set(SCENARIOS)
        if unknown:
            errors.append(f"scenarios: неизвестные сценарии: {', '.join(sorted(unknown))}")
        for name in SCENARIOS:
            p = scen.get(name)
            if p is None:
                errors.append(f"scenarios.{name}: сценарий не описан")
                continue
            if not isinstance(p, dict):
                errors.append(f"scenarios.{name}: ожидается объект")
                continue
            unknown = sorted(set(p) - {"count"} - set(SCENARIO_RANGES[name]))
            if unknown:
                errors.append(f"scenarios.{name}: неизвестные параметры: "
                              + ", ".join(map(str, unknown)))
            if not _is_int(p.get("count")) or p["count"] < 0:
                errors.append(f"scenarios.{name}.count: нужно целое число >= 0")
                continue
            ok = True
            for r in SCENARIO_RANGES[name]:
                if r not in p:
                    errors.append(f"scenarios.{name}.{r}: параметр не задан")
                    ok = False
                    continue
                lo_allowed = 1 if r in ("failed_attempts", "ports_count", "transfers",
                                        "port_range", "bytes") else 0
                hi_allowed = 65535 if r == "port_range" else None
                ok &= _check_range(errors, f"scenarios.{name}.{r}", p[r],
                                   lo_allowed, hi_allowed)
            if not ok:
                continue
            if name == "port_scan":
                width = p["port_range"][1] - p["port_range"][0] + 1
                if p["ports_count"][1] > width:
                    errors.append("scenarios.port_scan.ports_count: портов больше, "
                                  f"чем в диапазоне port_range ({width})")
            if name == "brute_force" and p["failed_attempts"][0] < 2:
                errors.append("scenarios.brute_force.failed_attempts: минимум 2 "
                              "неуспешных входа, иначе это не серия")
            if start and end and start < end and p["count"] > 0:
                if scenario_duration_max(name, p) >= (end - start).total_seconds():
                    errors.append(f"scenarios.{name}: сценарий длиннее временного интервала")
            total_max_attack += p["count"] * max_scenario_events(name, p)

    # Доля атак проверяется по худшему случаю, чтобы гарантировать лимит заранее
    if not errors and share is not None:
        total = cfg["normal_events"] + total_max_attack
        if total == 0:
            errors.append("нечего генерировать: все количества равны 0")
        elif total_max_attack / total > share:
            errors.append(
                f"доля атак может достигнуть {total_max_attack / total:.2%} "
                f"(до {total_max_attack} событий), а лимит max_attack_share = {share:.0%}. "
                "Уменьшите число экземпляров сценариев или их размер")

    if errors:
        raise ConfigError(errors)
    return start, end


def _rand_time(rng, start, span_sec):
    return start + timedelta(seconds=rng.randint(0, span_sec))


def _normal_events(rng, cfg, start, end):
    normal = {**DEFAULT_CONFIG["normal"], **cfg.get("normal", {})}
    weights = normal["type_weights"]
    types = [t for t in EVENT_TYPES if weights.get(t, 0) > 0]
    w = [weights[t] for t in types]
    span = int((end - start).total_seconds())
    ports = normal["ports"]
    b_lo, b_hi = normal["bytes"]
    events = []
    for _ in range(cfg["normal_events"]):
        etype = rng.choices(types, w)[0]
        ts = _rand_time(rng, start, span)
        src = rng.choice(cfg["user_ips"])
        dst = rng.choice(cfg["server_ips"])
        if etype == "login":
            ok = rng.random() >= normal["login_failure_rate"]
            ev = dict(event_type="login", src_ip=src, dst_ip=dst,
                      dst_port=rng.choice([22, 3389, 443]),
                      account=rng.choice(cfg["accounts"]),
                      result="success" if ok else "failure", bytes="")
        elif etype == "connection":
            ev = dict(event_type="connection", src_ip=src, dst_ip=dst,
                      dst_port=rng.choice(ports), account="",
                      result="success", bytes="")
        else:
            ev = dict(event_type="data_transfer", src_ip=dst, dst_ip=src,
                      dst_port=rng.choice([443, 445]),
                      account=rng.choice(cfg["accounts"]),
                      result="success", bytes=rng.randint(b_lo, b_hi))
        ev["timestamp"] = ts
        events.append((ev, None, None))
    return events


def _brute_force(rng, cfg, p):
    src = rng.choice(cfg["attacker_ips"])
    dst = rng.choice(cfg["server_ips"])
    acc = rng.choice(cfg["accounts"])
    port = rng.choice([22, 3389])
    n = rng.randint(*p["failed_attempts"])
    steps, t = [], 0
    for i in range(n):
        if i:
            t += rng.randint(*p["interval_sec"])
        steps.append((t, dict(event_type="login", src_ip=src, dst_ip=dst, dst_port=port,
                              account=acc, result="failure", bytes="")))
    t += rng.randint(*p["success_delay_sec"])
    steps.append((t, dict(event_type="login", src_ip=src, dst_ip=dst, dst_port=port,
                          account=acc, result="success", bytes="")))
    return steps


def _port_scan(rng, cfg, p):
    src = rng.choice(cfg["attacker_ips"])
    dst = rng.choice(cfg["server_ips"])
    lo, hi = p["port_range"]
    n = rng.randint(*p["ports_count"])
    ports = sorted(rng.sample(range(lo, hi + 1), n))
    open_ports = set(cfg.get("normal", DEFAULT_CONFIG["normal"])
                     .get("ports", DEFAULT_CONFIG["normal"]["ports"]))
    steps, t = [], 0
    for i, port in enumerate(ports):
        if i:
            t += rng.randint(*p["interval_sec"])
        steps.append((t, dict(event_type="connection", src_ip=src, dst_ip=dst,
                              dst_port=port, account="",
                              result="success" if port in open_ports else "failure",
                              bytes="")))
    return steps


def _exfiltration(rng, cfg, p):
    src = rng.choice(cfg["attacker_ips"])
    dst = rng.choice(cfg["server_ips"])
    acc = rng.choice(cfg["accounts"])
    steps = [(0, dict(event_type="login", src_ip=src, dst_ip=dst, dst_port=22,
                      account=acc, result="success", bytes=""))]
    t = rng.randint(*p["login_delay_sec"])
    for i in range(rng.randint(*p["transfers"])):
        if i:
            t += rng.randint(*p["interval_sec"])
        steps.append((t, dict(event_type="data_transfer", src_ip=dst, dst_ip=src,
                              dst_port=443, account=acc, result="success",
                              bytes=rng.randint(*p["bytes"]))))
    return steps


SCENARIO_BUILDERS = {"brute_force": _brute_force, "port_scan": _port_scan,
                     "exfiltration": _exfiltration}


def generate(cfg, progress=None):
    """Возвращает (events, labels, report)."""
    start, end = validate_config(cfg)
    rng = random.Random(cfg["seed"])
    span = int((end - start).total_seconds())

    raw = _normal_events(rng, cfg, start, end)
    scenario_counts = {}
    for name in SCENARIOS:
        p = cfg["scenarios"][name]
        scenario_counts[name] = {"instances": p["count"], "events": 0}
        for k in range(1, p["count"] + 1):
            steps = SCENARIO_BUILDERS[name](rng, cfg, p)
            duration = steps[-1][0]
            base = start + timedelta(seconds=rng.randint(0, span - duration))
            inst = f"{SCENARIO_PREFIX[name]}-{k:03d}"
            for offset, ev in steps:
                ev["timestamp"] = base + timedelta(seconds=offset)
                raw.append((ev, name, inst))
            scenario_counts[name]["events"] += len(steps)
        if progress:
            progress(name)

    # Стабильная сортировка: при равном времени сохраняется порядок шагов сценария
    order = sorted(range(len(raw)), key=lambda i: (raw[i][0]["timestamp"], i))

    events, labels = [], []
    for n, i in enumerate(order, 1):
        ev, scen, inst = raw[i]
        eid = f"EVT-{n:07d}"
        row = {"event_id": eid, "timestamp": ev["timestamp"].strftime(TIME_FORMAT)}
        for f in EVENT_FIELDS[2:]:
            row[f] = ev[f]
        events.append(row)
        labels.append({"event_id": eid,
                       "label": "attack" if scen else "normal",
                       "scenario": scen or "",
                       "instance_id": inst or ""})

    attack = sum(1 for l in labels if l["label"] == "attack")
    report = {
        "seed": cfg["seed"],
        "parameters": cfg,
        "time_range": {"start": cfg["start_time"], "end": cfg["end_time"]},
        "total_events": len(events),
        "normal_events": len(events) - attack,
        "attack_events": attack,
        "attack_share": round(attack / len(events), 6) if events else 0,
        "scenarios": scenario_counts,
        "event_types": {t: sum(1 for e in events if e["event_type"] == t)
                        for t in EVENT_TYPES},
    }
    return events, labels, report


def write_outputs(events, labels, report, out_dir):
    os.makedirs(out_dir, exist_ok=True)
    paths = {
        "events": os.path.join(out_dir, "events.csv"),
        "labels": os.path.join(out_dir, "labels.csv"),
        "report": os.path.join(out_dir, "report.json"),
    }
    with open(paths["events"], "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=EVENT_FIELDS)
        w.writeheader()
        w.writerows(events)
    with open(paths["labels"], "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=LABEL_FIELDS)
        w.writeheader()
        w.writerows(labels)
    with open(paths["report"], "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
    return paths
