"""Проверка сгенерированного набора данных.

Пример:
    python verify.py --config config.json --output-dir output
"""

import argparse
import csv
import json
import os
import sys
from collections import defaultdict
from datetime import datetime

from generator.core import TIME_FORMAT, SCENARIOS, generate, load_config


def check(cfg, out_dir):
    ok = True

    def res(cond, msg):
        nonlocal ok
        ok &= cond
        print(("[OK]   " if cond else "[FAIL] ") + msg)

    with open(os.path.join(out_dir, "events.csv"), encoding="utf-8") as stream:
        events = list(csv.DictReader(stream))
    with open(os.path.join(out_dir, "labels.csv"), encoding="utf-8") as stream:
        labels = list(csv.DictReader(stream))
    with open(os.path.join(out_dir, "report.json"), encoding="utf-8") as stream:
        report = json.load(stream)

    start = datetime.strptime(cfg["start_time"], TIME_FORMAT)
    end = datetime.strptime(cfg["end_time"], TIME_FORMAT)
    times = [datetime.strptime(event["timestamp"], TIME_FORMAT) for event in events]
    label_by_id = {label["event_id"]: label for label in labels}

    res(
        len({event["event_id"] for event in events}) == len(events),
        "event_id уникальны"
    )
    res(
        len(labels) == len(events)
        and set(label_by_id) == {event["event_id"] for event in events},
        "каждому событию соответствует ровно одна запись разметки"
    )
    res(
        all(times[i] <= times[i + 1] for i in range(len(times) - 1)),
        "записи упорядочены по времени"
    )
    res(
        all(start <= timestamp <= end for timestamp in times),
        "все события внутри временного интервала"
    )

    normal = sum(1 for label in labels if label["label"] == "normal")
    res(
        normal == cfg["normal_events"],
        f"обычных событий: {normal} (ожидалось {cfg['normal_events']})"
    )

    instances = defaultdict(set)
    by_instance = defaultdict(list)
    for event, timestamp in zip(events, times):
        label = label_by_id[event["event_id"]]
        if label["label"] == "attack":
            instances[label["scenario"]].add(label["instance_id"])
            by_instance[label["instance_id"]].append((timestamp, event))

    for name in SCENARIOS:
        expected = cfg["scenarios"][name]["count"]
        res(
            len(instances[name]) == expected,
            f"{name}: экземпляров {len(instances[name])} (ожидалось {expected})"
        )

    consistent = True
    for instance_id, items in by_instance.items():
        scenario_events = [event for _, event in items]
        if instance_id.startswith("BF"):
            consistent &= (
                len({
                    (event["src_ip"], event["dst_ip"], event["account"])
                    for event in scenario_events
                }) == 1
                and all(event["result"] == "failure" for event in scenario_events[:-1])
                and scenario_events[-1]["result"] == "success"
            )
        elif instance_id.startswith("PS"):
            consistent &= (
                len({
                    (event["src_ip"], event["dst_ip"])
                    for event in scenario_events
                }) == 1
                and len({event["dst_port"] for event in scenario_events})
                == len(scenario_events)
            )
        elif instance_id.startswith("EX"):
            consistent &= (
                scenario_events[0]["event_type"] == "login"
                and all(
                    event["event_type"] == "data_transfer"
                    for event in scenario_events[1:]
                )
                and len({event["account"] for event in scenario_events}) == 1
                and all(
                    event["dst_ip"] == scenario_events[0]["src_ip"]
                    for event in scenario_events[1:]
                )
            )
    res(
        consistent,
        "внутри каждого сценария сохранены порядок действий, адреса и учётки"
    )

    attack = len(events) - normal
    share = attack / len(events) if events else 0
    res(
        abs(share - report["attack_share"]) < 1e-6
        and attack == report["attack_events"],
        "отчёт совпадает с фактическими данными"
    )
    res(
        share <= cfg.get("max_attack_share", 0.05),
        f"доля attack {share:.2%} не больше {cfg.get('max_attack_share', 0.05):.0%}"
    )
    return ok


def check_reproducible(cfg):
    events_a, labels_a, _ = generate(cfg)
    events_b, labels_b, _ = generate(cfg)
    same = events_a == events_b and labels_a == labels_b
    print(
        ("[OK]   " if same else "[FAIL] ")
        + "одинаковые параметры и seed дают одинаковые события и метки"
    )
    return same


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Проверка сгенерированного набора")
    parser.add_argument("-c", "--config", default="config.json")
    parser.add_argument("-o", "--output-dir", default="output")
    args = parser.parse_args()

    try:
        config = load_config(args.config)
        valid = check(config, args.output_dir) & check_reproducible(config)
    except (OSError, ValueError, KeyError) as exc:
        print(f"[FAIL] {exc}", file=sys.stderr)
        sys.exit(1)

    print("ИТОГ:", "все проверки пройдены" if valid else "есть ошибки")
    sys.exit(0 if valid else 1)
