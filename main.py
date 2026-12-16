"""Запуск генератора из командной строки.

Пример:
    python main.py --config config.json --output-dir output
"""

import argparse
import sys

from generator.core import ConfigError, generate, load_config, write_outputs


def main():
    parser = argparse.ArgumentParser(
        description="Генератор синтетических событий с редкими сценариями атак"
    )
    parser.add_argument(
        "-c", "--config", default="config.json",
        help="путь к JSON-конфигурации (по умолчанию config.json)"
    )
    parser.add_argument(
        "-o", "--output-dir", default="output",
        help="папка для events.csv, labels.csv, report.json"
    )
    parser.add_argument(
        "--seed", type=int,
        help="переопределить seed из конфигурации"
    )
    args = parser.parse_args()

    try:
        cfg = load_config(args.config)
        if args.seed is not None:
            cfg["seed"] = args.seed
        events, labels, report = generate(cfg)
    except ConfigError as exc:
        print(exc, file=sys.stderr)
        sys.exit(1)

    paths = write_outputs(events, labels, report, args.output_dir)
    print(
        f"Сгенерировано событий: {report['total_events']} "
        f"(normal: {report['normal_events']}, attack: {report['attack_events']}, "
        f"доля атак: {report['attack_share']:.2%})"
    )
    for name, scenario in report["scenarios"].items():
        print(f"  {name}: {scenario['instances']} экз., {scenario['events']} событий")
    for path in paths.values():
        print("  ->", path)


if __name__ == "__main__":
    main()
