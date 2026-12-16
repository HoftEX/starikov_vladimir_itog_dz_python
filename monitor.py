#!/usr/bin/env python3
"""Автоматизированный мониторинг и реагирование на угрозы.

Источники:
  * журнал Suricata (JSON Lines, eve.json);
  * VirusTotal API v3 (проверка IP);
  * Vulners API (поиск уязвимостей по продукту из алерта).

Запуск:
  cp .env.example .env
  python monitor.py --mock
  python monitor.py --logs logs/suricata/eve.json --threshold-cvss 7

Параметры CLI описаны в --help. Ключи API берутся только из окружения или .env.
"""

import argparse
import ipaddress
import json
import logging
import os
import tempfile
from collections import Counter
from datetime import datetime
from pathlib import Path

os.environ.setdefault("MPLCONFIGDIR", os.path.join(tempfile.gettempdir(), "mplconfig_threat_hw"))

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd
import requests
import seaborn as sns

DEFAULT_CONFIG = {
    "log_file": "logs/suricata/eve.json",
    "output_dir": "reports",
    "report_json": "report.json",
    "report_csv": "report.csv",
    "chart_risk": "risk_levels.png",
    "chart_top": "top_threats.png",
    "log_name": "monitor.log",
    "timeout": 5,
    "cvss_threshold": 7.0,
    "thresholds": {"medium": 25, "high": 50, "critical": 75},
    "weights": {
        "ip_vt": 0.55, "ip_frequency": 0.30, "ip_severity": 0.15,
        "vuln_cvss": 0.70, "vuln_frequency": 0.30,
    },
    "api": {
        "vt_url": "https://www.virustotal.com/api/v3/ip_addresses/{indicator}",
        "vulners_url": "https://vulners.com/api/v3/search/lucene/",
        "mock_vt_url": "http://127.0.0.1:8765/api/v3/ip_addresses/{indicator}",
        "mock_vulners_url": "http://127.0.0.1:8765/api/v3/search/lucene/",
    },
    "mock": False,
}

RISK_ORDER = ["низкий", "средний", "высокий", "критический"]
RISK_COLORS = {"низкий": "#2ca02c", "средний": "#ffbf00", "высокий": "#ff7f0e", "критический": "#d62728"}
SEVERITY_SCORE = {1: 100, 2: 60, 3: 30}


def load_env_file(path):
    """Простой загрузчик .env; существующие переменные окружения не меняем."""
    path = Path(path)
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


def load_config(path):
    """Читает JSON-конфиг; при ошибке возвращает настройки по умолчанию."""
    errors = []
    path = Path(path)
    if not path.exists():
        errors.append(f"Конфиг не найден: {path}; используются настройки по умолчанию")
        return json.loads(json.dumps(DEFAULT_CONFIG)), errors
    try:
        config = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        errors.append(f"Ошибка чтения конфига {path}: {exc}; используются настройки по умолчанию")
        return json.loads(json.dumps(DEFAULT_CONFIG)), errors
    for key, value in DEFAULT_CONFIG.items():
        if key not in config:
            config[key] = value
    for key, value in DEFAULT_CONFIG["api"].items():
        if key not in config.get("api", {}):
            config.setdefault("api", {})[key] = value
    return config, errors


def setup_logging(outdir, log_name, level="INFO"):
    outdir = Path(outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    logger = logging.getLogger("threat_monitor")
    logger.setLevel(getattr(logging, str(level).upper(), logging.INFO))
    logger.handlers.clear()
    formatter = logging.Formatter("%(asctime)s %(levelname)s %(message)s")
    file_handler = logging.FileHandler(outdir / log_name, mode="w", encoding="utf-8")
    stream_handler = logging.StreamHandler()
    for handler in (file_handler, stream_handler):
        handler.setFormatter(formatter)
        logger.addHandler(handler)
    return logger


def risk_level(score, thresholds):
    if score >= thresholds["critical"]:
        return "критический"
    if score >= thresholds["high"]:
        return "высокий"
    if score >= thresholds["medium"]:
        return "средний"
    return "низкий"


def response_for_level(level, threat_type):
    if level == "критический":
        if threat_type == "ip":
            return "Имитация блокировки IP + уведомление"
        return "Критическая эскалация + уведомление"
    if level == "высокий":
        return "Уведомление"
    if level == "средний":
        return "Запись в журнал и мониторинг"
    return "Наблюдение"


def ip_risk_score(vt, frequency, severity, weights):
    malicious = int((vt or {}).get("malicious", 0))
    suspicious = int((vt or {}).get("suspicious", 0))
    vt_component = min((malicious + 0.5 * suspicious) / 50.0, 1.0) * 100
    frequency_component = min(frequency / 5.0, 1.0) * 100
    severity_component = SEVERITY_SCORE.get(severity, 0)
    score = round(
        weights["ip_vt"] * vt_component
        + weights["ip_frequency"] * frequency_component
        + weights["ip_severity"] * severity_component,
        2,
    )
    return score, {
        "vt_malicious": malicious,
        "vt_suspicious": suspicious,
        "vt_component": round(vt_component, 2),
        "frequency": frequency,
        "frequency_component": round(frequency_component, 2),
        "severity": severity,
        "severity_component": severity_component,
    }


def vuln_risk_score(cvss, frequency, weights):
    cvss_component = min(float(cvss) / 10.0, 1.0) * 100
    frequency_component = min(frequency / 5.0, 1.0) * 100
    score = round(
        weights["vuln_cvss"] * cvss_component
        + weights["vuln_frequency"] * frequency_component,
        2,
    )
    return score, {
        "cvss": float(cvss),
        "cvss_component": round(cvss_component, 2),
        "frequency": frequency,
        "frequency_component": round(frequency_component, 2),
    }


def is_public_ip(value):
    """Проверяем только внешние IP: RFC1918, loopback и link-local пропускаем."""
    try:
        ip = ipaddress.ip_address(str(value))
    except ValueError:
        return False
    if ip.is_loopback or ip.is_link_local or ip.is_multicast:
        return False
    private_networks = [
        ipaddress.ip_network("10.0.0.0/8"),
        ipaddress.ip_network("172.16.0.0/12"),
        ipaddress.ip_network("192.168.0.0/16"),
    ]
    return not any(ip in network for network in private_networks)


def empty_events_df():
    return pd.DataFrame(columns=[
        "timestamp", "event_type", "src_ip", "dest_ip", "proto", "dest_port",
        "signature", "severity", "alert_category", "product", "dns_query",
        "answer_ips", "http_host", "http_url", "http_user_agent",
    ])


def normalize_event(obj):
    alert = obj.get("alert") or {}
    metadata = alert.get("metadata") or {}
    dns = obj.get("dns") or {}
    http = obj.get("http") or {}
    answers = []
    for answer in dns.get("answers") or []:
        if isinstance(answer, dict):
            value = answer.get("data") or answer.get("rdata") or answer.get("ip")
            if value:
                answers.append(str(value))
    severity = alert.get("severity")
    try:
        severity = int(severity) if severity is not None else None
    except (TypeError, ValueError):
        severity = None
    return {
        "timestamp": obj.get("timestamp", ""),
        "event_type": obj.get("event_type", ""),
        "src_ip": obj.get("src_ip", ""),
        "dest_ip": obj.get("dest_ip", ""),
        "proto": obj.get("proto", ""),
        "dest_port": obj.get("dest_port", ""),
        "signature": alert.get("signature", ""),
        "severity": severity,
        "alert_category": alert.get("category", ""),
        "product": metadata.get("affected_product") or metadata.get("product") or "",
        "dns_query": dns.get("query", ""),
        "answer_ips": ";".join(answers),
        "http_host": http.get("host", ""),
        "http_url": http.get("url", ""),
        "http_user_agent": http.get("http_user_agent", ""),
    }


def load_suricata(path, logger):
    """Читает eve.json (JSON Lines). Повреждённые строки пропускает."""
    path = Path(path)
    errors = []
    if not path.exists():
        message = f"Файл логов не найден: {path}"
        logger.error(message)
        return empty_events_df(), [message]
    rows = []
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        message = f"Не удалось прочитать логи {path}: {exc}"
        logger.error(message)
        return empty_events_df(), [message]
    for number, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as exc:
            message = f"Повреждённая строка {number} в {path}: {exc}"
            logger.warning(message)
            errors.append(message)
            continue
        if isinstance(obj, list):
            for item in obj:
                if isinstance(item, dict):
                    rows.append(normalize_event(item))
        elif isinstance(obj, dict):
            rows.append(normalize_event(obj))
    if not rows:
        return empty_events_df(), errors
    return pd.DataFrame(rows), errors


def build_ip_stats(df):
    frequency = Counter()
    max_severity = {}
    for _, row in df.iterrows():
        event_type = row["event_type"]
        ips = []
        if event_type in ("alert", "http"):
            ips = [row["src_ip"], row["dest_ip"]]
        elif event_type == "dns":
            ips = [part for part in str(row["answer_ips"]).split(";") if part]
        for ip in dict.fromkeys(ip for ip in ips if is_public_ip(ip)):
            frequency[ip] += 1
            if event_type == "alert" and row["severity"]:
                severity = int(row["severity"])
                current = max_severity.get(ip)
                max_severity[ip] = severity if current is None else min(current, severity)
    return dict(frequency), max_severity


def build_product_stats(df):
    products = Counter()
    for _, row in df.iterrows():
        if row["event_type"] == "alert" and row["product"]:
            products[row["product"]] += 1
    return dict(products)


def api_get_json(url, headers, timeout, logger, source):
    try:
        response = requests.get(url, headers=headers, timeout=timeout)
    except requests.Timeout:
        message = f"{source}: превышен таймаут {timeout} с ({url})"
        logger.warning(message)
        return None, message
    except requests.RequestException as exc:
        message = f"{source}: ошибка соединения ({url}): {exc}"
        logger.warning(message)
        return None, message
    if response.status_code == 429:
        message = f"{source}: превышен лимит API (429)"
        logger.warning(message)
        return None, message
    if response.status_code != 200:
        message = f"{source}: HTTP {response.status_code} ({url})"
        logger.warning(message)
        return None, message
    try:
        return response.json(), None
    except ValueError as exc:
        message = f"{source}: ответ не является JSON ({exc})"
        logger.warning(message)
        return None, message


def fetch_vt_ip(ip, settings, api_key, timeout, logger):
    if not api_key:
        return None, "Virustotal: не задан VT_API_KEY"
    headers = {"x-apikey": api_key, "Accept": "application/json"}
    payload, error = api_get_json(settings["vt_url"].format(indicator=ip), headers, timeout, logger, "VirusTotal")
    if error:
        return None, error
    try:
        stats = payload["data"]["attributes"]["last_analysis_stats"]
        attrs = payload["data"]["attributes"]
    except (KeyError, TypeError):
        return None, f"VirusTotal: неожиданная структура ответа для {ip}"
    return {
        "malicious": int(stats.get("malicious", 0)),
        "suspicious": int(stats.get("suspicious", 0)),
        "harmless": int(stats.get("harmless", 0)),
        "undetected": int(stats.get("undetected", 0)),
        "reputation": attrs.get("reputation"),
        "country": attrs.get("country", ""),
        "as_owner": attrs.get("as_owner", ""),
    }, None


def fetch_vulners(product, settings, api_key, timeout, logger):
    if not api_key:
        return [], "Vulners: не задан VULNERS_API_KEY"
    headers = {"X-Api-Key": api_key, "Content-Type": "application/json", "Accept": "application/json"}
    body = {"query": f'affectedSoftware.name:"{product}"', "size": 5}
    try:
        response = requests.post(settings["vulners_url"], headers=headers, json=body, timeout=timeout)
    except requests.Timeout:
        message = f"Vulners: превышен таймаут {timeout} с для {product}"
        logger.warning(message)
        return [], message
    except requests.RequestException as exc:
        message = f"Vulners: ошибка соединения для {product}: {exc}"
        logger.warning(message)
        return [], message
    if response.status_code == 429:
        message = "Vulners: превышен лимит API (429)"
        logger.warning(message)
        return [], message
    if response.status_code != 200:
        message = f"Vulners: HTTP {response.status_code} для {product}"
        logger.warning(message)
        return [], message
    try:
        data = response.json()
        search = data.get("data", {}).get("search", [])
    except (ValueError, AttributeError) as exc:
        message = f"Vulners: некорректный JSON для {product}: {exc}"
        logger.warning(message)
        return [], message
    results = []
    for item in search:
        source = item.get("_source", item) if isinstance(item, dict) else {}
        if not isinstance(source, dict):
            continue
        cvss_raw = source.get("cvss", 0)
        if isinstance(cvss_raw, dict):
            cvss = cvss_raw.get("score", 0)
        else:
            cvss = cvss_raw
        try:
            cvss = float(cvss)
        except (TypeError, ValueError):
            cvss = 0.0
        results.append({
            "id": source.get("id") or source.get("cve") or "unknown",
            "title": source.get("title") or source.get("description") or source.get("id") or "Без названия",
            "cvss": cvss,
        })
    return results, None


def make_charts(threats, outdir, config, top_n, logger):
    outdir = Path(outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    sns.set_theme(style="whitegrid")
    plt.rcParams["font.family"] = "DejaVu Sans"

    frame = pd.DataFrame(threats)
    # Распределение по уровням риска.
    plt.figure(figsize=(8, 5))
    if frame.empty:
        plt.text(0.5, 0.5, "Нет данных", ha="center", va="center")
        plt.xticks([])
        plt.yticks([])
    else:
        order = [level for level in RISK_ORDER if level in set(frame["risk_level"])]
        counts = frame["risk_level"].value_counts().reindex(order, fill_value=0)
        risk_frame = counts.reset_index()
        risk_frame.columns = ["risk_level", "count"]
        ax = plt.gca()
        bars = ax.bar(
            risk_frame["risk_level"],
            risk_frame["count"],
            color=[RISK_COLORS[level] for level in risk_frame["risk_level"]],
        )
        ax.bar_label(bars, padding=2)
    plt.title("Распределение угроз по уровням риска")
    plt.xlabel("Уровень риска")
    plt.ylabel("Количество угроз")
    plt.tight_layout()
    plt.savefig(outdir / config["chart_risk"], dpi=150)
    plt.close()

    # Топ угроз по risk score.
    plt.figure(figsize=(11, 6))
    if frame.empty:
        plt.text(0.5, 0.5, "Нет данных", ha="center", va="center")
        plt.xticks([])
        plt.yticks([])
    else:
        top = frame.sort_values("risk_score", ascending=False).head(top_n).copy()
        top["label"] = top["threat_id"] + " " + top["indicator"].astype(str)
        colors = [RISK_COLORS.get(level, "#4c72b0") for level in top["risk_level"]]
        ax = sns.barplot(data=top, x="risk_score", y="label", hue="label", palette=colors, legend=False)
        ax.bar_label(ax.containers[0], padding=2)
    plt.title("Топ угроз по итоговой оценке риска")
    plt.xlabel("Risk score")
    plt.ylabel("Угроза")
    plt.tight_layout()
    plt.savefig(outdir / config["chart_top"], dpi=150)
    plt.close()
    logger.info("Графики сохранены: %s, %s", outdir / config["chart_risk"], outdir / config["chart_top"])


def build_threats(ip_stats, ip_severity, vt_results, product_stats, vulners_results, config, logger):
    weights = config["weights"]
    thresholds = config["thresholds"]
    threats = []
    for ip, frequency in sorted(ip_stats.items()):
        vt = vt_results.get(ip)
        severity = ip_severity.get(ip)
        score, factors = ip_risk_score(vt, frequency, severity, weights)
        level = risk_level(score, thresholds)
        sources = ["Suricata"]
        if vt is not None:
            sources.append("VirusTotal")
        threats.append({
            "type": "ip",
            "indicator": ip,
            "title": f"Подозрительная активность IP {ip}",
            "risk_score": score,
            "risk_level": level,
            "factors": factors,
            "sources": sources,
            "response": response_for_level(level, "ip"),
            "details": {"virustotal": vt, "frequency": frequency, "max_severity": severity},
        })
    for product, vulnerabilities in vulners_results.items():
        frequency = product_stats.get(product, 0)
        for vuln in vulnerabilities:
            if vuln["cvss"] < float(config["cvss_threshold"]):
                continue
            score, factors = vuln_risk_score(vuln["cvss"], frequency, weights)
            level = risk_level(score, thresholds)
            threats.append({
                "type": "vulnerability",
                "indicator": product,
                "title": f"{vuln['id']}: {vuln['title']}",
                "cve": vuln["id"],
                "cvss": vuln["cvss"],
                "risk_score": score,
                "risk_level": level,
                "factors": factors,
                "sources": ["Suricata", "Vulners"],
                "response": response_for_level(level, "vulnerability"),
                "details": {"product": product, "alert_frequency": frequency, "cvss": vuln["cvss"]},
            })
    threats.sort(key=lambda item: (-item["risk_score"], item["type"], item["indicator"]))
    for index, threat in enumerate(threats, start=1):
        threat["threat_id"] = f"T-{index:03d}"
    return threats


def perform_responses(threats, logger):
    reactions = []
    for threat in threats:
        level = threat["risk_level"]
        if level == "критический":
            if threat["type"] == "ip":
                message = f"[BLOCK] Имитация блокировки IP {threat['indicator']} (risk={threat['risk_score']})"
            else:
                message = f"[ESCALATE] Критическая уязвимость {threat['cve']} у {threat['indicator']}"
            logger.warning(message)
        elif level == "высокий":
            message = f"[ALERT] Высокий риск {threat['threat_id']}: {threat['indicator']}"
            logger.warning(message)
        elif level == "средний":
            message = f"[MONITOR] Средний риск {threat['threat_id']}: {threat['indicator']}"
            logger.info(message)
        else:
            message = f"[INFO] Низкий риск {threat['threat_id']}: {threat['indicator']}"
            logger.info(message)
        reactions.append({"threat_id": threat["threat_id"], "level": level, "action": message})
    return reactions


def write_reports(report, config, outdir, report_format, logger):
    outdir = Path(outdir)
    if report_format in ("both", "json"):
        path = outdir / config["report_json"]
        path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
        logger.info("JSON-отчёт сохранён: %s", path)
    if report_format in ("both", "csv"):
        rows = []
        for threat in report["threats"]:
            rows.append({
                "threat_id": threat["threat_id"],
                "type": threat["type"],
                "indicator": threat["indicator"],
                "title": threat["title"],
                "risk_score": threat["risk_score"],
                "risk_level": threat["risk_level"],
                "response": threat["response"],
                "cve": threat.get("cve", ""),
                "cvss": threat.get("cvss", ""),
                "sources": ";".join(threat["sources"]),
                "vt_malicious": threat["factors"].get("vt_malicious", ""),
                "vt_suspicious": threat["factors"].get("vt_suspicious", ""),
                "frequency": threat["factors"].get("frequency", ""),
                "severity": threat["factors"].get("severity", ""),
            })
        frame = pd.DataFrame(rows, columns=[
            "threat_id", "type", "indicator", "title", "risk_score", "risk_level",
            "response", "cve", "cvss", "sources", "vt_malicious", "vt_suspicious",
            "frequency", "severity",
        ])
        path = outdir / config["report_csv"]
        frame.to_csv(path, index=False, encoding="utf-8-sig")
        logger.info("CSV-отчёт сохранён: %s", path)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Мониторинг угроз: Suricata + VirusTotal + Vulners")
    parser.add_argument("--config", default="config.json", help="путь к JSON-конфигу")
    parser.add_argument("--logs", default=None, help="путь к eve.json (переопределяет config)")
    parser.add_argument("--outdir", default=None, help="каталог отчётов (переопределяет config)")
    parser.add_argument("--threshold-cvss", type=float, default=None, help="минимальный CVSS")
    parser.add_argument("--timeout", type=float, default=None, help="таймаут API, сек")
    parser.add_argument("--mock", action="store_true", help="использовать mock-API на 127.0.0.1:8765")
    parser.add_argument("--format", choices=("both", "json", "csv"), default="both")
    parser.add_argument("--top-n", type=int, default=10, help="сколько угроз показать на графике")
    parser.add_argument("--log-level", default="INFO")
    args = parser.parse_args(argv)

    config_path = Path(args.config).resolve()
    base = config_path.parent
    config, config_errors = load_config(config_path)
    outdir = Path(args.outdir) if args.outdir else base / config["output_dir"]
    if not outdir.is_absolute():
        outdir = base / outdir
    logger = setup_logging(outdir, config["log_name"], args.log_level)
    for error in config_errors:
        logger.warning(error)
    load_env_file(base / ".env")

    log_path = Path(args.logs) if args.logs else base / config["log_file"]
    if not log_path.is_absolute():
        log_path = base / log_path
    timeout = args.timeout if args.timeout is not None else float(config["timeout"])
    if args.threshold_cvss is not None:
        config["cvss_threshold"] = args.threshold_cvss
    mock = bool(args.mock or config.get("mock"))
    api = config["api"]
    settings = {
        "vt_url": api["mock_vt_url"] if mock else api["vt_url"],
        "vulners_url": api["mock_vulners_url"] if mock else api["vulners_url"],
    }

    logger.info("Запуск: mock=%s, логи=%s", mock, log_path)
    df, log_errors = load_suricata(log_path, logger)
    errors = list(log_errors)
    ip_stats, ip_severity = build_ip_stats(df)
    product_stats = build_product_stats(df)
    logger.info("Событий Suricata: %d, IP для VT: %d, продуктов для Vulners: %d", len(df), len(ip_stats), len(product_stats))

    vt_key = os.getenv("VT_API_KEY", "")
    vulners_key = os.getenv("VULNERS_API_KEY", "")
    vt_results = {}
    if not vt_key:
        message = "VirusTotal: не задан VT_API_KEY; проверка IP пропущена"
        logger.warning(message)
        errors.append(message)
    else:
        for ip in sorted(ip_stats):
            result, error = fetch_vt_ip(ip, settings, vt_key, timeout, logger)
            if error:
                errors.append(error)
            if result:
                vt_results[ip] = result

    vulners_results = {}
    if not vulners_key:
        message = "Vulners: не задан VULNERS_API_KEY; поиск уязвимостей пропущен"
        logger.warning(message)
        errors.append(message)
    else:
        for product in sorted(product_stats):
            result, error = fetch_vulners(product, settings, vulners_key, timeout, logger)
            if error:
                errors.append(error)
            if result:
                vulners_results[product] = result

    try:
        log_display = str(log_path.relative_to(base))
    except ValueError:
        log_display = str(log_path)

    threats = build_threats(ip_stats, ip_severity, vt_results, product_stats, vulners_results, config, logger)
    print("=== Результат мониторинга ===")
    print("Событий: %d, угроз: %d" % (len(df), len(threats)))
    for threat in threats:
        print(
            "  %s | %-13s | %-4s | %s | %s"
            % (threat["threat_id"], threat["type"], threat["risk_level"], threat["risk_score"], threat["title"])
        )
    reactions = perform_responses(threats, logger)

    level_counts = Counter(threat["risk_level"] for threat in threats)
    report = {
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "mock_mode": mock,
        "config": {
            "logs": log_display,
            "thresholds": config["thresholds"],
            "weights": config["weights"],
            "cvss_threshold": config["cvss_threshold"],
            "mock": mock,
        },
        "sources": {
            "suricata": {"file": log_display, "events": len(df), "errors": len(log_errors)},
            "virustotal": {"checked_ips": len(ip_stats), "available_ips": len(vt_results)},
            "vulners": {"checked_products": len(product_stats), "available_products": len(vulners_results)},
        },
        "risk_formula": {
            "ip": "0.55*min((malicious+0.5*suspicious)/50,1)*100 + 0.30*min(frequency/5,1)*100 + 0.15*severity_score",
            "vulnerability": "0.70*min(cvss/10,1)*100 + 0.30*min(product_alerts/5,1)*100",
            "severity_score": {"1": 100, "2": 60, "3": 30},
            "levels": config["thresholds"],
        },
        "summary": {"threats": len(threats), "risk_levels": dict(level_counts), "errors": len(errors)},
        "threats": threats,
        "responses": reactions,
        "errors": errors,
    }
    make_charts(threats, outdir, config, args.top_n, logger)
    write_reports(report, config, outdir, args.format, logger)
    logger.info("Готово: угроз=%d, уровни=%s", len(threats), dict(level_counts))
    print("\nОтчёт и графики сохранены в:", outdir)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
