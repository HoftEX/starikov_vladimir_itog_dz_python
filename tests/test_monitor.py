import json
import logging

import pytest

import monitor


def test_risk_level_thresholds():
    levels = monitor.DEFAULT_CONFIG["thresholds"]
    assert monitor.risk_level(0, levels) == "низкий"
    assert monitor.risk_level(25, levels) == "средний"
    assert monitor.risk_level(50, levels) == "высокий"
    assert monitor.risk_level(75, levels) == "критический"


def test_ip_risk_score_is_critical():
    weights = monitor.DEFAULT_CONFIG["weights"]
    score, factors = monitor.ip_risk_score(
        {"malicious": 45, "suspicious": 5}, 6, 1, weights
    )
    assert score == 97.25
    assert factors["vt_malicious"] == 45
    assert factors["frequency"] == 6
    assert monitor.risk_level(score, monitor.DEFAULT_CONFIG["thresholds"]) == "критический"


def test_vulnerability_risk_score():
    weights = monitor.DEFAULT_CONFIG["weights"]
    score, factors = monitor.vuln_risk_score(10.0, 2, weights)
    assert score == 82.0
    assert factors["cvss"] == 10.0
    assert monitor.risk_level(score, monitor.DEFAULT_CONFIG["thresholds"]) == "критический"


def test_load_suricata_skips_bad_lines(tmp_path):
    path = tmp_path / "eve.json"
    path.write_text(
        json.dumps({"timestamp": "2026-12-16T18:00:00", "event_type": "alert", "src_ip": "1.2.3.4", "dest_ip": "5.6.7.8"}) + "\n"
        + "{broken json}\n",
        encoding="utf-8",
    )
    frame, errors = monitor.load_suricata(path, logging.getLogger("test"))
    assert len(frame) == 1
    assert len(errors) == 1
    assert frame.iloc[0]["event_type"] == "alert"


def test_load_suricata_missing_file_does_not_crash(tmp_path):
    frame, errors = monitor.load_suricata(tmp_path / "missing.json", logging.getLogger("test"))
    assert frame.empty
    assert errors


def test_response_depends_on_level():
    assert "блокировки" in monitor.response_for_level("критический", "ip")
    assert monitor.response_for_level("высокий", "ip") == "Уведомление"
    assert monitor.response_for_level("средний", "ip") == "Запись в журнал и мониторинг"
    assert monitor.response_for_level("низкий", "ip") == "Наблюдение"


def test_api_timeout_is_handled(monkeypatch):
    def raise_timeout(*args, **kwargs):
        raise monitor.requests.Timeout("timeout")

    monkeypatch.setattr(monitor.requests, "get", raise_timeout)
    payload, error = monitor.api_get_json("http://example.test", {}, 1, logging.getLogger("test"), "VirusTotal")
    assert payload is None
    assert "таймаут" in error


def test_api_429_is_handled(monkeypatch):
    class Response:
        status_code = 429

    monkeypatch.setattr(monitor.requests, "get", lambda *args, **kwargs: Response())
    payload, error = monitor.api_get_json("http://example.test", {}, 1, logging.getLogger("test"), "VirusTotal")
    assert payload is None
    assert "429" in error


def test_private_ip_is_skipped():
    assert not monitor.is_public_ip("192.168.56.12")
    assert monitor.is_public_ip("203.0.113.66")
