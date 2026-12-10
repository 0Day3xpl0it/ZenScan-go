"""Render the same scan results with the Python ZenScan. JSON in, JSON out."""
import base64
import json
import sys
from datetime import datetime, timezone

from zenscan.models import HostResult, OSGuess, PortResult
from zenscan.output import format_greppable, format_json, format_normal, format_xml


def string(encoded):
    # Strings arrive as base64 so that control characters survive the trip exactly
    return base64.b64decode(encoded).decode("utf-8")


def number(value):
    # JSON drops the ".0" of a whole number; the scanner always stores floats
    return None if value is None else float(value)


def port(p):
    result = PortResult(
        p["port"], p["proto"], p["state"], string(p["reason"]), string(p["service"]),
        string(p["product"]), string(p["version"]), string(p["extrainfo"]),
        tls=p["tls"], rtt_ms=number(p["rtt"]),
    )
    result.scripts = {string(name): string(output) for name, output in p["scripts"]}
    return result


def host(h):
    result = HostResult(
        target=string(h["target"]), ip=h["ip"], hostname=string(h["hostname"]), status=h["status"],
        status_reason=string(h["reason"]), latency_ms=number(h["latency"]),
    )
    result.start_time = h["start"]
    result.ports = [port(p) for p in h["ports"]]
    result.os_guesses = [OSGuess(string(g["name"]), g["accuracy"], string(g["evidence"])) for g in h["guesses"]]
    return result


def render(case):
    hosts = [host(h) for h in case["hosts"]]
    args = string(case["args"])
    started = datetime.fromtimestamp(case["started"], timezone.utc) if case["started"] else None
    return [
        format_normal(
            hosts, float(case["elapsed"]), show_reason=case["show_reason"], open_only=case["open_only"],
            ping_only=case["ping_only"], started_at=started,
        ),
        format_json(hosts, float(case["elapsed"]), args),
        format_xml(hosts, float(case["elapsed"]), args),
        format_greppable(hosts),
    ]


answers = [[base64.b64encode(report.encode()).decode() for report in render(c)] for c in json.load(sys.stdin)]
json.dump(answers, sys.stdout)
