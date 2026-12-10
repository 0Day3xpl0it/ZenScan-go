"""Answer the parity test's questions with the Python ZenScan. JSON in, JSON out."""
import base64
import json
import sys

from zenscan.ports import parse_port_spec
from zenscan.services import lookup_service
from zenscan.signatures import match_service_signature
from zenscan.targets import collect_targets
from zenscan.text import clean_text, one_line
from zenscan.timing import TIMING_PROFILES, AdaptiveRTT


def attempt(call):
    try:
        return {"ok": call()}
    except ValueError as exc:
        return {"error": str(exc)}


def rtt(case):
    estimator = AdaptiveRTT(TIMING_PROFILES[case["template"]])
    out = []
    for microseconds in case["samples"]:
        estimator.update(microseconds / 1e6)
        out.append(round(estimator.timeout * 1e6))
    return out


def targets(case):
    return attempt(lambda: [ip for _, ip in collect_targets(case["specs"], case["exclude"])])


def ports(case):
    def run():
        got = parse_port_spec(
            case["spec"] or None, top_ports=case["top"] or None, fast_mode=case["fast"],
            include_tcp=case["tcp"], include_udp=case["udp"],
        )
        return [got["tcp"], got["udp"]]

    return attempt(run)


def banner(encoded):
    data = base64.b64decode(encoded)
    text = data.decode("utf-8", errors="replace")
    return {"match": match_service_signature(data), "clean": clean_text(text), "line": one_line(text), "decoded": text}


ask = json.load(sys.stdin)
json.dump({
    "targets": [targets(c) for c in ask["targets"]],
    "ports": [ports(c) for c in ask["ports"]],
    "services": {proto: [lookup_service(p, proto) for p in ask["service_ports"]] for proto in ("tcp", "udp")},
    "banners": [banner(b) for b in ask["banners"]],
    "profiles": [
        [p.name, p.concurrency, round(p.initial_timeout * 1000), round(p.min_timeout * 1000),
         round(p.max_timeout * 1000), p.max_retries, round(p.scan_delay * 1000), p.host_parallelism]
        for _, p in sorted(TIMING_PROFILES.items())
    ],
    "rtt": [rtt(c) for c in ask["rtt"]],
}, sys.stdout)
