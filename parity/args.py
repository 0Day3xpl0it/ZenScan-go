"""Parse command lines with the Python ZenScan's parser. JSON in, JSON out."""
import contextlib
import io
import json
import sys

from zenscan.cli import build_parser


def parse(argv):
    sink = io.StringIO()
    with contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
        try:
            return {"ok": vars(build_parser().parse_args(argv))}
        except SystemExit as exc:
            return {"exit": exc.code}


json.dump([parse(argv) for argv in json.load(sys.stdin)], sys.stdout)
