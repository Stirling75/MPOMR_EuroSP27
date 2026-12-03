#!/usr/bin/env python3
"""Reproduce the MP-OMR measurements of the paper with its final parameters.

    python3 mpomr.py check                 build and unit tests (a few minutes)
    python3 mpomr.py run --k 4             one retrieval at k = 4 (one round, quick)
    python3 mpomr.py run --k 32 --rounds 8 eight measured rounds instead of one
    python3 mpomr.py run --k 32 --sequential  coefficients one at a time (Fig. 3)
    python3 mpomr.py setup --k 4           setup time and key sizes at k = 4
    python3 mpomr.py threshold             threshold-mode setup and release (k = 4 to 32)
    python3 mpomr.py paper                 retrieval and setup for every k

Every command uses the configuration of the paper: the common sender profile
(catalog gauss40c), masked collective release with flooding bound 2^210, the
norm-tree combination, the tuned Paterson-Stockmeyer split, and the checked
coefficients evaluated in parallel with two range segments on eight threads.
Only the standard library is needed. Results go to output/ as JSON and text.
"""
import argparse
import os
import statistics
import sys

PAPER_ENV = {
    "GOFLAGS": "-mod=vendor",
    "MPOMR_PARAMETER_CATALOG": "gauss40c",
    "MPOMR_RELEASE": "collective",
    "MPOMR_RELEASE_FLOOD_LOG2": "210",
    "MPOMR_RANGE_COMBINE": "norm",
    "MPOMR_PS_SPLIT": "tuned-min",
    "MPOMR_RANGE_COMPONENTS": "parallel",
    "MPOMR_RANGE_W8_SEGMENTS": "2",
}
os.environ.update(PAPER_ENV)

import run  # noqa: E402  (reads the configuration above)

GROUPS = (1, 2, 4, 8, 16, 32)
# Values printed in the paper (Table 3 and Fig. 3), Apple M3 Pro, eight threads.
PAPER_RETRIEVAL_S = {1: 72.2, 2: 80.6, 4: 88.4, 8: 92.2, 16: 123.2, 32: 131.6}
PAPER_UPLOAD_GIB = {1: 1.41, 2: 1.41, 4: 1.69, 8: 1.69, 16: 2.51, 32: 2.51}
PAPER_SETUP_S = {1: 7.7, 2: 10.3, 4: 18.8, 8: 32.5, 16: 86.1, 32: 167.3}
PAPER_SETUP_PARTY_S = {1: 2.6, 2: 2.6, 4: 3.2, 8: 3.2, 16: 4.7, 32: 4.9}
MAIN_CELL = "msmpps-w8"
STAGES = (
    ("affine", "affine_ns"),
    ("range", "range_ns"),
    ("mask", "mask_ns"),
    ("level reduction", "level_reduction_ns"),
    ("compression", "compression_ns"),
    ("release", "release_ns"),
    ("recovery", "recovery_ns"),
)

COLOR = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None


def paint(text, code):
    return f"\033[{code}m{text}\033[0m" if COLOR else text


def bold(text):
    return paint(text, "1")


def dim(text):
    return paint(text, "2")


def ok(text):
    return paint(text, "32")


def bad(text):
    return paint(text, "31")


def accent(text):
    return paint(text, "36")


WIDTH = 86


def box(title, lines):
    def visible(s):
        out, skip = 0, False
        for ch in s:
            if ch == "\033":
                skip = True
            elif skip and ch == "m":
                skip = False
            elif not skip:
                out += 1
        return out

    print("┌─ " + bold(title) + " " + "─" * max(0, WIDTH - visible(title) - 4) + "┐")
    for line in lines:
        print("│ " + line + " " * max(0, WIDTH - 2 - visible(line)) + "│")
    print("└" + "─" * (WIDTH - 1) + "┘")


def bar(value, total, width=28):
    filled = 0 if total <= 0 else round(width * value / total)
    return accent("█" * filled) + dim("░" * (width - filled))


def check(flag, text):
    return (ok("✓") if flag else bad("✗")) + " " + text


def config_lines(seq=None):
    seq = sequential() if seq is None else seq
    return [
        f"catalog {accent('gauss40c')} (common sender profile), release {accent('collective')}, "
        f"flood 2^{PAPER_ENV['MPOMR_RELEASE_FLOOD_LOG2']}",
        "board 2^16 messages, 50 pertinent, eight threads, all custodians in one process",
        "checked coefficients " + ("one at a time, eight range segments" if seq
                                   else "in parallel, two range segments each"),
    ]


def sequential():
    return os.environ.get("MPOMR_RANGE_COMPONENTS") == "sequential"


def retrieval_summary(directory, k):
    rec = run.load_json(directory / "retrieval" / f"k{k}.json")
    seq = rec.get("provenance", {}).get("range_components") == "sequential"
    runs = [r for r in rec["runs"] if r["cell"] == MAIN_CELL]
    center = run.central_runs(runs)
    stage = {name: statistics.mean(r[field] for r in center) / 1e9 for name, field in STAGES}
    wall = statistics.mean(r["pipeline_wall_ns"] for r in center) / 1e9
    lines = [dim(line) for line in config_lines(seq)] + [""]
    lines.append(bold(f"Retrieval at k = {k}") + dim(f"  ({len(runs)} measured run(s) of {MAIN_CELL})"))
    for name, _ in STAGES:
        lines.append(f"  {name:<16}{stage[name]:>8.1f} s  {bar(stage[name], wall)}")
    paper = "" if seq else dim(f"paper (Apple M3 Pro): {PAPER_RETRIEVAL_S[k]:.1f} s")
    lines.append(f"  {bold('total'):<16}{bold(f'{wall:>8.1f} s')}  " + paper)
    if k > 1 and not seq:
        lines.append(dim(f"  paper single key holder (k = 1): {PAPER_RETRIEVAL_S[1]:.1f} s"))
    direct = [r for r in rec["runs"] if r["cell"] == "direct-mpps-w8"]
    if direct:
        dwall = statistics.mean(r["pipeline_wall_ns"] for r in run.central_runs(direct)) / 1e9
        lines.append(f"  direct MPPS (same chain, eight threads): {dwall:.1f} s, "
                     f"MSMPPS is {bold(f'{dwall / wall:.2f}x')} faster")
    lines.append("")
    lines.append(bold("Checks") + dim("  (every measured run)"))
    every = rec["runs"]
    recovered = all(r["recovered_records"] == rec["target_records"] for r in every)
    payloads = all(r["payloads_checked"] == r["payloads_agree"] for r in every)
    decoded = all(r["collective_release"]["decoded_digest_matches"] for r in every if r.get("collective_release"))
    lines.append("  " + check(recovered, f"all {rec['target_records']} pertinent payloads recovered"))
    lines.append("  " + check(payloads, "recovered payloads equal the posted payloads"))
    lines.append("  " + check(decoded, "collective release decodes the digest"))
    cr = [r["collective_release"] for r in runs if r.get("collective_release")]
    res = [r["residual"] for r in runs if r.get("residual")]
    if res and cr:
        top = max(x["log2_max_abs"] for x in res)
        rms = max(x["log2_rms"] for x in res)
        bound = cr[0].get("digest_bound_log2")
        if bound is not None:
            lines.append("  " + check(top < bound, f"digest error: largest 2^{top:.1f}, RMS 2^{rms:.1f}, "
                                                   f"privacy bound B = 2^{bound}"))
    if cr:
        err = max(c["log2_max_decryption_error"] for c in cr)
        cap = min(c["log2_decoding_capacity"] for c in cr)
        margin = min(c["decryption_margin_bits"] for c in cr)
        lines.append("  " + check(margin > 0, f"release error with flooding 2^{err:.1f} < decoding bound "
                                                f"2^{cap:.1f} ({margin:.1f} bits spare)"))
        if k > 1:
            inbound = statistics.median(c["aggregator_inbound_bytes"] for c in cr) / 2**20
            out = cr[0]["output_digest_bytes_per_recipient"]
            lines.append(dim(f"  aggregator receives {inbound:.1f} MiB of shares and sends {out:,} B to each custodian"))
    box(f"MP-OMR retrieval, k = {k}", lines)
    print(dim(f"records: {directory}"))


def setup_summary(directory, k):
    row = run.setup_row(directory, k)
    rec = run.load_json(sorted((directory / "setup").glob(f"k{k}-r*.json"))[0])
    per = [0] * k
    for comp in rec["timing"]["components"]:
        for i, v in enumerate(comp["party_elapsed_ns"]):
            per[i] += v
    total_s = row["median_ns"] / 1e9
    party_s = max(per) / 1e9
    up = row["per_party_bytes"] / 2**30
    lines = [dim(config_lines()[0]), ""]
    lines.append(f"  setup, all custodians in one process {bold(f'{total_s:>8.1f} s')}    "
                 + dim(f"paper (Apple M3 Pro): {PAPER_SETUP_S[k]:.1f} s"))
    lines.append(f"  slowest custodian's computation      {bold(f'{party_s:>8.1f} s')}    "
                 + dim(f"paper: {PAPER_SETUP_PARTY_S[k]:.1f} s"))
    lines.append(f"  upload per custodian                 {bold(f'{up:>8.2f} GiB')}  "
                 + dim(f"paper: {PAPER_UPLOAD_GIB[k]:.2f} GiB"))
    lines.append(f"  public keys for the detector         {row['public_bytes'] / 2**30:>8.2f} GiB")
    box(f"MP-OMR setup, k = {k}", lines)
    print(dim(f"records: {directory}"))


def threshold_summary(path):
    rec = run.load_json(path)
    lines = [dim(f"catalog {rec.get('parameter_catalog')} (k = 32 chain with the same primes), "
                 "release on a random digest"), ""]
    lines.append(bold("   k    t   share prep/custodian   sent/custodian   t shares (sum)   per share"))
    for m in rec["measurements"]:
        prep = statistics.median(m["setup_per_party_ns"]) / 1e9
        sent = m["private_setup_transfer_bytes"] / m["k"] / 2**20
        total = sum(m["share_generation_ns"]) / 1e6
        one = statistics.median(m["share_generation_ns"]) / 1e6
        lines.append(f"  {m['k']:>2}   {m['t']:>2}   {prep:>15.2f} s   {sent:>10.0f} MiB   {total:>11.1f} ms   {one:>6.1f} ms")
    lines.append("")
    lines.append(dim("  paper (k = 32, t = 17): 0.42 s, at most 109 MiB, 262.5 ms for 17 shares"))
    box("MP-OMR threshold mode", lines)
    print(dim(f"records: {path}"))


def main():
    parser = argparse.ArgumentParser(prog="mpomr.py", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("check", help="build and unit tests")
    r = sub.add_parser("run", help="one retrieval with the paper configuration")
    r.add_argument("--k", type=int, choices=GROUPS, default=4)
    r.add_argument("--rounds", type=int, choices=range(1, 9), default=1,
                   help="measured rounds after warm-up (default 1)")
    r.add_argument("--sequential", action="store_true",
                   help="checked coefficients one at a time with eight range segments (Fig. 3 comparison)")
    s = sub.add_parser("setup", help="setup time and key sizes")
    s.add_argument("--k", type=int, choices=GROUPS, default=4)
    sub.add_parser("threshold", help="threshold-mode setup and release on a random digest")
    p = sub.add_parser("paper", help="retrieval and setup for every k")
    p.add_argument("--rounds", type=int, choices=range(1, 9), default=1)
    args = parser.parse_args()

    if args.command == "check":
        run.go_test("TestTraceReleaseRecord.*", {}, "10m")
        print(ok("✓") + " build and release-record tests pass")
        return
    if args.command == "threshold":
        before = set(run.OUTPUT.glob("threshold-collective-release-*.json"))
        run.go_test("TestThresholdReleaseBench", {"MPOMR_RUN_THRESHOLD_RELEASE_BENCH": "1"}, "60m")
        new = sorted(set(run.OUTPUT.glob("threshold-collective-release-*.json")) - before)
        threshold_summary(new[-1])
        return
    if args.command in ("run", "paper"):
        os.environ["MPOMR_RETRIEVAL_ROUNDS"] = str(args.rounds)
    if getattr(args, "sequential", False):
        os.environ["MPOMR_RANGE_COMPONENTS"] = "sequential"
        os.environ["MPOMR_RANGE_W8_SEGMENTS"] = "8"
    groups = GROUPS if args.command == "paper" else (args.k,)
    directory = run.new_output(f"{args.command}-k{'all' if args.command == 'paper' else args.k}")
    print(dim(f"Output: {directory}"))
    for k in groups:
        if args.command in ("setup", "paper"):
            run.run_setup(k, 1, directory)
            setup_summary(directory, k)
        if args.command in ("run", "paper"):
            run.run_retrieval(k, directory)
            retrieval_summary(directory, k)


if __name__ == "__main__":
    main()
