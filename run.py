import argparse
import datetime
import json
import math
import os
import pathlib
import statistics
import subprocess
import sys
import tempfile


ROOT = pathlib.Path(__file__).resolve().parent
PAPER = ROOT / "results" / "paper"
OUTPUT = ROOT / "output"
GROUPS = (2, 4, 8, 16, 32)
V5_CELLS = ("direct-mpps-w1", "msmpps-w1", "msmpps-w8")
CELLS = ("direct-mpps-w1", "direct-mpps-w8", "msmpps-w1", "msmpps-w8")
MS_CELLS = CELLS[2:]
RETRIEVAL_SCHEMAS = {
    "mpomr-three-arm-post-setup-evaluation-v5": V5_CELLS,
    "mpomr-msmpps-post-setup-evaluation-v5": MS_CELLS,
    "mpomr-four-arm-post-setup-evaluation-v6": CELLS,
    "mpomr-msmpps-post-setup-evaluation-v6": MS_CELLS,
}
CONTRASTS = {
    "modulus-switching": (CELLS[0], CELLS[2]),
    "modulus-switching-parallel": (CELLS[1], CELLS[3]),
    "parallel-range-ms": (CELLS[2], CELLS[3]),
    "parallel-range-direct": (CELLS[0], CELLS[1]),
    "combined": (CELLS[0], CELLS[3]),
}
RELEASE_SCALARS = (
    "endpoint_keygen_ns", "share_generation_max_ns", "share_generation_sum_ns",
    "combine_ns", "endpoint_decrypt_decode_ns", "release_request_bytes",
    "release_share_frame_bytes_total", "endpoint_download_bytes",
)
RELEASE_LISTS = ("share_generation_ns", "release_share_frame_bytes")


def parameter_catalog():
    catalog = os.environ.get("MPOMR_PARAMETER_CATALOG") or "cert40s"
    if catalog not in ("published", "cert40", "cert40q", "cert40s", "cert40d", "cert40m", "cert40p", "gauss40p", "gauss40c"):
        raise ValueError("MPOMR_PARAMETER_CATALOG must be published, cert40, cert40q, cert40s, cert40d, cert40m, cert40p, gauss40p, or gauss40c")
    return catalog


def range_components():
    mode = os.environ.get("MPOMR_RANGE_COMPONENTS") or "sequential"
    if mode not in ("sequential", "parallel"):
        raise ValueError("MPOMR_RANGE_COMPONENTS must be sequential or parallel")
    return mode


def range_combine():
    mode = os.environ.get("MPOMR_RANGE_COMBINE") or "product"
    if mode not in ("product", "norm"):
        raise ValueError("MPOMR_RANGE_COMBINE must be product or norm")
    return mode


def ps_split():
    mode = os.environ.get("MPOMR_PS_SPLIT") or "lattigo"
    if mode not in ("lattigo", "tuned", "tuned-min"):
        raise ValueError("MPOMR_PS_SPLIT must be lattigo, tuned, or tuned-min")
    return mode


def range_w8_segments():
    value = os.environ.get("MPOMR_RANGE_W8_SEGMENTS") or "8"
    if not value.isdigit() or int(value) <= 0:
        raise ValueError("MPOMR_RANGE_W8_SEGMENTS must be a positive integer")
    return int(value)


def check_margin(cell):
    if cell.get("within_reserved_capacity") is not True:
        raise ValueError(f"{cell.get('cell')}: pre-release residual exceeds reserved capacity or is missing")
    if not isinstance(cell.get("pre_release_level"), int) or cell["pre_release_level"] < 0:
        raise ValueError(f"{cell.get('cell')}: invalid pre-release level")
    margin = cell.get("pre_release_margin_bits")
    if margin is None and cell.get("pre_release_margin_unbounded") is True:
        return
    if not isinstance(margin, (int, float)) or not math.isfinite(margin) or margin < 0:
        raise ValueError(f"{cell.get('cell')}: invalid pre-release margin")


def announce(message):
    print(message, flush=True)


def load_json(path):
    with path.open(encoding="utf-8") as handle:
        return json.load(handle)


def save_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        json.dump(value, handle, indent=2)
        handle.write("\n")


def median_num(values):
    return statistics.median(values)


def central_runs(runs):
    ordered = sorted(runs, key=lambda item: item["pipeline_wall_ns"])
    if not ordered:
        raise ValueError("retrieval records require retained runs")
    index = len(ordered) // 2
    if len(ordered) % 2:  # one-round runs (MPOMR_RETRIEVAL_ROUNDS, PI 12-03): the middle run
        return ordered[index : index + 1]
    return ordered[index - 1 : index + 1]


def mean_field(runs, name):
    return sum(item[name] for item in runs) / len(runs)


def check_setup(rec):
    if rec.get("schema") != "mpomr-setup-evaluation-v2":
        raise ValueError("unexpected setup schema")
    if rec.get("status") != "complete":
        raise ValueError("incomplete setup record")
    if not all(rec.get("validation", {}).values()):
        raise ValueError("setup validation failed")


def setup_row(root, group):
    paths = sorted((root / "setup").glob(f"k{group}-r*.json"))
    if not paths:
        raise ValueError(f"missing setup records for k={group}")
    records = [load_json(path) for path in paths]
    for rec in records:
        check_setup(rec)
        if rec["group_size"] != group:
            raise ValueError("setup group mismatch")
    uploads = {
        rec["bytes"]["party_upload_payload_bytes"]
        + rec["bytes"]["party_upload_framing_bytes"]
        for rec in records
    }
    public = {rec["bytes"]["final_public_object_bytes"] for rec in records}
    if len(uploads) != 1 or len(public) != 1:
        raise ValueError("setup byte counts differ across replicates")
    times = [rec["timing"]["fresh_setup_wall_ns"] for rec in records]
    upload = uploads.pop()
    median_ns = median_num(times)
    public_bytes = public.pop()
    return {
        "group": group,
        "runs": len(records),
        "median_ns": median_ns,
        "minimum_ns": min(times),
        "maximum_ns": max(times),
        "median_seconds": median_ns / 1e9,
        "minimum_seconds": min(times) / 1e9,
        "maximum_seconds": max(times) / 1e9,
        "upload_bytes": upload,
        "per_party_bytes": upload / group,
        "public_bytes": public_bytes,
        "upload_gib": upload / 2**30,
        "per_party_gib": upload / group / 2**30,
        "public_gib": public_bytes / 2**30,
        "raw_files": [str(path.relative_to(ROOT)) for path in paths],
    }


def check_trial(run, target):
    checks = (
        run["correct"],
        run["predicate_slots_checked"] == run["predicate_slots_agree"],
        run["trace_slots_checked"] == run["trace_slots_agree"],
        run["recovered_records"] == target,
        run["payloads_checked"] == run["payloads_agree"],
        run["endpoint_request_digest_agrees"],
    )
    if not all(checks):
        raise ValueError("retrieval correctness check failed")


# MPOMR_RELEASE=collective trials have no receiver: these fields are 0 there.
COLLECTIVE_ZERO_FIELDS = ("endpoint_keygen_ns", "endpoint_download_bytes")


def check_collective_release(trial, group):
    collective = trial["collective_release"]
    checks = (
        isinstance(collective.get("flood_log2"), int) and collective["flood_log2"] >= 1,
        isinstance(collective.get("active_party_indices"), list)
        and len(collective["active_party_indices"]) == group,
        collective.get("output_recipients") == group - 1,
        isinstance(collective.get("output_digest_bytes_per_recipient"), int)
        and collective["output_digest_bytes_per_recipient"] > 0
        and collective.get("output_bytes_total") == (group - 1) * collective["output_digest_bytes_per_recipient"],
        # k=1: the aggregator receives no share (Go accounting, 05974af).
        isinstance(collective.get("aggregator_inbound_bytes"), int)
        and (collective["aggregator_inbound_bytes"] > 0 if group > 1 else collective["aggregator_inbound_bytes"] == 0),
        isinstance(collective.get("decryption_margin_bits"), (int, float)) and collective["decryption_margin_bits"] > 0,
        collective.get("decoded_digest_matches") is True,
    )
    if not all(checks):
        raise ValueError("invalid collective release accounting")


def check_release_accounting(trial, group):
    if trial.get("release_shares") != group:
        raise ValueError("release share count differs from group size")
    collective = trial.get("collective_release") is not None
    if collective:
        check_collective_release(trial, group)
    for field in RELEASE_SCALARS + RELEASE_LISTS:
        value = trial.get(field)
        values = value if field in RELEASE_LISTS else [value]
        if not isinstance(values, list) or (field in RELEASE_LISTS and len(values) != group):
            raise ValueError(f"invalid release accounting: {field}")
        if collective and field in COLLECTIVE_ZERO_FIELDS:
            if values != [0]:
                raise ValueError(f"invalid collective release accounting: {field}")
            continue
        if any(type(v) is not int or v <= 0 for v in values):
            raise ValueError(f"invalid release accounting: {field}")
    shares = trial["share_generation_ns"]
    if (max(shares) != trial["share_generation_max_ns"]
            or sum(shares) != trial["share_generation_sum_ns"]
            or sum(trial["release_share_frame_bytes"]) != trial["release_share_frame_bytes_total"]
            or trial["endpoint_keygen_ns"] + sum(shares) + trial["combine_ns"]
            + trial["endpoint_decrypt_decode_ns"] > trial["release_ns"]):
        raise ValueError("inconsistent release accounting")


def v6_contrasts(rec, expected_cells):
    """Verify pairing and report medians of reference/candidate ratios."""
    rounds = 8 if len(expected_cells) == 4 else 6
    if os.environ.get("MPOMR_RETRIEVAL_ROUNDS"):
        rounds = int(os.environ["MPOMR_RETRIEVAL_ROUNDS"])  # PI 12-03 quick runs
    schedule = [[expected_cells[(round_ + pos) % len(expected_cells)]
                 for pos in range(len(expected_cells))] for round_ in range(rounds)]
    if (rec.get("schedule") != schedule or rec.get("retained_rounds") != rounds
            or rec.get("retained_runs") != rounds * len(expected_cells)
            or rec.get("warmups_per_cell") != 1 or rec.get("warmup_cells") != list(expected_cells)):
        raise ValueError("invalid v6 retrieval schedule or warmups")
    pairs = {round_: {} for round_ in range(1, rounds + 1)}
    for trial in rec["runs"]:
        round_, cell, pos = trial["round"], trial["cell"], trial["position"]
        if (round_ not in pairs or cell in pairs[round_] or not 1 <= pos <= len(expected_cells)
                or schedule[round_ - 1][pos - 1] != cell):
            raise ValueError("invalid or duplicate paired retrieval trial")
        if trial["pipeline_wall_ns"] <= 0 or trial["range_ns"] <= 0:
            raise ValueError("invalid retrieval time")
        pairs[round_][cell] = trial
    if any(set(pair) != set(expected_cells) for pair in pairs.values()):
        raise ValueError("incomplete paired retrieval round")
    designs = CONTRASTS if len(expected_cells) == 4 else {"parallel-range-ms": CONTRASTS["parallel-range-ms"]}
    stored = {item["name"]: item for item in rec["paired_contrasts"]}
    if set(stored) != set(designs) or len(stored) != len(rec["paired_contrasts"]):
        raise ValueError("contrasts do not match the declared schema")
    ratios = {}
    for name, (reference, candidate) in designs.items():
        item = stored[name]
        if (item["baseline_cell"], item["comparison_cell"], item["pairs"], item["stage"]) != (reference, candidate, rounds, "range_ns"):
            raise ValueError(f"invalid contrast: {name}")
        for stage, field in (("range_ns", "stage_ratio_median"), ("pipeline_wall_ns", "pipeline_ratio_median")):
            ratio = median_num([pair[reference][stage] / pair[candidate][stage] for pair in pairs.values()])
            if not math.isclose(ratio, item[field], rel_tol=1e-12):
                raise ValueError(f"incorrect paired ratio: {name}")
        ratios[name] = item["pipeline_ratio_median"]
    return ratios


def retrieval_row(root, group):
    path = root / "retrieval" / f"k{group}.json"
    rec = load_json(path)
    expected_cells = RETRIEVAL_SCHEMAS.get(rec.get("schema"))
    if expected_cells is None:
        raise ValueError("unexpected retrieval schema")
    names = [cell["cell"] for cell in rec["cells"]]
    if names != list(expected_cells) or {run["cell"] for run in rec["runs"]} != set(expected_cells):
        raise ValueError("retrieval cells do not match the declared schema")
    if rec.get("status") != "complete" or rec.get("group_size") != group:
        raise ValueError("incomplete retrieval record")
    for run in rec["runs"]:
        check_trial(run, rec["target_records"])
    v6 = rec["schema"].endswith("-v6")
    if v6:
        for run in rec["runs"]:
            check_release_accounting(run, group)
    margins = {}
    if v6 or rec.get("provenance", {}).get("parameter_catalog"):
        for cell in rec["cells"]:
            check_margin(cell)
            margins[cell["cell"]] = {key: value for key, value in cell.items()
                                    if key.startswith("pre_release_") or key == "within_reserved_capacity"}
    cells = {}
    for cell in expected_cells:
        runs = [item for item in rec["runs"] if item["cell"] == cell]
        center = central_runs(runs)
        pipeline = mean_field(center, "pipeline_wall_ns")
        affine = mean_field(center, "affine_ns")
        range_ns = mean_field(center, "range_ns")
        compression = mean_field(center, "compression_ns")
        release = mean_field(center, "release_ns")
        cells[cell] = {
            "runs": len(runs),
            "pipeline_ns": pipeline,
            "affine_ns": affine,
            "range_ns": range_ns,
            "compression_ns": compression,
            "release_ns": release,
            "pipeline_seconds": pipeline / 1e9,
            "affine_seconds": affine / 1e9,
            "range_seconds": range_ns / 1e9,
            "compression_seconds": compression / 1e9,
            "release_seconds": release / 1e9,
            **margins.get(cell, {}),
        }
        residuals = [trial.get("residual") for trial in runs]
        if any(residual is not None for residual in residuals):
            if any(residual is None for residual in residuals):
                raise ValueError(f"{cell}: missing per-run residual statistics")
            # Null margins are unbounded; a zero residual's log2 gap is undefined.
            finite_margins = [residual["margin_bits"] for residual in residuals if residual["margin_bits"] is not None]
            gaps = [residual["log2_max_abs"] - residual["log2_rms"] for residual in residuals
                    if residual["log2_max_abs"] is not None and residual["log2_rms"] is not None]
            cells[cell]["residual"] = {
                "min_margin_bits": min(finite_margins) if finite_margins else None,
                "median_log2_max_abs_minus_log2_rms": median_num(gaps) if len(gaps) == len(runs) else None,
            }
        collective = [trial["collective_release"] for trial in runs if trial.get("collective_release")]
        if collective:
            if len(collective) != len(runs):
                raise ValueError(f"{cell}: mixed release modes")
            cells[cell]["collective_release"] = {
                "flood_log2": collective[0]["flood_log2"],
                "median_release_ns": median_num([trial["release_ns"] for trial in runs]),
                "median_aggregator_inbound_bytes": median_num([c["aggregator_inbound_bytes"] for c in collective]),
                "output_digest_bytes_per_recipient": collective[0].get("output_digest_bytes_per_recipient"),
                "max_log2_decryption_error": max(c["log2_max_decryption_error"] for c in collective),
                "min_decryption_margin_bits": min(c["decryption_margin_bits"] for c in collective),
                "log2_decoding_capacity": collective[0]["log2_decoding_capacity"],
            }
        if v6:
            # Release accounting uses all retained trials, independently of the
            # central pipeline samples used for the legacy stage decomposition.
            cells[cell].update({f"median_{field}": median_num([trial[field] for trial in runs])
                                for field in RELEASE_SCALARS})
            cells[cell].update({f"median_{field}": [median_num([trial[field][i] for trial in runs])
                                                   for i in range(group)] for field in RELEASE_LISTS})
    if v6:
        return {
            "group": group, "board_size": rec["board_size"], "target_records": rec["target_records"],
            "cells": cells, "contrasts": v6_contrasts(rec, expected_cells),
            "raw_file": str(path.relative_to(ROOT)),
        }
    contrasts = {item["name"]: item for item in rec["paired_contrasts"]}
    parallel = contrasts["parallel-range"]["pipeline_reduction_median_percent"]
    row = {
        "group": group,
        "board_size": rec["board_size"],
        "target_records": rec["target_records"],
        "cells": cells,
        "parallel_speedup": 1.0 / (1.0 - parallel / 100.0),
        "raw_file": str(path.relative_to(ROOT)),
    }
    if "direct-mpps-w1" in cells:
        direct = contrasts["direct-to-msmpps"]["pipeline_reduction_median_percent"]
        row["direct_speedup"] = 1.0 / (1.0 - direct / 100.0)
    elif "direct-to-msmpps" in contrasts:
        raise ValueError("MSMPPS-only record contains a direct-arm contrast")
    return row


def affine_row(root, group):
    path = root / "affine" / f"k{group}.json"
    rec = load_json(path)
    if rec.get("schema") != "mpomr-affine-breakdown-paired-v1":
        raise ValueError("unexpected affine schema")
    if rec.get("status") != "complete" or rec.get("group_size") != group:
        raise ValueError("incomplete affine record")
    if not all(run["correct"] for run in rec["runs"]):
        raise ValueError("affine correctness check failed")
    pairs = {}
    for run in rec["runs"]:
        pairs.setdefault(run["round"], {})[run["arm"]] = run
    reductions = []
    for pair in pairs.values():
        base = pair["independent-diagonals"]["additive_wall_phases_ns"]["total_ns"]
        cyclic = pair["cyclic-diagonal-reuse"]["additive_wall_phases_ns"]["total_ns"]
        reductions.append(1.0 - cyclic / base)
    reduction = median_num(reductions)
    return {
        "group": group,
        "pairs": len(pairs),
        "wall_speedup": 1.0 / (1.0 - reduction),
        "raw_file": str(path.relative_to(ROOT)),
        "record": rec,
    }


def pooled_affine(rows):
    fields = (
        "diagonal_preparation_ns",
        "plaintext_encoding_ns",
        "ct_pt_multiplication_ns",
        "rotations_accumulations_ns",
        "offset_handling_ns",
    )
    base = {name: 0 for name in fields}
    cyclic = {name: 0 for name in fields}
    for row in rows:
        for run in row["record"]["runs"]:
            target = base if run["arm"] == "independent-diagonals" else cyclic
            for name in fields:
                target[name] += run["summed_task_elapsed_ns"][name]
    total = sum(base.values())
    changes = {name: 100.0 * (cyclic[name] - base[name]) / total for name in fields}
    return {
        "pairs": sum(row["pairs"] for row in rows),
        "work_reduction_percent": 100.0 * (total - sum(cyclic.values())) / total,
        "component_change_points": changes,
    }


def build_report(root, groups, source):
    setup = [setup_row(root, group) for group in groups]
    retrieval = [retrieval_row(root, group) for group in groups]
    affine_full = [affine_row(root, group) for group in groups]
    affine = [{key: value for key, value in row.items() if key != "record"} for row in affine_full]
    return {
        "status": "pass",
        "source": source,
        "groups": list(groups),
        "setup": setup,
        "retrieval": retrieval,
        "affine": affine,
        "affine_pooled": pooled_affine(affine_full),
    }


def format_report(report):
    lines = ["MP-OMR artifact results", "", "Setup and communication"]
    lines.append("k   setup(s)   upload(GiB)   per party(GiB)   public(GiB)")
    for row in report["setup"]:
        lines.append(
            f"{row['group']:<2}  {row['median_ns']/1e9:>8.2f}   "
            f"{row['upload_bytes']/2**30:>11.2f}   "
            f"{row['per_party_bytes']/2**30:>14.2f}   "
            f"{row['public_bytes']/2**30:>11.2f}"
        )
    lines.extend(("", "Retrieval"))
    lines.append(retrieval_header(report["retrieval"][0]))
    for row in report["retrieval"]:
        lines.append(format_retrieval_row(row))
        lines.extend(format_residual_lines(row))
    lines.extend(("", "Cyclic diagonal reuse"))
    lines.append("k   pairs   wall speedup")
    for row in report["affine"]:
        lines.append(f"{row['group']:<2}  {row['pairs']:>5}   {row['wall_speedup']:>10.2f}x")
    pooled = report["affine_pooled"]
    lines.append("")
    lines.append(
        f"Pooled component time: {pooled['work_reduction_percent']:.1f}% reduction "
        f"over {pooled['pairs']} matched pairs"
    )
    lines.append("")
    lines.append("Validation: PASS")
    return "\n".join(lines) + "\n"


def save_report(report, directory):
    directory.mkdir(parents=True, exist_ok=True)
    save_json(directory / "report.json", report)
    text = format_report(report)
    (directory / "report.txt").write_text(text, encoding="utf-8")
    return text


def print_setup(row):
    print("k   setup(s)   upload(GiB)   per party(GiB)   public(GiB)")
    print(
        f"{row['group']:<2}  {row['median_ns']/1e9:>8.2f}   "
        f"{row['upload_bytes']/2**30:>11.2f}   "
        f"{row['per_party_bytes']/2**30:>14.2f}   "
        f"{row['public_bytes']/2**30:>11.2f}"
    )


def format_retrieval_row(row):
    cells = row["cells"]
    if "contrasts" in row:
        times = [f"{cells[name]['pipeline_ns']/1e9:>7.2f}" if name in cells else f"{'-':>7}" for name in CELLS]
        ratios = [f"{row['contrasts'][name]:>7.2f}x" if name in row["contrasts"] else f"{'-':>8}" for name in CONTRASTS]
        return f"{row['group']:<2}  " + "  ".join(times + ratios)
    direct_time = f"{cells['direct-mpps-w1']['pipeline_ns']/1e9:>7.2f}" if "direct-mpps-w1" in cells else f"{'-':>7}"
    direct_speedup = f"{row['direct_speedup']:>6.2f}x" if "direct_speedup" in row else f"{'-':>7}"
    return (
        f"{row['group']:<2}  {direct_time}  "
        f"{cells['msmpps-w1']['pipeline_ns']/1e9:>7.2f}  "
        f"{cells['msmpps-w8']['pipeline_ns']/1e9:>7.2f}  "
        f"{direct_speedup}    {row['parallel_speedup']:>6.2f}x"
    )


def retrieval_header(row):
    if "contrasts" in row:
        return "k   D1(s)    D8(s)    M1(s)    M8(s)     D1/M1     D8/M8     M1/M8     D1/D8     D1/M8"
    return "k   D(s)     M1(s)    M8(s)    D/M1      M1/M8"


def format_residual_lines(row):
    lines = []
    for name, cell in row["cells"].items():
        if "residual" in cell:
            residual = cell["residual"]
            margin = residual["min_margin_bits"]
            gap = residual["median_log2_max_abs_minus_log2_rms"]
            margin_text = f"{margin:.2f}" if margin is not None else "unbounded"
            gap_text = f"{gap:.2f}" if gap is not None else "undefined"
            lines.append(f"  {name}: min margin_bits={margin_text}; median(log2_max_abs - log2_rms)={gap_text}")
    return lines


def print_retrieval(row):
    print(retrieval_header(row))
    print(format_retrieval_row(row))
    for line in format_residual_lines(row):
        print(line)
    for name, cell in row["cells"].items():
        c = cell.get("collective_release")
        if c:
            print(f"  {name}: collective release (flood 2^{c['flood_log2']}): median release "
                  f"{c['median_release_ns']/1e6:.1f} ms, aggregator inbound {c['median_aggregator_inbound_bytes']} B, "
                  f"digest out {c['output_digest_bytes_per_recipient']} B/recipient, "
                  f"max log2 error {c['max_log2_decryption_error']:.2f} of capacity {c['log2_decoding_capacity']:.2f}, "
                  f"min margin {c['min_decryption_margin_bits']:.2f} bits")


def print_affine(row):
    print("k   pairs   wall speedup")
    print(f"{row['group']:<2}  {row['pairs']:>5}   {row['wall_speedup']:>10.2f}x")


def go_test(name, env, timeout):
    merged = os.environ.copy()
    merged.update(env)
    merged["MPOMR_PARAMETER_CATALOG"] = parameter_catalog()
    merged.setdefault("GOMAXPROCS", "8")
    merged.setdefault("GOMEMLIMIT", "26GiB")
    merged.setdefault("GOGC", "20")
    merged.setdefault("GOCACHE", str(pathlib.Path(tempfile.gettempdir()) / "mpomr-go-cache"))
    command = [
        "go",
        "test",
        "./groupomr",
        "-run",
        f"^{name}$",
        "-count=1",
        f"-timeout={timeout}",
    ]
    subprocess.run(command, cwd=ROOT, env=merged, check=True)


def run_setup(group, replicate, directory):
    path = directory / "setup" / f"k{group}-r{replicate:02d}.json"
    announce(f"Setup k={group}, replicate {replicate}/6")
    go_test(
        "TestSetupRun",
        {
            "GOMAXPROCS": "4",
            "GOMEMLIMIT": "26GiB",
            "GOGC": "25",
            "MPOMR_RUN_SETUP_EVALUATION": "1",
            "MPOMR_SETUP_GROUP_SIZE": str(group),
            "MPOMR_SETUP_REPLICATE": str(replicate),
            "MPOMR_SETUP_OUTPUT": str(path),
        },
        "45m",
    )
    rec = load_json(path)
    rec["status"] = "complete"
    save_json(path, rec)


def run_retrieval(group, directory, variant=""):
    path = directory / "retrieval" / f"k{group}.json"
    segments = range_w8_segments()
    variants = [f", w8 cells at S={segments}"] if segments != 8 else []
    if range_combine() != "product":
        variants.append(f", {range_combine()} combination")
    if ps_split() != "lattigo":
        variants.append(f", {ps_split()} split")
    announce(f"Retrieval k={group}" + (f", {variant}" if variant else "") + "".join(variants))
    go_test(
        "TestRetrievalRun",
        {
            "GOMAXPROCS": "8",
            "GOMEMLIMIT": "26GiB",
            "GOGC": "20",
            "MPOMR_RUN_THREE_ARM_POST_SETUP_EVALUATION_V5": "1",
            "MPOMR_THREE_ARM_POST_SETUP_GROUP_SIZE_V5": str(group),
            "MPOMR_THREE_ARM_POST_SETUP_OUTPUT_V5": str(path),
            "MPOMR_EVALUATION_CAMPAIGN": "retrieval",
            "MPOMR_RETRIEVAL_VARIANT": variant,
        },
        "8h",
    )
    rec = load_json(path)
    for cell in rec["cells"]:
        check_margin(cell)
    for run in rec["runs"]:
        check_trial(run, rec["target_records"])
    rec["status"] = "complete"
    save_json(path, rec)


PAIR_STAGES = ("affine_ns", "range_ns", "mask_ns", "level_reduction_ns", "compression_ns",
               "release_ns", "recovery_ns", "stage_sum_ns")


def check_pair_path():
    if range_components() != "sequential" or range_w8_segments() != 8 or range_combine() != "product" or ps_split() != "lattigo":
        raise ValueError(
            "retrieval-pair uses the main-table path; unset MPOMR_RANGE_COMPONENTS, MPOMR_RANGE_W8_SEGMENTS, "
            "MPOMR_RANGE_COMBINE, and MPOMR_PS_SPLIT"
        )


def run_retrieval_pair(groups, direct, rounds, directory):
    """Measure the w8 cells of two groups in one process, alternating them every round."""
    check_pair_path()
    path = directory / "retrieval_pair.json"
    announce(f"Retrieval pair k={groups[0]},{groups[1]}, {rounds} rounds" + (", with direct-mpps-w8" if direct else ""))
    go_test(
        "TestRetrievalPairRun",
        {
            "GOMAXPROCS": "8",
            "GOMEMLIMIT": "26GiB",
            "GOGC": "20",
            "MPOMR_RUN_RETRIEVAL_PAIR": "1",
            "MPOMR_RETRIEVAL_PAIR_OUTPUT": str(path),
            "MPOMR_RETRIEVAL_PAIR_GROUPS": f"{groups[0]},{groups[1]}",
            "MPOMR_RETRIEVAL_PAIR_DIRECT": "1" if direct else "0",
            "MPOMR_RETRIEVAL_PAIR_ROUNDS": str(rounds),
            "MPOMR_EVALUATION_CAMPAIGN": "retrieval-pair",
        },
        "8h",
    )
    rec = load_json(path)
    targets = {row["group"]: row["target_records"] for row in rec["groups"]}
    if (sorted(targets) != sorted(groups) or rec.get("retained_rounds") != rounds
            or rec.get("retained_runs") != rounds * len(rec["cells"])
            or rec.get("warmup_cells") != [cell["cell"] for cell in rec["cells"]]):
        raise ValueError("invalid retrieval-pair schedule or warmups")
    for cell in rec["cells"]:
        check_margin(cell)
    for run in rec["runs"]:
        if rec["schedule"][run["round"] - 1][run["position"] - 1] != run["cell"]:
            raise ValueError("retrieval-pair run does not match the schedule")
        check_trial(run, targets[run["group"]])
        check_release_accounting(run, run["group"])
    rec["status"] = "complete"
    save_json(path, rec)
    return rec


def print_retrieval_pair(rec):
    print("cell              " + "  ".join(f"{name[:-3]:>11}" for name in PAIR_STAGES) + "   pipeline   GC/run")
    for cell in rec["cells"]:
        name = cell["cell"]
        summary = rec["summaries"][name]
        runs = [run for run in rec["runs"] if run["cell"] == name]
        stages = [summary["median_" + stage] for stage in PAIR_STAGES]
        print(f"{name:<16}  " + "  ".join(f"{value/1e9:>11.2f}" for value in stages)
              + f"   {summary['median_pipeline_wall_ns']/1e9:>8.2f}   {sum(run['gc_count'] for run in runs)/len(runs):>6.1f}")
    for mode, contrasts in rec["group_contrasts"].items():
        print(f"{mode}: median paired reduction from the first to the second group (%)")
        for contrast in contrasts:
            print(f"  {contrast['stage']:<19} {contrast['stage_reduction_median_percent']:>7.2f}  "
                  f"[{contrast['stage_reduction_first_quartile_percent']:.2f}, {contrast['stage_reduction_third_quartile_percent']:.2f}]  "
                  f"pipeline {contrast['pipeline_reduction_median_percent']:.2f}")
    print(f"peak RSS: after setup {rec['process_max_rss_kib_after_setup']/2**20:.1f} GiB, "
          f"final {rec['process_max_rss_kib_final']/2**20:.1f} GiB")


def run_affine(group, directory):
    path = directory / "affine" / f"k{group}.json"
    announce(f"Affine comparison k={group}")
    go_test(
        "TestAffineRun",
        {
            "GOMAXPROCS": "8",
            "GOMEMLIMIT": "14GiB",
            "GOGC": "20",
            "MPOMR_RUN_AFFINE_BREAKDOWN_EVALUATION": "1",
            "MPOMR_AFFINE_BREAKDOWN_GROUP_SIZE": str(group),
            "MPOMR_AFFINE_BREAKDOWN_OUTPUT": str(path),
        },
        "4h",
    )


def run_smoke(group, directory, mode, variant=""):
    path = directory / "smoke.json"
    failure = None
    names = CELLS if mode == "both" else (CELLS[:2] if mode == "direct" else MS_CELLS)
    try:
        go_test(
            "TestSmokeRun",
            {"GOMAXPROCS": "8", "GOMEMLIMIT": "26GiB", "GOGC": "20",
             "MPOMR_RUN_SMOKE": "1", "MPOMR_SMOKE_OUTPUT": str(path),
             "MPOMR_SMOKE_MODE": mode, "MPOMR_RETRIEVAL_VARIANT": variant,
             "MPOMR_THREE_ARM_POST_SETUP_GROUP_SIZE_V5": str(group),
             "MPOMR_EVALUATION_CAMPAIGN": "smoke"},
            "2h",
        )
    except subprocess.CalledProcessError as error:
        failure = error
    if path.exists():
        record = load_json(path)
    else:
        record = {"schema": "mpomr-smoke-v1", "status": "fail", "group_size": group,
                  "provenance": {"parameter_catalog": parameter_catalog()},
                  "cells": [{"cell": name, "status": "fail", "error": "Go smoke did not produce a result"} for name in names]}
    if [cell["cell"] for cell in record["cells"]] != list(names):
        record["status"] = "fail"
        record["error"] = "smoke cells do not match the requested design"
        announce(f"FAIL k={group}: {record['error']}")
    for cell in record["cells"]:
        try:
            check_margin(cell)
            if cell.get("status") != "pass" or cell.get("correct") is not True:
                raise ValueError(cell.get("error") or "pipeline was not completed")
        except ValueError as error:
            cell["status"] = "fail"
            cell.setdefault("error", str(error))
        bits = cell.get("pre_release_margin_bits")
        detail = f"margin={bits:.2f} bits" if isinstance(bits, (int, float)) else "margin=unbounded"
        if cell.get("residual") is not None:
            for field in ("log2_max_abs", "log2_rms"):
                value = cell["residual"][field]
                detail += f" {field}={value:.2f}" if value is not None else f" {field}=-inf"
        announce(f"{cell['status'].upper()} k={group} {cell['cell']}: " + (detail if cell["status"] == "pass" else cell["error"]))
    passed = failure is None and record.get("status") == "pass" and all(cell["status"] == "pass" for cell in record["cells"])
    record["status"] = "pass" if passed else "fail"
    save_json(path, record)
    if not passed:
        raise RuntimeError(f"smoke failed; see {path}") from failure


def new_output(prefix):
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    path = OUTPUT / f"{prefix}-{stamp}"
    path.mkdir(parents=True, exist_ok=False)
    return path


def run_group(group, directory):
    for replicate in range(1, 7):
        run_setup(group, replicate, directory)
    run_retrieval(group, directory)
    run_affine(group, directory)


def parse_args():
    parser = argparse.ArgumentParser(prog="run.py")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("show")
    commands.add_parser("check")
    for name in ("setup", "retrieval", "affine", "group"):
        item = commands.add_parser(name)
        groups = (1,) + GROUPS if name in ("setup", "retrieval") else GROUPS
        item.add_argument("--group", type=int, choices=groups, default=2)
        if name == "setup":
            item.add_argument("--replicate", type=int, choices=range(1, 7), default=1)
    scaling = commands.add_parser("scaling", help="MSMPPS-only board or capacity scaling")
    scaling.add_argument("--group", type=int, choices=(2, 32), default=2)
    workload = scaling.add_mutually_exclusive_group(required=True)
    workload.add_argument("--board", type=int, choices=(14, 15), help="log2 board size, capacity=50")
    workload.add_argument("--capacity", type=int, choices=(25,), help="recovery capacity and targets, M=2^16")
    smoke = commands.add_parser("smoke", help="server-only fresh setup and one validated pipeline per cell")
    smoke.add_argument("--group", type=int, choices=(1,) + GROUPS, default=2)
    smoke.add_argument("--mode", choices=("msmpps", "direct", "both"))
    smoke.add_argument("--scaling", choices=("board14", "board15", "capacity25"), default="")
    pair = commands.add_parser("retrieval-pair", help="w8 cells of two groups alternated in one process")
    pair.add_argument("--groups", type=int, nargs=2, choices=GROUPS, default=(2, 4))
    pair.add_argument("--direct", action="store_true", help="also run direct-mpps-w8 (four setups resident)")
    pair.add_argument("--rounds", type=int, default=8)
    pair.add_argument("--check", action="store_true", help="one schedule period, not a measurement")
    commands.add_parser("reproduce")
    commands.add_parser("all")
    args = parser.parse_args(sys.argv[1:] or ["reproduce"])
    if args.command == "retrieval-pair":
        period = 4 if args.direct else 2
        if args.groups[0] == args.groups[1]:
            parser.error("--groups needs two different group sizes")
        if args.check:
            args.rounds = period
        elif args.rounds < 6 or args.rounds % period:
            parser.error(f"--rounds must be at least 6 and a multiple of {period}")
    if args.command == "smoke":
        if args.scaling and args.group not in (2, 32):
            parser.error("scaling smoke requires --group 2 or 32")
        restricted = args.group == 1 or bool(args.scaling)
        if restricted and args.mode in ("direct", "both"):
            parser.error("k=1 and scaling smoke support only --mode msmpps")
        args.mode = args.mode or ("msmpps" if restricted else "both")
    return args


def main():
    args = parse_args()
    if args.command == "show":
        if not PAPER.exists():
            sys.exit(f"No retained measurement records: {PAPER} is not included in this release.")
        report = build_report(PAPER, GROUPS, "retained")
        text = save_report(report, OUTPUT / "paper")
        sys.stdout.write(text)
        return
    if args.command == "check":
        go_test("TestTraceReleaseRecord.*", {}, "10m")
        result = {"status": "pass"}
        if PAPER.exists():
            result["groups"] = build_report(PAPER, GROUPS, "retained")["groups"]
        save_json(OUTPUT / "check.json", result)
        print("Validation: PASS")
        print(OUTPUT / "check.json")
        return
    parameter_catalog()  # Reject typos before creating output or running a setup.
    range_components()
    range_combine()
    ps_split()
    range_w8_segments()
    if args.command == "smoke":
        directory = new_output(f"smoke-k{args.group}")
        announce(f"Output: {directory}")
        run_smoke(args.group, directory, args.mode, args.scaling)
        print(directory / "smoke.json")
        return
    if args.command == "retrieval-pair":
        check_pair_path()  # Before creating output.
        prefix = "retrieval-pair-check" if args.check else "retrieval-pair"
        directory = new_output(f"{prefix}-k{args.groups[0]}-k{args.groups[1]}")
        announce(f"Output: {directory}")
        rec = run_retrieval_pair(args.groups, args.direct, args.rounds, directory)
        print_retrieval_pair(rec)
        print(directory)
        return
    if args.command == "scaling":
        variant = f"board{args.board}" if args.board is not None else f"capacity{args.capacity}"
        directory = new_output(f"scaling-k{args.group}-{variant}")
        announce(f"Output: {directory}")
        run_retrieval(args.group, directory, variant)
        row = retrieval_row(directory, args.group)
        row["provenance"] = {"parameter_catalog": parameter_catalog()}
        save_json(directory / "report.json", row)
        print_retrieval(row)
        print(directory)
        return
    if args.command in ("reproduce", "all"):
        directory = new_output("full")
        announce(f"Output: {directory}")
        for group in GROUPS:
            run_group(group, directory)
        report = build_report(directory, GROUPS, "reproduction")
    else:
        directory = new_output(f"k{args.group}")
        if args.command == "setup":
            run_setup(args.group, args.replicate, directory)
            print_setup(setup_row(directory, args.group))
            print(directory)
            return
        if args.command == "retrieval":
            run_retrieval(args.group, directory)
            print_retrieval(retrieval_row(directory, args.group))
            print(directory)
            return
        if args.command == "affine":
            run_affine(args.group, directory)
            row = affine_row(directory, args.group)
            print_affine({key: value for key, value in row.items() if key != "record"})
            print(directory)
            return
        run_group(args.group, directory)
        report = build_report(directory, (args.group,), "reproduction")
    report["provenance"] = {"parameter_catalog": parameter_catalog()}
    text = save_report(report, directory)
    sys.stdout.write(text)
    print(directory)


if __name__ == "__main__":
    main()
