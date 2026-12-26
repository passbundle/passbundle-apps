#!/usr/bin/env python3
"""Reads what `flutter test` left behind in CI's App job, and fails on every
test file whose tests didn't all report a result.

A test file runs in a process of its own. If that process ends before its
tests do, Flutter names nothing: the tests that were left are printed as
passed, only the count at the end is short, and the exit code is 1. On
December 26, 2026, that was "654 tests passed." after 669 lines that said so.
This names the file, from:

- the JSON report (`--file-reporter json:FILE`), where a test that never
  reported has the result "error" and no error;
- the output, where the tests printed as passed are counted again;
- Flutter's long output (`flutter -v test`), where there is one, which says
  how each test process ended. On Windows Flutter ends them itself, with exit
  code -1, so any other code is a process that ended on its own.

A test that failed is Flutter's to say, and isn't said again here.

    python3 tools/check-tests-ran.py --report tests.json --output tests.txt [--windows] [--no-profiler]

Both options need the long output. --windows says how the test processes
ended, and fails if one ended on its own. --no-profiler fails if one was
started with Dart's profiler (.github/workflows/ci.yml, "No Dart profiler in
the processes that run the tests").
"""

import argparse
import collections
import json
import re
import sys

# Flutter's own steps around a file's tests, which it doesn't count.
STEPS = ("(setUpAll)", "(tearDownAll)")
PROFILER = "--enable-dart-profiling"
# Flutter's own way to end a test process on Windows.
ENDED_BY_FLUTTER = -1


def short(path):
    """app/test/accounts_test.dart, from any folder on any system."""
    return re.sub(r"^.*/(?=app/test/)", "", (path or "a file with no name").replace("\\", "/"))


def tests(count):
    return f"{count} test" if count == 1 else f"{count} tests"


def read_report(text):
    """What's wrong in the JSON report, and how many tests and files it has."""
    suites, listed, ran = {}, None, {}
    results, failed = {}, set()
    ended = False
    for line in text.split("\n"):
        if not line.strip():
            continue
        try:
            event = json.loads(line)
        except ValueError:
            return [f"The report has a line that isn't JSON, so the run was cut off: {line[:80]}"], 0, 0
        kind = event.get("type")
        if kind == "suite":
            suites[event["suite"]["id"]] = {"path": event["suite"]["path"], "expected": 0}
        elif kind == "allSuites":
            listed = event["count"]
        elif kind == "group" and event["group"]["parentID"] is None:
            suites[event["group"]["suiteID"]]["expected"] = event["group"]["testCount"]
        elif kind == "testStart":
            ran[event["test"]["id"]] = event["test"]
        elif kind == "error":
            failed.add(event["testID"])
        elif kind == "testDone":
            results[event["testID"]] = event["result"]
        elif kind == "done":
            ended = True

    wrong = []
    if not ended:
        wrong.append("The report has no end, so the run was cut off.")
    if listed != len(suites):
        said = "doesn't say how many there are" if listed is None else f"says there are {listed}"
        wrong.append(f"The report has {len(suites)} test files, and {said}.")
    total = 0
    for number, suite in suites.items():
        silent, seen = [], 0
        for test_id, test in ran.items():
            if test["suiteID"] != number:
                continue
            loading = test["name"].startswith("loading ") and not test["groupIDs"]
            step = loading or test["name"].endswith(STEPS)
            if not step:
                seen += 1
            if test_id not in results or (results[test_id] != "success" and test_id not in failed):
                silent.append("the file itself, which never opened" if loading else test["name"])
        total += seen
        never_started = suite["expected"] - seen
        if silent or never_started > 0:
            count = len(silent) + max(never_started, 0)
            wrong.append(
                f"{short(suite['path'])}: {count} of {tests(max(suite['expected'], count))} never reported a result."
                + (f" The first: {silent[0]}" if silent else "")
            )
    return wrong, total, len(suites)


def read_output(text):
    """What's wrong between the tests printed as passed and the count."""
    lines = re.findall(r"^(?:::group::|##\[group\])?✅ (.*)$", text, re.MULTILINE)
    printed = sum(
        # The heading, and Flutter's own steps that printed something.
        line != "Passing tests" and not line.startswith("loading ") and not line.endswith(STEPS)
        for line in lines
    )
    counts = re.findall(r"^(?:🎉 |::error::|##\[error\])?(\d+) tests? passed(?:, .*)?\.$", text, re.MULTILINE)
    if not counts:
        return ["The output never says how many tests passed, so the run was cut off."]
    if printed != int(counts[-1]):
        return [f"The output prints {tests(printed)} as passed, and counts {counts[-1]}."]
    return []


def read_processes(text, windows, no_profiler):
    """What's wrong with the test processes, and how they ended."""
    files = dict(re.findall(r"\btest (\d+): starting test (\S.*\.dart)\s*$", text, re.MULTILINE))
    started = re.findall(r"\btest (\d+): Starting flutter_tester process with command=\[(.*)$", text, re.MULTILINE)
    ends = re.findall(r"\btest (\d+): flutter_tester process at pid (\d+) exited with code=(-?\d+)", text)
    if not started or not ends:
        return ["The output doesn't say how the test processes started and ended. Did Flutter change its words?"], []
    wrong = []
    profiled = [number for number, command in started if PROFILER in command]
    if no_profiler and profiled:
        wrong.append(f"Test processes started with Dart's profiler ({PROFILER}): {len(profiled)} of {len(started)}.")
    for number, pid, code in ends:
        if windows and int(code) != ENDED_BY_FLUTTER:
            wrong.append(
                f"{short(files.get(number))}: its test process ({pid}) ended on its own,"
                f" with exit code {code} (0x{int(code) & 0xFFFFFFFF:08X})."
            )
    codes = collections.Counter(int(code) for _, _, code in ends)
    said = ", ".join(f"{count} with exit code {code}" for code, count in codes.most_common())
    return wrong, [f"Test processes started: {len(started)}, ended: {len(ends)} ({said})."]


def check(report, output, windows=False, no_profiler=False):
    """Every problem, and what there is to say when there's none."""
    wrong, total, files = read_report(report)
    said = [f"{tests(total)}, test files: {files}."]
    wrong += read_output(output)
    if windows or no_profiler:
        more, how = read_processes(output, windows, no_profiler)
        wrong += more
        said += how
    return wrong, said


def main():
    asked = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    asked.add_argument("--report", required=True)
    asked.add_argument("--output", required=True)
    asked.add_argument("--windows", action="store_true")
    asked.add_argument("--no-profiler", action="store_true")
    asked = asked.parse_args()
    # Windows' own encoding has no letters for some tests' names.
    sys.stdout.reconfigure(encoding="utf-8")
    texts = []
    for path in (asked.report, asked.output):
        try:
            with open(path, encoding="utf-8", errors="replace") as file:
                texts.append(file.read())
        except OSError as error:
            sys.exit(f"check-tests-ran: {error}")
    wrong, said = check(*texts, windows=asked.windows, no_profiler=asked.no_profiler)
    for line in said:
        print(f"check-tests-ran: {line}")
    for line in wrong:
        print(f"check-tests-ran: {line}")
    if wrong:
        sys.exit("check-tests-ran: not every test ran to its end (see above).")
    print("check-tests-ran: every test reported a result.")


if __name__ == "__main__":
    main()
