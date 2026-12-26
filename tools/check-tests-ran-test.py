#!/usr/bin/env python3
"""Tests of tools/check-tests-ran.py: a run where every test reported passes,
and each way a test file can end early, or the run can, fails and names the
file. A check that finds nothing would pass, so this runs first
(.github/workflows/ci.yml).

tools/check-tests-ran-sample.txt is what Flutter printed in CI's App job on
Windows on December 26, 2026 (run 51992963002, attempt 7), whole and as it
was: the process of accounts_test.dart ended on its own, and its 15 tests are
printed as passed and never counted.

    python3 tools/check-tests-ran-test.py
"""

import importlib.util
import json
import os
import re
import sys

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("check_tests_ran", os.path.join(HERE, "check-tests-ran.py"))
check_tests_ran = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check_tests_ran)

WINDOWS = "D:\\a\\passbundle-apps\\passbundle-apps\\app\\test\\"
OK, SKIPPED, FAILED, SILENT, NO_END = "ok", "skipped", "failed", "silent", "no end"


def report(files, listed=None, expected=None, end=True):
    """A JSON report as Flutter 3.47.6 writes it. Each file has its tests as
    (name, result): SILENT is a test whose process ended before it was done."""
    lines, number = [{"protocolVersion": "0.1.1", "type": "start"}], 0

    def test(name, suite, groups, result, hidden=False):
        nonlocal number
        number += 1
        about = {"id": number, "name": name, "suiteID": suite, "groupIDs": groups}
        lines.append({"test": about, "type": "testStart"})
        if result == FAILED:
            lines.append({"testID": number, "error": "Expected: <1>", "isFailure": True, "type": "error"})
        if result != NO_END:
            word = {FAILED: "failure", SILENT: "error"}.get(result, "success")
            lines.append({"testID": number, "result": word, "skipped": result == SKIPPED, "hidden": hidden, "type": "testDone"})

    for path, tests in files.items():
        number += 1
        suite = number
        lines.append({"suite": {"id": suite, "platform": "vm", "path": path}, "type": "suite"})
        opened = tests if isinstance(tests, str) else OK
        test(f"loading {path}", suite, [], opened, hidden=opened == OK)
        if opened != OK:
            continue
        number += 1
        group = number
        count = (expected or {}).get(path, sum(not name.startswith("(") for name, _ in tests))
        lines.append({"group": {"id": group, "suiteID": suite, "parentID": None, "name": "", "testCount": count}, "type": "group"})
        for name, result in tests:
            test(name, suite, [group], result, hidden=name.startswith("("))
    lines.append({"count": len(files) if listed is None else listed, "type": "allSuites"})
    if end:
        lines.append({"success": False, "type": "done"})
    return "".join(json.dumps(line) + "\n" for line in lines)


def output(passed, printed=None, tail=""):
    """The output for that many tests, as Flutter prints it in CI."""
    lines = ["::group::✅ Passing tests"]
    lines += [f"✅ D:/a/app/test/a_test.dart: test {n}" for n in range(passed if printed is None else printed)]
    return "\n".join(lines + ["::endgroup::", "", tail or f"🎉 {passed} {'test' if passed == 1 else 'tests'} passed."]) + "\n"


def process(number, file, code=-1, profiler=""):
    """What the long output says of one test process on Windows."""
    return (
        f"[ +149 ms] test {number}: starting test D:/a/passbundle-apps/passbundle-apps/app/test/{file}\n"
        f"[   +2 ms] test {number}: starting test device\n"
        f"[        ] test {number}: Starting flutter_tester process with command=[D:\\a\\_temp\\flutter_tester.exe,"
        f" --enable-checked-mode, {profiler}--non-interactive], environment={{FLUTTER_TEST: true}}\n"
        f"[  +11 ms] test {number}: Started flutter_tester process at pid {7000 + number}\n"
        f"[        ] test {number}: flutter_tester process at pid {7000 + number} exited with code={code}\n"
    )


def must_pass(what, *texts, says=(), **options):
    wrong, said = check_tests_ran.check(*texts, **options)
    if wrong:
        sys.exit(f"check-tests-ran-test: {what}: failed, and shouldn't have: {wrong}")
    for words in says:
        if words not in said:
            sys.exit(f"check-tests-ran-test: {what}: doesn't say {words!r}, but {said}")


def must_fail(what, *texts, says, **options):
    """Fails with exactly these problems, in this order."""
    wrong, _ = check_tests_ran.check(*texts, **options)
    if len(wrong) != len(says) or any(words not in line for words, line in zip(says, wrong)):
        sys.exit(f"check-tests-ran-test: {what}: should fail with {says}, not {wrong}")


def main():
    # The real run: its output, with the report such a run has.
    with open(os.path.join(HERE, "check-tests-ran-sample.txt"), encoding="utf-8") as file:
        real = file.read()
    files = {}
    for path, name in re.findall(r"^(?:##\[group\])?✅ (D:/\S+_test\.dart): (.*)$", real, re.MULTILINE):
        files.setdefault(path, []).append((name, OK))
    accounts = next(path for path in files if path.endswith("/accounts_test.dart"))
    if (sum(map(len, files.values())), len(files[accounts])) != (669, 15):
        sys.exit("check-tests-ran-test: the sample isn't the run it should be")
    short_count = "The output prints 669 tests as passed, and counts 654."
    died = {**files, accounts: [(name, SILENT) for name, _ in files[accounts]]}
    must_fail(
        "the run of December 26", report(died), real,
        says=["app/test/accounts_test.dart: 15 of 15 tests never reported a result.", short_count],
    )
    must_fail("its output alone", report(files), real, says=[short_count])
    must_pass("the same run with nothing wrong", report(files), real.replace("654 tests", "669 tests"), says=["669 tests, test files: 72."])

    a, b = WINDOWS + "a_test.dart", WINDOWS + "b_test.dart"
    good = {a: [("one", OK), ("two", OK)], b: [("three", OK)]}
    must_pass("a run where every test passed", report(good), output(3), says=["3 tests, test files: 2."])
    odd = report({a: [("a line\u2028separator", OK)]}).replace("\\u2028", "\u2028")
    must_pass("a name with a line separator in it", odd, output(1))
    must_pass("one test", report({a: [("one", OK)]}), output(1), says=["1 test, test files: 1."])
    # What's Flutter's to say isn't said again.
    must_pass(
        "a failed and a skipped test", report({a: [("one", OK), ("two", FAILED), ("three", SKIPPED)]}),
        output(1, tail="::error::1 test passed, 1 failed, 1 skipped."),
    )
    must_pass("a file that couldn't be compiled", report({a: [("one", OK)], b: FAILED}), output(1, tail="::error::1 test passed, 1 failed."))
    must_pass("a file with none of its tests asked for", report({a: [("one", OK)], b: []}), output(1))
    steps = "".join(f"::group::✅ {step}\nsomething it printed\n::endgroup::\n" for step in ("loading D:/a/app/test/a_test.dart", "D:/a/app/test/a_test.dart: (setUpAll)"))
    must_pass(
        "steps before and after a file's tests, which printed something",
        report({a: [("(setUpAll)", OK), ("one", OK), ("(tearDownAll)", OK)]}), steps + output(1), says=["1 test, test files: 1."],
    )

    must_fail(
        "a process that ended in its second test",
        report({a: [("one", OK), ("two", SILENT), ("three", SILENT)], b: [("four", OK)]}), output(2, printed=4),
        says=["app/test/a_test.dart: 2 of 3 tests never reported a result. The first: two", "prints 4 tests as passed, and counts 2."],
    )
    must_fail(
        "a test that failed, before the process ended",
        report({a: [("one", FAILED), ("two", SILENT)]}), output(0, printed=1, tail="::error::0 tests passed, 1 failed."),
        says=["1 of 2 tests never reported a result. The first: two", "prints 1 test as passed, and counts 0."],
    )
    must_fail(
        "tests that never started", report(good, expected={a: 5}), output(3),
        says=["app/test/a_test.dart: 3 of 5 tests never reported a result."],
    )
    must_fail(
        "a file that never opened", report({a: SILENT, b: [("three", OK)]}), output(1),
        says=["app/test/a_test.dart: 1 of 1 test never reported a result. The first: the file itself"],
    )
    must_fail("a file the report leaves out", report(good, listed=3), output(3), says=["The report has 2 test files, and says there are 3."])
    must_fail(
        "a run cut off in a test", report({a: [("one", OK), ("two", NO_END)]}, end=False), output(1),
        says=["The report has no end", "1 of 2 tests never reported a result. The first: two"],
    )
    must_fail("half a line", report(good)[:-20], output(3), says=["a line that isn't JSON"])
    must_fail("an empty report", "", output(3), says=["The report has no end", "The report has 0 test files, and doesn't say how many there are."])
    must_fail("an output with no count", report(good), output(3).split("🎉")[0], says=["never says how many tests passed"])

    # The long output on Windows.
    ended = process(0, "a_test.dart") + process(1, "b_test.dart")
    must_pass(
        "processes Flutter ended", report(good), ended + output(3), windows=True, no_profiler=True,
        says=["Test processes started: 2, ended: 2 (2 with exit code -1)."],
    )
    must_fail(
        "a process that ended on its own after its tests",
        report(good), process(0, "a_test.dart") + process(1, "b_test.dart", code=-2147483647) + output(3), windows=True,
        says=["app/test/b_test.dart: its test process (7001) ended on its own, with exit code -2147483647 (0x80000001)."],
    )
    profiled = process(0, "a_test.dart") + process(1, "b_test.dart", profiler="--enable-dart-profiling, ")
    must_pass("a process with the profiler, where that's fine", report(good), profiled + output(3), windows=True)
    must_fail(
        "a process with the profiler, where it isn't",
        report(good), profiled + output(3), windows=True, no_profiler=True,
        says=["Test processes started with Dart's profiler (--enable-dart-profiling): 1 of 2."],
    )
    for option in ({"windows": True}, {"no_profiler": True}):
        must_fail("no word of the processes", report(good), output(3), says=["doesn't say how the test processes started and ended"], **option)
    print("check-tests-ran-test: every case")


if __name__ == "__main__":
    main()
