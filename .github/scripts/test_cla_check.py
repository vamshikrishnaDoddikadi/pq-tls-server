#!/usr/bin/env python3
"""Unit tests for cla_check.py: python3 .github/scripts/test_cla_check.py"""

import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)
sys.dont_write_bytecode = True      # no __pycache__ next to the script

import cla_check  # noqa: E402
from cla_check import evaluate, parse_signatures, patch_usernames  # noqa: E402

ALLOW = ["dependabot[bot]", "github-actions[bot]", "vamshikrishnaDoddikadi"]
MAINTAINER = "vamshikrishnaDoddikadi"


def commit(login):
    """A commit as GET /pulls/N/commits lists it; login None = not linked to an account."""
    return {"sha": "0123abc", "author": {"login": login} if login else None,
            "commit": {"author": {"name": "Some Name", "email": "someone@example.org"}}}


def changed(filename, additions, deletions=0, status="modified", **more):
    return dict(filename=filename, additions=additions, deletions=deletions, status=status, **more)


def block(login, name="Ada Lovelace", date="2026-12-29"):
    return "I, %s, %s\nGitHub Username: %s\nDate: %s\n" % (name, cla_check.AGREEMENT, login, date)


def as_patch(added="", removed=""):
    lines = ["@@ -1,3 +1,3 @@"]
    lines += ["-" + ln for ln in removed.splitlines()] + ["+" + ln for ln in added.splitlines()]
    return "\n".join(lines)


def signature_file(added="", removed="", **more):
    n_add, n_del = len(added.splitlines()), len(removed.splitlines())
    return changed(cla_check.SIGNATURE_FILE, n_add, n_del, patch=as_patch(added, removed), **more)


class ParseSignatures(unittest.TestCase):
    def test_one_block(self):
        self.assertEqual(parse_signatures(block("ada")), {"ada"})

    def test_login_is_lower_cased_and_may_start_with_at(self):
        self.assertEqual(parse_signatures(block("@Ada-L")), {"ada-l"})

    def test_blocks_appended_with_blank_lines_and_crlf(self):
        text = "\n" + block("ada") + "\n" + block("bob", "Bob B.").replace("\n", "\r\n")
        self.assertEqual(parse_signatures(text), {"ada", "bob"})

    def test_placeholder_or_missing_name_does_not_count(self):
        self.assertEqual(parse_signatures(block("ada", "[YOUR FULL NAME]")), set())
        self.assertEqual(parse_signatures(block("ada", " ")), set())

    def test_incomplete_blocks_do_not_count(self):
        full = block("ada").splitlines()
        self.assertEqual(parse_signatures("\n".join(full[:2])), set())          # no date
        self.assertEqual(parse_signatures("\n".join(full[1:])), set())          # no statement
        self.assertEqual(parse_signatures(block("ada", date="today")), set())
        self.assertEqual(parse_signatures("I agree.\nGitHub Username: ada\nDate: 2026-12-29"), set())

    def test_no_file(self):
        self.assertEqual(parse_signatures(None), set())
        self.assertEqual(parse_signatures(""), set())


class PatchUsernames(unittest.TestCase):
    def test_added_and_removed(self):
        patch = "--- a/CLA_SIGNED.txt\n+++ b/CLA_SIGNED.txt\n" + as_patch(block("ada"), block("bob"))
        self.assertEqual(patch_usernames(patch), ({"ada"}, {"bob"}))

    def test_moved_block_is_neither(self):
        self.assertEqual(patch_usernames(as_patch(block("ada"), block("Ada"))), (set(), set()))

    def test_context_lines_are_ignored(self):
        self.assertEqual(patch_usernames(" GitHub Username: bob\n+\n"), (set(), set()))


class Evaluate(unittest.TestCase):
    def check(self, expect_ok, *args, **kw):
        ok, reason, problems, unsigned = evaluate(*args, **kw)
        self.assertEqual(ok, expect_ok, (reason, problems))
        self.assertEqual(bool(problems), not ok)
        return reason, problems, unsigned

    # --- allowlist ---------------------------------------------------------
    def test_dependabot_passes(self):
        reason, _, _ = self.check(True, "dependabot[bot]", [commit("dependabot[bot]")],
                                  [changed("Dockerfile", 500)], None, None, ALLOW)
        self.assertIn("allowlisted", reason)

    def test_commits_by_an_allowlisted_account_do_not_exempt_the_opener(self):
        # The author of a commit is whatever its e-mail address says
        for commits in ([commit("dependabot[bot]")], [commit(MAINTAINER), commit(None)]):
            _, _, unsigned = self.check(False, "mallory", commits, [changed("a.c", 200)],
                                        None, None, ALLOW)
            self.assertEqual(unsigned, ["mallory"])

    def test_maintainer_pull_request_with_a_contributors_commits(self):
        commits = [commit(None), commit("ada")]
        _, _, unsigned = self.check(False, MAINTAINER, commits, [changed("a.c", 200)],
                                    None, None, ALLOW)
        self.assertEqual(unsigned, ["ada"])
        self.check(True, MAINTAINER, commits, [changed("a.c", 200)], block("ada"), None, ALLOW)

    def test_maintainer_with_commits_github_cannot_link_passes(self):
        self.check(True, MAINTAINER, [commit(None)] * 3, [changed("src/a.c", 5000)],
                   None, None, ALLOW)

    def test_allowlist_ignores_case_and_matches_whole_logins_only(self):
        self.check(True, MAINTAINER.upper(), [commit(None)], [changed("a.c", 50)], None, None, ALLOW)
        for login in (MAINTAINER + "2", "dependabot", "dependabotb"):
            self.check(False, login, [commit(login)], [changed("a.c", 50)], None, None, ALLOW)

    def test_maintainer_may_edit_the_signature_file(self):
        self.check(True, MAINTAINER, [commit(None)],
                   [changed(cla_check.SIGNATURE_FILE, 0, 3, status="removed")],
                   block("bob"), None, ALLOW)

    # --- size --------------------------------------------------------------
    def test_ten_lines_need_no_signature_eleven_do(self):
        self.check(True, "ada", [commit("ada")], [changed("a.c", 6, 4)], None, None, ALLOW)
        reason, problems, unsigned = self.check(False, "ada", [commit("ada")],
                                                [changed("a.c", 6, 5)], None, None, ALLOW)
        self.assertIn("11 changed lines", reason)
        self.assertEqual(unsigned, ["ada"])
        self.assertIn("@ada has not signed", problems[0])

    def test_signature_file_lines_are_not_counted(self):
        self.check(True, "ada", [commit("ada")],
                   [changed("a.c", 10), signature_file(added="\n" + block("ada"))],
                   None, "\n" + block("ada"), ALLOW)

    # --- signatures --------------------------------------------------------
    def test_signature_added_by_the_pull_request(self):
        reason, _, _ = self.check(True, "Ada", [commit("Ada")],
                                  [changed("a.c", 200), signature_file(added=block("ada"))],
                                  None, block("ada"), ALLOW)
        self.assertEqual(reason, "signed by @Ada")

    def test_signature_already_on_the_base_branch(self):
        self.check(True, "ada", [commit("ada")], [changed("a.c", 200)], block("Ada"), None, ALLOW)

    def test_unlinked_commits_count_as_the_opener(self):
        files = [changed("a.c", 200)]
        _, _, unsigned = self.check(False, "ada", [commit(None)], files, None, None, ALLOW)
        self.assertEqual(unsigned, ["ada"])
        self.check(True, "ada", [commit(None)], files, None, block("ada"), ALLOW)

    def test_every_author_has_to_sign(self):
        commits = [commit("ada"), commit("bob"), commit(MAINTAINER)]
        _, problems, unsigned = self.check(False, "ada", commits, [changed("a.c", 200)],
                                           None, block("ada"), ALLOW)
        self.assertEqual(unsigned, ["bob"])
        self.assertEqual(len(problems), 1)
        self.check(True, "ada", commits, [changed("a.c", 200)],
                   block("bob"), block("ada") + "\n" + block("bob"), ALLOW)

    def test_the_opener_has_to_sign_even_without_a_commit(self):
        _, _, unsigned = self.check(False, "bob", [commit("ada")], [changed("a.c", 200)],
                                    block("ada"), None, ALLOW)
        self.assertEqual(unsigned, ["bob"])

    def test_deleted_account(self):
        _, _, unsigned = self.check(False, "", [commit(None)], [changed("a.c", 200)],
                                    None, None, ALLOW)
        self.assertEqual(unsigned, ["ghost"])

    def test_signature_only_pull_request_passes(self):
        # How a co-author signs: a pull request of their own that adds their block
        self.check(True, "bob", [commit("bob")], [signature_file(added="\n" + block("bob"))],
                   block("ada"), block("ada") + "\n" + block("bob"), ALLOW)

    # --- changes to the signature file -------------------------------------
    def test_removing_a_signature_fails_whatever_the_size(self):
        files = [signature_file(added=block("ada"), removed=block("bob"))]
        _, problems, unsigned = self.check(False, "ada", [commit("ada")], files,
                                           block("bob"), block("ada"), ALLOW)
        self.assertIn("removes the signature of @bob", problems[0])
        self.assertEqual(unsigned, [])

    def test_deleting_or_renaming_the_file_fails(self):
        for f in (changed(cla_check.SIGNATURE_FILE, 0, 3, status="removed"),
                  changed("old-signatures.txt", 0, 0, status="renamed",
                          previous_filename=cla_check.SIGNATURE_FILE)):
            _, problems, _ = self.check(False, "ada", [commit("ada")], [f], block("bob"), None, ALLOW)
            self.assertIn("@bob", problems[0])

    def test_only_the_openers_signature_can_be_added(self):
        # carol has no commit here; bob has one, but its author field proves nothing
        files = [changed("a.c", 200),
                 signature_file(added=block("ada") + block("bob") + block("carol"))]
        _, problems, _ = self.check(False, "ada", [commit("ada"), commit("bob")], files,
                                    None, block("ada") + block("bob") + block("carol"), ALLOW)
        self.assertEqual(len(problems), 1)
        self.assertIn("adds a signature for @bob, @carol.", problems[0])
        self.assertIn("(@ada)", problems[0])

    def test_signature_file_change_without_a_diff_fails(self):
        _, problems, _ = self.check(False, "ada", [commit("ada")],
                                    [changed(cla_check.SIGNATURE_FILE, 9000)],
                                    None, block("ada"), ALLOW)
        self.assertIn("too large", problems[0])


class FakeApi:
    """Stands in for cla_check.Api: one pull request, #7, opened by ada."""
    signed = True

    def __init__(self, *_):
        pass

    def get(self, path):
        return PR if path == "/repos/o/r/pulls/7" else None

    def get_all(self, path):
        return {"/repos/o/r/pulls/7/commits": [commit("ada")],
                "/repos/o/r/pulls/7/files": [changed("a.c", 200)]}[path]

    def file_text(self, repo, path, ref):
        assert (repo, path) == ("o/r", cla_check.SIGNATURE_FILE)
        return {"base-sha": None, "head-sha": block("ada") if self.signed else None}[ref]


PR = {"number": 7, "user": {"login": "ada"}, "base": {"sha": "base-sha"}, "head": {"sha": "head-sha"}}


class Main(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)
        self.real_api, self.real_stdout = cla_check.Api, sys.stdout
        cla_check.Api, sys.stdout = FakeApi, io.StringIO()
        FakeApi.signed = True

    def tearDown(self):
        cla_check.Api, sys.stdout = self.real_api, self.real_stdout

    def env(self, **more):
        return dict(GITHUB_REPOSITORY="o/r", CLA_ALLOWLIST=",".join(ALLOW),
                    GITHUB_STEP_SUMMARY=os.path.join(self.tmp, "summary.md"), **more)

    def pull_request_event(self):
        path = os.path.join(self.tmp, "event.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump({"action": "opened", "pull_request": PR}, f)
        return self.env(GITHUB_EVENT_NAME="pull_request", GITHUB_EVENT_PATH=path)

    def test_pull_request_event_signed(self):
        self.assertEqual(cla_check.main(self.pull_request_event()), 0)
        self.assertIn("pull request #7: passed: signed by @ada", sys.stdout.getvalue())

    def test_pull_request_event_unsigned(self):
        FakeApi.signed = False
        self.assertEqual(cla_check.main(self.pull_request_event()), 1)
        out = sys.stdout.getvalue()
        self.assertIn("::error title=CLA::@ada has not signed the CLA", out)
        self.assertIn('"ada" "$(date +%F)" >> CLA_SIGNED.txt', out)
        with open(os.path.join(self.tmp, "summary.md"), encoding="utf-8") as f:
            summary = f.read()
        self.assertIn("FAILED: 200 changed lines need a signed CLA", summary)
        self.assertIn(">> CLA_SIGNED.txt", summary)

    def test_manual_run(self):
        self.assertEqual(cla_check.main(self.env(GITHUB_EVENT_NAME="workflow_dispatch", CLA_PR="#7")), 0)

    def test_manual_run_with_a_bad_number(self):
        for bad in ("", "seven", "8", "7; rm -rf /"):
            self.assertEqual(cla_check.main(self.env(CLA_PR=bad)), 2, bad)


class Output(unittest.TestCase):
    def test_text_from_the_pull_request_stays_on_one_line(self):
        out = io.StringIO()
        cla_check.report(7, False, "r\n::warning::x", ["100% \r\n::error::y \u00e9"], [], out=out)
        self.assertEqual(out.getvalue().splitlines(),
                         ["CLA check for pull request #7: FAILED: r?::warning::x",
                          "::error title=CLA::100%25 ??::error::y ?"])


class Documents(unittest.TestCase):
    """CLA.md and CONTRIBUTING.md give the command this check prints."""

    def test_documents_give_the_same_command(self):
        printf = cla_check.sign_command("x").split(" \\\n")[0]
        for name in ("CLA.md", "CONTRIBUTING.md"):
            with open(os.path.join(ROOT, name), encoding="utf-8") as f:
                text = f.read()
            self.assertIn(printf, text, name)
            self.assertIn(">> " + cla_check.SIGNATURE_FILE, text, name)
            self.assertNotIn(" > " + cla_check.SIGNATURE_FILE, text, name)

    @unittest.skipUnless(shutil.which("bash") and shutil.which("git"), "needs bash and git")
    def test_the_command_writes_blocks_the_check_accepts(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        env = dict(os.environ, GIT_CONFIG_COUNT="1", GIT_CONFIG_KEY_0="user.name",
                   GIT_CONFIG_VALUE_0="Ada Lovelace")
        for login in ("ada", "Bob-B"):
            subprocess.run(["bash", "-c", cla_check.sign_command(login)], cwd=tmp, env=env, check=True)
        with open(os.path.join(tmp, cla_check.SIGNATURE_FILE), encoding="utf-8") as f:
            text = f.read()
        self.assertEqual(parse_signatures(text), {"ada", "bob-b"})
        self.assertIn("I, Ada Lovelace, " + cla_check.AGREEMENT, text)


if __name__ == "__main__":
    unittest.main()
