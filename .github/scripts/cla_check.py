#!/usr/bin/env python3
"""CLA check for pull requests: looks for the signature CLA.md asks for.

A pull request passes when one of these holds:

  * the account that opened it and every account with a commit in it are on
    the allowlist (the maintainer and the bots);
  * it changes at most TRIVIAL_MAX lines, not counting CLA_SIGNED.txt
    (CLA.md: changes exceeding 10 lines need a signed CLA);
  * each of those accounts that is not on the allowlist has a signature
    block in CLA_SIGNED.txt, on the base branch or added by the pull request:

        I, Full Name, agree to the terms of the PQ-TLS Server Contributor License Agreement.
        GitHub Username: login
        Date: YYYY-MM-DD

The account that opened the pull request always counts, because the author
of a commit is whatever its e-mail address says: commits "by" an allowlisted
account must not exempt anyone, and commits that GitHub cannot link to an
account are the opener's. For the same reason a pull request can add only
the signature of the account that opened it, and cannot remove one. Pull
requests opened by an allowlisted account may change the file freely.

The script only reads the pull request through the GitHub API, so a
read-only token is enough (.github/workflows/cla.yml).

Environment: GITHUB_REPOSITORY, GITHUB_TOKEN, CLA_ALLOWLIST (comma-separated
logins), GITHUB_EVENT_NAME and GITHUB_EVENT_PATH (pull_request events) or
CLA_PR (a pull request number, manual runs), GITHUB_API_URL,
GITHUB_STEP_SUMMARY.
"""

import base64
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

SIGNATURE_FILE = "CLA_SIGNED.txt"
TRIVIAL_MAX = 10
AGREEMENT = "agree to the terms of the PQ-TLS Server Contributor License Agreement."

_STATEMENT_RE = re.compile(r"I, (.+), " + re.escape(AGREEMENT))
_USERNAME_RE = re.compile(r"GitHub Username:\s*@?([A-Za-z0-9][A-Za-z0-9-]{0,38})", re.I)
_DATE_RE = re.compile(r"Date:\s*\d{4}-\d{2}-\d{2}")


# --------------------------------------------------------------------------
# Signature file
# --------------------------------------------------------------------------

def parse_signatures(text):
    """Logins (lower case) with a complete signature block in @text.

    A block is the statement line, the "GitHub Username:" line and the
    "Date:" line, in that order; blank lines are ignored. A statement whose
    name is missing or still a [PLACEHOLDER] does not count.
    """
    lines = [ln.strip() for ln in (text or "").splitlines() if ln.strip()]
    signed = set()
    for i in range(1, len(lines) - 1):
        user = _USERNAME_RE.fullmatch(lines[i])
        statement = _STATEMENT_RE.fullmatch(lines[i - 1])
        if not user or not statement or not _DATE_RE.fullmatch(lines[i + 1]):
            continue
        name = statement.group(1).strip()
        if name and "[" not in name and "]" not in name:
            signed.add(user.group(1).lower())
    return signed


def patch_usernames(patch):
    """(added, removed): logins on the "GitHub Username:" lines a diff adds and removes."""
    added, removed = set(), set()
    for line in (patch or "").splitlines():
        if line[:1] not in ("+", "-") or line.startswith(("+++", "---")):
            continue
        user = _USERNAME_RE.fullmatch(line[1:].strip())
        if user:
            (added if line[0] == "+" else removed).add(user.group(1).lower())
    return added - removed, removed - added


# --------------------------------------------------------------------------
# Decision
# --------------------------------------------------------------------------

def evaluate(opener, commits, files, base_text, head_text, allowlist):
    """Decide whether a pull request meets the CLA requirement.

    opener     login of the account that opened the pull request
    commits    items of GET /pulls/N/commits
    files      items of GET /pulls/N/files
    base_text  CLA_SIGNED.txt on the base branch (None if absent)
    head_text  CLA_SIGNED.txt at the pull request's head (None if absent)
    allowlist  logins that never need to sign

    Returns (ok, reason, problems, unsigned): reason is one line, problems
    says what to fix and unsigned lists the logins that still have to sign.
    """
    allow = {a.lower() for a in allowlist}
    opener = opener or "ghost"         # GitHub's name for a deleted account
    accounts = {opener.lower(): opener}                # lower case -> as GitHub spells it
    for c in commits:
        login = (c.get("author") or {}).get("login")
        if login:
            accounts.setdefault(login.lower(), login)

    required = sorted(a for a in accounts if a not in allow)
    if not required:
        return True, "opened by an allowlisted account, with no commits by other accounts", [], []

    size = 0
    added, removed, no_diff, problems = set(), set(), False, []
    base_signed, head_signed = parse_signatures(base_text), parse_signatures(head_text)
    for f in files:
        if SIGNATURE_FILE not in (f.get("filename"), f.get("previous_filename")):
            size += int(f.get("additions", 0)) + int(f.get("deletions", 0))
        elif f.get("status") == "removed" or f.get("filename") != SIGNATURE_FILE:
            removed = set(base_signed)                     # deleted or renamed away
        elif "patch" in f:
            added, removed = patch_usernames(f["patch"])
        else:
            no_diff = True

    if opener.lower() not in allow:
        if no_diff:
            problems.append("GitHub gives no diff for the change to %s (too large, or "
                            "not text), so it cannot be checked." % SIGNATURE_FILE)
        if removed:
            problems.append("This pull request removes the signature of %s from %s. Keep "
                            "the signatures the file has and add yours at its end."
                            % (_logins(removed), SIGNATURE_FILE))
        if added - {opener.lower()}:
            problems.append("This pull request adds a signature for %s. A pull request can "
                            "add only the signature of the account that opened it (@%s): "
                            "everyone signs in a pull request of their own."
                            % (_logins(added - {opener.lower()}), opener))
    if problems:
        return False, "%s is changed in a way the check does not accept" % SIGNATURE_FILE, problems, []

    if size <= TRIVIAL_MAX:
        return True, ("%d changed line(s): changes of up to %d lines need no signed CLA"
                      % (size, TRIVIAL_MAX)), [], []

    unsigned = [accounts[a] for a in required if a not in base_signed | head_signed]
    if unsigned:
        problems = ["@%s has not signed the CLA (CLA.md, \"How to Sign\")." % u for u in unsigned]
        return False, "%d changed lines need a signed CLA" % size, problems, unsigned
    return True, "signed by %s" % _logins(required, accounts), [], []


def _logins(logins, spelling=None):
    return ", ".join("@" + (spelling or {}).get(u, u) for u in sorted(logins))


def sign_command(login):
    """The command of CLA.md, "How to Sign", with the login filled in."""
    return ("printf '\\nI, %%s, %s\\nGitHub Username: %%s\\nDate: %%s\\n' \\\n"
            "    \"$(git config user.name)\" \"%s\" \"$(date +%%F)\" >> %s"
            % (AGREEMENT, login, SIGNATURE_FILE))


# --------------------------------------------------------------------------
# GitHub API (read only)
# --------------------------------------------------------------------------

class Api:
    def __init__(self, token, base_url):
        self.token = token
        self.base_url = base_url.rstrip("/")

    def get(self, path):
        """Parsed JSON of GET @path, or None on 404."""
        req = urllib.request.Request(self.base_url + path, headers={
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "cla-check",
        })
        if self.token:
            req.add_header("Authorization", "Bearer " + self.token)
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
            raise

    def get_all(self, path):
        items = []
        for page in range(1, 31):              # GitHub lists at most 3000 files
            chunk = self.get("%s?per_page=100&page=%d" % (path, page)) or []
            items.extend(chunk)
            if len(chunk) < 100:
                break
        return items

    def file_text(self, repo, path, ref):
        """Contents of @path at commit @ref, or None if it is not there."""
        data = self.get("/repos/%s/contents/%s?ref=%s"
                        % (repo, urllib.parse.quote(path), urllib.parse.quote(ref, safe="")))
        if not isinstance(data, dict) or data.get("type") != "file":
            return None
        return base64.b64decode(data.get("content", "")).decode("utf-8", errors="replace")


def check_pull_request(api, repo, pr, allowlist):
    """evaluate() for the pull request @pr (the API's pull request object)."""
    pulls = "/repos/%s/pulls/%d" % (repo, pr["number"])
    return evaluate((pr.get("user") or {}).get("login") or "",
                    api.get_all(pulls + "/commits"),
                    api.get_all(pulls + "/files"),
                    api.file_text(repo, SIGNATURE_FILE, pr["base"]["sha"]),
                    api.file_text(repo, SIGNATURE_FILE, pr["head"]["sha"]),
                    allowlist)


# --------------------------------------------------------------------------
# Output
# --------------------------------------------------------------------------

def _plain(text):
    """One line of printable ASCII, safe as workflow-command data."""
    return "".join(ch if 32 <= ord(ch) < 127 else "?" for ch in str(text)).replace("%", "%25")


def report(number, ok, reason, problems, unsigned, summary_path=None, out=None):
    out = out or sys.stdout
    head = _plain("CLA check for pull request #%d: %s: %s"
                  % (number, "passed" if ok else "FAILED", reason))
    print(head, file=out)
    for p in problems:
        print("::error title=CLA::" + _plain(p), file=out)
    how = ""
    if unsigned:
        how = ("To sign: read CLA.md, then run this in your clone and commit %s with "
               "your change:\n\n" % SIGNATURE_FILE
               + "\n\n".join(sign_command(u) for u in unsigned) + "\n")
        print("\n" + how, file=out)
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as f:
            f.write("### %s\n\n" % head)
            f.writelines("- %s\n" % _plain(p) for p in problems)
            if how:
                f.write("\n```\n%s```\n" % how)


def main(env=None):
    env = os.environ if env is None else env
    repo = env.get("GITHUB_REPOSITORY", "")
    allowlist = [a.strip() for a in env.get("CLA_ALLOWLIST", "").split(",") if a.strip()]
    api = Api(env.get("GITHUB_TOKEN", ""), env.get("GITHUB_API_URL") or "https://api.github.com")
    try:
        if env.get("GITHUB_EVENT_NAME") == "pull_request":
            with open(env["GITHUB_EVENT_PATH"], encoding="utf-8") as f:
                pr = json.load(f)["pull_request"]
        else:
            number = env.get("CLA_PR", "").strip().lstrip("#")
            pr = api.get("/repos/%s/pulls/%s" % (repo, number)) if number.isdigit() else None
            if pr is None:
                print("::error title=CLA::" + _plain("CLA_PR must be the number of a pull "
                                                     "request in %s, not '%s'" % (repo, number)))
                return 2
        result = check_pull_request(api, repo, pr, allowlist)
    except (urllib.error.URLError, OSError) as e:
        print("::error title=CLA::" + _plain("could not read the pull request from the "
                                             "GitHub API: %s" % e))
        return 2
    report(pr["number"], *result, summary_path=env.get("GITHUB_STEP_SUMMARY"))
    return 0 if result[0] else 1


if __name__ == "__main__":
    sys.exit(main())
