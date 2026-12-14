# Contributor License Agreement (CLA)

Thank you for contributing to PQ-TLS Server. To ensure that the project can remain open-source while also offering commercial versions in the future, we require all contributors to sign a Contributor License Agreement.

This agreement gives the project maintainer the permission to use your contributions in both the open-source (MIT) version and any future commercial editions, while you retain ownership of your contribution.

## Types of Contributions

### Small Contributions (Trivial Changes)

Typo fixes, documentation clarifications, and minor refactors (less than 10 lines changed) are considered trivial and do not require a signed CLA.

### Substantial Contributions

Any code change, new feature, performance optimization, or bug fix exceeding 10 lines requires a signed CLA.

## How to Sign

1. Read the full CLA text below
2. Add a file named `CLA_SIGNED.txt` to the root of your pull request. Run this in your clone; it fills in your name from `git config user.name`, your GitHub username from the GitHub CLI (`gh`) and today's date (YYYY-MM-DD):

```bash
printf 'I, %s, agree to the terms of the PQ-TLS Server Contributor License Agreement.\nGitHub Username: %s\nDate: %s\n' \
    "$(git config user.name)" "$(gh api user --jq .login)" "$(date +%F)" > CLA_SIGNED.txt
cat CLA_SIGNED.txt
```

Check that the first line has your full name and the second your GitHub username (without `gh`, type the username in yourself), then commit the file with your change.

3. The project maintainer will verify this before merging your PR.

The repository also has a CLA Assistant workflow (`.github/workflows/cla.yml`) that is meant to take the signature as a pull request comment (`I have read the CLA Document and I hereby sign the CLA`), but its runs on pull requests have failed so far (checked 2026-12-14), so sign with the file.

---

## CLA Text v1.0 — May 31, 2026

### 1. Definitions

- **"You"** — the copyright owner or legal entity authorized by the copyright owner
- **"Contribution"** — any original work of authorship intentionally submitted for inclusion in PQ-TLS Server
- **"Submit"** — any form of electronic communication (pull request, email, issue comment, etc.)

### 2. Grant of Copyright License

You grant to Vamshi Krishna Doddikadi and the PQ-TLS Server project a perpetual, worldwide, non-exclusive, no-charge, royalty-free, irrevocable copyright license to reproduce, prepare derivative works of, publicly display, publicly perform, sublicense, and distribute your Contributions and any derivative works.

### 3. Grant of Patent License

You grant a perpetual, worldwide, non-exclusive, no-charge, royalty-free, irrevocable patent license to make, have made, use, offer to sell, sell, import, and transfer the Contribution.

### 4. Authority

You represent that you are legally entitled to grant the above licenses. If your employer has rights to intellectual property you create, you represent that you have obtained permission from your employer to make the Contribution.

### 5. Original Work

You represent that each Contribution is your original creation. If you include work owned by someone else, you must identify it clearly.

### 6. No Warranty

You provide your Contribution on an "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND.

### 7. Misc

This agreement is governed by the laws of India. This is the entire agreement between the parties concerning the subject matter.
