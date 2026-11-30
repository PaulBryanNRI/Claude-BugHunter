"""Skill content tells an agent what to install and run, on a hunter's machine
that holds bug-bounty tokens and session cookies. A `pip install <name>` of a
quarantined or wrong-owner PyPI name is a supply-chain trap: whoever holds the
name gets code execution. GHSA-7r2g-4cwq-g66g (@sga95) fixed `graphql-cop`, but
the same batch also held paramspider, cloud-enum and nosqlmap, and corsy,
openredirex, msftrecon and o365spray were later re-registered by a third party.

A ban-list only catches names someone already reported, so this guard is an
ALLOW-list: every bare `pip install <name>` in skills/ must be a name whose PyPI
owner was checked against the tool's upstream author. Anything else must be
installed from the author's repo at a pinned commit (`git+https://...@<sha>`).

It also rejects floating installs (`go install ...@latest`/`@master`, GitHub
`releases/latest/download/`) so an upstream compromise can't silently change
what an agent runs."""
import os
import re
import unittest

_SKILLS = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "skills"
)

# PyPI names whose owner was verified to be the upstream author / project.
# Add a name only after checking https://pypi.org/project/<name>/ maintainers and
# its homepage against the tool's real repository.
_ALLOWED_PIP = {
    "androguard", "apkleaks", "arjun", "awscli", "clairvoyance", "ds_store",
    "frida-tools", "git-dumper", "google-play-scraper", "iphone_backup_decrypt",
    "objection", "pyjarm", "s3scanner", "semgrep", "sqlmap", "sslyze", "zizmor",
    # Prose about the 2022 PyTorch CI compromise, not an install instruction.
    "pytorch",
}

# Known-bad names, kept so a regression names the precise problem.
_BANNED_PIP = {
    "graphql-cop", "trufflehog3", "paramspider", "cloud_enum", "cloud-enum",
    "nosqlmap", "xsstrike", "secretfinder", "corsy", "openredirex", "msftrecon",
    "o365spray", "evilarc",
}

_PIP_LINE = re.compile(r"\bpip3?[ \t]+install\b([^\n`|&;#)]*)")
_FLOATING = re.compile(
    r"go install[^\n`]*@(?:latest|master|main)\b|releases/latest/download/"
)


def _skill_files():
    for root, _dirs, files in os.walk(_SKILLS):
        for f in files:
            if f.endswith((".md", ".sh", ".py")):
                yield os.path.join(root, f)


def _bare_pip_names(text):
    """Yield package names given to `pip install` directly (not -r files, git+
    URLs, local paths or flags)."""
    for m in _PIP_LINE.finditer(text):
        skip = False
        for tok in m.group(1).split():
            tok = tok.strip("\"'\\,")
            if skip:
                skip = False
                continue
            if tok in ("-r", "--requirement", "-c", "--constraint", "-e", "--editable"):
                skip = True
                continue
            if not tok or tok.startswith("-") or tok.startswith("git+") or tok == "." or "/" in tok:
                continue
            yield re.split(r"[<>=!~\[]", tok, maxsplit=1)[0].lower()


class SkillInstallSafetyTests(unittest.TestCase):
    def _scan(self):
        for path in _skill_files():
            with open(path, encoding="utf-8", errors="replace") as fh:
                yield os.path.relpath(path, _SKILLS), fh.read()

    def test_no_banned_pip_installs(self):
        hits = [f"{rel} -> pip install {n}"
                for rel, text in self._scan()
                for n in _bare_pip_names(text) if n in _BANNED_PIP]
        self.assertEqual(hits, [], "banned pip install name(s) in skill content:\n" + "\n".join(hits))

    def test_every_pip_install_name_is_allowlisted(self):
        hits = [f"{rel} -> pip install {n}"
                for rel, text in self._scan()
                for n in _bare_pip_names(text) if n not in _ALLOWED_PIP]
        self.assertEqual(
            hits, [],
            "unreviewed PyPI name(s) — verify the owner and add to _ALLOWED_PIP, "
            "or install from the author's repo at a pinned commit:\n" + "\n".join(hits))

    def test_no_floating_installs(self):
        hits = [f"{rel}: {m.group(0)}"
                for rel, text in self._scan()
                for m in _FLOATING.finditer(text)]
        self.assertEqual(hits, [], "unpinned install(s) in skill content:\n" + "\n".join(hits))

    def test_parser_catches_the_original_bug(self):
        self.assertIn("graphql-cop", list(_bare_pip_names("pip install graphql-cop")))
        self.assertEqual(list(_bare_pip_names("pip install -r graphql-cop/requirements.txt")), [])
        self.assertEqual(list(_bare_pip_names('pip3 install "git+https://github.com/x/y@abc"')), [])
        self.assertEqual(list(_bare_pip_names("pip3 install --break-system-packages corsy==1.0")), ["corsy"])


if __name__ == "__main__":
    unittest.main()
