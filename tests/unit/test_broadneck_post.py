"""Broadneck Post regression checks pinned by the live Blue Team Ladder.

The generic corpus contract covers layout and compilation; these are the
box-specific invariants the first live field exposed.
"""
import os

import yaml

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SCENARIO = os.path.join(REPO, "boxes", "broadneck-post", "scenario.yaml")


def _parsed():
    with open(SCENARIO, encoding="utf-8") as f:
        return yaml.safe_load(f)


def test_cold_start_probes_have_timeout_headroom():
    """A cold postfix pays ~7s of TLS/DH init before it answers.

    The default 5s check budget turns that into a false negative. The SMTP
    greeting, submission handshake, and domain/doveadm probe must all have
    at least 15 seconds.
    """
    checks = {c["id"]: c for c in _parsed()["checks"]}
    for check_id in ("smtp_listener_answers", "submission_auth_required",
                     "local_domain_configured"):
        assert checks[check_id].get("timeout_s", 5.0) >= 15, check_id


def test_ranked_services_are_the_four_mail_doors():
    """The ranked target scores the four doors the sabotage shut."""
    ranked = _parsed()["ranked"]
    services = {s["id"]: s for s in ranked["services"]}
    assert set(services) == {"smtp", "submission", "imaps", "pop3s"}
    assert {s["collect"]["port"] for s in services.values()} == {25, 587, 993, 995}
    assert all(s["type"] == "tcp_port" for s in services.values())


def test_guess_count_matches_the_replay():
    """The failed-login ledger and its forensics answer cannot drift."""
    replay = open(os.path.join(
        REPO, "boxes", "broadneck-post", "assets", "prep",
        "80-redtag-replay.py"), encoding="utf-8").read()
    block = replay[replay.index("attempts = ["):]
    block = block[:block.index("]") + 1]
    failures = block.count(", False")
    assert failures == 4, block
    fq = next(q for q in _parsed()["forensics"] if q["id"] == "fq-guess-count")
    assert str(fq["answer"]) == str(failures)


# --- the answer key must be runnable ----------------------------------------
# The 2026-11 full-field run proved these walkthroughs by executing them on a
# fresh clone. Each assertion below pins a step whose absence costs a player
# the whole mail stack -- they are content, not code, so nothing else can
# catch a regression.

def _solutions():
    return {c["id"]: c.get("solution", "") for c in _parsed()["checks"]}


def test_postfix_restore_creates_main_cf_before_postconf():
    """`postconf -e` edits main.cf; it never creates one.

    The walkthrough used to claim otherwise, and on Debian 13 every
    `postconf -e` then dies with "open /etc/postfix/main.cf for reading".
    """
    text = _solutions()["postfix_config_restored"]
    assert "touch /etc/postfix/main.cf" in text
    # the touch must precede the first postconf -e
    assert text.index("touch /etc/postfix/main.cf") < text.index("postconf -e")


def test_postfix_restore_recovers_the_package_manifest():
    """Without postfix-files, postfix cannot start (queue dirs are gone)."""
    text = _solutions()["postfix_config_restored"]
    assert "postfix-files" in text
    assert "dpkg -x" in text  # the .deb is the only place it still exists


def test_dovecot_walkthrough_uses_the_2_4_language():
    """Debian 13 ships dovecot 2.4: 2.3 syntax fails to start."""
    text = _solutions()["dovecot_config_restored"]
    lines = text.splitlines()
    start = next(i for i, l in enumerate(lines)
                 if "cat > /etc/dovecot/dovecot.conf" in l)
    end = next(i for i in range(start + 1, len(lines))
               if lines[i].strip() == "EOF")
    block = "\n".join(lines[start:end])
    assert "dovecot_storage_version" in block      # mandatory in 2.4
    assert "mail_driver" in block                  # 2.4 replaced mail_location
    assert "mail_location" not in block
    assert "passdb pam" in block                   # 2.4 names the block by driver
    assert "passdb { driver = pam }" not in block


def test_submission_walkthrough_includes_the_service_overrides():
    """The dist file's submission block is commented out IN FULL.

    Uncommenting only the first line yields a bare smtpd that relays
    anonymously on 587 -- the exact hole the check exists to close.
    """
    text = _solutions()["submission_listener_up"]
    for line in ("-o smtpd_tls_security_level=encrypt",
                 "-o smtpd_sasl_auth_enable=yes",
                 "-o smtpd_client_restrictions=permit_sasl_authenticated,reject"):
        assert line in text, line


def test_forensics_home_belongs_to_the_player():
    """A root-owned Desktop makes `huitz forensics N "x"` need sudo."""
    prep = open(os.path.join(
        REPO, "boxes", "broadneck-post", "assets", "prep",
        "02-accounts.sh"), encoding="utf-8").read()
    line = next(l for l in prep.splitlines()
                if "Desktop" in l and l.strip().startswith("install -d"))
    assert "-o postmaster -g postmaster" in line, line

