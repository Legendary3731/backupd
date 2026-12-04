"""Vecteur de référence du README : tout client (backupctl, portail) doit le retrouver."""

import security

SECRET = "backup_0123456789abcdef"
ARGS = ("2001", "POST", "/backups", "", "1764835200", "0123456789abcdef0123456789abcdef", b"")


def test_chaine_canonique():
    assert security.canonical_request(*ARGS) == (
        "BACKUPD-HMAC-SHA256\n2001\nPOST\n/backups\n\n1764835200\n"
        "0123456789abcdef0123456789abcdef\n"
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    )


def test_methode_en_majuscules():
    lower = ("2001", "post") + ARGS[2:]
    assert security.canonical_request(*lower) == security.canonical_request(*ARGS)


def test_signature():
    signature = security.sign(SECRET, security.canonical_request(*ARGS))
    assert signature == "7efcb1d177c07167124c130dde7a150005ab68ae85e79921068e459344ba4baf"
