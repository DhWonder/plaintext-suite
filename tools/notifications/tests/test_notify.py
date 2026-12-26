#!/usr/bin/env python3
"""Tests for notify.py: reading settings, building the email, and keeping
the mail password out of anything printed. Nothing is sent: the send paths
are replaced with a recorder."""

import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

import notify  # noqa: E402

failures = 0
PASSWORD = "correct-horse-not-a-real-password"


def check(name, ok):
    global failures
    print("  %-64s %s" % (name, "ok" if ok else "FAILED"))
    if not ok:
        failures += 1


def write(path, text, mode=0o600):
    with open(path, "w") as fh:
        fh.write(text)
    os.chmod(path, mode)


def main():
    work = tempfile.mkdtemp(prefix="notify-test-")
    conf = os.path.join(work, "notify.conf")
    state = os.path.join(work, "state.json")
    write(conf, "# comment\n"
                "to = alerts@example.com\n"
                "from = suite@example.com\n"
                "smtp_host = smtp.example.com\n"
                "smtp-user = suite\n"
                "smtp_password = %s\n"
                "this line is broken\n" % PASSWORD)

    print("Settings")
    settings, notes = notify.read_config(conf)
    check("settings are read", settings.get("to") == "alerts@example.com")
    check("dashes in a key become underscores", settings.get("smtp_user") == "suite")
    check("a broken line is reported", any("not a setting" in n for n in notes))
    check("a 0600 file with a password is not called out",
          not any("other users" in n for n in notes))
    os.chmod(conf, 0o644)
    _, notes = notify.read_config(conf)
    check("a world readable password file is called out",
          any("other users" in n for n in notes))
    os.chmod(conf, 0o600)
    missing, notes = notify.read_config(os.path.join(work, "nope.conf"))
    check("a missing file gives no settings and says so",
          missing == {} and any("no settings file" in n for n in notes))

    print("\nOff unless asked for")
    off = notify.Notifier("backup-checker", enabled=False, config=conf, state_path=state)
    check("without --notify it is not available", not off.available)
    result = off.send("subject", ["line"])
    check("and send() reports that instead of sending", not result.sent)

    n = notify.Notifier("backup-checker", enabled=True, config=conf, state_path=state)
    check("with settings and --notify it is available", n.available)

    print("\nThe password stays hidden")
    check("describe() never prints the password", PASSWORD not in n.describe())
    check("describe() says who is emailed", "alerts@example.com" in n.describe())

    print("\nThe message")
    msg = n.build_message("backup warning", ["Verdict: the backup shrank."],
                          context={"folder": "/mnt/backup"})
    body = msg.get_content()
    check("the subject carries the prefix", msg["Subject"].startswith("[plaintext] backup warning"))
    check("it goes to the configured address", msg["To"] == "alerts@example.com")
    check("it comes from the configured sender", msg["From"] == "suite@example.com")
    check("the body has what the tool said", "Verdict: the backup shrank." in body)
    check("the body includes the context", "/mnt/backup" in body)
    check("the body says which tool sent it and why",
          "backup-checker" in body and "notifications are" in body)
    check("the body never contains the password", PASSWORD not in body)
    check("it is marked as automatic", msg["Auto-Submitted"] == "auto-generated")
    msg = n.build_message("s", "one string\nsecond line")
    check("a single string body is split into lines", "second line" in msg.get_content())

    print("\nSending, without sending")
    sent = []
    n._send_smtp = lambda message: sent.append(message)
    n._send_sendmail = lambda message: sent.append(message)
    r1 = n.send("backup warning", ["x"], key="backup:/mnt/backup")
    r2 = n.send("backup warning", ["x"], key="backup:/mnt/backup")
    check("the first alert is sent", r1.sent and len(sent) == 1)
    check("the same alert is held back the second time", not r2.sent and len(sent) == 1)

    def broken(message):
        raise OSError("mail server down")
    n._send_smtp = broken
    r3 = n.send("other", ["y"], key="other")
    check("a broken sender reports instead of raising", not r3.ok and "could not send" in r3.detail)

    print()
    for name in os.listdir(work):
        os.remove(os.path.join(work, name))
    os.rmdir(work)
    if failures:
        print("%d checks failed." % failures)
        return 1
    print("All notification checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
