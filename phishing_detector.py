"""
Phishing Email Detector
=======================
Reads an email and gives it a risk score from 0 (safe) to 100 (very risky).

The score comes from two parts that work together:
  1. RULES: simple checks for well-known phishing tricks. Each trick adds points.
  2. MODEL: a machine learning model that learns, from example emails, which
     words and signals usually appear in phishing emails.

Final score = half of the rule points + half of the model's phishing chance.
A score of 50 or more means PHISHING.

How to run (from this folder):
  python phishing_detector.py demo           # test the model and check 2 examples
  python phishing_detector.py scan FILE.eml  # check your own email file
"""

import random
import re
import sys
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import parseaddr

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import precision_recall_fscore_support
from sklearn.model_selection import train_test_split
from sklearn.pipeline import make_pipeline

FLAG_AT = 50  # a final score of this or more means PHISHING

# Each rule: name -> (points, reason shown to the user)
RULES = {
    "reply_to_different": (25, "Replies go to a different address than the sender"),
    "ip_link": (25, "A link points to a raw IP address"),
    "link_text_lies": (30, "A link shows one website name but goes to another site"),
    "brand_copy": (25, "A web address copies a well-known brand name"),
    "short_link": (10, "A link uses a URL shortener that hides the real site"),
    "urgent_words": (10, "Pressure or urgent wording"),
    "asks_for_password": (15, "Asks for a password, login code or payment"),
    "risky_attachment": (30, "Attachment type can run code on your computer"),
    "failed_sender_check": (20, "Failed an SPF, DKIM or DMARC sender check"),
    "generic_greeting": (5, "Generic greeting instead of your name"),
}

BRANDS = ["paypal", "microsoft", "apple", "amazon", "netflix", "dropbox", "docusign", "chase", "google"]
SHORTENERS = ["bit.ly", "tinyurl.com", "t.co", "goo.gl"]
RISKY_FILES = (".exe", ".scr", ".js", ".vbs", ".bat", ".docm", ".xlsm")
LOOKALIKE_LETTERS = str.maketrans("013", "ole")  # turns paypa1 into paypal

URGENT_RE = re.compile(r"urgent|immediately|final warning|within 24 hours|expires soon|"
                       r"account will be suspended", re.I)
PASSWORD_RE = re.compile(r"(enter|confirm|verify|re-?enter|update) (your )?"
                         r"(password|login|pin|account details)|gift cards?|send payment|wire transfer", re.I)
GREETING_RE = re.compile(r"dear (customer|user|account holder|member)", re.I)
LINK_RE = re.compile(r"https?://[^\s\"'<>]+", re.I)
HTML_LINK_RE = re.compile(r'<a\s[^>]*href="([^"]+)"[^>]*>(.*?)</a>', re.I | re.S)
TAG_RE = re.compile(r"<[^>]+>")


# ---------- Step 1: read the email ----------

def full_host(text):
    """'https://Mail.PayPal.com/login' -> 'mail.paypal.com'"""
    text = text.split("@")[-1]
    return re.sub(r"^https?://", "", text).split("/")[0].split(":")[0].lower()


def main_domain(text):
    """'mail.paypal.com' -> 'paypal.com'"""
    return ".".join(full_host(text).split(".")[-2:])


def copies_brand(host):
    """True if the host contains a brand name but is not that brand's real site."""
    host = host.translate(LOOKALIKE_LETTERS)
    words = re.split(r"[.-]", host)
    return any(brand in words and main_domain(host) != brand + ".com" for brand in BRANDS)


def analyse(raw):
    """Read one email and measure its warning signs."""
    msg = BytesParser(policy=policy.default).parsebytes(raw)
    sender = main_domain(parseaddr(str(msg["From"] or ""))[1])
    reply_to = main_domain(parseaddr(str(msg["Reply-To"] or ""))[1])
    subject = str(msg["Subject"] or "")
    auth = str(msg["Authentication-Results"] or "")

    plain, html, files = "", "", []
    for part in msg.walk():
        if part.is_multipart():
            continue
        if part.get_filename():
            files.append(part.get_filename().lower())
        elif part.get_content_type() == "text/plain":
            plain += part.get_content() + "\n"
        elif part.get_content_type() == "text/html":
            html += part.get_content() + "\n"

    text = subject + "\n" + plain + " " + TAG_RE.sub(" ", html)
    links = list(dict.fromkeys(LINK_RE.findall(plain + " " + html)))
    html_links = [(href, TAG_RE.sub("", shown).strip()) for href, shown in HTML_LINK_RE.findall(html)]
    hosts = [full_host(link) for link in links]

    signals = {
        "reply_to_different": bool(reply_to) and reply_to != sender,
        "ip_link": any(re.fullmatch(r"\d+\.\d+\.\d+\.\d+", host) for host in hosts),
        "link_text_lies": any(
            re.fullmatch(r"(www\.)?[\w-]+(\.[\w-]+)+(/\S*)?", shown)
            and main_domain(shown) != main_domain(href)
            for href, shown in html_links
        ),
        "brand_copy": any(copies_brand(host) for host in hosts + [sender]),
        "short_link": any(main_domain(host) in SHORTENERS for host in hosts),
        "urgent_words": bool(URGENT_RE.search(text)),
        "asks_for_password": bool(PASSWORD_RE.search(text)),
        "risky_attachment": any(name.endswith(RISKY_FILES) for name in files),
        "failed_sender_check": bool(re.search(r"=(fail|permerror)", auth, re.I)),
        "generic_greeting": bool(GREETING_RE.search(text)),
    }

    # The model reads the words, the link addresses, and the warning signs as words too.
    signal_words = " ".join("sig_" + name for name, on in signals.items() if on)
    return {
        "signals": signals,
        "text": text + " " + " ".join(hosts) + " " + signal_words,
        "links": links,
    }


# ---------- Step 2: rules ----------

def rule_score(signals):
    """Add up the points for each warning sign (capped at 100) and list the reasons."""
    points = sum(RULES[name][0] for name, on in signals.items() if on)
    reasons = [RULES[name][1] for name, on in signals.items() if on]
    return min(points, 100), reasons


# ---------- Step 3: machine learning model ----------

def new_model():
    """Turns words into numbers (TF-IDF), then learns which words mean phishing."""
    return make_pipeline(
        TfidfVectorizer(ngram_range=(1, 2), min_df=2, stop_words="english"),
        LogisticRegression(max_iter=1000, class_weight="balanced"),
    )


def score_email(raw, model):
    """Final score = half the rule points + half the model's phishing chance."""
    result = analyse(raw)
    points, reasons = rule_score(result["signals"])
    chance = model.predict_proba([result["text"]])[0][1]
    score = round(0.5 * points + 0.5 * 100 * chance)
    return {"score": score, "rule_points": points, "chance": chance,
            "reasons": reasons, "links": result["links"]}


# ---------- Practice emails (made up, so no real site is involved) ----------

NAMES = ["Sam", "Priya", "Marco", "Lena", "Omar", "Grace"]

LEGIT = [
    ("news@maple-bakery.example", "This week at Maple Bakery",
     "Hi {name}, we have sourdough and apple pie this week. "
     "Unsubscribe: https://maple-bakery.example/unsubscribe"),
    ("jordan@project-team.example", "Reminder: project review at 3pm",
     "Hi {name}, the project review starts at 3pm in room 4B. See you there."),
    ("billing@dentist-clinic.example", "Your receipt",
     "Hi {name}, thank you for your visit. Your receipt is attached."),
    ("security@city-library.example", "Your library password was changed",
     "Hi {name}, the password on your library account was changed today. "
     "If this was not you, contact us immediately at https://city-library.example/help"),
    ("it@payroll-hr.example", "Your password expires soon",
     "Hi {name}, your network password expires in 14 days. "
     "Change it in your account settings at https://payroll-hr.example/settings"),
    ("orders@garden-shop.example", "Your order has shipped",
     "Hi {name}, your order is on the way. Track it at https://garden-shop.example/track?id={id}"),
    ("renewals@community-club.example", "Membership renewal",
     "Dear member, your membership renews on 1 January. "
     "Pay online at https://community-club.example/pay"),
]

PHISHING = [
    ("security@paypa1-secure.example", "Action required: your account is limited",
     "Dear customer, your account will be suspended within 24 hours. "
     "Verify your account at {link} and enter your password."),
    ("alerts@microsoft-mail-verify.example", "Mailbox full - urgent",
     "Hi {name}, your mailbox is full and mail will be blocked immediately. "
     "Re-enter your password here: {link}"),
    ("hr@docusign-review.example", "Please review the shared document",
     "HR has shared a document with you. Open it here to review: {link}"),
    ("no-reply@dropbox-share.example", "A file was shared with you",
     "A file was shared with you. Log in to view it: {link}"),
    ("billing@accounts-office.example", "Overdue invoice - final warning",
     "Your invoice is overdue. This is a final warning. Send payment today to avoid penalties: {link}"),
    ("support@chase-alerts.example", "Unusual sign-in blocked",
     "We blocked a sign-in to your bank account. Confirm your account details within 24 hours at {link}"),
    ("boss@mail-favor.example", "Quick favor",
     "Are you free right now? I need you to buy gift cards for a client and send me the codes today."),
]


def make_email(sender, subject, body, reply_to=None, auth=None, html=None, attachment=None):
    """Build a real email (as bytes) so the practice emails go through the same reader."""
    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = "you@your-company.example"
    msg["Subject"] = subject
    if reply_to:
        msg["Reply-To"] = reply_to
    if auth:
        msg["Authentication-Results"] = auth
    msg.set_content(body)
    if html:
        msg.add_alternative(html, subtype="html")
    if attachment:
        msg.add_attachment(b"not a real file", maintype="application",
                           subtype="octet-stream", filename=attachment)
    return msg.as_bytes()


def sample_emails(count=60, seed=7):
    """Make practice emails. Returns a list of (email bytes, label), label 1 = phishing."""
    rng = random.Random(seed)
    data = []
    for _ in range(count):
        sender, subject, body = rng.choice(LEGIT)
        raw = make_email(
            sender, subject, body.format(name=rng.choice(NAMES), id=rng.randint(1000, 9999)),
            reply_to="lists.group-mail.example" if rng.random() < 0.1 else None,
            auth="spf=pass dkim=pass dmarc=pass" if rng.random() < 0.8 else None,
        )
        data.append((raw, 0))
    for _ in range(count):
        sender, subject, body = rng.choice(PHISHING)
        roll = rng.random()
        if roll < 0.55:
            link = "https://" + sender.split("@")[1] + "/verify"
        elif roll < 0.8:
            link = f"http://203.0.113.{rng.randint(2, 254)}/login"  # documentation-only IP range
        else:
            link = f"https://bit.ly/{rng.randint(100000, 999999)}"
        raw = make_email(
            sender, subject, body.format(name=rng.choice(NAMES), link=link),
            reply_to="helpdesk@collect-mail.example" if rng.random() < 0.35 else None,
            auth=rng.choice(["spf=fail dkim=none dmarc=fail", None]),
            attachment="invoice.pdf.exe" if rng.random() < 0.2 else None,
        )
        data.append((raw, 1))
    return data


EXAMPLE_PHISHING = make_email(
    sender="PayPal Support <security@paypa1-secure.example>",
    subject="Action required: your account is limited",
    body="Dear customer, your account will be suspended within 24 hours. "
         "Enter your password to restore access.",
    reply_to="helpdesk@collect-mail.example",
    auth="mx.your-company.example; spf=fail dkim=none dmarc=fail",
    html='<p>Dear customer, verify your account here: '
         '<a href="https://paypa1-secure-login.example/verify">www.paypal.com/verify</a></p>',
)

EXAMPLE_NORMAL = make_email(
    sender="Maple Bakery <news@maple-bakery.example>",
    subject="This week at Maple Bakery",
    body="Hi Sam, this week we have sourdough and apple pie. "
         "To stop these emails: https://maple-bakery.example/unsubscribe",
    auth="mx.your-company.example; spf=pass dkim=pass dmarc=pass",
)


# ---------- Running it ----------

def train_and_test(data, seed=7):
    """Train on 75% of the emails, test on the other 25%, and print the results."""
    raws = [raw for raw, _ in data]
    labels = [label for _, label in data]
    train_raw, test_raw, train_y, test_y = train_test_split(
        raws, labels, test_size=0.25, stratify=labels, random_state=seed)

    model = new_model()
    model.fit([analyse(raw)["text"] for raw in train_raw], train_y)

    rules_flags, combined_flags = [], []
    for raw in test_raw:
        result = score_email(raw, model)
        rules_flags.append(int(result["rule_points"] >= FLAG_AT))
        combined_flags.append(int(result["score"] >= FLAG_AT))

    print(f"Practice emails: {len(data)} ({labels.count(1)} phishing, {labels.count(0)} normal)")
    print(f"Test emails the model did not train on: {len(test_y)}\n")
    print(f"{'Method':<16}{'Precision':>10}{'Recall':>8}{'F1':>7}")
    for name, flags in [("Rules only", rules_flags), ("Rules + model", combined_flags)]:
        p, r, f1, _ = precision_recall_fscore_support(test_y, flags, average="binary", zero_division=0)
        print(f"{name:<16}{p:>10.2f}{r:>8.2f}{f1:>7.2f}")
    print()
    return model


def show(name, raw, model):
    """Score one email and print the result in plain words."""
    result = score_email(raw, model)
    verdict = "PHISHING" if result["score"] >= FLAG_AT else "not flagged"
    print(f"{name}")
    print(f"  Risk score: {result['score']} / 100  ->  {verdict}")
    print(f"  Rule points: {result['rule_points']}    Model chance: {result['chance']:.0%}")
    if result["reasons"]:
        print("  Why:")
        for reason in result["reasons"]:
            print(f"    - {reason}")
    else:
        print("  Why: no warning signs found")
    for link in result["links"]:
        print(f"  Link (defanged, do not click): {link.replace('http', 'hxxp').replace('.', '[.]')}")
    print()


def main():
    if len(sys.argv) < 2 or sys.argv[1] not in ("demo", "scan"):
        print(__doc__)
        return
    if sys.argv[1] == "scan" and len(sys.argv) < 3:
        print("Please give at least one .eml file, for example:  python phishing_detector.py scan mail.eml")
        return

    model = train_and_test(sample_emails())
    if sys.argv[1] == "demo":
        show("Example 1: fake PayPal email", EXAMPLE_PHISHING, model)
        show("Example 2: normal bakery newsletter", EXAMPLE_NORMAL, model)
    else:
        for path in sys.argv[2:]:
            with open(path, "rb") as f:
                show(path, f.read(), model)


if __name__ == "__main__":
    main()
