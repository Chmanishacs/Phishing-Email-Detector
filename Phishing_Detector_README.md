# Phishing Email Detector

An email can say “Course Office” at the top and still send your reply somewhere unexpected. This Python project helps you spot details like that before you act on a message. It reads a saved email, gives it a score from 0 to 100, and shows which warning signs contributed points. Everything runs on your computer.

## Run the demo

You need Python 3.10 or newer. The project uses Python’s built-in libraries, so there are no extra packages to install.

1. Unzip `Phishing_Email_Detector_Class_Project.zip`.
2. Open a terminal in the `Phishing_Email_Detector` folder. You should see `phishing_detector.py` and the `samples` folder together.
3. Run the command for your computer.

| macOS or Linux | Windows |
| --- | --- |
| `python3 phishing_detector.py --demo` | `py phishing_detector.py --demo` |

The terminal prints one result per email. Open the text files in `results/` to read the full reports. Running the demo again refreshes those three files.

## Results from the three sample emails

| Email | Score | Result | Why it received that score |
| --- | ---: | --- | --- |
| Workshop schedule | 0/100 | Lower risk | The workshop link stays on the campus domain, and none of the eight rules match. |
| Student information | 40/100 | Needs review | Replies go to a different domain (+25), and the link goes outside the campus domain (+15). |
| Urgent account warning | 100/100 | Likely phishing | Six signs add up to 120 points. They include a password request, a threat of account suspension, and an HTTP link to a numeric IP address. The displayed score stops at 100. |

## Check one email and save its report

An `.eml` file holds the original message, including its sender, subject, and body. The detector accepts one file up to 1 MB (1,000,000 bytes). To print the report for the student information sample, run:

```sh
python3 phishing_detector.py samples/02_needs_review.eml
```

To save that report in the current folder, run:

```sh
python3 phishing_detector.py samples/02_needs_review.eml --output review.txt
```

On Windows, use `py` in place of `python3`. To check your own saved email, replace the sample path with your file path. Put the path in quotes if it contains spaces.

## How the detector works

Python’s `email` library reads the headers and the message body. The `From` header shows the stated sender. The optional `Reply-To` header tells your mail app where a reply should go. The detector compares their domains, the parts after the `@` sign.

Next, the program uses a regular expression to find web addresses written in plain text. For HTML emails, it also reads the destination behind links and buttons. It checks the addresses without opening any websites. The report displays links in a form such as `hxxps[:]//campus[.]example/events` to discourage accidental clicks.

| Warning sign | Points |
| --- | ---: |
| The sender address has no usable domain. | 20 |
| The reply domain differs from the sender domain. | 25 |
| A link uses unencrypted HTTP. | 10 |
| A link leads outside the sender’s domain and its subdomains. | 15 |
| A link uses a numeric IP address as its host. | 35 |
| A link includes a username before the host, which can make the destination hard to spot. | 20 |
| The subject or body contains a phrase such as “urgent” or “will be suspended.” | 15 |
| The subject or body contains a phrase such as “enter your password” or “verify your account.” | 20 |

Each rule adds points once per email, even if the same phrase or link appears several times. Scores of **0–29** mean **Lower risk**, **30–69** mean **Needs review**, and **70–100** mean **Likely phishing**.

## Try changing one detail

Make a copy of `samples/02_needs_review.eml` named `samples/reply_test.eml`. Open the copy in a text editor. On the `Reply-To` line, change `assistance@forms.example` to `assistance@campus.example`. Save it and run:

```sh
python3 phishing_detector.py samples/reply_test.eml
```

The score drops from **40 to 15**. The reply now goes to the sender’s domain, so the 25-point warning disappears. The link still points to `student-portal.example`, which accounts for the remaining 15 points.

## What the score can tell you

Use the score to decide which emails to review first. A school may use an outside forms service for a real survey, and a harmful message may use calm wording. Even a score of zero means only that the program found none of its eight warning signs. It skips attachments and cannot verify who actually sent an email. If a request seems unusual, check it through a school contact you already know.

The three fictional emails demonstrate how the rules behave. To measure real-world accuracy or compare the rules with a future machine-learning model, you would need a larger set of independently labeled emails.

## Project files

| File or folder | What you’ll find |
| --- | --- |
| `phishing_detector.py` | The Python code that reads messages, scores them, and writes reports. |
| `samples/` | The three fictional emails you can inspect or copy for an experiment. |
| `results/` | One text report per sample, including the points for each warning. |
| `Phishing_Email_Detector_Presentation.pptx` | Slides explaining the design, scoring rules, and test results. |
| `Phishing_Incident_Response.pdf` | Five answers about how a student and campus IT could respond to a phishing email. |
