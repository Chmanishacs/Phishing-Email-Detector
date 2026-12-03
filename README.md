# Phishing Email Detector

A small Python program that reads an email and says how likely it is to be phishing.
Phishing is a fake email that tries to steal passwords, money or personal details.

## Files

- `phishing_detector.py`: the whole program (rules and machine learning in one file)
- `Phishing_Detector_Report.pdf`: the full report with the project details, the code,
  the output, and the answers to questions 3 to 7
- `README.md`: this file

## What you need

- Python 3 (tested with Python 3.13)
- scikit-learn: `pip install scikit-learn`

## How to run

Test the detector and check two example emails:

```
python phishing_detector.py demo
```

Check your own email (save it as a `.eml` file first):

```
python phishing_detector.py scan mail.eml
```

## How it works

1. **Read the email:** sender, reply address, subject, text, links and attachment names.
2. **Check the rules:** 10 checks, such as a different reply address (+25 points),
   a link to a raw IP address (+25) or urgent wording (+10).
3. **Ask the model:** a machine learning model gives a chance (0 to 100%) that the email is phishing.
4. **Combine:** final score = half of the rule points + half of the model chance.
5. **Decide:** a score of 50 or more is **PHISHING**. Below 50 is **not flagged**.

## Results (from the demo run)

| Method | Precision | Recall | F1 |
|---|---|---|---|
| Rules only | 1.00 | 0.47 | 0.64 |
| Rules + model | 1.00 | 0.87 | 0.93 |

These come from 30 test emails the model did not learn from. The practice emails are
made up, so results on real email would be lower.

## Limits

- The practice data is small and made up.
- The program does not open links, so it cannot see the real web page.
- An email with only one warning sign scores under 50, so it can be missed.

## Safety

- Never click links from phishing emails. The program shows links "defanged"
  (for example `hxxps://site[.]example`) so they cannot be clicked by accident.
- The practice emails use made-up names (`.example`) and a test-only IP range,
  so they do not point to real websites.
