# IOC Lookup Portal

A web-based threat intelligence tool for SOC analysts. Paste an IP address, domain or file hash, and the portal checks three sources, combines the results into one risk score and verdict, and explains why.

Built with Python and Django.

## Features

- Login and sign-up, with each user seeing only their own investigations
- Automatic detection of the indicator type (IP, domain or hash)
- Lookups across AbuseIPDB, VirusTotal and AlienVault OTX
- A transparent risk score (0-100) with a Benign, Suspicious or Malicious verdict
- A plain-language explanation of every verdict
- Investigation history, stored in a database
- CSV export and PDF reports
- Responsive dark interface
- Unit tests for the scoring and indicator detection

## Screenshots

| Home | Search |
|---|---|
| ![Home](screenshots/01-home.png) | ![Search](screenshots/04-search.png) |

| Benign result | Malicious result |
|---|---|
| ![Benign](screenshots/05-result-benign.png) | ![Malicious](screenshots/06-result-malicious.png) |

| History | PDF report |
|---|---|
| ![History](screenshots/07-history.png) | ![PDF](screenshots/09-pdf-report.png) |

## How scoring works

Each source adds points when it sees a threat. The total is capped at 100.

| Source | Condition | Points |
|---|---|---|
| AbuseIPDB | Confidence score 75 or more | +40 |
| AbuseIPDB | Confidence score 25 to 74 | +20 |
| VirusTotal | 5 or more engines say malicious | +50 |
| VirusTotal | 1 to 4 engines say malicious | +25 |
| VirusTotal | 3 or more engines say suspicious | +10 |
| OTX | Found in 5 or more threat reports | +20 |
| OTX | Found in 1 to 4 threat reports | +10 |

**Verdict:** 60 or more is Malicious, 20 to 59 is Suspicious, and under 20 is Benign.

The scoring rules are deliberately simple so an analyst can see exactly why a verdict was given.

## Tech stack

- Python and Django
- SQLite
- ReportLab (PDF reports)
- AbuseIPDB, VirusTotal and AlienVault OTX APIs
- HTML and CSS (no front-end framework)

## Setup

1. Clone the repository:
   ```bash
   git clone https://github.com/Kishorgi/ioc-lookup-portal.git
   cd ioc-lookup-portal
   ```
2. Create and activate a virtual environment:
   ```bash
   python -m venv venv
   venv\Scripts\activate
   ```
3. Install the dependencies:
   ```bash
   python -m pip install -r requirements.txt
   ```
4. Copy `.env.example` to `.env` and add your own API keys.
5. Create the database:
   ```bash
   python manage.py migrate
   ```
6. Run the server:
   ```bash
   python manage.py runserver
   ```
7. Open http://127.0.0.1:8000 and create an account.

## Running the tests

```bash
python manage.py test
```

## Limitations

- Free API tiers are rate-limited (VirusTotal allows 4 requests per minute).
- A verdict is a triage aid, not proof. Test domains such as `example.com` can appear in threat reports and score as Suspicious, so an analyst should always review the reasons.
- Scoring thresholds are simple rules, not a trained model.
- Results are not cached yet, so repeated searches use API quota.

## Future improvements

- Cache recent results to save API quota
- Add more sources, such as URLhaus or Shodan
- Map findings to MITRE ATT&CK techniques
- Bulk upload of indicators

## Author

Kishor, BSc Computer Science. Built as a SOC analyst portfolio project.