# CyberKit
Digital forensics + password security toolkit (Django).

* Forensic file inspector: MD5/SHA-1/SHA-256, true file type vs extension, entropy,
  hash-chained chain-of-custody log, integrity re-verification, downloadable report.
* Password checker: entropy-based strength, breach check via k-anonymity (HIBP range API).
  Passwords are never stored.

## Run (Windows PowerShell)
    python -m venv .venv
    .venv\Scripts\Activate.ps1
    pip install -r requirements.txt
    python manage.py makemigrations toolkit
    python manage.py migrate
    python manage.py createsuperuser
    python manage.py test
    python manage.py runserver
