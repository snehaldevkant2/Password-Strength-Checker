# Password Strength Checker

This project is a beginner-friendly cybersecurity web application developed by Snehal Devkant.
It demonstrates how password length, character diversity, common-password usage, predictable
patterns, and password reuse can be evaluated to provide useful security education.

The application uses Flask for the backend and HTML, CSS, Bootstrap, and JavaScript for the
frontend. It also includes an optional Flask API for password analysis and browser-side checks
that help prevent recently used passwords from being reused.

## Features

- Home, password-checker, and About pages
- Passwords from 12 to 25 characters
- Uppercase, lowercase, number, and special-character detection
- Common-password detection
- Repeated-character and predictable-pattern detection
- Weak, Medium, and Strong classification
- Password length progress meter without numerical score text
- Show/hide password control
- Clear-password control
- Secure random password generator
- Warning for passwords longer than 25 characters
- Error for passwords shorter than 12 characters
- Error when one of the last three passwords is reused
- Improvement suggestions
- Responsive Bootstrap interface
- SQLite analysis-history metadata
- Application Settings page
- History page

## Security and Privacy

Passwords are not stored or written to a database. The application keeps SHA-256 hashes of only
the last three analyzed passwords in browser `localStorage` for reuse detection.

The strength score is an educational indicator, not a mathematical guarantee that a password
cannot be compromised. Real passwords should not be entered while demonstrating or testing the
project.

## Routes

| Route | Purpose |
|---|---|
| `/` | Home page |
| `/checker` | Password Strength Checker |
| `/about` | About page |
| `/analyze` | JSON password analysis endpoint |
| `/history` | Anonymous analysis-history page |
| `/settings` | Application settings page |

## Project Structure

```text
Password-Strength-Checker/
|-- app.py
|-- requirements.txt
|-- analyzer/
|   `-- password_checker.py
|-- data/
|   `-- common_passwords.txt
|-- static/
|   |-- css/style.css
|   `-- js/script.js
|-- templates/
|   |-- home.html
|   |-- index.html
|   |-- about.html
|   |-- history.html
|   `-- settings.html
`-- tests/
    `-- test_password_checker.py
```

## Database

SQLite metadata is stored in `instance/password-checker.db`.

The `analysis_history` table stores only:

- Session identifier
- Password length
- Strength level
- Creation timestamp

Plaintext passwords and password hashes are not stored in SQLite. Browser `localStorage`
contains only SHA-256 hashes of the last three passwords for reuse detection.

## Testing Checklist

- Empty and short passwords
- Minimum 12-character boundary
- Maximum 25-character boundary
- Common passwords
- Sequential and repeated patterns
- Unicode characters
- Reused-password blocking
- Home, checker, About, History, and Settings routes
- Database metadata without plaintext passwords

## Diagrams

Architecture and workflow diagrams are available in [docs/diagrams.md](docs/diagrams.md).
The final project report is available in [docs/project-report.md](docs/project-report.md).

## Setup on Windows

```powershell
cd "D:\Sclaria\Cyber Security\Project 3\Password-Strength-Checker"
py -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python app.py
```

Open <http://127.0.0.1:5000/> and use `/checker` to open the password checker.

## Tests

Run the automated tests with:

```powershell
python -m pytest -q
```

The tests cover common passwords, character diversity, pattern detection, Unicode input,
password length limits, and reused-password detection.

## Project Enhancements

- Added a dedicated home page and navigation
- Added clear minimum and maximum password-length rules
- Replaced numeric progress-bar text with a visual length meter
- Added visible button colors
- Added password reuse detection
- Added a protected error for repeated passwords
- Added a designed About page
- Added creator attribution
- Added route and password-analysis tests

## Creator

Created by **Snehal Devkant**
