# Password Strength Checker Project Report

## 1. Introduction

This project is a beginner-friendly cybersecurity web application created by
Snehal Devkant. It evaluates password length, character diversity, common-password
usage, repeated characters, predictable sequences, and password reuse.

## 2. Objectives

- Help users understand weak and strong passwords
- Detect common and predictable password patterns
- Provide practical password improvement suggestions
- Prevent reuse of the last three analyzed passwords
- Demonstrate Flask, HTML, CSS, JavaScript, SQLite, testing, and GitHub skills

## 3. Technology Stack

- Python
- Flask
- Flask-SQLAlchemy
- SQLite
- HTML
- CSS
- Bootstrap
- JavaScript

## 4. Implemented Features

The application includes a home page, password checker, About page, History page,
Settings page, character analysis, predictable-pattern detection, password
generation, show/hide controls, length limits, reuse detection, and SQLite metadata
storage.

## 5. Privacy and Security

Passwords are not stored in the SQLite database or written to server logs by the
application. Browser local storage retains only SHA-256 hashes for the last three
passwords. The database stores only session identifier, password length, strength
level, and timestamps.

## 6. Testing

Automated tests cover route availability, common passwords, Unicode characters,
length boundaries, pattern detection, reused passwords, database metadata,
History, and Settings.

## 7. Limitations

The strength score is educational and is not a mathematical guarantee. Browser
history is limited to one browser profile. Database metadata remains anonymous
but should not be linked to a real identity.

## 8. Conclusion

The project demonstrates practical cybersecurity and web-development concepts.
It provides a usable foundation for password education and can be extended with
additional policy checks, breach detection, and stronger password analytics.
