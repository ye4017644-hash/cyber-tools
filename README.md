# Cyber Tools

Two small beginner cybersecurity tools in Python. Built while learning
cybersecurity from zero: understand the idea first, then build a small
working tool.

## Tools

### 1. Password Strength Checker (`password_checker.py`)

Checks how strong a password is and explains why.

- Scores the password out of 7 (length, variety, common passwords,
  repetition, and personal information).
- Detects a name or a birth year inside the password and deducts
  2 points, because an attacker tries those first.
- Estimates entropy in bits and an approximate crack time for
  random guessing.

Run it with:

```bash
python3 password_checker.py
```

Try for example: `Alex1990`, `S3cure!Paris#2026`, `Tr7$kQ!z9wLp2`, `123456`

A strong password is long (12+ characters), varied (lowercase,
uppercase, digits, symbols), random, and contains nothing personal
about you.

### 2. Port Scanner (`port_scanner.py`)

Scans common ports on a computer and reports which ones are open.

Run it with:

```bash
python3 port_scanner.py
```

By default it scans your own computer only (`127.0.0.1`).
Never scan other people's computers without permission: scanning
without permission is unethical and can be illegal. Use only your
own machine or authorized labs such as TryHackMe and HackTheBox.

## Requirements

- Python 3
- No extra libraries needed

## License

For learning purposes.
