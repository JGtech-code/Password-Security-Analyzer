# Password Strength Analyzer

This project is a password strength analysis tool designed to help users understand how secure their passwords really are. It evaluates passwords in real-time, highlights weak patterns, estimates entropy, and explains why a password is rated a certain way.

## Features

- **Real-time strength scoring** based on length, character variety, and pattern checks  
- **Entropy estimation** (in bits) to give a realistic sense of password complexity  
- **Pattern detection** for:
  - Sequential characters (e.g., `abc`, `123`)
  - Repeated characters (e.g., `aaa`, `1111`)
  - Common keyboard patterns (e.g., `qwerty`, `asdf`)
- **Explanation panel** describing why a password is classified as weak, medium, or strong  
- **Random password generator** with adjustable length and selectable character sets  
- **Copy-to-clipboard functionality** for ease of use  

## Why I Built This

Strong passwords remain one of the most important defenses in today’s digital world. Weak or predictable passwords are still a major cause of compromised accounts, even with modern security controls in place.

I built this tool to explore how password complexity works in practice and to demonstrate how different patterns and character choices affect overall strength. The project also focuses on presenting security information in a clear and understandable way for everyday users.

## How to Run

1. Download or clone this repository.
2. Open `index.html` in any modern web browser.
3. Type or generate a password to view the full analysis.

