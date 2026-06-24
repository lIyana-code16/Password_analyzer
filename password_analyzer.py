from __future__ import annotations

import argparse
import re
from dataclasses import dataclass
from typing import Dict, Iterable, List, Pattern, Tuple

COMMON_PASSWORDS = {
    "123456",
    "password",
    "123456789",
    "12345678",
    "12345",
    "1234567",
    "admin",
    "qwerty",
    "abc123",
    "letmein",
    "welcome",
    "iloveyou",
    "monkey",
    "dragon",
    "football",
    "baseball",
    "password1",
}

PASSWORD_FIELD_PATTERNS: List[Pattern[str]] = [
    re.compile(r"\b(password|pass|pwd|secret|api[_-]?key)\s*[:=]\s*['\"]?([^'\"\s,;]+)['\"]?", re.IGNORECASE),
]

KEYBOARD_SEQUENCES = [
    "1234567890",
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
    "abcdefghijklmnopqrstuvwxyz",
    "password",
    "qwerty",
    "asdfgh",
]


@dataclass
class PasswordAnalysisResult:
    password: str
    score: int
    reasons: List[str]

    @property
    def is_strong(self) -> bool:
        return self.score >= 3 and "common password" not in self.reasons and len(self.password) >= 10


def count_character_classes(password: str) -> Dict[str, int]:
    classes = {
        "lower": sum(1 for c in password if c.islower()),
        "upper": sum(1 for c in password if c.isupper()),
        "digit": sum(1 for c in password if c.isdigit()),
        "symbol": sum(1 for c in password if not c.isalnum()),
    }
    return classes


def has_repeated_sequence(password: str) -> bool:
    for length in range(1, 5):
        pattern = re.compile(rf"(.{{{length}}})\\1+")
        if pattern.search(password):
            return True
    return False


def has_keyboard_pattern(password: str) -> bool:
    lowered = password.lower()
    for sequence in KEYBOARD_SEQUENCES:
        for i in range(len(sequence) - 3):
            fragment = sequence[i : i + 4]
            if fragment in lowered:
                return True
    return False


def analyze_password(password: str, min_length: int = 12) -> PasswordAnalysisResult:
    reasons: List[str] = []
    score = 0

    if not password:
        reasons.append("password is empty")
        return PasswordAnalysisResult(password=password, score=-5, reasons=reasons)

    if password.lower() in COMMON_PASSWORDS:
        reasons.append("common password")
        score -= 3

    length = len(password)
    if length >= min_length:
        score += 2
    elif length >= 10:
        score += 1
    elif length >= 8:
        reasons.append("password is short")
        score += 0
    else:
        reasons.append("password is too short")
        score -= 2

    classes = count_character_classes(password)
    used_classes = sum(1 for count in classes.values() if count > 0)
    if used_classes >= 3:
        score += 2
    elif used_classes == 2:
        score += 1
    else:
        reasons.append("password needs more character variety")
        score -= 1

    if classes["digit"] == length:
        reasons.append("password is all digits")
        score -= 2
    elif classes["lower"] == length or classes["upper"] == length:
        reasons.append("password is only letters")
        score -= 1

    if has_repeated_sequence(password):
        reasons.append("password contains repeated sequences")
        score -= 1

    if has_keyboard_pattern(password):
        reasons.append("password contains keyboard sequence")
        score -= 1

    if len(reasons) == 0:
        reasons.append("password looks good")

    return PasswordAnalysisResult(password=password, score=score, reasons=reasons)


def find_password_fields(text: str) -> List[Tuple[str, str, int]]:
    matches: List[Tuple[str, str, int]] = []
    for pattern in PASSWORD_FIELD_PATTERNS:
        for match in pattern.finditer(text):
            field = match.group(1)
            value = match.group(2)
            matches.append((field, value, match.start(2)))
    return matches


def detect_passwords_in_text(text: str, min_length: int = 6) -> List[Dict[str, str]]:
    detections: List[Dict[str, str]] = []
    for field, value, position in find_password_fields(text):
        if len(value) >= min_length:
            analysis = analyze_password(value)
            detections.append(
                {
                    "field": field,
                    "value": value,
                    "position": position,
                    "score": analysis.score,
                    "is_strong": analysis.is_strong,
                }
            )
    return detections


def _format_analysis(result: PasswordAnalysisResult) -> str:
    lines = [f"Password: {result.password!r}", f"Score: {result.score}", f"Strong: {result.is_strong}", "Reasons:"]
    lines.extend(f"- {reason}" for reason in result.reasons)
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description="Analyze password strength and detect password-like fields in text.")
    parser.add_argument("--password", help="Analyze a single password.")
    parser.add_argument("--text", help="Detect password fields in the given text.")
    args = parser.parse_args()

    if args.password:
        result = analyze_password(args.password)
        print(_format_analysis(result))
    elif args.text:
        detections = detect_passwords_in_text(args.text)
        if not detections:
            print("No password-like fields detected.")
            return
        for detection in detections:
            print(f"Found {detection['field']}={detection['value']} (score={detection['score']}, strong={detection['is_strong']})")
    else:
        try:
            password = input("Enter a password to analyze: ").strip()
        except EOFError:
            parser.print_help()
            return

        if password:
            result = analyze_password(password)
            print(_format_analysis(result))
        else:
            print("No password entered.")


if __name__ == "__main__":
    main()
