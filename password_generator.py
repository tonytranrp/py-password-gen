#!/usr/bin/env python3
"""
Password Generator — A flexible CLI tool for generating secure random passwords.

Usage:
    python password_generator.py                    # default: 16 chars, all sets
    python password_generator.py -l 24              # 24 characters
    python password_generator.py --no-symbols       # exclude symbols
    python password_generator.py -l 12 --only-digits # digits only
    python password_generator.py -n 5               # generate 5 passwords
"""

import argparse
import secrets
import string
import sys


def generate_password(
    length: int = 16,
    use_upper: bool = True,
    use_lower: bool = True,
    use_digits: bool = True,
    use_symbols: bool = True,
    exclude_ambiguous: bool = False,
) -> str:
    """Generate a cryptographically secure random password.

    Args:
        length: Password length (minimum 4).
        use_upper: Include uppercase letters (A-Z).
        use_lower: Include lowercase letters (a-z).
        use_digits: Include digits (0-9).
        use_symbols: Include symbols (!@#$%^&*...).
        exclude_ambiguous: Exclude ambiguous characters (0Oo1lI|).

    Returns:
        Generated password string.

    Raises:
        ValueError: If no character sets are enabled or length is too short.
    """
    if length < 4:
        raise ValueError("Password length must be at least 4 characters.")

    ambiguous_chars = set("0Oo1lI|")

    char_pool = ""
    required_chars = []

    if use_lower:
        lower = string.ascii_lowercase
        if exclude_ambiguous:
            lower = "".join(c for c in lower if c not in ambiguous_chars)
        char_pool += lower
        required_chars.append(secrets.choice(lower))

    if use_upper:
        upper = string.ascii_uppercase
        if exclude_ambiguous:
            upper = "".join(c for c in upper if c not in ambiguous_chars)
        char_pool += upper
        required_chars.append(secrets.choice(upper))

    if use_digits:
        digits = string.digits
        if exclude_ambiguous:
            digits = "".join(c for c in digits if c not in ambiguous_chars)
        char_pool += digits
        required_chars.append(secrets.choice(digits))

    if use_symbols:
        symbols = "!@#$%^&*()-_=+[]{}|;:',.<>?/`~"
        if exclude_ambiguous:
            symbols = "".join(c for c in symbols if c not in ambiguous_chars)
        char_pool += symbols
        required_chars.append(secrets.choice(symbols))

    if not char_pool:
        raise ValueError("At least one character set must be enabled.")

    # Fill remaining length with random choices from the full pool
    remaining_length = length - len(required_chars)
    if remaining_length < 0:
        # If length is less than number of enabled sets, truncate required chars
        required_chars = required_chars[:length]
        remaining_length = 0

    password_chars = required_chars + [
        secrets.choice(char_pool) for _ in range(remaining_length)
    ]

    # Shuffle to avoid predictable positions of required characters
    secrets.SystemRandom().shuffle(password_chars)

    return "".join(password_chars)


def estimate_entropy(length: int, pool_size: int) -> float:
    """Estimate password entropy in bits."""
    import math
    if pool_size <= 0:
        return 0.0
    return length * math.log2(pool_size)


def get_pool_size(
    use_upper: bool, use_lower: bool, use_digits: bool, use_symbols: bool,
    exclude_ambiguous: bool,
) -> int:
    ambiguous_chars = set("0Oo1lI|")
    size = 0
    if use_lower:
        chars = string.ascii_lowercase
        if exclude_ambiguous:
            chars = "".join(c for c in chars if c not in ambiguous_chars)
        size += len(chars)
    if use_upper:
        chars = string.ascii_uppercase
        if exclude_ambiguous:
            chars = "".join(c for c in chars if c not in ambiguous_chars)
        size += len(chars)
    if use_digits:
        chars = string.digits
        if exclude_ambiguous:
            chars = "".join(c for c in chars if c not in ambiguous_chars)
        size += len(chars)
    if use_symbols:
        symbols = "!@#$%^&*()-_=+[]{}|;:',.<>?/`~"
        if exclude_ambiguous:
            symbols = "".join(c for c in symbols if c not in ambiguous_chars)
        size += len(symbols)
    return size


def strength_label(entropy: float) -> str:
    if entropy < 40:
        return "WEAK"
    elif entropy < 60:
        return "MODERATE"
    elif entropy < 80:
        return "STRONG"
    else:
        return "VERY STRONG"


def main():
    parser = argparse.ArgumentParser(
        description="Generate secure random passwords.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""Examples:
  %(prog)s                        # 16-char password, all character sets
  %(prog)s -l 24                  # 24-character password
  %(prog)s --no-symbols           # exclude symbols
  %(prog)s -l 12 --only-digits    # digits only
  %(prog)s -n 5 --exclude-ambiguous  # 5 passwords, no ambiguous chars
""",
    )
    parser.add_argument(
        "-l", "--length", type=int, default=16, help="Password length (default: 16, min: 4)"
    )
    parser.add_argument(
        "-n", "--count", type=int, default=1, help="Number of passwords to generate (default: 1)"
    )
    parser.add_argument(
        "--no-upper", action="store_true", help="Exclude uppercase letters"
    )
    parser.add_argument(
        "--no-lower", action="store_true", help="Exclude lowercase letters"
    )
    parser.add_argument(
        "--no-digits", action="store_true", help="Exclude digits"
    )
    parser.add_argument(
        "--no-symbols", action="store_true", help="Exclude symbols"
    )
    parser.add_argument(
        "--only-digits", action="store_true", help="Digits only (shorthand for --no-upper --no-lower --no-symbols)"
    )
    parser.add_argument(
        "--exclude-ambiguous", action="store_true",
        help="Exclude ambiguous characters: 0, O, o, 1, l, I, |",
    )
    parser.add_argument(
        "-q", "--quiet", action="store_true", help="Only output the password(s), no extra info"
    )

    args = parser.parse_args()

    if args.only_digits:
        args.no_upper = True
        args.no_lower = True
        args.no_symbols = True

    try:
        for i in range(args.count):
            password = generate_password(
                length=args.length,
                use_upper=not args.no_upper,
                use_lower=not args.no_lower,
                use_digits=not args.no_digits,
                use_symbols=not args.no_symbols,
                exclude_ambiguous=args.exclude_ambiguous,
            )

            if args.quiet:
                print(password)
            else:
                pool_size = get_pool_size(
                    not args.no_upper, not args.no_lower,
                    not args.no_digits, not args.no_symbols,
                    args.exclude_ambiguous,
                )
                entropy = estimate_entropy(args.length, pool_size)
                label = strength_label(entropy)

                if args.count > 1:
                    print(f"\nPassword #{i + 1}:")
                print(f"  {password}")
                print(f"  Length: {len(password)} | Entropy: {entropy:.1f} bits | Strength: {label}")

    except ValueError as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
