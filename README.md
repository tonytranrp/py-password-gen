# Password Generator 🔐

A flexible CLI tool for generating secure random passwords using Python's `secrets` module (cryptographically strong).

## Features

- **Cryptographically secure** — uses `secrets` module, not `random`
- **Configurable character sets** — uppercase, lowercase, digits, symbols
- **Ambiguous character exclusion** — remove confusing chars like `0`, `O`, `l`, `1`, `I`, `|`
- **Batch generation** — generate multiple passwords at once
- **Entropy estimation** — shows password strength in bits
- **Zero dependencies** — pure Python standard library

## Usage

```bash
# Default: 16-character password with all character sets
python password_generator.py

# Custom length
python password_generator.py -l 24

# Exclude symbols
python password_generator.py --no-symbols

# Digits only
python password_generator.py -l 12 --only-digits

# Generate 5 passwords
python password_generator.py -n 5

# Exclude ambiguous characters (0, O, o, 1, l, I, |)
python password_generator.py --exclude-ambiguous

# Quiet mode (just the password, no extra info)
python password_generator.py -q
```

## Example Output

```
  xK9#mL2$vP7@nQ4!
  Length: 16 | Entropy: 103.5 bits | Strength: VERY STRONG
```

## Options

| Flag | Description |
|------|-------------|
| `-l`, `--length` | Password length (default: 16, min: 4) |
| `-n`, `--count` | Number of passwords to generate (default: 1) |
| `--no-upper` | Exclude uppercase letters |
| `--no-lower` | Exclude lowercase letters |
| `--no-digits` | Exclude digits |
| `--no-symbols` | Exclude symbols |
| `--only-digits` | Digits only |
| `--exclude-ambiguous` | Exclude ambiguous characters |
| `-q`, `--quiet` | Only output the password(s) |

## Strength Levels

| Entropy | Strength |
|---------|----------|
| < 40 bits | WEAK |
| 40–60 bits | MODERATE |
| 60–80 bits | STRONG |
| > 80 bits | VERY STRONG |

## License

MIT
